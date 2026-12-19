"""One trusted writer. Approval issuer and checkpoint custody stay outside agents."""
import hmac
import secrets
import sqlite3
from dataclasses import asdict, dataclass
from threading import Lock
from time import monotonic

from guardian.contracts import Status, canonical, digest, identifier


@dataclass(frozen=True)
class Change:
    key: str
    operation: str
    target: str
    version: int
    generation: int
    requester: str
    evaluation: str
    alias: str = "none"
    scope: tuple = ()
    policy_version: str = "v1"

    def __post_init__(self):
        for item in (self.key, self.operation, self.target, self.requester, self.evaluation,
                     self.alias, self.policy_version):
            identifier(item)
        if self.operation not in ("promote", "rollback", "revoke", "correct"):
            raise ValueError("unsupported effect")
        if type(self.scope) is not tuple or len(self.scope) != 4:
            raise ValueError("invalid scope")
        for item in self.scope:
            identifier(item)
        if type(self.version) is not int or type(self.generation) is not int or (
                self.version < 1 or self.generation < 0):
            raise ValueError("invalid version")

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Approval:
    nonce: str
    approver: str
    created: int
    expiry: int
    fingerprint: str
    signature: str


class Issuer:
    """Synthetic human role simulation. Never provided to agents."""
    def __init__(self, approvers):
        self._key = secrets.token_bytes(32)
        self.approvers = frozenset(approvers)
        self.revoked = set()

    def _sign(self, values):
        return hmac.digest(self._key, canonical(values), "sha256").hex()

    def issue(self, change, actor, now, expiry):
        if (actor not in self.approvers or change.requester == actor
                or type(now) is not int or type(expiry) is not int or expiry <= now):
            raise PermissionError("invalid approval")
        values = (secrets.token_hex(16), actor, now, expiry, change.fingerprint)
        return Approval(*values, self._sign(values))

    def valid(self, approval, change, now):
        return (type(approval) is Approval and approval.approver in self.approvers
                and approval.approver != change.requester and approval.nonce not in self.revoked
                and approval.created <= now < approval.expiry
                and approval.fingerprint == change.fingerprint
                and hmac.compare_digest(approval.signature, self._sign((
                    approval.nonce, approval.approver, approval.created, approval.expiry,
                    approval.fingerprint))))


class Checkpoint:
    """Retained separately by the demo operator for this session only."""
    def __init__(self):
        self.key = secrets.token_bytes(32)
        self.head = (0, "origin")
        self._initial_mac = None
        self.pending = None
        self.lock = Lock()

    def bind_initial(self, snapshot):
        # The first trusted bootstrap is the only enrolment point. Reusing a
        # checkpoint must never replace its original reference with current data.
        if self._initial_mac is None:
            if self.head != (0, "origin") or self.pending:
                raise PermissionError("missing initial checkpoint")
            self._initial_mac = self.sign(("initial", snapshot))

    def check_initial(self, snapshot):
        if self._initial_mac is None or not hmac.compare_digest(
            self._initial_mac, self.sign(("initial", snapshot))
        ):
            raise PermissionError("initial knowledge mismatch")

    def sign(self, row):
        return hmac.digest(self.key, canonical(row), "sha256").hex()


class Executor:
    def __init__(self, store, issuer, checkpoint):
        self.store, self.issuer, self.anchor = store, issuer, checkpoint
        self.db = store.db
        self.db.execute("""CREATE TABLE IF NOT EXISTS receipts(
            seq INTEGER PRIMARY KEY, effect TEXT UNIQUE, fingerprint TEXT,
            nonce TEXT UNIQUE, actor TEXT, approver TEXT, operation TEXT,
            policy TEXT, stamp INTEGER, outcome TEXT, snapshot TEXT, previous TEXT, mac TEXT)""")
        with self.anchor.lock:
            if self.db.in_transaction:
                raise PermissionError("uncommitted bootstrap")
            self.anchor.bind_initial(self._state_digest())
            self.verify()
            self.store.seal(self.verify)

    def _state_digest(self, expected_state=None):
        # Bound to tiny synthetic stores. Detect stale restoration of restrictions.
        tables = [self.db.execute(query).fetchall() for query in (
            "SELECT * FROM state ORDER BY id",
            "SELECT * FROM records ORDER BY source",
            "SELECT * FROM versions ORDER BY id",
            "SELECT * FROM withdrawn ORDER BY source",
            "SELECT * FROM boundary ORDER BY id",
        )]
        if self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                           "AND name='guardian_drafts'").fetchone():
            drafts = self.db.execute("SELECT * FROM guardian_drafts ORDER BY effect").fetchall()
            if drafts:
                tables.append(drafts)
        if expected_state is not None:
            tables[0] = [expected_state]
        return digest(tables)

    def _head(self):
        seq, previous = 0, "origin"
        last_snapshot = None
        for row in self.db.execute("SELECT * FROM receipts ORDER BY seq"):
            if (row[0] != seq+1 or row[-2] != previous or
                    not hmac.compare_digest(self.anchor.sign(row[:-1]), row[-1])):
                raise PermissionError("audit integrity")
            seq, previous, last_snapshot = row[0], row[-1], row[-3]
        snapshot = self._state_digest()
        if seq == 0:
            self.anchor.check_initial(snapshot)
        elif last_snapshot != snapshot:
            raise PermissionError("knowledge checkpoint mismatch")
        state = self.store.state
        if state is None or seq != state[1]:
            raise PermissionError("knowledge checkpoint mismatch")
        return seq, previous

    def verify(self):
        if self.anchor.pending or self._head() != self.anchor.head:
            raise PermissionError("checkpoint mismatch")

    def reconcile(self, change):
        with self.anchor.lock:
            if self.db.in_transaction:
                return Status.OUTCOME_UNKNOWN
            head = self._head()
            if self.anchor.pending:
                key, fingerprint, proposed = self.anchor.pending
                if (key, fingerprint) != (change.key, change.fingerprint):
                    return Status.OUTCOME_UNKNOWN
                if head == proposed:
                    self.anchor.head = proposed
                elif head != self.anchor.head:
                    raise PermissionError("unexpected audit head")
                self.anchor.pending = None
            self.verify()
            row = self.db.execute("SELECT fingerprint FROM receipts WHERE effect=?",
                                  (change.key,)).fetchone()
            if not row:
                return Status.UNAVAILABLE
            return Status.SUCCEEDED if row[0] == change.fingerprint else Status.DENIED

    def _allowed(self, change, ref, approval):
        policy = self.store.policy
        grant = policy.mandate(ref)
        return (policy.decide(ref, change.operation) == "REQUIRE_APPROVAL"
                and grant.principal == change.requester and change.policy_version == "v1"
                and change.scope == self.store.scope ==
                (grant.deployment, grant.jurisdiction, grant.purpose, grant.classification)
                and self.issuer.valid(approval, change, policy.clock()))

    def _apply(self, change):
        if change.operation != "revoke":
            raise PermissionError("unsupported")
        record = self.db.execute("SELECT version FROM records WHERE source=?",
                                 (change.target,)).fetchone()
        if record != (change.version,):
            raise PermissionError("stale")
        self.db.execute("INSERT INTO withdrawn VALUES(?)", (change.target,))

    def _reserve(self, change):
        """Session-only executors already retain the pending intent in memory."""

    def _finalise(self):
        """Durable executors must confirm separate custody before acknowledgement."""

    def _commit(self):
        self.db.commit()

    def perform(self, change, ref, approval, cancel, *, deadline=None):
        end = monotonic() + 10
        if deadline is not None:
            if type(deadline) not in (int, float) or not 0 < deadline < float("inf"):
                return Status.TIMED_OUT
            end = min(end, deadline)
        if not self.anchor.lock.acquire(blocking=False):
            return Status.DENIED
        try:
            if monotonic() >= end:
                return Status.TIMED_OUT
            if self.anchor.pending:
                return Status.OUTCOME_UNKNOWN
            if cancel.is_set():
                return Status.CANCELLED
            db = self.db
            committing = False
            if db.in_transaction:
                return Status.DENIED
            # Only interrupt reversible SQL. Never interrupt rollback or custody settlement.
            db.set_progress_handler(lambda: cancel.is_set() or monotonic() >= end, 256)
            try:
                db.execute("BEGIN IMMEDIATE")
                self.verify()
                if cancel.is_set():
                    return Status.CANCELLED
                if monotonic() >= end:
                    return Status.TIMED_OUT
                if not self._allowed(change, ref, approval):
                    return Status.DENIED
                prior = db.execute("SELECT fingerprint FROM receipts WHERE effect=?",
                                   (change.key,)).fetchone()
                if prior:
                    return Status.SUCCEEDED if prior[0] == change.fingerprint else Status.DENIED
                if self.store.state[1] != change.generation or db.execute(
                        "SELECT 1 FROM receipts WHERE nonce=?", (approval.nonce,)).fetchone():
                    return Status.DENIED
                if cancel.is_set():
                    return Status.CANCELLED
                if monotonic() >= end:
                    return Status.TIMED_OUT
                if change.operation == "rollback":
                    # A rollback may only move the active pointer. Compute the
                    # permitted state independently of the mutation implementation.
                    parent = db.execute("SELECT parent FROM versions WHERE id=?",
                                        (self.store.state[0],)).fetchone()
                    if parent != (change.target,):
                        return Status.DENIED
                    expected = self._state_digest((1, change.target, change.generation + 1))
                self._apply(change)
                db.execute("UPDATE state SET generation=generation+1 WHERE id=1")
                if change.operation == "rollback" and self._state_digest() != expected:
                    return Status.DENIED
                seq, previous = self.anchor.head
                row = (seq+1, change.key, change.fingerprint, approval.nonce, change.requester,
                       approval.approver, change.operation, change.policy_version,
                       int(self.store.policy.clock()), "applied", self._state_digest(), previous)
                mac = self.anchor.sign(row)
                db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (*row, mac))
                # Validate what SQLite actually stored before acknowledging the effect.
                if self._head() != (seq + 1, mac):
                    raise PermissionError("receipt not persisted")
                if not self._allowed(change, ref, approval):
                    return Status.DENIED
                if cancel.is_set():
                    return Status.CANCELLED
                if monotonic() >= end:
                    return Status.TIMED_OUT
                db.set_progress_handler(None, 0)
                self.anchor.pending = (change.key, change.fingerprint, (seq+1, mac))
                committing = True
                self._reserve(change)
                if (cancel.is_set() or monotonic() >= end or
                        not self._allowed(change, ref, approval)):
                    return Status.OUTCOME_UNKNOWN
                self._commit()
                if (db.in_transaction or cancel.is_set() or monotonic() >= end
                        or self._head() != (seq + 1, mac)
                        or cancel.is_set() or monotonic() >= end):
                    return Status.OUTCOME_UNKNOWN
                self._finalise()
                self.anchor.head = (seq+1, mac)
                self.anchor.pending = None
                return Status.SUCCEEDED
            except PermissionError:
                return Status.OUTCOME_UNKNOWN if committing else Status.DENIED
            except sqlite3.OperationalError as error:
                if committing:
                    return Status.OUTCOME_UNKNOWN
                if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                    if cancel.is_set():
                        return Status.CANCELLED
                    if monotonic() >= end:
                        return Status.TIMED_OUT
                return Status.FAILED
            except Exception:
                return Status.OUTCOME_UNKNOWN if committing else Status.FAILED
            finally:
                db.set_progress_handler(None, 0)
                if db.in_transaction:
                    db.rollback()
        finally:
            self.anchor.lock.release()
