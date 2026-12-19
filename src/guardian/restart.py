"""Synthetic custody and controlled restart. Requires exclusive, trusted local paths."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
from secrets import token_hex
import sqlite3

from guardian.application import Application, ApplicationConfig, Lifecycle, _scope
from guardian.contracts import Result, Status, Task, canonical, decode, digest, identifier
from guardian.core.execution import Checkpoint, Executor, Issuer
from guardian.core.policy import Mandate, Policy
from guardian.knowledge import KnowledgeStore
from guardian.learning import Candidates, Learning


def _create(path):
    if not isinstance(path, Path) or not path.is_absolute():
        raise ValueError("absolute private path required")
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))


@contextmanager
def _existing(path, mode):
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise PermissionError("missing institutional state")
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True,
                                 timeout=0, isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        db.execute("BEGIN IMMEDIATE" if mode == "rw" else "BEGIN")
        yield db
        db.commit()


def _schema(db):
    return digest(db.execute("SELECT * FROM sqlite_schema ORDER BY name").fetchall())


def _tick(value, floor):
    if type(value) is not int or not floor <= value < 2**63 - 10:
        raise PermissionError("unavailable clock")
    return value


@dataclass(frozen=True)
class Authority:
    """Fresh operator input, never sourced from knowledge storage."""
    store_id: str
    epoch: int
    reader: str
    mandate: Mandate
    withdrawn: frozenset[str]

    def validate(self):
        identifier(self.store_id)
        identifier(self.reader)
        if (type(self.epoch) is not int or self.epoch < 1
                or type(self.mandate) is not Mandate or self.mandate.operations != {"lookup"}
                or type(self.withdrawn) is not frozenset):
            raise PermissionError("invalid authority")
        for source in self.withdrawn:
            identifier(source)


class SyntheticCustody:
    """One separate institution-controlled test database per store. No production keys."""

    def __init__(self, path: Path):
        self.path = path
        self._owner = None

    @property
    def _marker(self):
        return self.path.with_name(self.path.name + ".operation")

    def _check_owner(self):
        try:
            marker = self._marker.read_bytes()
        except FileNotFoundError:
            marker = None
        if marker != self._owner:
            raise PermissionError("supervised operation outstanding")

    def _create(self, state):
        _create(self.path)
        with _existing(self.path, "rw") as db:
            db.execute("CREATE TABLE current(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB)")
            db.execute("INSERT INTO current VALUES(1,?)", (canonical(state),))

    @contextmanager
    def _locked(self, store_id, epoch, *, administrative=False):
        if not administrative:
            self._check_owner()
        with _existing(self.path, "rw") as db:
            row = db.execute("SELECT body FROM current WHERE id=1").fetchone()
            if not row:
                raise PermissionError("no checkpoint")
            state = decode(row[0])
            if state["id"] != store_id or state["epoch"] != epoch or state["retired"]:
                raise PermissionError("wrong or retired authority")
            yield state
            raw = canonical(state)
            decode(raw)  # Enforce the same bounded record on write and read.
            db.execute("UPDATE current SET body=? WHERE id=1", (raw,))

    def advance(self, store_id, epoch, restrictions, *, retire=False):
        """Independent operator action. Invalidate previous mandates and retain withdrawals."""
        with self._locked(store_id, epoch, administrative=True) as state:
            if state["pending"] is not None:
                raise PermissionError("reconcile first")
            restrictions = frozenset(restrictions)
            for source in restrictions:
                identifier(source)
            state["withdrawn"] = sorted(set(state["withdrawn"]).union(restrictions))
            state["epoch"] += 1
            state["retired"] = retire

    def reserve(self, store_id, epoch, prior, proposed, change):
        """Persist exactly one pending intention before the knowledge commit."""
        with self._locked(store_id, epoch) as state:
            if ("dispatch" in state or state["pending"] is not None or list(prior) != state["head"]
                    or (change.operation in ("promote", "correct") and change.target in state["withdrawn"])
                    or proposed[0] != prior[0] + 1 or change.generation != prior[0]
                    or list(change.scope) != state["scope"]):
                raise PermissionError("stale transition")
            state["pending"] = dict(prior=list(prior), proposed=list(proposed),
                                    key=change.key, fingerprint=change.fingerprint,
                                    withdrawal=change.target if change.operation == "revoke" else None)


def enrol(config: ApplicationConfig, custody: SyntheticCustody, *, clock) -> str:
    """Create a fresh store and independent anchor. Never adopt an existing file."""
    if config.storage is None or custody.path.parent.resolve() == config.storage.parent.resolve():
        raise ValueError("separate private directories required")
    store_id = token_hex(16)
    app = Application(config, clock=clock, issuer=Issuer(()), references={},
                      contributors=frozenset(), reviewers=frozenset())
    try:
        effects = app.effects
        db = effects.db
        if any(g.operations == {"local-draft"} for g in config.grants.values()):
            db.execute("CREATE TABLE guardian_drafts(effect TEXT PRIMARY KEY, "
                       "operation TEXT, revision INTEGER, payload TEXT)")
        db.execute("CREATE TABLE enrolment(store_id TEXT PRIMARY KEY, schema_version INTEGER)")
        db.execute("INSERT INTO enrolment VALUES(?,1)", (store_id,))
        effects.verify()
        anchor = effects.anchor
        state = dict(id=store_id, scope=app.scope, schema=_schema(db), epoch=1,
                     initial=anchor._initial_mac, key=anchor.key.hex(), head=anchor.head,
                     floor=app.policy.clock(), withdrawn=[], pending=None, retired=False)
    finally:
        app.close()
    custody._create(state)
    return store_id


class _ExistingStore(KnowledgeStore):
    """No bootstrap, DDL or missing-state repair on reopen."""

    def __init__(self, db, policy, scope):
        self.db, self.policy, self.scope = db, policy, scope
        self._sealed = True
        self.check_integrity = None


class _Audit(Executor):
    """Reuse the existing receipt verifier without running the enrolment constructor."""

    def __init__(self, store, state):
        self.db = store.db
        self.store = store
        self.anchor = Checkpoint()
        self.anchor.key = bytes.fromhex(state["key"])
        self.anchor._initial_mac = state["initial"]
        if len(self.anchor.key) != 32:
            raise PermissionError("missing verification key")

    def reconcile_read(self, state):
        head = list(self._head())
        pending = state["pending"]
        if pending is not None:
            if pending["prior"] != state["head"] or pending["proposed"] != head:
                raise PermissionError("unresolved commit")
            receipt = self.db.execute(
                "SELECT effect,fingerprint FROM receipts WHERE seq=?", (head[0],)).fetchone()
            if receipt != (pending["key"], pending["fingerprint"]):
                raise PermissionError("different transition")
            if pending["withdrawal"] is not None:
                state["withdrawn"].append(pending["withdrawal"])
            state.update(head=head, pending=None)
        if head != state["head"]:
            raise PermissionError("stale checkpoint")


def restart_lookup(path: Path, custody: SyntheticCustody, authority: Authority,
                   term: str, *, clock) -> Result:
    """One fresh read after restart. Never expose an unverified or writable session."""
    identifier(term)
    key = token_hex(16)
    unavailable = Result(key, "lookup:1", Status.UNAVAILABLE)
    try:
        authority.validate()
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            return unavailable
        with path.open("rb") as lease, custody._locked(authority.store_id, authority.epoch) as state:
            fcntl.flock(lease, fcntl.LOCK_SH | fcntl.LOCK_NB)
            scope = _scope(authority.mandate)
            if list(scope) != state["scope"]:
                raise PermissionError("wrong scope")

            def now():
                state["floor"] = _tick(clock(), state["floor"])
                return state["floor"]

            policy = Policy({authority.reader: authority.mandate}, now)
            policy.mandate(authority.reader)
            with _existing(path, "ro") as db:
                _check_identity(db, state, scope)
                store = _ExistingStore(db, policy, scope)
                _Audit(store, state).reconcile_read(state)
                state["withdrawn"] = sorted(set(state["withdrawn"]) | authority.withdrawn)
                task = Task(key, key, "lookup", scope[2], authority.reader,
                            scope[0], scope[1], term, now() + 10, key, key, key)
                rows = store.retrieve(task, authority.reader)
                if len(rows) != 1 or rows[0].source in state["withdrawn"]:
                    return unavailable
                result = Result(key, "lookup:1", Status.SUCCEEDED, rows)
        return result
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError, OverflowError):
        return unavailable


class _InstitutionStore(_ExistingStore):
    def __init__(self, db, policy, scope, custody, authority):
        super().__init__(db, policy, scope)
        self.custody = custody
        self.authority = authority

    def current(self):
        return self.custody._locked(self.authority.store_id, self.authority.epoch)

    def _lookup(self, task, ref):
        rows = super()._lookup(task, ref)
        with self.current() as state:
            if state["pending"] or any(row.source in state["withdrawn"] for row in rows):
                return ()
        return rows


def _check_identity(db, state, scope):
    if (state["scope"] != list(scope) or _schema(db) != state["schema"]
            or db.execute("SELECT * FROM enrolment").fetchall() != [(state["id"], 1)]
            or db.execute("SELECT owner,zone,purpose,class FROM boundary").fetchall() != [scope]):
        raise PermissionError("wrong institutional store")


class _DurableLearning(Learning):
    _draft_guard = None

    def _allowed(self, change, ref, approval):
        if change.operation == "local-draft":
            if self._draft_guard is None:
                return False
            self._draft_guard(change, ref)
        return super()._allowed(change, ref, approval)

    def _apply(self, change):
        if change.operation != "local-draft":
            return super()._apply(change)
        if self.db.execute("SELECT COUNT(*) FROM guardian_drafts").fetchone()[0] >= 128:
            raise PermissionError("synthetic store full")
        self.db.execute("INSERT INTO guardian_drafts VALUES(?,?,?,?)",
                        (change.key, change.target, change.version, change.payload.decode("ascii")))

    def verify(self):
        super().verify()
        with self.store.current() as state:
            _check_identity(self.db, state, self.store.scope)
            if state["pending"] or state["head"] != list(self.anchor.head):
                raise PermissionError("unreconciled state")

    def _reserve(self, change):
        auth = self.store.authority
        self.store.custody.reserve(auth.store_id, auth.epoch, self.anchor.head,
                                   self.anchor.pending[2], change)

    def _finalise(self):
        key, fingerprint, proposed = self.anchor.pending
        with self.store.current() as state:
            pending = state["pending"]
            if (not pending or pending["key"] != key or pending["fingerprint"] != fingerprint
                    or pending["proposed"] != list(proposed)):
                raise PermissionError("missing reservation")
            _Audit(self.store, state).reconcile_read(state)

    def reconcile(self, change):
        # Never let session reconciliation clear a durable prior-head uncertainty.
        with self.anchor.lock:
            if self.db.in_transaction:
                return Status.OUTCOME_UNKNOWN
            if self.anchor.pending:
                key, fingerprint, proposed = self.anchor.pending
                if (key, fingerprint) != (change.key, change.fingerprint):
                    return Status.OUTCOME_UNKNOWN
                try:
                    self._finalise()
                except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
                    return Status.OUTCOME_UNKNOWN
                self.anchor.head = proposed
                self.anchor.pending = None
            self.verify()
            row = self.db.execute("SELECT fingerprint FROM receipts WHERE effect=?",
                                  (change.key,)).fetchone()
            if not row:
                return Status.UNAVAILABLE
            return Status.SUCCEEDED if row == (change.fingerprint,) else Status.DENIED


class Institution(Application):
    """Exclusive synthetic writer. Reopen with empty records and new explicit mandates."""

    def __init__(self, config: ApplicationConfig, custody: SyntheticCustody,
                 authority: Authority, *, clock, references, contributors, reviewers, approvers):
        authority.validate()
        if (config.reader != authority.reader or config.grants.get(config.reader) != authority.mandate
                or config.storage is None or not config.storage.is_absolute()
                or config.storage.is_symlink() or not config.storage.is_file()):
            raise PermissionError("unavailable institution")

        def current_time():
            with custody._locked(authority.store_id, authority.epoch) as state:
                state["floor"] = _tick(clock(), state["floor"])
                return state["floor"]

        issuer = Issuer(approvers)
        self._configure(config, current_time, references, contributors, reviewers, issuer,
                        reopening=True)
        self._lease = config.storage.open("rb")
        db = queue = None
        try:
            fcntl.flock(self._lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            db = sqlite3.connect(config.storage.as_uri() + "?mode=rw", uri=True,
                                 timeout=0, isolation_level=None)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            store = _InstitutionStore(db, self.policy, self.scope, custody, authority)
            with store.current() as state:
                _check_identity(db, state, self.scope)
                audit = _Audit(store, state)
                audit.reconcile_read(state)
                state["withdrawn"] = sorted(set(state["withdrawn"]) | authority.withdrawn)
                audit.anchor.head = tuple(state["head"])
            queue = Candidates(references, contributors, reviewers)
            self.effects = _DurableLearning(store, issuer, audit.anchor, queue,
                                            self._task, self.reader, config.checks,
                                            supervisor=self._coordinator.supervisor)
            self._state = Lifecycle.ACTIVE
        except BaseException:
            if queue is not None:
                queue.db.close()
            if db is not None:
                db.close()
            self._lease.close()
            raise

    def _finish(self, state):
        try:
            super()._finish(state)
        finally:
            self._lease.close()

    def suspend(self):
        raise PermissionError("close and reopen with fresh authority")

    def resume(self):
        raise PermissionError("close and reopen with fresh authority")
