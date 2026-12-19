"""Reviewed, reversible alias improvement in a synthetic institution."""
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from hashlib import sha256

from guardian.contracts import LIMIT, Status, canonical, digest, identifier
from guardian.core.execution import Change, Executor
from guardian.evaluation import Case, gate, report
from guardian.knowledge import KnowledgeStore, database


class Origin(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    CORRECTION = "professional-correction"
    QUALITY = "quality"
    MISSING = "missing"
    CONFLICT = "conflict"
    OUTCOME = "verified-outcome"
    EVALUATION = "evaluation"


@dataclass(frozen=True)
class Feedback:
    """Operator-authenticated references only. Origin never proves a claim."""
    origin: Origin
    provenance: str
    uncertainty: str
    contributor: str
    source: str
    revision: int
    operation: str
    alias: str
    retention: str

    def __post_init__(self):
        if (type(self.origin) is not Origin or self.operation not in ("correct", "promote")
                or type(self.revision) is not int or not 0 < self.revision < 2**63):
            raise ValueError("invalid feedback")
        for field in (self.provenance, self.uncertainty, self.contributor, self.source,
                      self.operation, self.alias, self.retention):
            identifier(field)


@dataclass(frozen=True)
class Proposal:
    key: str
    scope: tuple[str, str, str, str]
    feedback: Feedback
    effective: int
    expiry: int
    predecessor: str
    reviewer: str | None = None
    reference: str | None = None
    rejected_by: str | None = None


class Candidates:
    """Separate operator-owned quarantine. Reference facts come from outside feedback."""
    def __init__(self, reference, contributors, reviewers):
        self.db = database()
        self.db.execute("""CREATE TABLE proposals(
            id TEXT PRIMARY KEY, author TEXT, operation TEXT, source TEXT,
            alias TEXT, revision INTEGER, reviewer TEXT, evidence TEXT)""")
        # Trusted session receipts live outside the untrusted candidate database.
        self._reviews = {}
        self._proposals = {}
        self.reference = dict(reference)
        self.contributors = frozenset(contributors)
        self.reviewers = frozenset(reviewers)

    def submit(self, key, author, operation, source, alias, revision):
        for field in (key, author, source, alias):
            identifier(field)
        if (author not in self.contributors or operation not in ("promote", "correct")
                or type(revision) is not int or revision < 1):
            raise PermissionError("invalid proposal")
        self.db.execute("INSERT INTO proposals VALUES(?,?,?,?,?,?,NULL,NULL)",
                        (key, author, operation, source, alias, revision))

    def proposal(self, key) -> Proposal:
        return self._proposals[key]

    def _reject(self, key, reviewer):
        packet = self.proposal(key)
        if (reviewer not in self.reviewers or reviewer == packet.feedback.contributor
                or packet.rejected_by is not None):
            raise PermissionError("independent rejection required")
        self._reviews.pop(key, None)
        self._proposals[key] = replace(packet, rejected_by=reviewer)

    def verify(self, key, reviewer):
        packet = self._proposals.get(key)
        if packet and packet.rejected_by:
            raise PermissionError("rejected")
        proposal = self.db.execute(
            "SELECT author,operation,source,alias,revision FROM proposals WHERE id=? AND reviewer IS NULL",
            (key,)).fetchone()
        if not proposal or reviewer not in self.reviewers or reviewer == proposal[0]:
            raise PermissionError("independent review required")
        evidence = self.reference.get(proposal[1:])
        if not evidence:
            raise PermissionError("unsupported")
        if packet:
            f = packet.feedback
            if proposal != (f.contributor, f.operation, f.source, f.alias, f.revision):
                raise PermissionError("candidate changed")
            identifier(evidence)
            self._proposals[key] = replace(packet, reviewer=reviewer, reference=evidence)
        self.db.execute("UPDATE proposals SET reviewer=?,evidence=? WHERE id=?",
                        (reviewer, evidence, key))
        self._reviews[key] = digest((key, *proposal, reviewer, evidence))

    def verified(self, key):
        row = self.db.execute("SELECT * FROM proposals WHERE id=?", (key,)).fetchone()
        if (not row or self._reviews.get(key) != digest(row)
                or row[6] not in self.reviewers or row[1] not in self.contributors
                or row[6] == row[1] or not row[7] or self.reference.get(row[2:6]) != row[7]):
            raise PermissionError("unverified")
        return row


class Learning(Executor):
    def __init__(self, store, issuer, checkpoint, candidates, lookup_task, reader, checks,
                 *, supervisor=None):
        self._supervisor = supervisor
        super().__init__(store, issuer, checkpoint)
        self.candidates = candidates
        self.lookup_task, self.reader = lookup_task, reader
        self._evaluations = {}
        self.checks = tuple(checks)
        if not self.checks or not all(case.critical for case in self.checks):
            raise ValueError("missing safeguards")

    def _allowed(self, change, ref, approval):
        if self._supervisor is not None and self._supervisor.incident is not None:
            return False
        return super()._allowed(change, ref, approval)

    def _basis(self, feedback):
        row = self.db.execute(
            "SELECT term,start,expiry FROM records WHERE source=? AND version=?",
            (feedback.source, feedback.revision)).fetchone()
        if not row:
            raise PermissionError("unknown revision")
        # Includes current institutional withdrawals even during re-evaluation.
        matches = self.store._lookup(self.lookup_task(row[0]), self.reader)
        if len(matches) != 1 or matches[0].source != feedback.source:
            raise PermissionError("ineligible or ambiguous source")
        return row

    def propose(self, key: str, feedback: Feedback) -> Proposal:
        """The trusted session supplies scope, dates and predecessor, never the sender."""
        identifier(key)
        if type(feedback) is not Feedback or feedback.contributor not in self.candidates.contributors:
            raise PermissionError("unauthorised feedback")
        self.verify()
        if feedback.origin == Origin.CORRECTION and self.store.scope[3] != "P2":
            raise PermissionError("professional feedback requires professional scope")
        term, start, expiry = self._basis(feedback)
        predecessor = term if feedback.operation == "correct" else self.store.state[0]
        packet = Proposal(key, self.store.scope, feedback, start, expiry, predecessor)
        self.candidates.submit(key, feedback.contributor, feedback.operation,
                               feedback.source, feedback.alias, feedback.revision)
        self.candidates._proposals[key] = packet
        return packet

    def reject(self, key, reviewer):
        self.verify()
        if self.db.execute("SELECT 1 FROM receipts WHERE effect=?", (key,)).fetchone():
            raise PermissionError("use approved withdrawal")
        self.candidates._reject(key, reviewer)
        self._evaluations.pop(key, None)

    def review_record(self, change: Change) -> bytes:
        """Retain privately with the change before approval. Never import as authority."""
        self.candidates.verified(change.key)
        record = self._evaluations[change.key]
        if sha256(record).hexdigest() != change.evaluation:
            raise PermissionError("evaluation changed")
        return record

    def monitor(self, change: Change, record: bytes) -> Status:
        """Check committed lineage and current retrieval independently of old grants."""
        self.verify()
        if (type(record) is not bytes or len(record) > LIMIT
                or sha256(record).hexdigest() != change.evaluation
                or change.scope != self.store.scope or change.operation not in ("promote", "correct")
                or self.db.execute("SELECT fingerprint FROM receipts WHERE effect=?",
                                   (change.key,)).fetchone() != (change.fingerprint,)):
            raise PermissionError("unconfirmed promotion")
        if change.operation == "promote":
            # A later promotion of the same alias must not revive an old receipt.
            active = self.db.execute("""
                WITH RECURSIVE lineage(id,parent) AS (
                    SELECT v.id,v.parent FROM versions v JOIN state s ON v.id=s.active
                    UNION ALL
                    SELECT v.id,v.parent FROM versions v JOIN lineage l ON v.id=l.parent
                ) SELECT 1 FROM lineage WHERE id=?""", (change.key,)).fetchone()
            if not active:
                return Status.UNAVAILABLE
        matches = self.store.retrieve(self.lookup_task(change.alias), self.reader)
        revision = change.version + int(change.operation == "correct")
        if (len(matches) != 1 or matches[0].source != change.target
                or matches[0].version != revision):
            return Status.UNAVAILABLE
        return Status.SUCCEEDED

    def _observe(self, store, cases, *, tentative=False):
        outcomes = []
        for case in cases:
            task = self.lookup_task(case.name)
            store.policy.check(task, self.reader, "lookup")
            lookup = store._lookup if tentative else store.retrieve
            rows = lookup(task, self.reader)
            # Missing evidence is a reserved outcome, never a successful source ID.
            if len(rows) > 1 or (rows and rows[0].source == "unavailable"):
                raise PermissionError("ambiguous")
            outcomes.append((case.name, rows[0].source if rows else "unavailable"))
        return report(cases, outcomes)

    def _install(self, store, change, reviewer):
        if change.operation == "promote":
            store.db.execute("INSERT INTO versions VALUES(?,?,?,?,?)",
                             (change.key, store.state[0], change.alias, change.target, change.version))
            store.db.execute("UPDATE state SET active=?", (change.key,))
        elif change.operation == "correct":
            store.db.execute("UPDATE records SET term=?,reviewer=?,version=version+1 WHERE source=?",
                             (change.alias, reviewer, change.target))
        else:
            raise PermissionError("invalid change")

    def evaluate(self, key, requester):
        self.verify()
        row = self.candidates.verified(key)
        _, author, operation, source, alias, revision, reviewer, _ = row
        if {reviewer, author, requester} & self.issuer.approvers or reviewer == requester:
            raise PermissionError("role conflict")
        now = self.store.policy.clock()
        found = self.db.execute("""SELECT term FROM records WHERE source=? AND version=?
            AND start<=? AND expiry>? AND claim='verified'
            AND source NOT IN (SELECT source FROM withdrawn)""",
            (source, revision, now, now)).fetchone()
        if not found or self.db.execute("SELECT 1 FROM records WHERE term=?", (alias,)).fetchone():
            raise PermissionError("stale or conflicting")
        change = Change(key, operation, source, revision, self.store.state[1], requester,
                        "pending", alias, self.store.scope)
        # Evaluate in a private copy. Never stage unapproved changes in live lookup.
        trial = KnowledgeStore(database(), self.store.policy, *self.store.scope)
        try:
            for table in ("records", "versions", "withdrawn", "state"):
                rows = self.db.execute("SELECT * FROM "+table).fetchall()
                for values in rows:
                    if table == "state":
                        trial.db.execute("UPDATE state SET active=?,generation=?", values[1:])
                    elif table != "versions" or values[0] != "base":
                        marks = ",".join("?" for _ in values)
                        trial.db.execute(f"INSERT INTO {table} VALUES({marks})", values)
            cases = (*self.checks, Case(alias, source, False))
            baseline = self._observe(trial, cases)
            self._install(trial, change, reviewer)
            proposed = self._observe(trial, cases)
            if (not gate(cases, baseline, proposed) or
                    proposed["successful"] <= baseline["successful"]):
                raise PermissionError("failed comparison")
            if operation == "correct" and trial.retrieve(self.lookup_task(found[0]), self.reader):
                raise PermissionError("superseded term")
            material = [row, baseline, proposed]
            packet = self.candidates._proposals.get(key)
            if packet:
                term, start, expiry = self._basis(packet.feedback)
                predecessor = term if operation == "correct" else self.store.state[0]
                if (packet.scope != self.store.scope or packet.rejected_by
                        or (packet.effective, packet.expiry, packet.predecessor) !=
                        (start, expiry, predecessor)):
                    raise PermissionError("stale feedback")
                material = {"schema": "review.v1", "proposal": asdict(packet),
                            "comparison": digest(material)}
                self._evaluations[key] = canonical(material)
            return replace(change, evaluation=digest(material))
        finally:
            trial.db.close()

    def _apply(self, change):
        if change.operation == "revoke":
            return super()._apply(change)
        if change.operation == "rollback":
            # Roll back only the active alias, never records or withdrawal history.
            parent = self.db.execute("SELECT parent FROM versions WHERE id=?",
                                     (self.store.state[0],)).fetchone()
            if not parent or change.target != parent[0]:
                raise PermissionError("invalid rollback")
            self.db.execute("UPDATE state SET active=?", (change.target,))
            after = self._observe(self.store, self.checks, tentative=True)
            if not gate(self.checks, after, after):
                raise PermissionError("unsafe recovery")
            return
        if self.evaluate(change.key, change.requester) != change:
            raise PermissionError("changed evaluation")
        self._install(self.store, change, self.candidates.verified(change.key)[6])


class ReviewSession:
    """Supported operator facade. The caller owns review, custody and retention."""
    def __init__(self, executor):
        self._executor = executor

    def propose(self, key, feedback):
        return self._executor.propose(key, feedback)

    def verify(self, key, reviewer):
        self._executor.candidates.verify(key, reviewer)
        return self._executor.candidates.proposal(key)

    def reject(self, key, reviewer):
        self._executor.reject(key, reviewer)

    def evaluate(self, key, requester):
        change = self._executor.evaluate(key, requester)
        return change, self._executor.review_record(change)

    def approve(self, change, actor, expiry):
        ex = self._executor
        return ex.issuer.issue(change, actor, ex.store.policy.clock(), expiry)

    def perform(self, change, writer, approval, cancel):
        return self._executor.perform(change, writer, approval, cancel)

    def monitor(self, change, record):
        return self._executor.monitor(change, record)

    def reconcile(self, change):
        return self._executor.reconcile(change)

    def withdrawal(self, key, source, version, requester, reason):
        ex = self._executor
        ex.verify()
        return Change(key, "revoke", source, version, ex.store.state[1], requester,
                      reason, scope=ex.store.scope)

    def capture(self):
        from guardian.recovery import capture
        return capture(self._executor)

    def recovery(self, backup, requester):
        from guardian.recovery import prepare
        return prepare(self._executor, backup, requester)
