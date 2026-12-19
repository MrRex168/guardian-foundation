"""Operator-owned stores. Use one connection per boundary, never import database files."""
import sqlite3
from dataclasses import dataclass

from guardian.contracts import Evidence, identifier
from guardian.core.policy import Policy


def database(path=":memory:"):
    db = sqlite3.connect(path, timeout=1, isolation_level=None)
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    return db


@dataclass(frozen=True)
class Record:
    source: str
    term: str
    reviewer: str
    start: int
    expiry: int
    claim: str = "verified"
    version: int = 1


class KnowledgeStore:
    def __init__(self, db, policy: Policy, deployment, jurisdiction, purpose, classification):
        if classification not in ("P0", "P1", "P2", "P3"):
            raise ValueError("invalid store")
        self.db, self.policy = db, policy
        self._sealed = False
        self.check_integrity = None
        self.scope = (deployment, jurisdiction, purpose, classification)
        db.executescript("""
            CREATE TABLE IF NOT EXISTS boundary(
                id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT, zone TEXT, purpose TEXT, class TEXT);
            CREATE TABLE IF NOT EXISTS records(
                source TEXT PRIMARY KEY, term TEXT, reviewer TEXT, start INTEGER, expiry INTEGER,
                claim TEXT, version INTEGER, CHECK(expiry>start));
            CREATE TABLE IF NOT EXISTS versions(
                id TEXT PRIMARY KEY, parent TEXT REFERENCES versions, alias TEXT, source TEXT REFERENCES records, revision INTEGER);
            INSERT OR IGNORE INTO versions VALUES('base',NULL,NULL,NULL,NULL);
            CREATE TABLE IF NOT EXISTS state(
                id INTEGER PRIMARY KEY CHECK(id=1), active TEXT REFERENCES versions, generation INTEGER);
            INSERT OR IGNORE INTO state VALUES(1,'base',0);
            CREATE TABLE IF NOT EXISTS withdrawn(source TEXT PRIMARY KEY REFERENCES records);
        """)
        db.execute("INSERT OR IGNORE INTO boundary VALUES(1,?,?,?,?)", self.scope)
        if db.execute("SELECT owner,zone,purpose,class FROM boundary").fetchone() != self.scope:
            raise PermissionError("wrong boundary")

    def seal(self, verify):
        """Finalise trusted bootstrap. The verifier lives outside SQLite."""
        if self.check_integrity is not None:
            self.check_integrity()
        self._sealed = True
        self.check_integrity = verify

    def bootstrap(self, record: Record):
        """Trusted initial fixture loader. Never exposed to a workflow."""
        if self._sealed or self.state[1] != 0:
            raise PermissionError("fixture loader closed")
        identifier(record.term)
        Evidence(record.source, record.version, record.claim, record.reviewer)
        self.db.execute("INSERT INTO records VALUES(?,?,?,?,?,?,?)",
                        (record.source, record.term, record.reviewer, record.start, record.expiry,
                         record.claim, record.version))

    @property
    def state(self):
        return self.db.execute("SELECT active,generation FROM state WHERE id=1").fetchone()

    def retrieve(self, task, ref):
        self._sealed = True
        if self.check_integrity is not None:
            self.check_integrity()
        return self._lookup(task, ref)

    def _lookup(self, task, ref):
        """Read within an already validated boundary, including tentative recovery."""
        try:
            g = self.policy.check(task, ref, "lookup")
        except PermissionError:
            return ()
        now = self.policy.clock()
        if (task.operation != "lookup" or task.deadline <= now or
                (g.deployment, g.jurisdiction, g.purpose, g.classification) != self.scope):
            return ()
        rows = self.db.execute("""
            WITH RECURSIVE lineage(id,parent,alias,source,revision) AS (
              SELECT v.* FROM versions v JOIN state s ON v.id=s.active
              UNION ALL
              SELECT v.* FROM versions v JOIN lineage l ON v.id=l.parent
            )
            SELECT source,version,claim,reviewer,term,expiry FROM records
            WHERE start<=? AND expiry>? AND claim='verified'
              AND source NOT IN (SELECT source FROM withdrawn)
              AND (term=? OR source IN (SELECT source FROM lineage WHERE alias=? AND revision=records.version))
            ORDER BY source LIMIT 11
        """, (now, now, task.query, task.query)).fetchall()
        if len(rows) > 10 or self.policy.clock() >= min([task.deadline] + [r[-1] for r in rows]):
            return ()
        self.policy.check(task, ref, "lookup")
        return tuple(Evidence(src, version, claim, reviewer,
                              "exact" if task.query == term else "alias")
                     for src, version, claim, reviewer, term, _ in rows)
