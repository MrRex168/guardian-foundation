"""Only local synthetic stores. Commit fault injection is confined to these tests."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from guardian.application import ApplicationConfig
from guardian.contracts import Task, Status
from guardian.core.execution import Change, Checkpoint, Issuer
from guardian.core.policy import Mandate, Policy
from guardian.evaluation import Case
from guardian.knowledge import KnowledgeStore, Record, database
from guardian.learning import Candidates, Learning
from guardian.restart import Authority, SyntheticCustody, enrol, restart_lookup


READER = Mandate("reader", "village", "zone", "directory", "P0", frozenset({"lookup"}), 90)


def read(path, custody, store_id, term, tick=10):
    auth = Authority(store_id, 1, "new", READER, frozenset())
    return restart_lookup(path, custody, auth, term, clock=lambda: tick)


class Restart(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "knowledge"
        private = Path(tmp.name) / "operator"
        private.mkdir()
        self.custody = SyntheticCustody(private / "anchor")
        self.config = ApplicationConfig("public", {"r": READER}, "r",
                                        (Record("desk", "map", "board", 1, 50),),
                                        (Case("missing", "unavailable"),), self.path)
        self.id = enrol(self.config, self.custody, clock=lambda: 10)
        self.auth = Authority(self.id, 1, "fresh", READER, frozenset())

    def lookup(self, term="map", tick=10, **changes):
        return restart_lookup(self.path, self.custody, replace(self.auth, **changes),
                              term, clock=lambda: tick).status

    def child(self, term):
        return subprocess.check_output(
            [sys.executable, "-B", "-S", __file__, str(self.path), str(self.custody.path),
             self.id, term], timeout=10, text=True).strip()

    def test_restart_and_expiry(self):
        self.assertEqual(self.child("map"), "SUCCEEDED")
        self.assertEqual(self.lookup(tick=50), Status.UNAVAILABLE)
        self.assertEqual(self.lookup(tick=10), Status.UNAVAILABLE)
        self.assertEqual(self.lookup(tick=90), Status.UNAVAILABLE)

    def test_restrictions_and_epoch(self):
        self.assertEqual(self.lookup(mandate=replace(READER, classification="P2")), Status.UNAVAILABLE)
        self.assertEqual(self.lookup(store_id="other"), Status.UNAVAILABLE)
        self.custody.advance(self.id, 1, {"desk"})
        self.assertEqual(self.lookup(), Status.UNAVAILABLE)
        self.assertEqual(self.lookup(epoch=2), Status.UNAVAILABLE)
        self.custody.advance(self.id, 2, set(), retire=True)
        self.assertEqual(self.lookup(epoch=3), Status.UNAVAILABLE)

    def test_missing_and_reenrolment(self):
        with self.assertRaises(FileExistsError):
            enrol(self.config, self.custody, clock=lambda: 10)
        self.custody.path.unlink()
        self.assertEqual(self.lookup(), Status.UNAVAILABLE)
        self.assertFalse(self.custody.path.exists())

    def test_invalid_store(self):
        with database(self.path) as db:
            db.execute("UPDATE records SET expiry=500")
        db.close()
        self.assertEqual(self.lookup(), Status.UNAVAILABLE)
        self.path.unlink()
        self.assertEqual(self.lookup(), Status.UNAVAILABLE)
        self.assertFalse(self.path.exists())

    def transition(self, withdraw=False, interrupt=False):
        # Model the two durable states around a reviewed synthetic transaction.
        with self.custody._locked(self.id, 1) as state:
            anchor = Checkpoint()
            anchor.key = bytes.fromhex(state["key"])
            anchor.head = tuple(state["head"])
            anchor._initial_mac = state["initial"]
        writer = replace(READER, principal="writer", operations=frozenset({"correct", "revoke"}))
        policy = Policy({"r": READER, "w": writer}, lambda: 10)
        db = database(self.path)
        self.addCleanup(db.close)
        store = KnowledgeStore(db, policy, "village", "zone", "directory", "P0")
        queue = Candidates({("correct", "desk", "atlas", 1): "revision"}, {"editor"}, {"peer"})
        self.addCleanup(queue.db.close)
        issuer = Issuer({"chair"})

        def task(term):
            return Task("t", "w", "lookup", "directory", "r", "village", "zone", term,
                        20, "b", "c", "k")

        effects = Learning(store, issuer, anchor, queue, task, "r", self.config.checks)
        if withdraw:
            change = Change("remove", "revoke", "desk", 2, 1, "writer", "review", scope=store.scope)
        else:
            queue.submit("edit", "editor", "correct", "desk", "atlas", 1)
            queue.verify("edit", "peer")
            change = effects.evaluate("edit", "writer")
        approval = issuer.issue(change, "chair", 10, 20)

        def reserve():
            self.custody.reserve(self.id, 1, anchor.head, anchor.pending[2], change)
            if not interrupt:
                db.commit()
            raise TimeoutError

        with patch.object(effects, "_commit", reserve):
            self.assertEqual(effects.perform(change, "w", approval, Event()), Status.OUTCOME_UNKNOWN)
        db.close()

    def test_committed_receipt_and_stale_restore(self):
        self.transition()
        self.assertEqual(self.child("atlas"), "SUCCEEDED")
        self.assertEqual(self.lookup(), Status.UNAVAILABLE)
        snapshot = self.path.read_bytes()
        self.transition(withdraw=True)
        self.assertEqual(self.child("atlas"), "UNAVAILABLE")
        with self.custody._locked(self.id, 1) as state:
            self.assertEqual(state["head"][0], 2)
            self.assertIsNone(state["pending"])
        self.path.write_bytes(snapshot)
        self.assertEqual(self.lookup("atlas"), Status.UNAVAILABLE)

    def test_uncertain_prior_never_cleared(self):
        self.transition(interrupt=True)
        self.assertEqual(self.lookup(), Status.UNAVAILABLE)
        with self.custody._locked(self.id, 1) as state:
            self.assertIsNotNone(state["pending"])


if __name__ == "__main__":
    print(read(Path(sys.argv[1]), SyntheticCustody(Path(sys.argv[2])), *sys.argv[3:]).status.value)
