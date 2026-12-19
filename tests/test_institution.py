"""Real durable writes with independent custody in private synthetic directories."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from guardian.application import ApplicationConfig
from guardian.contracts import Status
from guardian.core.execution import Change
from guardian.core.policy import Mandate
from guardian.evaluation import Case
from guardian.knowledge import Record
from guardian.restart import Authority, Institution, SyntheticCustody, enrol, restart_lookup


def config(path, session):
    reader = Mandate("reader", "town", "zone", "library", "P0", frozenset({"lookup"}), 90)
    writer = replace(reader, principal="operator",
                     operations=frozenset({"promote", "correct", "revoke", "rollback"}))
    return ApplicationConfig("public", {session: reader, "w": writer}, session, (),
                             (Case("missing", "unavailable"),), path)


def open_store(path, custody, identity, session="read", tick=10, epoch=1):
    cfg = config(path, session)
    auth = Authority(identity, epoch, session, cfg.grants[session], frozenset())
    return Institution(cfg, custody, auth, clock=lambda: tick,
                       references={("correct", "desk", "atlas", 1): "review-two",
                                   ("promote", "desk", "guide", 1): "review-one"},
                       contributors=frozenset({"author"}), reviewers=frozenset({"editor"}),
                       approvers={"chair"})


def proposal(app, op="correct", term="atlas"):
    effects = app.effects
    effects.candidates.submit(term, "author", op, "desk", term, 1)
    effects.candidates.verify(term, "editor")
    return effects.evaluate(term, "operator")


def approve(app, change):
    return app.effects.issuer.issue(change, "chair", 10, 20)


def perform(app, change):
    return app.effects.perform(change, "w", approve(app, change), Event())


class Durable(unittest.TestCase):
    def test_stale_database_cannot_restore_withdrawal_or_old_approval(self):
        old = self.path.read_bytes()
        with self.open() as app:
            change = Change("withdraw", "revoke", "desk", 1, 0, "operator", "review", scope=app.scope)
            self.assertEqual(perform(app, change), Status.SUCCEEDED)
        current = self.path.read_bytes()
        self.path.write_bytes(old)
        with self.assertRaises(PermissionError):
            self.open(session="restored")
        self.path.write_bytes(current)
        with self.open(tick=21) as app:
            self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
            other = replace(change, key="late", target="other", generation=1)
            self.assertEqual(perform(app, other), Status.DENIED)
            self.assertEqual(app.lookup("music").status, Status.SUCCEEDED)

    def test_cancel_during_sql_rolls_back_before_reservation(self):
        with self.open() as app:
            change = proposal(app)
            cancel = Event()
            def interrupted(*args):
                cancel.set()
                app.effects.db.execute("WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL "
                                       "SELECT x+1 FROM n WHERE x<500) SELECT sum(x) FROM n")
            with patch.object(app.effects, "_apply", interrupted):
                status = app.effects.perform(change, "w", approve(app, change), cancel)
            self.assertEqual(status, Status.CANCELLED)
            self.assertFalse(app.effects.db.in_transaction)
            self.assertIsNone(app.effects.anchor.pending)
            self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)
            self.assertEqual(perform(app, change), Status.SUCCEEDED)

    def test_cancel_at_commit_requires_receipt_before_retry(self):
        with self.open() as app:
            change = proposal(app)
            cancel = Event()
            def late():
                app.effects.db.commit()
                cancel.set()
            with patch.object(app.effects, "_commit", late):
                status = app.effects.perform(change, "w", approve(app, change), cancel)
            self.assertEqual(status, Status.OUTCOME_UNKNOWN)
            self.assertEqual(perform(app, change), Status.OUTCOME_UNKNOWN)
        with self.open(session="fresh") as app:
            self.assertEqual(app.effects.reconcile(change), Status.SUCCEEDED)
            self.assertEqual(app.effects.anchor.head[0], 1)
            self.assertEqual(app.lookup("atlas").status, Status.SUCCEEDED)

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.path = root / "store"
        private = root / "custody"
        private.mkdir()
        self.custody = SyntheticCustody(private / "anchor")
        cfg = replace(config(self.path, "initial"),
                      records=(Record("desk", "map", "board", 1, 50),
                               Record("other", "music", "board", 1, 50)))
        self.identity = enrol(cfg, self.custody, clock=lambda: 10)

    def open(self, **kwargs):
        return open_store(self.path, self.custody, self.identity, **kwargs)

    def child(self, term):
        return subprocess.check_output(
            [sys.executable, "-B", "-S", __file__, str(self.path), str(self.custody.path),
             self.identity, term], text=True, timeout=10).strip()

    def test_durable_logical_recovery(self):
        from guardian.recovery import capture, prepare

        with self.open() as app:
            backup = capture(app.effects)
            alias = proposal(app, "promote", "guide")
            self.assertEqual(perform(app, alias), Status.SUCCEEDED)
            self.assertEqual(perform(app, proposal(app)), Status.SUCCEEDED)
            remove = Change("remove", "revoke", "other", 1, 2, "operator", "review", scope=app.scope)
            self.assertEqual(perform(app, remove), Status.SUCCEEDED)
        with self.open(session="new") as app:
            restore = prepare(app.effects, backup, "operator")
            self.assertEqual(perform(app, restore), Status.SUCCEEDED)
            self.assertEqual(app.effects.store.state, ("base", 4))
            with self.assertRaises(PermissionError):
                prepare(app.effects, backup, "operator")
        self.assertEqual(self.child("atlas"), "SUCCEEDED")
        for term in ("map", "music", "guide"):
            self.assertEqual(self.child(term), "UNAVAILABLE")

    def test_real_writes(self):
        with self.open() as app:
            change = proposal(app)
            approval = approve(app, change)
            self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
            for _ in range(2):
                self.assertEqual(app.effects.perform(change, "w", approval, Event()), Status.SUCCEEDED)
            self.assertEqual(app.effects.anchor.head[0], 1)
        self.assertEqual(self.child("atlas"), "SUCCEEDED")
        self.assertEqual(self.child("map"), "UNAVAILABLE")
        with self.open(session="new") as app:
            self.assertEqual(app.effects.perform(change, "w", approval, Event()), Status.DENIED)
            self.assertEqual(app.lookup("atlas").evidence[0].version, 2)
            revoke = Change("remove", "revoke", "desk", 2, 1, "operator", "review", scope=app.scope)
            self.assertEqual(perform(app, revoke), Status.SUCCEEDED)
        self.assertEqual(self.child("atlas"), "UNAVAILABLE")
        with self.open(tick=50) as app:
            self.assertEqual(app.lookup("music").status, Status.UNAVAILABLE)

    def test_wrong_boundary_and_concurrent_read(self):
        cfg = config(self.path, "fresh")
        reader = cfg.grants["fresh"]
        auth = Authority(self.identity, 1, "fresh", reader, frozenset())
        with self.open():
            result = restart_lookup(self.path, self.custody, auth, "map", clock=lambda: 10)
            self.assertEqual(result.status, Status.UNAVAILABLE)
        private = replace(reader, classification="P2")
        wrong = replace(cfg, grants={"fresh": private}, boundary="professional")
        with self.assertRaises(PermissionError):
            Institution(wrong, self.custody, replace(auth, mandate=private), clock=lambda: 10,
                        references={}, contributors=frozenset(), reviewers=frozenset(), approvers=set())

    def test_lost_ack_reconciles_once(self):
        with self.open() as app:
            change = proposal(app)
            def lost():
                app.effects.db.commit()
                raise TimeoutError
            with patch.object(app.effects, "_commit", lost):
                self.assertEqual(perform(app, change), Status.OUTCOME_UNKNOWN)
            self.assertEqual(app.effects.reconcile(change), Status.SUCCEEDED)
            self.assertEqual(perform(app, change), Status.SUCCEEDED)
            self.assertEqual(app.effects.anchor.head[0], 1)

    def test_exclusive_and_current(self):
        with self.open() as app:
            with self.assertRaises(BlockingIOError):
                self.open()
            change = proposal(app)
            self.custody.advance(self.identity, 1, {"desk"})
            self.assertEqual(perform(app, change), Status.DENIED)
        with self.assertRaises(PermissionError):
            self.open()
        with self.open(epoch=2) as app:
            self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
            self.assertEqual(app.lookup("music").status, Status.SUCCEEDED)

    def test_finalisation_interrupted(self):
        with self.open() as app:
            change = proposal(app)
            with patch.object(app.effects, "_finalise", side_effect=TimeoutError):
                self.assertEqual(perform(app, change), Status.OUTCOME_UNKNOWN)
                self.assertEqual(perform(app, change), Status.OUTCOME_UNKNOWN)
        self.assertEqual(self.child("atlas"), "SUCCEEDED")
        with self.open() as app:
            self.assertEqual(app.effects.anchor.head[0], 1)
            self.assertEqual(app.effects.reconcile(change), Status.SUCCEEDED)

    def test_rollback_cannot_clear_reservation(self):
        with self.open() as app:
            change = proposal(app)
            with patch.object(app.effects, "_commit", side_effect=app.effects.db.rollback):
                self.assertEqual(perform(app, change), Status.OUTCOME_UNKNOWN)
            self.assertEqual(app.effects.reconcile(change), Status.OUTCOME_UNKNOWN)
        with self.assertRaises(PermissionError):
            self.open()

    def test_no_reservation_no_commit(self):
        with self.open() as app:
            change = proposal(app)
            with patch.object(self.custody, "reserve", side_effect=OSError):
                self.assertEqual(perform(app, change), Status.OUTCOME_UNKNOWN)
        self.assertEqual(self.child("atlas"), "UNAVAILABLE")
        self.assertEqual(self.child("map"), "SUCCEEDED")


if __name__ == "__main__":
    with open_store(Path(sys.argv[1]), SyntheticCustody(Path(sys.argv[2])),
                    sys.argv[3], "fresh") as reopened:
        print(reopened.lookup(sys.argv[4]).status.value)
