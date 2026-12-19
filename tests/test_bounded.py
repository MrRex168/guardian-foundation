"""PG009 synthetic Linux session and interruption evidence."""
from dataclasses import replace
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from examples.reviewed_directory import configuration, session
from guardian.application import Application
from guardian.bounded import BoundedSession, OperationStopped, operation_incident, resolve_operation
from guardian.contracts import Status
from guardian.core.execution import Executor, Issuer
from guardian.governance import Authority, SyntheticCustody, enrol, restart_lookup
from guardian.knowledge import KnowledgeStore
from guardian.learning import Feedback, Origin
from guardian.workflows import Participants


def blocked(*args, **kwargs):
    sleep(30)


class Boundary(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        private = root / "operator"
        private.mkdir()
        self.custody = SyntheticCustody(private / "state")
        self.cfg = configuration(root / "data")
        self.identity = enrol(self.cfg, self.custody, clock=lambda: 10)
        self.auth = Authority(self.identity, 1, "read", self.cfg.grants["read"], frozenset())
        self.options = dict(clock=lambda: 10, approvers={"chair"}, contributors=frozenset({"author"}),
                            reviewers=frozenset({"peer"}),
                            references={("promote", "desk", "atlas", 1): "approved"})

    def open(self, seconds=2):
        return BoundedSession(replace(self.cfg, records=()), custody=self.custody,
                              authority=self.auth, seconds=seconds, **self.options)

    def resolve(self, token):
        resolve_operation(self.cfg, token, custody=self.custody, exit_confirmed=True)

    def test_serial_owner(self):
        with BoundedSession(configuration(), **self.options) as app:
            self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)
            result = app.review("map", "team", Participants("mock-a", "quality"), Event())
            self.assertEqual(result.result.status, Status.SUCCEEDED)
            self.assertEqual(len(result.exchanges), 3)
            app.revoke("team")
            self.assertEqual(app.review("map", "team", Participants("mock-a", "quality"),
                                        Event()).result.status, Status.DENIED)
            review = app.learning
            before = review.capture()
            review.propose("synonym", Feedback(Origin.MISSING, "gap", "synthetic", "author",
                                               "desk", 1, "promote", "atlas", "local"))
            review.verify("synonym", "peer")
            change, record = review.evaluate("synonym", "editor")
            self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
            approval = review.approve(change, "chair", 20)
            self.assertEqual(review.perform(change, "read", approval, Event()), Status.DENIED)
            self.assertEqual(review.perform(change, "write", approval, Event()), Status.SUCCEEDED)
            self.assertEqual(review.monitor(change, record), Status.SUCCEEDED)
            undo = review.recovery(before, "editor")
            self.assertEqual(review.perform(undo, "write", review.approve(undo, "chair", 20),
                                            Event()), Status.SUCCEEDED)
            self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
        self.assertIsNone(operation_incident(configuration()))

    def test_blocked_read_and_explicit_resolution(self):
        cfg = configuration()
        with patch.object(KnowledgeStore, "retrieve", blocked):
            app = BoundedSession(cfg, seconds=1, **self.options)
        start = monotonic()
        with self.assertRaises(OperationStopped) as caught:
            app.lookup("map")
        self.assertLess(monotonic() - start, 1)
        error = caught.exception
        self.assertEqual(error.status, Status.TIMED_OUT)
        self.assertTrue(error.exit_confirmed)
        self.assertFalse(error.bound_failed)
        with self.assertRaises(ChildProcessError):
            os.waitpid(app.pid, os.WNOHANG)
        with self.assertRaises(PermissionError):
            BoundedSession(cfg, **self.options)
        with self.assertRaises(PermissionError):
            Application(cfg, issuer=Issuer({"chair"}),
                        **{k: v for k, v in self.options.items() if k != "approvers"})
        with self.assertRaises(PermissionError):
            resolve_operation(cfg, error.token, exit_confirmed=False)
        resolve_operation(cfg, error.token, exit_confirmed=True)

    def test_blocked_custody_open(self):
        with patch.object(SyntheticCustody, "_locked", blocked):
            with self.assertRaises(OperationStopped) as caught:
                self.open(1)
        self.assertEqual(caught.exception.status, Status.TIMED_OUT)
        self.assertTrue(caught.exception.exit_confirmed)
        token = operation_incident(self.cfg, SyntheticCustody(self.custody.path))
        self.assertEqual(token, caught.exception.token)
        with self.assertRaises(FileExistsError):
            self.open()
        self.assertEqual(restart_lookup(self.cfg.storage, self.custody, self.auth, "map",
                                       clock=lambda: 10).status, Status.UNAVAILABLE)
        self.resolve(token)
        with self.open() as app:
            self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)

    def test_stop_pre_launch(self):
        with self.open() as app:
            change = app.learning.withdrawal("del", "desk", 1, "editor", "test")
            cancel = Event()
            cancel.set()
            with self.assertRaises(OperationStopped) as caught:
                app.learning.perform(change, "write", app.learning.approve(change, "chair", 20), cancel)
            self.assertEqual(caught.exception.status, Status.CANCELLED)
            self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)
        with self.open() as app:
            self.assertEqual(app.learning.reconcile(change), Status.UNAVAILABLE)

    def interrupt_commit(self, committed):
        def stall(executor):
            if committed:
                executor.db.commit()
            blocked()

        with patch.object(Executor, "_commit", stall):
            app = self.open(1.2)
        review = app.learning
        change = review.withdrawal("remove", "desk", 1, "editor", "test")
        approval = review.approve(change, "chair", 20)
        with self.assertRaises(OperationStopped) as caught:
            review.perform(change, "write", approval, Event())
        error = caught.exception
        self.assertEqual(error.status, Status.OUTCOME_UNKNOWN)
        self.assertTrue(error.exit_confirmed)
        with self.assertRaises(PermissionError):
            review.perform(change, "write", approval, Event())
        with self.assertRaises(PermissionError):
            session(self.cfg, SyntheticCustody(self.custody.path), self.identity, 10)
        with self.assertRaises(PermissionError):
            self.resolve("0" * 32)
        self.resolve(error.token)
        with self.custody._locked(self.identity, 1) as state:
            self.assertEqual(state["pending"]["key"], change.key)
        return change

    def test_interrupted_prior_cannot_replay(self):
        self.interrupt_commit(False)
        with self.assertRaises(PermissionError):
            session(self.cfg, self.custody, self.identity, 10)
        with self.custody._locked(self.identity, 1) as state:
            self.assertIsNotNone(state["pending"])

    def test_lost_ack(self):
        change = self.interrupt_commit(True)
        with self.open() as app:
            self.assertEqual(app.learning.reconcile(change), Status.SUCCEEDED)
            self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
            self.assertEqual(app.learning.perform(change, "write",
                             app.learning.approve(change, "chair", 20), Event()), Status.SUCCEEDED)
        with self.custody._locked(self.identity, 1) as state:
            self.assertEqual(state["head"][0], 1)
            self.assertIsNone(state["pending"])

    def test_epoch_revocation_survives_reopen(self):
        with self.open() as app:
            change = app.learning.withdrawal("remove", "desk", 1, "editor", "test")
            approval = app.learning.approve(change, "chair", 20)
            self.custody.advance(self.identity, 1, {"booth"})
            self.assertEqual(app.learning.perform(change, "write", approval, Event()), Status.DENIED)
            with self.assertRaises(PermissionError):
                app.lookup("music")
        self.auth = replace(self.auth, epoch=2)
        with self.open() as app:
            self.assertEqual(app.lookup("music").status, Status.UNAVAILABLE)
            self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)

    def test_unconfirmed_cleanup_keeps_marker(self):
        from guardian import bounded

        real_reap = bounded._reap
        def uncertain(*args):
            # Actually reap the owner. Simulate loss of the independent confirmation.
            self.assertTrue(real_reap(*args))
            return False

        with patch.object(KnowledgeStore, "retrieve", blocked):
            app = self.open(1)
        with patch.object(bounded, "_reap", uncertain), self.assertRaises(OperationStopped) as caught:
            app.lookup("map")
        error = caught.exception
        self.assertFalse(error.exit_confirmed)
        self.assertTrue(error.bound_failed)
        with self.assertRaises(FileExistsError):
            self.open()
        with self.assertRaises(PermissionError):
            resolve_operation(self.cfg, error.token, custody=self.custody, exit_confirmed=False)
        self.resolve(error.token)

    def test_live_cancellation_during_preparation(self):
        entered = self.cfg.storage.parent / "started"
        def pause(*args):
            entered.touch()
            blocked()

        class Cancel:
            def is_set(self):
                return entered.exists()

        with patch.object(Executor, "_apply", pause):
            app = self.open()
        change = app.learning.withdrawal("remove", "desk", 1, "editor", "test")
        with self.assertRaises(OperationStopped) as caught:
            app.learning.perform(change, "write", app.learning.approve(change, "chair", 20), Cancel())
        self.assertTrue(entered.exists())
        self.assertTrue(caught.exception.exit_confirmed)
        self.assertEqual(caught.exception.status, Status.OUTCOME_UNKNOWN)
        self.resolve(caught.exception.token)
        with self.open() as app:
            self.assertEqual(app.learning.reconcile(change), Status.UNAVAILABLE)
            self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)

    def test_blocked_marker_and_cleanup(self):
        with patch("guardian.bounded._sync_directory", blocked):
            with self.assertRaises(OperationStopped) as caught:
                self.open(1)
        self.assertTrue(caught.exception.exit_confirmed)
        self.resolve(caught.exception.token)
        app = self.open(1)
        with patch("guardian.bounded.resolve_operation", blocked):
            with self.assertRaises(OperationStopped) as caught:
                app.close()
        self.assertTrue(caught.exception.exit_confirmed)
        self.assertEqual(operation_incident(self.cfg, self.custody), app.token)
        self.resolve(app.token)

    def test_blocked_workflow_read_and_escalation(self):
        import signal
        from guardian.contracts import canonical
        from guardian.workflows import Workflow
        from tests.test_extensions import PLAN
        from copy import deepcopy

        def stall(*args):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            blocked()

        plan = deepcopy(PLAN)
        plan["participants"] = dict(knowledge="knowledge", reasoning="mock-a", quality="quality")
        plan["limits"]["component_seconds"] = 1
        with patch.object(KnowledgeStore, "retrieve", stall):
            app = self.open()
        start = monotonic()
        with self.assertRaises(OperationStopped) as caught:
            app.run_workflow(Workflow(canonical(plan)), "map", "team", Event())
        self.assertLess(monotonic() - start, 1)
        self.assertTrue(caught.exception.exit_confirmed)
        self.assertEqual(caught.exception.status, Status.TIMED_OUT)
        self.resolve(app.token)
