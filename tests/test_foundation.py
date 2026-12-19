import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from examples.reviewed_directory import configuration, session
from guardian.application import Application
from guardian.contracts import Result, Status
from guardian.core.coordinator import Participants
from guardian.core.execution import Issuer
from guardian.core.registry import Availability, Registry, descriptor
from guardian.evaluation import Case
from guardian.knowledge import Record
from guardian.learning import Feedback, Origin
from guardian.recovery import capture, prepare
from guardian.restart import SyntheticCustody, enrol


class Foundation(unittest.TestCase):
    def setUp(self):
        self.team = Participants("mock-a", "quality")
        self.tick = 10
        self.feedback = Feedback(Origin.MISSING, "workflow", "uncertain", "librarian",
                                 "desk", 1, "promote", "atlas", "local")

    def build(self, config=None):
        app = Application(config or configuration(), clock=lambda: self.tick,
                          issuer=Issuer({"chair"}), contributors=frozenset({"librarian"}),
                          reviewers=frozenset({"verifier"}),
                          references={("promote", "desk", "atlas", 1): "board",
                                      ("correct", "desk", "atlas", 1): "correction"})
        self.addCleanup(app.close)
        return app

    def test_selection(self):
        entry = descriptor("mock-a")
        for entries in ((), (entry, entry), (replace(entry, contract_version="2"),),
                        (replace(entry, operation="quality"),)):
            with self.assertRaises(ValueError):
                Registry.configured(entries)
        app = self.build()
        available = app.registry.availability
        self.assertEqual(available("mock-a", "generate", "1.0", app.policy, "team"),
                         Availability.READY)
        self.assertEqual(available("mock-a", "generate", "2", app.policy, "team"),
                         Availability.UNSUPPORTED)
        self.assertEqual(available("mock-a", "generate", "1.0", app.policy, "read"),
                         Availability.UNAVAILABLE)
        app.registry.revoke("mock-a")
        self.assertEqual(app.review("map", "team", self.team, Event()).result.status, Status.DENIED)
        self.assertEqual(app.review("map", "read", self.team, Event()).result.status, Status.DENIED)

    def test_boundaries(self):
        config = configuration()
        grants = {k: replace(v, classification="P2") for k, v in config.grants.items()}
        with self.assertRaises(ValueError):
            self.build(replace(config, grants=grants, boundary="professional"))
        del grants["team"]
        private = self.build(replace(config, grants=grants, boundary="professional"))
        self.assertFalse(private.registry.discover(private.policy, "read"))
        correction = replace(self.feedback, origin=Origin.CORRECTION, operation="correct")
        with self.assertRaises(PermissionError):
            self.build().effects.propose("x", correction)
        packet = private.effects.propose("x", correction)
        self.assertEqual(packet.scope[-1], "P2")
        self.assertEqual(packet.predecessor, "map")
        config.grants["team"] = replace(config.grants["team"], principal="editor")
        with self.assertRaises(ValueError):
            self.build(config)

    def test_trace_and_conflict(self):
        app = self.build()
        for provider in ("mock-a", "mock-b"):
            out = app.review("map", "team", Participants(provider, "quality"), Event())
            self.assertEqual([x.claim for x in out.exchanges],
                             ["observation", "hypothesis", "verified"])
            self.assertEqual(out.result.usage, 3)
            self.assertTrue(all(x.evidence == out.result.evidence[0] for x in out.exchanges))
        cfg = configuration()
        conflict = self.build(replace(cfg, records=(*cfg.records, Record("other", "map", "b", 1, 80))))
        out = conflict.review("map", "team", self.team, Event())
        self.assertEqual(out.result.status, Status.ABSTAINED)
        self.assertFalse(out.exchanges or out.result.evidence or out.result.usage)

    def test_interruption_and_revocation(self):
        app = self.build()
        event = Event()
        event.set()
        self.assertEqual(app.review("map", "team", self.team, event).result.status, Status.CANCELLED)
        self.assertEqual(app.review("map", "team", self.team, Event(), 1).result.status,
                         Status.TIMED_OUT)
        supervisor = app._coordinator.supervisor
        original = supervisor.call

        def interrupt(name, task, *args):
            if name == "mock-a":
                app.policy.revoke("read")
            return original(name, task, *args)

        with patch.object(supervisor, "call", interrupt):
            out = app.review("map", "team", self.team, Event())
            self.assertEqual(out.result.status, Status.DENIED)
            self.assertFalse(out.exchanges)
        self.tick = 90
        self.assertEqual(app.review("map", "team", self.team, Event()).result.status, Status.DENIED)

    def test_bad_proposals_never_disclosed(self):
        app = self.build()
        supervisor = app._coordinator.supervisor
        original = supervisor.call

        def answer(name, task, rows, *args):
            if name != "mock-a":
                return original(name, task, rows, *args)
            if outage:
                return Result(task.task_id, "mock-a:1", Status.UNAVAILABLE, usage=1)
            return Result(task.task_id, "mock-a:1", Status.SUCCEEDED,
                          (replace(rows[0], reviewer="changed"),), 1)

        for outage, status in ((False, Status.FAILED), (True, Status.UNAVAILABLE)):
            with patch.object(supervisor, "call", answer):
                out = app.review("map", "team", self.team, Event())
                self.assertEqual(out.result.status, status)
                self.assertFalse(out.exchanges or out.result.evidence)

    def test_feedback_isolation(self):
        app = self.build()
        ex = app.effects
        with self.assertRaises(PermissionError):
            ex.propose("bad", replace(self.feedback, contributor="unknown"))
        for origin in Origin:
            if origin == Origin.CORRECTION:
                continue
            key = origin.value
            packet = ex.propose(key, replace(self.feedback, origin=origin))
            self.assertEqual((packet.scope, packet.effective, packet.expiry), (app.scope, 1, 50))
            with self.assertRaises(PermissionError):
                ex.candidates.verify(key, "librarian")
            ex.candidates.verify(key, "verifier")
            change = ex.evaluate(key, "editor")
            approval = ex.issuer.issue(change, "chair", 10, 20)
            ex.reject(key, "verifier")
            self.assertEqual(ex.perform(change, "write", approval, Event()), Status.DENIED)
        self.assertFalse(app.lookup("atlas").evidence)

    def test_evaluation_and_supersession(self):
        config = configuration()
        config.grants["write"] = replace(config.grants["write"], operations=frozenset({"correct"}))
        for safe in (False, True):
            app = self.build(config if safe else replace(config, checks=(Case("map", "desk"),)))
            ex = app.effects
            ex.propose("update", replace(self.feedback, operation="correct"))
            ex.candidates.verify("update", "verifier")
            if not safe:
                with self.assertRaises(PermissionError):
                    ex.evaluate("update", "editor")
                self.assertTrue(app.lookup("map").evidence)
                continue
            change = ex.evaluate("update", "editor")
            approval = ex.issuer.issue(change, "chair", 10, 20)
            self.assertEqual(ex.perform(change, "write", approval, Event()), Status.SUCCEEDED)
            self.assertFalse(app.lookup("map").evidence)
            self.assertEqual(app.lookup("atlas").evidence[0].version, 2)
            self.assertEqual(ex.monitor(change, ex.review_record(change)), Status.SUCCEEDED)

    def test_repromotion_does_not_revive_old_receipt(self):
        cfg = configuration()
        ex = self.build(cfg).effects
        before = capture(ex)

        def approve(change):
            approval = ex.issuer.issue(change, "chair", 10, 20)
            self.assertEqual(ex.perform(change, "write", approval, Event()), Status.SUCCEEDED)

        def promote(key):
            ex.propose(key, self.feedback)
            ex.candidates.verify(key, "verifier")
            change = ex.evaluate(key, "editor")
            approve(change)
            return change, ex.review_record(change)

        old = promote("first")
        approve(prepare(ex, before, "editor"))
        current = promote("second")
        self.assertEqual(ex.monitor(*current), Status.SUCCEEDED)
        self.assertEqual(ex.monitor(*old), Status.UNAVAILABLE)

    def test_durable_feedback_reconciliation(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "custody").mkdir()
            custody = SyntheticCustody(root / "custody" / "state")
            cfg = configuration(root / "data")
            identity = enrol(cfg, custody, clock=lambda: 10)
            with session(cfg, custody, identity, 10) as app:
                ex = app.effects
                ex.propose("rev", self.feedback)
                ex.candidates.verify("rev", "verifier")
                change = ex.evaluate("rev", "editor")
                record = ex.review_record(change)
                approval = ex.issuer.issue(change, "chair", 10, 20)
                with patch.object(ex, "_finalise", side_effect=OSError):
                    for _ in range(2):
                        self.assertEqual(ex.perform(change, "write", approval, Event()),
                                         Status.OUTCOME_UNKNOWN)
                with self.assertRaises(PermissionError):
                    ex.monitor(change, record)
            with session(cfg, custody, identity, 11) as app:
                self.assertEqual(app.effects.monitor(change, record), Status.SUCCEEDED)
                self.assertEqual(app.effects.store.state, ("rev", 1))
                with self.assertRaises(PermissionError):
                    app.effects.monitor(change, record + b"x")
                with self.assertRaises(PermissionError):
                    app.effects.reject("rev", "verifier")
