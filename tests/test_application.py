import sqlite3
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from dataclasses import replace
from threading import Event

from guardian.application import Application, ApplicationConfig
from guardian.contracts import Status
from guardian.core.execution import Change, Issuer
from guardian.core.policy import Mandate
from guardian.evaluation import Case
from guardian.knowledge import Record


class Composition(unittest.TestCase):
    def setUp(self):
        self.tick = 10
        reader = Mandate("member", "coop", "local", "catalogue", "P0",
                         frozenset({"lookup"}), 80)
        writer = replace(reader, principal="operator", operations=frozenset({"correct", "revoke"}))
        self.config = ApplicationConfig("public", {"r": reader, "w": writer}, "r",
                                        (Record("desk", "map", "board", 1, 50),),
                                        (Case("missing", "unavailable"),))
        self.issuer = Issuer({"chair"})

    def build(self, **changes):
        app = Application(replace(self.config, **changes), clock=lambda: self.tick,
                          references={("correct", "desk", "atlas", 1): "revision-two"},
                          contributors=frozenset({"editor"}), reviewers=frozenset({"reviewer"}),
                          issuer=self.issuer)
        self.addCleanup(app.close)
        return app

    def test_configuration(self):
        record, = self.config.records
        for change in (dict(boundary="professional"), dict(boundary="unknown"), dict(grants={}),
                       dict(reader="w"), dict(records=()), dict(records=(record, record)),
                       dict(records=(replace(record, claim="hypothesis"),)), dict(checks=()),
                       dict(records=(replace(record, expiry=0),))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.build(**change)
        self.tick = 80
        with self.assertRaises(PermissionError):
            self.build()

    def test_separate_scopes_and_revocation(self):
        public = self.build()
        grants = {"p": replace(self.config.grants["r"], classification="P2")}
        with self.assertRaises(ValueError):
            self.build(grants={**self.config.grants, **grants})
        private = self.build(boundary="professional", grants=grants, reader="p",
                             records=(Record("internal", "index", "board", 1, 50),))
        self.assertIsNot(public.effects.candidates, private.effects.candidates)
        self.assertEqual(private.lookup("index").evidence[0].source, "internal")
        self.assertEqual(public.lookup("index").status, Status.UNAVAILABLE)
        self.assertFalse(private.effects.store.retrieve(public._task("map"), "r"))
        self.assertFalse(private.registry.discover(private.policy, "p"))
        public.policy.revoke("r")
        self.assertEqual(public.lookup("map").status, Status.UNAVAILABLE)

    def test_ambiguity_expiry_and_clock(self):
        app = self.build(records=(*self.config.records, Record("other", "map", "board", 1, 20)))
        self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
        self.tick = 20
        self.assertEqual(app.lookup("map").evidence[0].source, "desk")
        self.tick = 50
        self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
        self.tick = 10
        with self.assertRaises(PermissionError):
            app.lookup("map")

    def correct(self, app):
        queue = app.effects.candidates
        queue.submit("revision", "editor", "correct", "desk", "atlas", 1)
        self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
        with self.assertRaises(PermissionError):
            app.effects.evaluate("revision", "operator")
        queue.verify("revision", "reviewer")
        change = app.effects.evaluate("revision", "operator")
        self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
        approval = self.issuer.issue(change, "chair", 10, 20)
        self.assertEqual(app.effects.perform(change, "w", approval, Event()), Status.SUCCEEDED)

    def withdraw(self, app):
        change = Change("withdraw", "revoke", "desk", 2, app.effects.store.state[1],
                        "operator", "review", scope=app.scope)
        approval = self.issuer.issue(change, "chair", 10, 20)
        self.assertEqual(app.effects.perform(change, "w", approval, Event()), Status.SUCCEEDED)

    def test_reviewed_change(self):
        app = self.build()
        self.correct(app)
        evidence, = app.lookup("atlas").evidence
        self.assertEqual((evidence.source, evidence.version, evidence.reviewer),
                         ("desk", 2, "reviewer"))
        self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
        self.withdraw(app)
        self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)

    def file_app(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "catalogue.db"
        return self.build(storage=path), path

    def test_local_reopen(self):
        app, path = self.file_app()
        with self.assertRaises(FileExistsError):
            self.build(storage=path)
        self.correct(app)
        app.suspend()
        self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
        app.resume()
        self.assertEqual(app.lookup("atlas").evidence[0].version, 2)
        self.withdraw(app)
        app.suspend()
        app.resume()
        self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)

    def test_reopen_requires_current_grant(self):
        app, _ = self.file_app()
        app.suspend()
        app.policy.revoke("r")
        with self.assertRaises(PermissionError):
            app.resume()

    def test_missing_or_changed_file(self):
        app, path = self.file_app()
        app.suspend()
        path.write_bytes(b"")
        with self.assertRaises(PermissionError):
            app.resume()
        path.unlink()
        with self.assertRaises(PermissionError):
            app.resume()
        self.assertFalse(path.exists())
        self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)

    def test_roles_and_read_only(self):
        self.issuer = Issuer({"editor"})
        with self.assertRaises(ValueError):
            self.build()
        self.issuer = Issuer(set())
        app = self.build(grants={"r": self.config.grants["r"]})
        self.assertEqual(app.policy.decide("r", "correct"), "DENY")
        self.assertEqual(app.lookup("map").status, Status.SUCCEEDED)

    def test_reopen_preserves_expiry_and_pending_review(self):
        app, _ = self.file_app()
        app.effects.candidates.submit("pending", "editor", "correct", "desk", "atlas", 1)
        app.suspend()
        self.tick = 50
        app.resume()
        for term in ("map", "atlas"):
            self.assertEqual(app.lookup(term).status, Status.UNAVAILABLE)
        with self.assertRaises(PermissionError):
            app.effects.evaluate("pending", "operator")


    def test_closed_is_terminal(self):
        with self.build() as app:
            self.assertEqual(app.state, "active")
        app.close()
        self.assertEqual(app.state, "closed")
        self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
        for operation in (app.suspend, app.resume):
            with self.assertRaises(PermissionError):
                operation()

    def test_failed_digest_closes_queue(self):
        app, _ = self.file_app()
        with patch.object(app, "_digest", side_effect=OSError), self.assertRaises(OSError):
            app.suspend()
        self.assertEqual(app.state, "failed")
        self.assertEqual(app.lookup("map").status, Status.UNAVAILABLE)
        for db in (app.effects.db, app.effects.candidates.db):
            with self.assertRaises(sqlite3.ProgrammingError):
                db.execute("SELECT 1")

    def test_partial_initialisation(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "new.db"
            with patch("guardian.application.Learning", side_effect=ValueError), self.assertRaises(ValueError):
                self.build(storage=path)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                self.build(storage=path)
            self.assertEqual(path.read_bytes(), original)


class IndependentDirectory(unittest.TestCase):
    def test_separately_approved_revision(self):
        from examples.directory import check, directory

        issuer = Issuer({"chair"})
        app = directory(issuer)
        self.addCleanup(app.close)
        check(app, "map", "atlas")
        app.effects.candidates.submit("revision", "editor", "correct", "desk", "atlas", 1)
        app.effects.candidates.verify("revision", "reviewer")
        change = app.effects.evaluate("revision", "operator")
        check(app, "map", "atlas")
        approval = issuer.issue(change, "chair", 10, 20)
        outcome = app.effects.perform(change, "edit-session", approval, Event())
        self.assertEqual(outcome, Status.SUCCEEDED)
        check(app, "atlas", "map")
