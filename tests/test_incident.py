"""Exercise the actual review and effect paths without starting an orphan process."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from examples.reviewed_directory import configuration, session
from guardian.application import Application
from guardian.contracts import Status
from guardian.core import supervisor
from guardian.core.coordinator import Participants
from guardian.core.execution import Change, Issuer
from guardian.restart import SyntheticCustody, enrol


def ordinary(path=None):
    return Application(configuration(path), clock=lambda: 10, issuer=Issuer({"chair"}),
                       references={}, contributors=frozenset(), reviewers=frozenset())


class IncidentTests(unittest.TestCase):
    def review(self, app):
        return app.review("map", "team", Participants("mock-a", "quality"), Event()).result.status

    def interrupt(self, app):
        with (patch.object(supervisor, "_launch") as launch,
              patch.object(supervisor, "_exchange", return_value=(0, b"")),
              patch.object(supervisor, "_reap", side_effect=OSError)):
            launch.return_value.pid = 123
            self.assertEqual(self.review(app), Status.FAILED)
            self.assertEqual(self.review(app), Status.DENIED)
            launch.assert_called_once()
        self.assertEqual(app.incident[:2], ("knowledge", 123))
        return app.incident[2]

    def blocked(self, app, token):
        ex = app.effects
        change = Change("withdraw", "revoke", "booth", 1, 0, "editor", "review", scope=app.scope)
        approval = ex.issuer.issue(change, "chair", 10, 20)
        for candidate in (approval, approval, ex.issuer.issue(change, "chair", 10, 20)):
            self.assertEqual(ex.perform(change, "write", candidate, Event()), Status.DENIED)
        self.assertEqual(ex.reconcile(change), Status.UNAVAILABLE)
        self.assertEqual(ex.store.state, ("base", 0))
        self.assertEqual(app.incident[2], token)
        self.assertEqual(self.review(app), Status.DENIED)
        return change, approval

    def resolve(self, app, token):
        with self.assertRaises(PermissionError):
            app.resolve_incident("stale", exit_confirmed=True)
        with self.assertRaises(PermissionError):
            app.resolve_incident(token, exit_confirmed=False)
        change, approval = self.blocked(app, token)
        app.resolve_incident(token, exit_confirmed=True)
        self.assertIsNone(app.incident)
        self.assertEqual(self.review(app), Status.SUCCEEDED)
        ex = app.effects
        self.assertEqual(ex.perform(change, "read", approval, Event()), Status.DENIED)
        self.assertEqual(ex.perform(change, "write", None, Event()), Status.DENIED)
        for _ in range(2):
            self.assertEqual(ex.perform(change, "write", approval, Event()), Status.SUCCEEDED)
        self.assertEqual(ex.store.state, ("base", 1))

    def test_ordinary_resume_and_reconstruction(self):
        with TemporaryDirectory() as tmp, ordinary(Path(tmp) / "data") as app:
            token = self.interrupt(app)
            self.blocked(app, token)
            app.suspend()
            app.resume()
            self.blocked(app, token)
        with ordinary() as rebuilt:
            self.resolve(rebuilt, token)

    def test_institution_reopen(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "operator").mkdir()
            path = root / "operator" / "custody"
            cfg = configuration(root / "data")
            identity = enrol(cfg, SyntheticCustody(path), clock=lambda: 10)
            with session(cfg, SyntheticCustody(path), identity, 10) as app:
                token = self.interrupt(app)
                self.blocked(app, token)
            # Reconstruct both handles in a new interpreter without session memory.
            subprocess.run([sys.executable, "-B", "-S", "-m", "tests.test_incident",
                            str(cfg.storage), str(path), identity, token], check=True, timeout=10)
            with session(cfg, SyntheticCustody(path), identity, 11) as app:
                self.resolve(app, token)
            with session(cfg, SyntheticCustody(path), identity, 12) as app:
                self.assertIsNone(app.incident)
                self.assertEqual(app.lookup("music").status, Status.UNAVAILABLE)


if __name__ == "__main__":
    data, custody_path, store_id, expected = sys.argv[1:]
    with session(configuration(Path(data)), SyntheticCustody(Path(custody_path)), store_id, 11) as fresh:
        IncidentTests().blocked(fresh, expected)
