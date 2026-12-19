"""PG010, synthetic observations only. Stable case numbers in docs/PG010.md."""
from dataclasses import asdict, replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import sleep
import unittest

from examples.offline_collaboration import MAP, ROUTES, SCOPE, operator, profile, reply
from examples.reviewed_directory import configuration
from guardian.bounded import OperationStopped, resolve_operation
from guardian.contracts import Status, canonical, decode, digest
from guardian.inference import Ledger, Permit, Route
from guardian.knowledge import Record


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.p = profile(self.root / "ledger")
        self.cfg = configuration()

    def attempt(self, app, key="trial", term="map"):
        return app.collaborate(key, term, "team", Event())

    def observe(self, app, expected, key="trial", term="map"):
        outcome = self.attempt(app, key, term)
        self.assertEqual(outcome.result.status, expected)
        if expected != Status.SUCCEEDED:
            self.assertFalse(outcome.result.evidence)
            self.assertIsNone(outcome.finding)
            self.assertIsNone(outcome.challenge)
        return outcome

    def test_01_three_arms_and_handoff(self):
        with operator(self.cfg, None) as app:
            baseline = app.lookup("map")
            with self.assertRaises(PermissionError):
                self.attempt(app)
        with operator(self.cfg, replace(self.p, routes=ROUTES[:1])) as app:
            single = self.observe(app, Status.SUCCEEDED, "single")
            self.assertIsNone(single.challenge)
        with operator(self.cfg, self.p) as app:
            pair = self.observe(app, Status.SUCCEEDED)
            self.assertEqual(pair.result.evidence, baseline.evidence)
            self.assertEqual(pair.result.usage, 4)
            self.assertEqual(pair.challenge.finding, digest(asdict(pair.finding)))
            self.assertEqual((pair.finding.provider, pair.challenge.provider), ("groq", "gemini"))
            self.assertEqual(single.finding, pair.finding)
        disputed = replace(self.p, simulate=partial(reply, decision="contradicted"))
        with operator(self.cfg, disputed) as app:
            self.observe(app, Status.ABSTAINED, "challenge-veto")

    def test_02_isolation_approval_and_recovery(self):
        plan = replace(self.p, fixtures=(MAP, replace(MAP, term="atlas")))
        with operator(self.cfg, plan) as app:
            review = app.learning
            before = review.capture()
            result = self.observe(app, Status.SUCCEEDED)
            feedback = result.feedback("author", "atlas", "local")
            self.assertEqual(feedback.provenance, digest(asdict(result)))
            review.propose("proposal", feedback)
            self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)
            review.verify("proposal", "peer")
            change, record = review.evaluate("proposal", "editor")
            self.assertEqual(review.perform(change, "write", None, Event()), Status.DENIED)
            approval = review.approve(change, "chair", 20)
            self.assertEqual(review.perform(change, "write", approval, Event()), Status.SUCCEEDED)
            self.assertEqual(review.monitor(change, record), Status.SUCCEEDED)
            alias = self.observe(app, Status.SUCCEEDED, "alias", "atlas")
            self.assertEqual(alias.result.evidence[0].transformation, "alias")
            restore = review.recovery(before, "editor")
            self.assertEqual(review.perform(restore, "write", review.approve(restore, "chair", 20),
                                            Event()), Status.SUCCEEDED)
            self.assertEqual(app.lookup("atlas").status, Status.UNAVAILABLE)

    def test_03_missing(self):
        with operator(self.cfg, self.p) as app:
            self.observe(app, Status.UNAVAILABLE, term="absent")

    def test_04_ambiguous(self):
        cfg = replace(self.cfg, records=self.cfg.records + (Record("other", "map", "board", 1, 30),))
        with operator(cfg, self.p) as app:
            self.observe(app, Status.ABSTAINED)

    def test_05_conflicting_reviewed_inputs(self):
        conflict = replace(MAP, description="Printed maps no longer available.", supported_claim=None)
        with operator(self.cfg, replace(self.p, fixtures=(MAP, conflict))) as app:
            self.observe(app, Status.UNAVAILABLE)

    def test_06_expiry(self):
        cfg = replace(self.cfg, records=(replace(self.cfg.records[0], expiry=9),))
        with operator(cfg, self.p) as app:
            self.observe(app, Status.UNAVAILABLE)

    def test_07_withdrawal(self):
        with operator(self.cfg, self.p) as app:
            review = app.learning
            change = review.withdrawal("withdraw", "desk", 1, "editor", "test")
            self.assertEqual(review.perform(change, "write", review.approve(change, "chair", 20),
                                            Event()), Status.SUCCEEDED)
            self.observe(app, Status.UNAVAILABLE)

    def test_08_invented_citation(self):
        with operator(self.cfg, replace(self.p, simulate=partial(reply, wrong_source=True))) as app:
            self.observe(app, Status.ABSTAINED)

    def test_09_agreement_cannot_verify(self):
        with operator(self.cfg, replace(self.p, simulate=partial(reply, claim="free-meals"))) as app:
            self.observe(app, Status.ABSTAINED)

    def test_10_revocation_before_disclosure(self):
        def revoke(request):
            if request.provider == "gemini":
                self.p.ledger.revoke("groq")
            return reply(request)
        with operator(self.cfg, replace(self.p, simulate=revoke)) as app:
            self.observe(app, Status.DENIED)
            app.revoke("team")
            self.observe(app, Status.DENIED, "again")

    def test_11_provider_unavailable(self):
        def unavailable(request):
            raise TimeoutError
        with operator(self.cfg, replace(self.p, simulate=unavailable)) as app:
            self.observe(app, Status.OUTCOME_UNKNOWN)
            self.observe(app, Status.OUTCOME_UNKNOWN, "new")
        self.assertEqual(self.p.ledger.pending()[:3], ("trial", 0, "groq"))

    def test_12_interrupted_usage_across_sessions(self):
        entered = self.root / "entered"
        def stall(request):
            entered.touch()
            sleep(20)
        ledger = self.p.ledger
        class Cancel:
            def is_set(self):
                return entered.exists()
        with operator(self.cfg, replace(self.p, simulate=stall), seconds=2) as app:
            with self.assertRaises(OperationStopped) as caught:
                app.collaborate("lost", "map", "team", Cancel())
        error = caught.exception
        self.assertTrue(error.exit_confirmed)
        self.assertEqual(error.status, Status.OUTCOME_UNKNOWN)
        resolve_operation(self.cfg, error.token, exit_confirmed=True)
        with operator(self.cfg, self.p) as app:
            self.observe(app, Status.OUTCOME_UNKNOWN)
        binding = ledger.pending()[-1]
        with self.assertRaises(PermissionError):
            Ledger(ledger.path, ("other",) + SCOPE[1:]).reconcile(
                "lost", 0, binding, confirmed_tokens=0)
        with self.assertRaises(PermissionError):
            ledger.reconcile("lost", 0, "wrong", confirmed_tokens=0)
        ledger.reconcile("lost", 0, binding, confirmed_tokens=17)
        with operator(self.cfg, self.p) as app:
            self.observe(app, Status.DENIED, "lost")
            self.observe(app, Status.SUCCEEDED, "fresh")

    def test_independent_local_codec_and_limits(self):
        class Local:
            provider = "local"
            def destination(self, model):
                return "local"
            def encode(self, model, prompt, limit):
                return prompt.encode()
            def parse(self, raw):
                return "fictional-local", 4, decode(raw)
        def local(request):
            return canonical(dict(decode(request.body)["required"], claim="printed-map",
                                  decision="match", uncertainty="low"))
        ledger = Ledger(self.root / "local", SCOPE)
        ledger.initialise((Permit("local", "fictional-local", 2, 5, 5, 50),))
        route = Route("local", "fictional-local", Local())
        plan = replace(self.p, ledger=ledger, routes=(route,), simulate=local)
        with operator(self.cfg, plan) as app:
            self.observe(app, Status.SUCCEEDED)
            self.observe(app, Status.DENIED, "exhausted")
        with operator(self.cfg, replace(plan, ledger=self.p.ledger)) as app:
            self.observe(app, Status.DENIED)

    def test_route_and_transfer_guards(self):
        for bad in (dict(routes=(ROUTES[0], ROUTES[0])), dict(external_transfers=1),
                    dict(maximum_cost=1)):
            with self.assertRaises(ValueError):
                replace(self.p, **bad)
        with operator(self.cfg, replace(self.p, routes=(replace(ROUTES[0], model="other"),))) as app:
            self.observe(app, Status.DENIED)
        with operator(self.cfg, replace(self.p, simulate=lambda _: b"{}")) as app:
            self.observe(app, Status.OUTCOME_UNKNOWN)

    def test_unexpected_model_and_usage(self):
        for key, patch in (("substitution", dict(model="other")),
                           ("overspend", dict(usage=dict(total_tokens=1025)))):
            plan = profile(self.root / key)
            def invalid(request):
                return canonical(dict(decode(reply(request)), **patch))
            with operator(self.cfg, replace(plan, simulate=invalid)) as app:
                self.observe(app, Status.OUTCOME_UNKNOWN, key)
            self.assertEqual(plan.ledger.pending()[:3], (key, 0, "groq"))
