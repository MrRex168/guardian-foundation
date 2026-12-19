"""Offline quota and usage checks extracted from the original combined suite."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from examples.offline_collaboration import ROUTES, SCOPE
from guardian.contracts import canonical
from guardian.inference import Ledger, Permit, Windows


class Preparation(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ledger = Ledger(Path(tmp.name) / "usage", SCOPE)
        self.route = replace(ROUTES[0], model="openai/gpt-oss-120b")

    def test_daily_and_minute(self):
        self.windows(Windows(1, 8000, 2, 16000, 500))

    def test_rolling_token_limits(self):
        self.windows(Windows(5, 4000, 20, 8000, 500))

    def windows(self, limits):
        self.ledger.initialise([Permit("groq", self.route.model, 4, 16000, 4000, 100000, limits)])

        def use(tick):
            ledger = Ledger(self.ledger.path, SCOPE)
            ledger.reserve(str(tick), 0, self.route, "bound", tick)
            ledger.reconcile(str(tick), 0, "bound", confirmed_tokens=12)

        use(10)
        for tick in (9, 69):
            with self.assertRaises(PermissionError):
                use(tick)
        use(70)
        with self.assertRaises(PermissionError):
            use(86409)
        use(86410)

    def test_usage(self):
        doc = dict(model="example", choices=[dict(finish_reason="stop",
                   message=dict(role="assistant", content="{}"))],
                   usage=dict(total_tokens=12, prompt_tokens=5, completion_tokens=7, time=0.1))
        self.assertEqual(self.route.codec.parse(canonical(doc))[1], 12)
        doc["usage"]["total_tokens"] = 11
        with self.assertRaises(ValueError):
            self.route.codec.parse(canonical(doc))
        doc = dict(modelVersion="example", candidates=[dict(finishReason="STOP",
                   content=dict(role="model", parts=[dict(text="{}")]))],
                   usageMetadata=dict(totalTokenCount=5, promptTokenCount=2,
                                      candidatesTokenCount=3, thoughtsTokenCount=1))
        with self.assertRaises(ValueError):
            ROUTES[1].codec.parse(canonical(doc))
