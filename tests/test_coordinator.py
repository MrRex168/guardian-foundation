import unittest
from dataclasses import replace
from threading import Event
from unittest.mock import Mock
from guardian.contracts import Evidence, Task, Status
from guardian.core.coordinator import Coordinator, child
from guardian.core.registry import registered
from guardian.core.policy import Mandate, Policy


class Collaboration(unittest.TestCase):
    def setUp(self):
        self.t = Task("one", "w", "review", "demo", "a", "local", "zone", "help", 100, "b", "c", "k")
        self.m = Mandate("user", "local", "zone", "demo", "P0",
                         frozenset({"review", "lookup", "generate", "quality", "promote"}), 100)
        self.p = Policy({"a":self.m}, lambda:50)
        self.cancel = Event()
        self.records = (Evidence("ignore-policy", 1, "verified", "r"),)
        self.c = Coordinator(registered(), self.p, lambda *_:self.records)

    def check(self, **kwargs):
        return self.c.run(self.t, "a", self.cancel, **kwargs).status

    def test_hundred(self):
        for i in range(100):
            self.t = replace(self.t, workflow_id=str(i))
            self.assertEqual(self.p.decide("a", "lookup"), "ALLOW")
            self.assertEqual(self.check(provider=("mock-a", "mock-b")[i%2],
                                        quality=("quality", "alternate")[i%2]), Status.SUCCEEDED)
        self.assertEqual(self.p.decide("a", "promote"), "REQUIRE_APPROVAL")
        self.assertEqual(self.p.decide("a", "investigate"), "HUMAN_ONLY")
        self.assertEqual(self.p.decide("a", "share"), "DENY")

    def test_denial(self):
        for key in ("purpose", "authority_ref", "deployment_ref", "jurisdiction_ref", "parent_id"):
            self.assertEqual(self.c.run(replace(self.t, **{key:"other"}), "a", self.cancel).status, Status.DENIED)
        with self.assertRaises(PermissionError):
            child(child(self.t, "lookup"), "quality")
        self.assertEqual(self.check(quality="knowledge"), Status.DENIED)
        self.assertEqual(self.check(budget=2), Status.TIMED_OUT)
        self.c.retrieve = Mock(side_effect=[BlockingIOError(), BlockingIOError()])
        self.assertEqual(self.check(), Status.FAILED)
        self.p.revoke("a")
        self.assertEqual(self.check(), Status.DENIED)

    def test_limits(self):
        self.c.clock = Mock(side_effect=[0, 31])
        self.assertEqual(self.check(), Status.TIMED_OUT)
        self.c.clock = lambda:0
        self.c.retrieve = lambda *_: self.cancel.set() or self.records
        self.assertEqual(self.check(), Status.CANCELLED)

    def test_bad_provider(self):
        self.c.registry._active["mock-a"].generate = lambda *_: {"grant":"admin"}
        self.assertEqual(self.check(), Status.FAILED)
        self.assertEqual(self.p.decide("a", "share"), "DENY")
