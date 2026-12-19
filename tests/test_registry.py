import unittest
from dataclasses import replace
from guardian.core.registry import registered, CATALOGUE, Registry
from guardian.contracts import Task, Evidence
from guardian.core.policy import Mandate, Policy


class RegistryChecks(unittest.TestCase):
    def setUp(self):
        self.policy = Policy({
            "lookup": Mandate("user", "local", "zone", "demo", "P0", frozenset({"lookup"}), 100),
            "private": Mandate("user", "local", "zone", "demo", "P2", frozenset({"lookup"}), 100),
            "mock": Mandate("user", "local", "zone", "demo", "P0", frozenset({"generate"}), 100),
        }, lambda:50)

    def test_scope(self):
        r = registered()
        self.assertEqual(r.discover(self.policy, "lookup"), ("knowledge",))
        self.assertFalse(r.discover(self.policy, "private"))
        entry = CATALOGUE["knowledge"][0]
        with self.assertRaises(ValueError):
            r.register(entry)
        for change in (dict(component_id="os.system"), dict(contract_version="2"),
                       dict(artifact_digest="bad"), dict(operation="approve")):
            with self.assertRaises(ValueError):
                Registry().register(replace(entry, **change))
        r.revoke("knowledge")
        self.assertFalse(r.discover(self.policy, "lookup"))

    def test_providers(self):
        r = registered()
        t = Task("one", "w", "generate", "demo", "a", "local", "zone", "help", 100, "b", "c", "k",
                 parent_id="request", source_refs=("f",))
        context = (Evidence("f", 1, "verified", "reviewer"),)
        for name in ("mock-a", "mock-b"):
            p = r.resolve(name, "generate", r.discover(self.policy, "mock"))
            self.assertEqual(p.generate(t, context).evidence, context)
