from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from examples.reviewed_directory import configuration
from guardian.application import Application
from guardian.components import Admission, Manifest, Registry, descriptor
from guardian.conformance import Probe, check
from guardian.contracts import Evidence, Status, Task, canonical
from guardian.governance import Issuer
from guardian.providers import InferenceResponse, SyntheticBudget, request_for
from guardian.workflows import Workflow

PLAN = {
  "schema": "workflow.v1",
  "workflow_id": "community-directory",
  "workflow_version": "1.0.0",
  "objective": "reviewed-resource-match",
  "input_schema": "task.v1",
  "output_schema": "assessment.v1",
  "participants": {
    "knowledge": "community",
    "reasoning": "alpha",
    "quality": "check"
  },
  "steps": [
    {
      "id": "find",
      "participant": "knowledge",
      "operation": "lookup",
      "depends_on": []
    },
    {
      "id": "interpret",
      "participant": "reasoning",
      "operation": "generate",
      "depends_on": [
        "find"
      ]
    },
    {
      "id": "assess",
      "participant": "quality",
      "operation": "quality",
      "depends_on": [
        "interpret"
      ]
    }
  ],
  "evidence_policy": "unique-reviewed-source",
  "quality_policy": "independent-review",
  "failure_policy": "abstain-or-stop",
  "approval_policy": "institution-current",
  "limits": {
    "attempts": 4,
    "workflow_seconds": 30,
    "component_seconds": 10,
    "external_transfers": 0
  }
}

ADAPTER = """from guardian.providers import InferenceResponse
from guardian.contracts import Status
class Component:
    def infer(self, r):
        return InferenceResponse(r.request_id, r.provider_ref, r.model_ref,
                                 Status.SUCCEEDED, r.evidence, 'mock', 2)
"""


class Extensions(unittest.TestCase):
    def test_parent_sql_interrupt_and_cleanup(self):
        cancel = Event()
        def interrupt(task, ref):
            cancel.set()
            self.app.effects.db.execute("WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL "
                                        "SELECT x+1 FROM n WHERE x<500) SELECT sum(x) FROM n")
            self.fail("query was not interrupted")
        with patch.object(self.app.effects.store, "retrieve", interrupt):
            result = self.app.run_workflow(Workflow(canonical(self.plan)), "map", "team", cancel)
        self.assertEqual(result.result.status, Status.CANCELLED)
        self.assertFalse(result.exchanges)
        self.assertEqual(self.app.lookup("map").status, Status.SUCCEEDED)

    def test_parent_read_deadline_withholds_late_result(self):
        with patch("guardian.application.monotonic", side_effect=[0, 11]):
            self.assertEqual(self.app.lookup("map").status, Status.TIMED_OUT)
        self.assertEqual(self.app.lookup("map").status, Status.SUCCEEDED)

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "adapter.py"
        self.path.write_text(ADAPTER)
        self.scope = ("village", "local", "demo", "P0")
        self.entry = self.adapter("alpha", "mock-a")
        self.cfg = replace(configuration(), mock_budget=SyntheticBudget(8, 32, 8), components=(descriptor("knowledge"),
                           descriptor("quality"), self.entry, self.adapter("beta", "mock-b")))
        self.app = Application(self.cfg, clock=lambda: 10, issuer=Issuer({"chair"}),
                               contributors=frozenset(), reviewers=frozenset(), references={})
        self.addCleanup(self.app.close)
        self.plan = json.loads(canonical(PLAN))
        self.plan["participants"].update(knowledge="knowledge", quality="quality")

    def adapter(self, name, model):
        m = Manifest(name, "provider", "generate", sha256(self.path.read_bytes()).hexdigest())
        return Admission(m, self.path, self.scope, "signed-review", 1, 80, model)

    def run_plan(self):
        return self.app.run_workflow(Workflow(canonical(self.plan)), "map", "team", Event())

    def test_identity_and_admission(self):
        with self.assertRaises(ValueError):
            Registry.configured((self.entry, self.entry))
        for change in (dict(dependencies=("extra",)), dict(manifest_version="2"),
                       dict(contract_version="2"), dict(component_id="knowledge")):
            with self.assertRaises(ValueError):
                replace(self.entry, manifest=replace(self.entry.manifest, **change))
        for entry in (replace(self.entry, expires=10),
                      replace(self.entry, scope=("other", *self.scope[1:]))):
            self.assertFalse(Registry.configured((entry,)).discover(self.app.policy, "team"))
        self.path.write_text(ADAPTER + "# replacement")
        self.assertEqual(self.run_plan().result.status, Status.DENIED)

    def test_two_providers(self):
        self.plan["participants"]["challenge"] = "beta"
        self.plan["steps"].insert(2, dict(id="second", participant="challenge",
                                         operation="generate", depends_on=["interpret"]))
        self.plan["steps"][-1]["depends_on"] = ["second"]
        out = self.run_plan()
        self.assertEqual(out.result.status, Status.SUCCEEDED)
        self.assertEqual(out.result.usage, 4)
        self.assertEqual([s.model for s in out.exchanges], [None, "mock-a", "mock-b", None])
        self.app.registry.revoke("beta")
        self.assertEqual(self.run_plan().result.status, Status.DENIED)

    def test_deterministic_and_denied_quota(self):
        self.app.close()
        cfg = replace(self.cfg, mock_budget=SyntheticBudget(0, 0, 0))
        self.app = Application(cfg, clock=lambda: 10, issuer=Issuer({"chair"}),
                               contributors=frozenset(), reviewers=frozenset(), references={})
        self.addCleanup(self.app.close)
        self.assertEqual(self.run_plan().result.status, Status.DENIED)
        self.assertIsNone(self.app.incident)
        self.plan["steps"].pop(1)
        self.plan["steps"][-1]["depends_on"] = ["find"]
        del self.plan["participants"]["reasoning"]
        self.assertEqual(self.run_plan().result.status, Status.SUCCEEDED)

    def test_invalid_graph(self):
        for field, value in (("attempts", 5), ("external_transfers", 1), ("attempts", 2),
                             ("component_seconds", 11), ("workflow_seconds", 31)):
            with self.assertRaises(ValueError):
                Workflow(canonical(dict(self.plan, limits=dict(self.plan["limits"], **{field: value}))))
        for key in ("assess", "absent"):
            self.plan["steps"][0]["depends_on"] = [key]
            with self.assertRaises(ValueError):
                Workflow(canonical(self.plan))
        self.plan["steps"].pop()
        with self.assertRaises(ValueError):
            Workflow(canonical(self.plan))

    def test_conformance(self):
        wf = Workflow(canonical(self.plan))
        cases = (Probe("map", Status.SUCCEEDED, "desk"), Probe("none", Status.UNAVAILABLE))
        self.assertTrue(check(self.app, wf, "team", cases).passed)
        self.assertEqual(check(self.app, wf, "team", (replace(cases[0], source="wrong"),
                                                      cases[1])).failures, ("map",))
        self.assertEqual(self.app.run_workflow(wf, "map", "write", Event()).result.status,
                         Status.DENIED)

    def test_uncertain_quota_and_conflict(self):
        task = Task("id", "wf", "generate", "demo", "team", "village", "local", "map",
                    90, "budget", "cancel", "key", parent_id="root", source_refs=("desk",))
        evidence = (Evidence("desk", 1, "verified", "board"),)
        req = request_for(task, "alpha", "mock-a", evidence)
        for quota in (SyntheticBudget(0), SyntheticBudget(tokens=1), SyntheticBudget(units=0)):
            with self.assertRaises(PermissionError):
                quota.reserve(req)
        quota = SyntheticBudget()
        quota.reserve(req)
        reply = InferenceResponse(req.request_id, "alpha", "mock-a", Status.OUTCOME_UNKNOWN,
                                  (), "unknown", 1)
        self.assertEqual(quota.accept(req, canonical(asdict(reply))).status, Status.OUTCOME_UNKNOWN)
        other = request_for(task, "beta", "mock-b", evidence)
        with self.assertRaises(PermissionError):
            quota.reserve(other)
        quota.reconcile(req.request_id, confirmed_units=1)
        with self.assertRaises(PermissionError):
            quota.reserve(req)
        quota.reserve(other)
        with self.assertRaises(ValueError):
            quota.accept(other, canonical(asdict(reply)))
        quota = SyntheticBudget()
        quota.reserve(req)
        conflict = replace(reply, status=Status.SUCCEEDED, proposals=evidence,
                           usage=2, conflicts=("desk",))
        self.assertEqual(quota.accept(req, canonical(asdict(conflict))).status, Status.ABSTAINED)
