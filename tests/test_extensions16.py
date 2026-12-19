"""Synthetic contract checks independent of the external planner."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from examples.reviewed_directory import configuration
from guardian.bounded import BoundedSession
from guardian.contracts import Status, canonical, decode
from guardian.extensions import Admission, Catalogue, Component, Operation, Profile, Schema
from guardian.governance import Authority, Mandate, SyntheticCustody, enrol
from guardian.inference import Ledger, Permit
from guardian.restart import _DurableLearning


PRODUCER = """class Component:
    def analyse(self, data):
        return dict(profile=data['profile'], trial=data['trial'], source='desk',
                    revision=1, schema='double.v1', uncertainty='low',
                    values=dict(total=6))
"""
VALIDATOR = """class Component:
    def validate(self, data):
        valid = data['inputs']['count'] * 2 == data['finding']['values']['total']
        return dict(binding=data['binding'], supported=valid)
"""


class Extensions(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        private = self.root / "operator"
        private.mkdir()
        self.custody = SyntheticCustody(private / "state")
        cfg = configuration(self.root / "data")
        scope = ("village", "local", "demo", "P0")
        cfg.grants["draft"] = Mandate("scribe", *scope, frozenset({"local-draft"}), 90)
        identity = enrol(cfg, self.custody, clock=lambda: 10)
        self.cfg = replace(cfg, records=())
        self.auth = Authority(identity, 1, "read", cfg.grants["read"], frozenset())
        ledger = Ledger(private / "calls", scope)
        ledger.initialise((Permit("tiles", "counter", 1, 4, 4, 80),))
        output = Schema("double.v1", (("total", "int"),))
        profile = Profile("maps", "tiles", "counter", self.module("analyst", "analyse", PRODUCER),
                          self.module("verifier", "validate", VALIDATOR),
                          Schema("count.v1", (("count", "int"),)), output, "map", "desk", 1,
                          canonical(dict(count=3)))
        op = Operation("draft.map", 1, output)
        self.catalog = Catalogue(profile, Admission(profile.fingerprint, identity, 1, scope,
                                                    "coordinator", "panel", 60),
                                 ledger, op, Admission(op.fingerprint, identity, 1, scope,
                                                       "scribe", "panel", 60))

    def module(self, name, role, source):
        path = self.root / (name + ".py")
        path.write_bytes(source.encode())
        return Component(name, role, path, sha256(source.encode()).hexdigest())

    def open(self, **changes):
        return BoundedSession(self.cfg, custody=self.custody, authority=self.auth,
                              clock=lambda: 10, references={}, contributors=frozenset(),
                              reviewers=frozenset(), approvers={"chair"},
                              extensions=replace(self.catalog, **changes))

    def test_no_authority_by_registration(self):
        with self.open(analysis_grant=None, operation_grant=None) as session:
            with self.assertRaises(PermissionError):
                session.analyse("one", "map", "team")
            with self.assertRaises(PermissionError):
                self.prepare(session)
        for change in (dict(expires=10), dict(epoch=2), dict(reviewer="scribe"),
                       dict(fingerprint="old"), dict(principal="editor")):
            with self.open(analysis_grant=replace(self.catalog.analysis_grant, **change)) as session:
                self.assertEqual(session.analyse("one", "map", "team").result.status, Status.DENIED)
        self.catalog.profile.validator.path.write_text("# changed")
        with self.open() as session:
            self.assertEqual(session.analyse("one", "map", "team").result.status, Status.DENIED)

    def test_evidence_quota_and_authority(self):
        with self.open() as session:
            self.assertEqual(session.analyse("one", "map", "read").result.status, Status.DENIED)
            report = session.analyse("one", "map", "team")
            self.assertEqual(report.result.status, Status.SUCCEEDED)
            self.assertEqual(report.result.evidence[0].source, "desk")
            self.assertEqual(decode(report.finding)["values"], {"total": 6})
            self.assertTrue(decode(report.validation)["supported"])
            for trial in ("one", "two"):
                self.assertEqual(session.analyse(trial, "map", "team").result.status, Status.DENIED)
        self.assertIsNone(self.catalog.ledger.pending())

    def rejected(self, source):
        profile = replace(self.catalog.profile, producer=self.module("other", "analyse", source))
        grant = replace(self.catalog.analysis_grant, fingerprint=profile.fingerprint)
        with self.open(profile=profile, analysis_grant=grant) as session:
            report = session.analyse("one", "map", "team")
            self.assertEqual(report.result.status, Status.ABSTAINED)
            self.assertFalse(report.finding or report.validation or report.result.evidence)

    def test_independent_arithmetic(self):
        self.rejected(PRODUCER.replace("total=6", "total=5"))

    def test_wrong_source(self):
        self.rejected(PRODUCER.replace("'desk'", "'booth'"))

    def test_uncertainty(self):
        self.rejected(PRODUCER.replace("'low'", "'unknown'"))

    def test_schema(self):
        for raw in (b'{"total":true}', b'{"total":1,"total":2}', b'{"extra":1,"total":2}',
                    b'{"total":1000000001}', b'{"total":{}}'):
            with self.assertRaises(ValueError):
                self.catalog.operation.schema.read(raw)
        with self.assertRaises(ValueError):
            Operation("enforce", 1, self.catalog.operation.schema)

    def prepare(self, session):
        return session.prepare_draft("draft.map", "first", canonical(dict(total=6)), "draft")

    def test_exact_approval_and_replay(self):
        with self.open() as session:
            draft = self.prepare(session)
            with self.assertRaises(PermissionError):
                session.learning.approve(draft, "chair", 20)
            with self.assertRaises(PermissionError):
                session.approve_draft(draft, "draft", "scribe", 20)
            approval = session.approve_draft(draft, "draft", "chair", 20)
            other = replace(draft, payload=canonical(dict(total=5)))
            self.assertEqual(session.save_draft(other, "draft", approval), Status.DENIED)
            for _ in range(2):
                self.assertEqual(session.save_draft(draft, "draft", approval), Status.SUCCEEDED)
            another = session.approve_draft(other, "draft", "chair", 20)
            self.assertEqual(session.save_draft(other, "draft", another), Status.DENIED)
            self.assertEqual(session.receipt(draft, "draft").sequence, 1)
            session.revoke("draft")
            with self.assertRaises(PermissionError):
                session.save_draft(draft, "draft", approval)

    def test_lost_ack_and_tampered_state(self):
        with patch.object(_DurableLearning, "_finalise", side_effect=OSError):
            session = self.open()
        draft = self.prepare(session)
        approval = session.approve_draft(draft, "draft", "chair", 20)
        self.assertEqual(session.save_draft(draft, "draft", approval), Status.OUTCOME_UNKNOWN)
        self.assertEqual(session.save_draft(draft, "draft", approval), Status.OUTCOME_UNKNOWN)
        from guardian.bounded import OperationStopped, resolve_operation
        with self.assertRaises(OperationStopped) as stop:
            session.close()
        self.assertTrue(stop.exception.exit_confirmed)
        resolve_operation(self.cfg, stop.exception.token, exit_confirmed=True, custody=self.custody)
        with self.open() as session:
            self.assertEqual(session.receipt(draft, "draft").sequence, 1)
            self.assertEqual(session.save_draft(draft, "draft", approval), Status.DENIED)
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.cfg.storage)) as db:
            self.assertEqual(db.execute("SELECT payload FROM guardian_drafts").fetchall(),
                             [('{"total":6}',)])
            db.execute("DELETE FROM guardian_drafts")
            db.commit()
        with self.assertRaises(OperationStopped):
            self.open()

    def test_incident_prevents_effect(self):
        with self.open() as session:
            draft = self.prepare(session)
            approval = session.approve_draft(draft, "draft", "chair", 20)
            with self.custody._locked(self.auth.store_id, 1, administrative=True) as state:
                state["dispatch"] = ["other", None, "unresolved"]
            with self.assertRaises(PermissionError):
                session.save_draft(draft, "draft", approval)
