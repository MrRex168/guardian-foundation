"""Trusted institutional composition for bounded synthetic sessions only."""
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from guardian.contracts import Result, Status, canonical, decode, digest, identifier
from guardian.core.coordinator import Incomplete
from guardian.core.registry import CATALOGUE, verified_source
from guardian.inference import Ledger
from guardian.restart import Institution


@dataclass(frozen=True)
class Schema:
    name: str
    fields: tuple[tuple[str, str], ...]

    def __post_init__(self):
        identifier(self.name)
        if (type(self.fields) is not tuple or not 1 <= len(self.fields) <= 16
                or any(type(pair) is not tuple or len(pair) != 2 for pair in self.fields)
                or len(dict(self.fields)) != len(self.fields)):
            raise ValueError("distinct bounded fields required")
        for key, kind in self.fields:
            identifier(key)
            if kind not in ("id", "int", "bool"):
                raise ValueError("unknown field type")

    def read(self, raw):
        if type(raw) is not bytes or len(raw) > 4096:
            raise ValueError("invalid payload")
        data = decode(raw)
        if canonical(data) != raw or data.keys() != dict(self.fields).keys():
            raise ValueError("noncanonical or unexpected fields")
        for key, kind in self.fields:
            value = data[key]
            if kind == "id":
                identifier(value)
            elif kind == "bool":
                if type(value) is not bool:
                    raise ValueError("boolean required")
            elif type(value) is not int or abs(value) > 10**9:
                raise ValueError("bounded integer required")
        return data


@dataclass(frozen=True)
class Component:
    name: str
    role: str
    path: Path
    checksum: str


@dataclass(frozen=True)
class Profile:
    purpose: str
    provider: str
    model: str
    producer: Component
    validator: Component
    inputs: Schema
    outputs: Schema
    term: str
    source: str
    revision: int
    context: bytes

    @property
    def fingerprint(self):
        data = asdict(self)
        for key in ("producer", "validator"):
            data[key]["path"] = str(data[key]["path"])
        data["context"] = self.context.hex()
        return digest(["analysis.v1", data])

    def check(self):
        for name in (self.provider, self.model, self.term, self.purpose, self.source):
            identifier(name)
        if (type(self.revision) is not int or self.revision < 1
                or type(self.inputs) is not Schema or type(self.outputs) is not Schema
                or self.producer.name == self.validator.name
                or self.producer.checksum == self.validator.checksum):
            raise PermissionError("invalid analytical profile")
        self.inputs.read(self.context)
        for entry, role in ((self.producer, "analyse"), (self.validator, "validate")):
            identifier(entry.name)
            if type(entry) is not Component or entry.role != role or entry.name in CATALOGUE:
                raise PermissionError("wrong component")
            verified_source(entry.path, entry.checksum)


@dataclass(frozen=True)
class Operation:
    name: str
    revision: int
    schema: Schema

    def __post_init__(self):
        identifier(self.name)
        if (not self.name.startswith("draft.") or len(self.name) <= 6
                or type(self.revision) is not int or not 1 <= self.revision < 2**31
                or type(self.schema) is not Schema):
            raise ValueError("versioned local draft required")

    @property
    def fingerprint(self):
        return digest(["local-draft.v1", asdict(self)])


@dataclass(frozen=True)
class Admission:
    fingerprint: str
    store_id: str
    epoch: int
    scope: tuple
    principal: str
    reviewer: str
    expires: int

    def check(self, app, ref, spec):
        authority = app.effects.store.authority
        identifier(self.reviewer)
        if (type(self.expires) is not int or app.policy.clock() >= self.expires
                or type(self.epoch) is not int or self.epoch != authority.epoch
                or self.store_id != authority.store_id or self.scope != app.scope
                or self.principal != app.policy.mandate(ref).principal
                or self.reviewer in app._assigned_roles
                or self.fingerprint != spec.fingerprint):
            raise PermissionError("missing current independent review")


@dataclass(frozen=True)
class Catalogue:
    profile: Profile | None = None
    analysis_grant: Admission | None = None
    ledger: Ledger | None = None
    operation: Operation | None = None
    operation_grant: Admission | None = None


@dataclass(frozen=True)
class Analysis:
    result: Result
    profile: str = ""
    provider: str = ""
    model: str = ""
    validator: str = ""
    finding: bytes = b""
    validation: bytes = b""


class _Analysis:
    stages = 2

    def __init__(self, app, catalog, trial, ref, cancel):
        self.app, self.catalog, self.trial, self.ref, self.cancel = app, catalog, trial, ref, cancel

    def guard(self):
        c = self.catalog
        p = c.profile
        if self.cancel.is_set():
            raise InterruptedError
        c.analysis_grant.check(self.app, self.ref, p)
        if c.analysis_grant.reviewer in (p.producer.name, p.validator.name):
            raise PermissionError("conflicting roles")
        p.check()
        _, windows = c.ledger.ceilings(p, self.app.policy.clock())
        if windows is not None:
            raise PermissionError("dedicated fixed-unit permit required")

    def step(self, index, record, current):
        p, ledger = self.catalog.profile, self.catalog.ledger
        if (record.source, record.version) != (p.source, p.revision):
            raise Incomplete(Status.UNAVAILABLE)
        entry = p.validator if index else p.producer
        request = dict(name=entry.name, trial=self.trial, profile=p.fingerprint,
                       provider=p.provider, model=p.model, evidence=asdict(record),
                       inputs=p.inputs.read(p.context), schema=p.outputs.name)
        if index:
            request["finding"] = decode(self.finding)
            request["binding"] = digest(request["finding"])
        payload = canonical(request)
        current()
        self.guard()
        if not index:
            # One synthetic invocation consumes its entire approved allowance.
            binding = digest(request)
            limit = ledger.reserve(self.trial, 0, p, binding, self.app.policy.clock())
        try:
            raw = self.app._coordinator.supervisor.analytical(
                entry, payload, self.guard, self.cancel.deadline)
            if not index:
                ledger.reconcile(self.trial, 0, binding, confirmed_tokens=limit)
        except Exception as error:
            if not index:
                raise Incomplete(Status.OUTCOME_UNKNOWN) from error
            raise
        current()
        self.guard()
        if index:
            if raw != canonical(dict(supported=True, binding=request["binding"])):
                raise Incomplete(Status.ABSTAINED)
            self.validation = raw
            return
        data = decode(raw)
        fixed = dict(source=record.source, revision=record.version, schema=p.outputs.name,
                     profile=p.fingerprint, trial=self.trial)
        if (data.get("uncertainty") not in ("low", "medium")
                or raw != canonical(dict(fixed, uncertainty=data["uncertainty"],
                                         values=data.get("values")))):
            raise Incomplete(Status.ABSTAINED)
        p.outputs.read(canonical(data["values"]))
        self.finding = raw


@dataclass(frozen=True)
class Draft:
    target: str
    version: int
    item: str
    payload: bytes
    generation: int
    requester: str
    scope: tuple
    binding: str
    operation = "local-draft"
    policy_version = "v1"

    @property
    def key(self):
        return "draft-" + digest([self.target, self.item])

    @property
    def fingerprint(self):
        return digest([self.operation, self.policy_version, dict(asdict(self), payload=self.payload.hex())])


@dataclass(frozen=True)
class Receipt:
    status: Status
    key: str
    fingerprint: str
    sequence: int | None


def _extensions(app, catalog, name, args, cancel):
    if (type(app) is not Institution or type(catalog) is not Catalogue
            or app.scope[2:] != ("demo", "P0") or app.incident is not None):
        raise PermissionError("institutional synthetic session required")
    if name == "analyse":
        trial, term, ref = args
        for field in args:
            identifier(field)
        p = catalog.profile
        if (type(p) is not Profile or type(catalog.analysis_grant) is not Admission
                or type(catalog.ledger) is not Ledger or catalog.ledger.scope != app.scope
                or term != p.term):
            raise PermissionError("no admitted analysis")
        root = replace(app._task(term), operation="review", authority_ref=ref)
        run = _Analysis(app, catalog, trial, ref, cancel)
        result = app._coordinator._run(root, ref, cancel, (), "quality", 4, [], trial=run)
        if result.status != Status.SUCCEEDED:
            return Analysis(result)
        return Analysis(result, p.fingerprint, p.provider, p.model, p.validator.name,
                        run.finding, run.validation)

    op, grant, effects = catalog.operation, catalog.operation_grant, app.effects
    if (type(op) is not Operation or type(grant) is not Admission
            or not effects.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                      "AND name='guardian_drafts'").fetchone()):
        raise PermissionError("drafts unavailable")

    def check(draft, ref):
        identifier(ref)
        grant.check(app, ref, op)
        if (type(draft) is not Draft or draft.target != op.name or type(draft.version) is not int
                or draft.version != op.revision or draft.requester != grant.principal
                or draft.scope != app.scope or draft.binding != digest(asdict(grant))
                or type(draft.generation) is not int or draft.generation < 0
                or app.policy.decide(ref, "local-draft") != "REQUIRE_APPROVAL"):
            raise PermissionError("unapproved draft")
        identifier(draft.item)
        op.schema.read(draft.payload)

    if name == "prepare_draft":
        target, item, payload, writer = args
        effects.verify()
        draft = Draft(target, op.revision, item, payload, effects.store.state[1],
                      grant.principal, app.scope, digest(asdict(grant)))
        check(draft, writer)
        return draft
    draft, writer, *rest = args
    check(draft, writer)
    if name == "approve_draft":
        actor, expiry = rest
        effects.verify()
        if expiry > grant.expires:
            raise PermissionError("approval exceeds grant")
        return effects.issuer.issue(draft, actor, app.policy.clock(), expiry)
    if name == "receipt":
        status = effects.reconcile(draft)
        seq = None
        if status == Status.SUCCEEDED:
            seq, = effects.db.execute("SELECT seq FROM receipts WHERE effect=?", (draft.key,)).fetchone()
        return Receipt(status, draft.key, draft.fingerprint, seq)
    approval, = rest
    effects._draft_guard = check
    try:
        return effects.perform(draft, writer, approval, cancel, deadline=cancel.deadline)
    finally:
        effects._draft_guard = None
