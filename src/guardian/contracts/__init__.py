"""Closed JSON boundary. Authority references are opaque, never grants."""
import hashlib
import json
import re
from dataclasses import asdict, dataclass, fields
from enum import StrEnum

LIMIT = 65536


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def identifier(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise ValueError("invalid identifier")


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def decode(raw):
    if type(raw) is not bytes or len(raw) > LIMIT:
        raise ValueError("invalid size")

    def reject(_):
        raise ValueError("unexpected number")

    try:
        obj = json.loads(raw.decode("utf8"), object_pairs_hook=_unique,
                         parse_float=reject, parse_constant=reject)
    except RecursionError as exc:
        raise ValueError("nested input") from exc
    if type(obj) is not dict:
        raise ValueError("expected object")
    return obj


@dataclass(frozen=True)
class Task:
    task_id: str
    workflow_id: str
    operation: str
    purpose: str
    authority_ref: str
    deployment_ref: str
    jurisdiction_ref: str
    query: str
    deadline: int
    budget_ref: str
    cancellation_ref: str
    idempotency_key: str
    output_schema: str = "result.v1"
    parent_id: str | None = None
    source_refs: tuple[str, ...] = ()
    contract_version: str = "1.0"

    def __post_init__(self):
        if type(self.deadline) is not int or not 0 < self.deadline <= 2**63 - 1:
            raise ValueError("invalid deadline")
        if self.operation not in ("review", "lookup", "quality", "generate") or (
            self.contract_version != "1.0" or self.output_schema != "result.v1"
        ):
            raise ValueError("incompatible task")
        if type(self.source_refs) is not tuple or len(self.source_refs) > 10:
            raise ValueError("invalid sources")
        if self.operation == "generate" and (not self.parent_id or not self.source_refs):
            raise ValueError("provider requires a parent and authorised sources")
        for ref in self.source_refs:
            identifier(ref)
        for field in fields(self):
            if field.name in ("source_refs", "deadline"):
                continue
            if field.name == "parent_id" and self.parent_id is None:
                continue
            identifier(getattr(self, field.name))

    @classmethod
    def parse(cls, raw):
        data = decode(raw)
        if data.keys() != {f.name for f in fields(cls)} or type(data["source_refs"]) is not list:
            raise ValueError("unexpected schema")
        data["source_refs"] = tuple(data["source_refs"])
        return cls(**data)

    def encode(self):
        return canonical(asdict(self))


class Status(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    PARTIAL = "PARTIAL"
    ABSTAINED = "ABSTAINED"
    UNAVAILABLE = "UNAVAILABLE"
    DENIED = "DENIED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"
    FAILED = "FAILED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


@dataclass(frozen=True)
class Evidence:
    source: str
    version: int
    claim: str
    reviewer: str
    transformation: str = "exact"
    uncertainty: str = "synthetic-only"

    def __post_init__(self):
        for value in (self.source, self.reviewer, self.transformation, self.uncertainty):
            identifier(value)
        if type(self.version) is not int or self.version < 1 or self.claim not in (
            "observation", "hypothesis", "verified"
        ):
            raise ValueError("invalid claim")


@dataclass(frozen=True)
class Result:
    task_id: str
    component_ref: str
    status: Status
    evidence: tuple[Evidence, ...] = ()
    usage: int = 0
    error: str | None = None
    receipt_ref: str | None = None
    contract_version: str = "1.0"

    def __post_init__(self):
        identifier(self.task_id)
        identifier(self.component_ref)
        for value in (self.error, self.receipt_ref):
            if value is not None:
                identifier(value)
        if (self.contract_version != "1.0" or type(self.status) is not Status
                or type(self.usage) is not int or not 0 <= self.usage <= 4
                or type(self.evidence) is not tuple or len(self.evidence) > 10
                or any(type(e) is not Evidence for e in self.evidence)
                or (self.status == Status.SUCCEEDED and self.error is not None)
                or bool(self.evidence) != (self.status == Status.SUCCEEDED)):
            raise ValueError("invalid result")

    def encode(self):
        return canonical(asdict(self))

    @classmethod
    def parse(cls, raw):
        data = decode(raw)
        if data.keys() != {f.name for f in fields(cls)} or type(data["evidence"]) is not list:
            raise ValueError("unexpected schema")
        if len(data["evidence"]) > 10 or any(
            type(item) is not dict or item.keys() != {f.name for f in fields(Evidence)}
            for item in data["evidence"]
        ):
            raise ValueError("invalid evidence")
        data["status"] = Status(data["status"])
        data["evidence"] = tuple(Evidence(**item) for item in data["evidence"])
        return cls(**data)

    @property
    def coverage_gaps(self):
        return () if self.evidence else ("no-verified-coverage",)
