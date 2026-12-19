"""Operator-owned catalogue of reviewed local code. Never load executable paths."""
import hashlib
import inspect
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol
from enum import StrEnum

from guardian.contracts import Evidence, Result, Status, Task, identifier


class Provider(Protocol):
    def generate(self, task: Task, context: tuple[Evidence, ...]) -> Result: ...


class Agent(Protocol):
    def execute(self, task: Task, context: tuple[Evidence, ...]) -> Result: ...


class MockA:
    def generate(self, task, context):
        return Result(task.task_id, "mock-a:1", Status.SUCCEEDED, context, 1)


class MockB:
    def generate(self, task, context):
        if any(item.claim != "verified" for item in context):
            return Result(task.task_id, "mock-b:1", Status.ABSTAINED)
        return Result(task.task_id, "mock-b:1", Status.SUCCEEDED, context, 1)


class Knowledge:
    def execute(self, task, context):
        return Result(task.task_id, "knowledge:1", Status.SUCCEEDED, context, 1)


class Quality:
    def execute(self, task, context):
        status = Status.SUCCEEDED if all(e.claim == "verified" for e in context) else Status.ABSTAINED
        return Result(task.task_id, "quality:1", status,
                      context if status == Status.SUCCEEDED else (), 1)


class AlternateQuality:
    def execute(self, task, context):
        if not context or any(e.claim != "verified" or not e.reviewer for e in context):
            return Result(task.task_id, "alternate:1", Status.ABSTAINED)
        return Result(task.task_id, "alternate:1", Status.SUCCEEDED, context, 1)


@dataclass(frozen=True)
class Manifest:
    component_id: str
    kind: str
    operation: str
    artifact_digest: str
    component_version: str = "1.0.0"
    contract_version: str = "1.0"
    purpose: str = "demo"
    input_schema: str = "task.v1"
    output_schema: str = "result.v1"
    data_classes: tuple = ("P0",)
    dependencies: tuple = ()
    limits: tuple = (10, 65536)
    cancellation: str = "cooperative"
    evaluation_refs: tuple = ("AT-01", "AT-02", "AT-03")

    manifest_version: str = "1.0"

    @property
    def requested_permissions(self):
        return (self.operation,)


def manifest(name, kind, operation, implementation):
    path = Path(inspect.getfile(implementation))
    return Manifest(name, kind, operation, hashlib.sha256(path.read_bytes()).hexdigest())


# Trusted bootstrap assumes an intact application distribution.
CATALOGUE = {
    name: (manifest(name, kind, operation, impl), impl)
    for name, kind, operation, impl in (
        ("knowledge", "agent", "lookup", Knowledge),
        ("quality", "agent", "quality", Quality),
        ("alternate", "agent", "quality", AlternateQuality),
        ("mock-a", "provider", "generate", MockA),
        ("mock-b", "provider", "generate", MockB),
    )
}


class Availability(StrEnum):
    READY = "ready"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"


def descriptor(name: str) -> Manifest:
    """Select a reviewed descriptor without instantiating code."""
    if type(name) is not str or name not in CATALOGUE:
        raise ValueError("unsupported component")
    return CATALOGUE[name][0]


def verified_source(path, expected):
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise PermissionError("private regular module required")
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536 or hashlib.sha256(data).hexdigest() != expected:
        raise PermissionError("unapproved artifact")
    return data


@dataclass(frozen=True)
class Admission:
    """Trusted installation record for a reviewed standalone Python module."""
    manifest: Manifest
    path: Path
    scope: tuple[str, str, str, str]
    approval: str
    revision: int
    expires: int
    model: str = "deterministic"

    def __post_init__(self):
        m = self.manifest
        if (type(m) is not Manifest or type(self.scope) is not tuple or len(self.scope) != 4
                or self.scope[2:] != ("demo", "P0") or not isinstance(self.path, Path)
                or self.path.suffix != ".py" or type(self.expires) is not int or self.expires <= 0
                or type(self.revision) is not int or self.revision < 1):
            raise ValueError("invalid admission")
        for value in (*self.scope, self.approval, self.model, m.component_id):
            identifier(value)
        kind = {"lookup": "agent", "quality": "agent", "generate": "provider"}.get(m.operation)
        if (not kind or m.component_id in CATALOGUE or len(m.component_id) > 100
                or m != Manifest(m.component_id, kind, m.operation, m.artifact_digest)
                or self.model not in ("deterministic", "mock-a", "mock-b")
                or (kind == "agent" and self.model != "deterministic")):
            raise ValueError("unsupported implementation profile")
        verified_source(self.path, m.artifact_digest)


class Registry:
    @classmethod
    def configured(cls, entries: tuple[Manifest, ...]):
        if type(entries) is not tuple or not 1 <= len(entries) <= 64:
            raise ValueError("explicit reviewed selection required")
        registry = cls()
        for entry in entries:
            registry.register(entry)
        return registry

    def availability(self, name, operation, version, policy, ref):
        if (type(name) is not str or name not in self._known
                or (operation, version) != (self._known[name].operation,
                                            self._known[name].contract_version)):
            return Availability.UNSUPPORTED
        if name not in self.discover(policy, ref):
            return Availability.UNAVAILABLE
        return Availability.READY

    def __init__(self):
        self._active = {}
        self._known = {key: pair[0] for key, pair in CATALOGUE.items()}

    def register(self, entry):
        if type(entry) is Admission:
            name = entry.manifest.component_id
            if name in self._known:
                raise ValueError("duplicate or retired component")
            self._active[name] = replace(entry)
            self._known[name] = entry.manifest
            return
        if type(entry) is not Manifest or type(entry.component_id) is not str:
            raise ValueError("untrusted declaration")
        name = entry.component_id
        if name in self._active or name not in CATALOGUE or CATALOGUE[name][0] != entry:
            raise ValueError("unapproved or duplicate component")
        self._active[name] = CATALOGUE[name][1]()

    def revoke(self, name):
        self._active.pop(name, None)

    def discover(self, policy, ref):
        """Resolve scope from the trusted session rather than manifest claims."""
        try:
            grant = policy.mandate(ref)
        except PermissionError:
            return ()
        purpose, classification, permissions = grant.purpose, grant.classification, grant.operations
        scope = (grant.deployment, grant.jurisdiction, purpose, classification)
        return tuple(name for name, entry in self._active.items()
                     if (type(entry) is not Admission or
                         (entry.scope == scope and entry.expires > policy.clock()))
                     and (m := self._known[name]).purpose == purpose
                     and classification in m.data_classes and m.operation in permissions)

    def resolve(self, name, operation, allowed):
        if name not in allowed or name not in self._active or self._known[name].operation != operation:
            raise PermissionError("unavailable")
        return self._active[name]


def registered():
    registry = Registry()
    for entry, _ in CATALOGUE.values():
        registry.register(entry)
    return registry
