"""Offline adapter boundary. No network, credentials or monetary units of real value."""
from dataclasses import asdict, dataclass
from typing import Protocol

from guardian.contracts import Evidence, Result, Status, Task, canonical, decode, digest, identifier
from guardian.core.registry import Provider


@dataclass(frozen=True)
class InferenceRequest:
    request_id: str
    task: Task
    provider_ref: str
    model_ref: str
    evidence: tuple[Evidence, ...]
    classification: str = "P0"
    output_schema: str = "inference.response.v1"
    schema: str = "inference.request.v1"


def request_for(task, provider, model, evidence):
    return InferenceRequest(digest([task.workflow_id, task.task_id, task.idempotency_key,
                                    provider, model]), task, provider, model, evidence)


@dataclass(frozen=True)
class InferenceResponse:
    request_id: str
    provider_ref: str
    model_ref: str
    status: Status
    proposals: tuple[Evidence, ...]
    uncertainty: str
    usage: int
    conflicts: tuple[str, ...] = ()
    receipt_ref: str | None = None
    error_code: str | None = None
    schema: str = "inference.response.v1"


class Adapter(Protocol):
    def infer(self, request: InferenceRequest) -> InferenceResponse: ...


class SyntheticBudget:
    """Serial, operator-owned mock quota. One unit per input record and output proposal."""
    def __init__(self, requests=2, tokens=40, units=2):
        if any(type(n) is not int or n < 0 for n in (requests, tokens, units)):
            raise ValueError("invalid synthetic quota")
        self.remaining = requests, tokens, units
        self.pending = None
        self.used = set()
        self.uncertainty = None

    def reconcile(self, request_id, *, confirmed_units):
        """Trusted mock operator only. Never replay a settled request."""
        if (self.pending is None or request_id != self.pending
                or type(confirmed_units) is not int or confirmed_units not in (0, 1)):
            raise PermissionError("unconfirmed usage")
        requests, tokens, units = self.remaining
        self.remaining = (requests, tokens, units + 1 - confirmed_units)
        self.pending = None

    def reserve(self, request):
        if type(request) is not InferenceRequest or type(request.task) is not Task:
            raise ValueError("invalid request")
        task = request.task
        if (request != request_for(
                task, request.provider_ref, request.model_ref, request.evidence)
                or self.pending is not None or request.request_id in self.used
                or request.model_ref not in ("mock-a", "mock-b", "deterministic")
                or request.classification != "P0" or task.operation != "generate"
                or task.purpose != "demo" or not 1 <= len(request.evidence) <= 10
                or any(type(e) is not Evidence or e.claim != "verified" for e in request.evidence)
                or task.source_refs != tuple(e.source for e in request.evidence)):
            raise PermissionError("ineligible inference")
        quota = tuple(a - b for a, b in zip(self.remaining, (1, 2 * len(request.evidence), 1)))
        if min(quota) < 0:
            raise PermissionError("quota exceeded")
        self.remaining = quota
        self.pending = request.request_id
        self.uncertainty = None
        self.used.add(request.request_id)

    def accept(self, request, raw):
        data = decode(raw)
        if (self.pending != request.request_id or data.get("request_id") != request.request_id
                or data.get("provider_ref") != request.provider_ref or data.get("model_ref") != request.model_ref
                or data.get("schema") != request.output_schema or type(data.get("usage")) is not int
                or type(data.get("proposals")) is not list or type(data.get("conflicts")) is not list
                or len(data["proposals"]) > 10 or len(data["conflicts"]) > 10):
            raise ValueError("incompatible provider reply")
        data["status"] = Status(data["status"])
        data["conflicts"] = tuple(data["conflicts"])
        data["proposals"] = tuple(Evidence(**item) for item in data["proposals"])
        reply = InferenceResponse(**data)
        if canonical(asdict(reply)) != raw:
            raise ValueError("noncanonical response")
        identifier(reply.uncertainty)
        for ref in (*reply.conflicts, reply.receipt_ref, reply.error_code):
            if ref is not None:
                identifier(ref)
        if (reply.status not in (Status.SUCCEEDED, Status.ABSTAINED, Status.UNAVAILABLE,
                                 Status.OUTCOME_UNKNOWN, Status.FAILED)
                or any(ref not in request.task.source_refs for ref in reply.conflicts)
                or reply.usage != len(request.evidence) + len(reply.proposals)
                or (reply.status == Status.SUCCEEDED and
                    (reply.proposals != request.evidence or reply.error_code is not None))
                or (reply.status != Status.SUCCEEDED and reply.proposals)):
            raise ValueError("unsupported inference")
        if reply.status == Status.OUTCOME_UNKNOWN:
            return Result(request.task.task_id, request.provider_ref + ":1", reply.status, usage=1)
        self.pending = None
        status = Status.ABSTAINED if reply.conflicts and reply.status == Status.SUCCEEDED else reply.status
        if status == Status.SUCCEEDED:
            self.uncertainty = reply.uncertainty
        return Result(request.task.task_id, request.provider_ref + ":1", status,
                      reply.proposals if status == Status.SUCCEEDED else (), 1)
