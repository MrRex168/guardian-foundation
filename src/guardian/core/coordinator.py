from contextlib import nullcontext
from dataclasses import dataclass, replace
from threading import Lock
from time import monotonic

from guardian.contracts import Evidence, Result, Status, Task, digest, identifier
from guardian.core.registry import Admission
from guardian.core.supervisor import Supervisor, TransientLookup


def child(root, operation, sources=()):
    if root.parent_id is not None or root.operation != "review" or operation not in ("lookup", "quality", "generate"):
        raise PermissionError("invalid delegation")
    return replace(root, operation=operation, task_id=operation+"-"+digest([root.workflow_id, root.task_id]),
                   parent_id=root.task_id, source_refs=sources)


class Incomplete(Exception):
    """A provider or agent explicitly declined to supply evidence."""


@dataclass(frozen=True)
class Participants:
    provider: str
    quality: str

    def __post_init__(self):
        identifier(self.provider)
        identifier(self.quality)
        if len({"knowledge", self.provider, self.quality}) != 3:
            raise ValueError("distinct participants required")


@dataclass(frozen=True)
class Exchange:
    component: str
    operation: str
    claim: str
    evidence: Evidence
    model: str | None = None
    uncertainty: str | None = None


@dataclass(frozen=True)
class Assessment:
    objective: str
    participants: Participants | tuple[str, ...]
    result: Result
    exchanges: tuple[Exchange, ...] = ()
    workflow_id: str | None = None


class Coordinator:
    """One trusted operator/session. Only this fixed graph can schedule work."""

    def __init__(self, registry, policy, retrieve, clock=monotonic, *, reader=None,
                 dispatch_state=None, read_scope=None):
        self.read_scope = read_scope
        self.reader = reader
        self.registry, self.policy, self.retrieve = registry, policy, retrieve
        self.clock = clock
        self.lock = Lock()
        self.supervisor = Supervisor(dispatch_state)

    def review(self, root: Task, ref, cancel, participants: Participants, budget=4):
        """Resolve one objective (the root query). Withhold partial proposals."""
        if type(participants) is not Participants:
            raise ValueError("explicit participants required")
        trace = []
        result = self._run(root, ref, cancel, participants.provider, participants.quality,
                           budget, trace)
        return Assessment(root.query, participants, result,
                          tuple(trace) if result.status == Status.SUCCEEDED else ())

    def workflow(self, root, ref, cancel, plan):
        name, path, limits = plan
        trace = []
        outcome = self._run(root, ref, cancel, path[1:-1], path[-1], limits["attempts"],
                            trace, path[0], limits["workflow_seconds"], limits["component_seconds"])
        return Assessment("reviewed-resource-match", path, outcome,
                          tuple(trace) if outcome.status == Status.SUCCEEDED else (), name)

    def run(self, root: Task, ref, cancel, provider="mock-a", quality="quality", budget=4):
        if type(provider) is not str or type(quality) is not str:
            return Result(root.task_id, "coordinator:1", Status.DENIED)
        return self._run(root, ref, cancel, provider, quality, budget, None)

    def _run(self, root, ref, cancel, provider, quality, budget, trace, knowledge="knowledge",
             seconds=30, component_seconds=10, trial=None):
        providers = provider if type(provider) is tuple else (provider,)
        attempts = 0
        end = self.clock() + seconds
        root_end = monotonic() + seconds

        def result(status, records=()):
            return Result(root.task_id, "coordinator:1", status, records, attempts)

        def validate_participants():
            allowed = self.registry.discover(self.policy, ref)
            for (name, operation), original in participants.items():
                if self.registry.resolve(name, operation, allowed) is not original:
                    raise PermissionError("workflow participant replaced")

        def guard(task, op):
            if cancel.is_set():
                raise InterruptedError
            if monotonic() >= root_end or self.clock() >= end or self.policy.clock() >= root.deadline:
                raise TimeoutError
            self.policy.check(root, ref, "review")
            grant = self.policy.check(task, ref, op)
            if self.reader is not None:
                self.policy.check(replace(root, operation="lookup", authority_ref=self.reader),
                                  self.reader, "lookup")
            validate_participants()
            return grant

        def read(task):
            start = self.clock()
            limit = min(root_end, monotonic() + component_seconds)
            with self.read_scope(cancel, limit) if self.read_scope else nullcontext():
                records = self.retrieve(task, ref)
            guard(task, "lookup")
            if monotonic() >= limit or self.clock() - start >= component_seconds:
                raise TimeoutError
            return records

        def invoke(name, task, operation, records):
            nonlocal attempts
            while True:
                guard(task, operation)
                component = participants[name, operation]
                if attempts >= budget:
                    raise TimeoutError
                attempts += 1
                start = self.clock()
                try:
                    response = self.supervisor.call(name, task, records, component,
                                                    lambda: guard(task, operation),
                                                    min(root_end, monotonic() + component_seconds))
                except TransientLookup:
                    if (trial is None and attempts == 1 and operation == "lookup" and len(providers) < 2
                            and self.clock() - start < component_seconds):
                        continue  # only first pure lookup can retry
                    raise
                guard(task, operation)
                if self.clock() - start >= component_seconds:
                    raise TimeoutError
                if (type(response) is not Result or response.task_id != task.task_id
                        or response.component_ref != name+":1" or response.usage != 1
                        or response.receipt_ref is not None or response.error is not None
                        or response.status not in (Status.SUCCEEDED, Status.ABSTAINED, Status.UNAVAILABLE,
                                                   Status.OUTCOME_UNKNOWN)):
                    raise ValueError("untrusted response")
                if response.status != Status.SUCCEEDED:
                    raise Incomplete(response.status)
                if response.evidence != records:
                    raise ValueError("untrusted response")
                if trace is not None:
                    stage = {"lookup": "observation", "generate": "hypothesis",
                             "quality": "verified"}[operation]
                    external = type(component) is Admission and operation == "generate"
                    trace.append(Exchange(response.component_ref, operation, stage, records[0],
                                          component.model if external else None,
                                          self.supervisor.quota.uncertainty if external
                                          else records[0].uncertainty))
                return response.evidence

        if not self.lock.acquire(False):
            return result(Status.DENIED)
        try:
            if (root.operation != "review" or root.parent_id or root.source_refs
                    or type(budget) is not int or not 1 <= budget <= 4):
                return result(Status.DENIED)
            # Keep strong references for the whole workflow, including retries.
            # Registration always constructs a new instance, even for the same manifest.
            allowed = self.registry.discover(self.policy, ref)
            participants = {
                (name, op): self.registry.resolve(name, op, allowed)
                for name, op in [(knowledge, "lookup"), (quality, "quality"),
                                 *((p, "generate") for p in providers)]
            }
            lookup = child(root, "lookup")
            grant = guard(lookup, "lookup")
            if grant.classification != "P0":
                return result(Status.DENIED)
            records = read(lookup)
            if not records:
                return result(Status.UNAVAILABLE)
            if trace is not None and (len(records) != 1 or records[0].claim != "verified"):
                return result(Status.ABSTAINED)
            records = invoke(knowledge, lookup, "lookup", records)
            sources = tuple(e.source for e in records)
            check = child(root, "quality", sources)
            guard(check, "quality")
            if trial is not None:
                generation = child(root, "generate", sources)

                def current():
                    guard(generation, "generate")
                    if read(lookup) != records or self.supervisor.incident is not None:
                        raise PermissionError("stale evidence or incident")

                for index in range(trial.stages):
                    current()
                    trial.guard()
                    if attempts >= budget - 1:
                        raise TimeoutError
                    attempts += 1
                    trial.step(index, records[0], current)
            for index, selected in enumerate(providers):
                generation = child(root, "generate", sources)
                if index:
                    generation = replace(generation, task_id="challenge-" + digest(generation.task_id))
                records = invoke(selected, generation, "generate", records)
            records = invoke(quality, check, "quality", records)
            if any(e.claim != "verified" for e in records) or read(lookup) != records:
                return result(Status.UNAVAILABLE)
            guard(lookup, "lookup")
            guard(check, "quality")
            if trial is not None:
                trial.guard()
                current()
            if providers:
                guard(generation, "generate")
            return result(Status.SUCCEEDED, records)
        except Incomplete as stop:
            return result(stop.args[0])
        except InterruptedError:
            return result(Status.CANCELLED)
        except TimeoutError:
            return result(Status.TIMED_OUT)
        except PermissionError:
            return result(Status.DENIED)
        except Exception:
            # Untrusted component errors must not put payloads into CLI diagnostics.
            return result(Status.FAILED)
        finally:
            self.lock.release()
