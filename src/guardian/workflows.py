"""Closed workflow.v1 profile. Only serial evidence-review chains are admitted."""
from dataclasses import dataclass

from guardian.contracts import decode, identifier
from guardian.core.coordinator import Assessment, Exchange, Participants

__all__ = ["Workflow", "Assessment", "Exchange", "Participants"]

_FIXED = dict(schema="workflow.v1", workflow_version="1.0.0",
              objective="reviewed-resource-match", input_schema="task.v1",
              output_schema="assessment.v1", evidence_policy="unique-reviewed-source",
              quality_policy="independent-review", failure_policy="abstain-or-stop",
              approval_policy="institution-current")


@dataclass(frozen=True)
class Workflow:
    definition: bytes

    def __post_init__(self):
        self.compile()

    def compile(self):
        doc = decode(self.definition)
        name = doc.pop("workflow_id", None)
        identifier(name)
        roles = doc.pop("participants", None)
        steps = doc.pop("steps", None)
        limits = doc.pop("limits", None)
        if (doc != _FIXED or type(roles) is not dict or type(steps) is not list
                or not 2 <= len(steps) <= 4 or len(roles) != len(steps)
                or type(limits) is not dict or set(limits) != {
                    "attempts", "workflow_seconds", "component_seconds", "external_transfers"}
                or any(type(v) is not int for v in limits.values())
                or not len(steps) <= limits["attempts"] <= 4
                or not 1 <= limits["workflow_seconds"] <= 30
                or not 1 <= limits["component_seconds"] <= 10 or limits["external_transfers"]):
            raise ValueError("unsupported graph or budget")
        previous, seen, path = [], set(), []
        operations = ["lookup"] + ["generate"] * (len(steps) - 2) + ["quality"]
        for step, op in zip(steps, operations, strict=True):
            if type(step) is not dict or set(step) != {"id", "participant", "operation", "depends_on"}:
                raise ValueError("invalid step")
            key, role = step["id"], step["participant"]
            identifier(key)
            identifier(role)
            component = roles.get(role)
            identifier(component)
            if (key in seen or component in path or step["depends_on"] != previous
                    or step["operation"] != op):
                raise ValueError("invalid dependency, participant or operation")
            seen.add(key)
            previous = [key]
            path.append(component)
        return name, tuple(path), limits
