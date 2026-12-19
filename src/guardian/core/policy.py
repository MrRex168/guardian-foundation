"""Trusted operator policy for a single synthetic deployment."""
from dataclasses import dataclass
from time import time
from math import isfinite

from guardian.contracts import identifier


@dataclass(frozen=True)
class Mandate:
    principal: str
    deployment: str
    jurisdiction: str
    purpose: str
    classification: str
    operations: frozenset[str]
    expires: int

    def __post_init__(self):
        for field in (self.principal, self.deployment, self.jurisdiction, self.purpose):
            identifier(field)
        if (self.classification not in ("P0", "P1", "P2", "P3")
                or type(self.operations) is not frozenset
                or not self.operations.issubset(LEVELS)
                or type(self.expires) is not int or self.expires <= 0):
            raise ValueError("invalid mandate")


LEVELS = {"lookup": 1, "review": 2, "quality": 2, "generate": 2,
          "local-draft": 3, "promote": 3, "rollback": 3, "revoke": 3, "correct": 3,
          "investigate": 4, "enforce": 4}


class Policy:
    def __init__(self, grants, clock=time):
        self._grants = dict(grants)
        self._clock = clock

    def clock(self):
        now = self._clock()
        if type(now) not in (float, int) or not isfinite(now) or now < 0:
            raise PermissionError("clock unavailable")
        return now

    def revoke(self, ref):
        self._grants.pop(ref, None)

    def mandate(self, ref):
        grant = self._grants.get(ref)
        if not grant or grant.expires <= self.clock():
            raise PermissionError("unavailable")
        return grant

    def decide(self, ref, operation):
        try:
            grant = self.mandate(ref)
        except PermissionError:
            return "DENY"
        if LEVELS.get(operation) == 4:
            return "HUMAN_ONLY"
        if operation not in LEVELS or operation not in grant.operations:
            return "DENY"
        return "REQUIRE_APPROVAL" if LEVELS[operation] == 3 else "ALLOW"

    def check(self, task, ref, operation):
        grant = self.mandate(ref)
        if (task.operation != operation or self.decide(ref, operation) != "ALLOW"
                or task.authority_ref != ref or task.deadline <= self.clock()
                or task.purpose != grant.purpose or task.deployment_ref != grant.deployment
                or task.jurisdiction_ref != grant.jurisdiction):
            raise PermissionError("unavailable")
        return grant
