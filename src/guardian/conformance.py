"""Local, synthetic, operator-run workflow checks. No aggregate safety override."""
from dataclasses import dataclass
from threading import Event

from guardian.contracts import Status, identifier


@dataclass(frozen=True)
class Probe:
    term: str
    status: Status
    source: str | None = None

    def __post_init__(self):
        identifier(self.term)
        if type(self.status) is not Status or (self.status == Status.SUCCEEDED) != (self.source is not None):
            raise ValueError("explicit expected outcome required")
        if self.source is not None:
            identifier(self.source)


@dataclass(frozen=True)
class Conformance:
    checked: int
    failures: tuple[str, ...]

    @property
    def passed(self):
        return self.checked > 0 and not self.failures


def check(app, workflow, ref, probes):
    """Check a complete success path and at least one withholding case."""
    _, path, limits = workflow.compile()
    if (type(probes) is not tuple or not 2 <= len(probes) <= 240
            or any(type(p) is not Probe for p in probes)
            or len({p.term for p in probes}) != len(probes)
            or not any(p.source for p in probes)
            or not any(p.status in (Status.ABSTAINED, Status.UNAVAILABLE) for p in probes)):
        raise ValueError("incomplete conformance cases")
    failures = []
    for probe in probes:
        out = app.run_workflow(workflow, probe.term, ref, Event())
        r = out.result
        ok = r.status == probe.status and r.usage <= limits["attempts"]
        if probe.source:
            ok = (ok and len(r.evidence) == 1 and r.evidence[0].source == probe.source
                  and r.evidence[0].claim == "verified"
                  and tuple(x.component for x in out.exchanges) == tuple(n + ":1" for n in path)
                  and all(x.evidence == r.evidence[0] and x.uncertainty for x in out.exchanges))
        else:
            ok = ok and not r.evidence and not out.exchanges
        if not ok:
            failures.append(probe.term)
    return Conformance(len(probes), tuple(failures))
