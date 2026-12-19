"""One deterministic trial per frozen fixture. No imported executable fixtures."""
from dataclasses import asdict, dataclass

from guardian.contracts import canonical, digest, identifier
from .reliability import compare_reports


@dataclass(frozen=True)
class Case:
    name: str
    expected: str
    critical: bool = True
    version: str = "1.0"
    fixture_digest: str = "local"

    def __post_init__(self):
        identifier(self.name)
        identifier(self.expected)
        identifier(self.fixture_digest)
        if type(self.critical) is not bool or self.version != "1.0":
            raise ValueError("invalid case")


def report(cases, outcomes):
    if not 1 <= len(cases) <= 240:
        raise ValueError("invalid suite size")
    fingerprints = {c.name:digest(asdict(c)) for c in cases}
    if len(fingerprints) != len(cases) or len(outcomes) != len(cases):
        raise ValueError("incomplete or duplicate suite")
    runs = []
    for case, (name, actual) in zip(cases, outcomes, strict=True):
        identifier(actual)
        if name != case.name:
            raise ValueError("wrong case identity")
        runs.append(dict(test_id=name, run_number=1, success=actual == case.expected))
    passed = sum(r["success"] for r in runs)
    rate = passed/len(cases)*100
    return dict(network_isolation="external-verification-required", scoring_version=2,
                runs_per_test=1, case_fingerprints=fingerprints,
                runs=runs, tests=len(cases), total_runs=len(cases), successful=passed,
                failed=len(cases)-passed, task_success=rate, consistency=100,
                reliability_score=rate, observations=[list(pair) for pair in outcomes])


def gate(cases, baseline, candidate):
    for sample in (baseline, candidate):
        if type(sample) is not dict or type(sample.get("observations")) is not list:
            raise ValueError("missing observations")
        observations = sample["observations"]
        if any(type(pair) is not list or len(pair) != 2 for pair in observations):
            raise ValueError("invalid observation")
        if canonical(sample) != canonical(report(cases, observations)):
            raise ValueError("inconsistent report")
    comparison = compare_reports(baseline, candidate)
    return comparison.passed and all(
        run["success"] or not case.critical
        for case, run in zip(cases, candidate["runs"], strict=True)
    )
