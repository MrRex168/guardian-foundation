"""Fictional institutional directory. All approvals are explicit synthetic decisions."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from guardian.application import ApplicationConfig
from guardian.contracts import Status
from guardian.components import descriptor
from guardian.evaluation import Case
from guardian.knowledge import Record
from guardian.learning import Feedback, Origin
from guardian.governance import Authority, Institution, Mandate, SyntheticCustody, enrol
from guardian.workflows import Participants


def configuration(path=None):
    scope = ("village", "local", "demo", "P0")
    grants = {
        "read": Mandate("reader", *scope, frozenset({"lookup"}), 90),
        "team": Mandate("coordinator", *scope,
                        frozenset({"lookup", "review", "quality", "generate"}), 90),
        "write": Mandate("editor", *scope, frozenset({"promote", "rollback", "revoke"}), 90),
    }
    components = tuple(descriptor(name) for name in ("knowledge", "quality", "mock-a", "mock-b"))
    records = (Record("desk", "map", "board", 1, 50), Record("booth", "music", "board", 1, 50))
    return ApplicationConfig("public", grants, "read", records,
                             (Case("missing", "unavailable"),), path, components)


def session(config, custody, identity, tick):
    current = Authority(identity, 1, "read", config.grants["read"], frozenset())
    return Institution(replace(config, records=()), custody, current, clock=lambda: tick,
                       references={("promote", "desk", "atlas", 1): "board-entry"},
                       contributors=frozenset({"librarian"}), reviewers=frozenset({"verifier"}),
                       approvers={"chair"})


def apply(executor, change, approval):
    status = executor.perform(change, "write", approval, Event())
    if status != Status.SUCCEEDED:
        raise RuntimeError(f"{status} stop and reconcile")


def review(app, term, provider, expected):
    assessment = app.review(term, "team", Participants(provider, "quality"), Event())
    result = assessment.result
    if result.status != expected:
        raise RuntimeError(f"unexpected {result.status}")
    print(term, provider, result.status.value)
    for step in assessment.exchanges:
        item = step.evidence
        print(" ", step.component, step.claim, item.source, item.version,
              item.reviewer, item.transformation, item.uncertainty)
    return result


def main():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        operator = root / "operator"
        operator.mkdir()
        custody = SyntheticCustody(operator / "state.db")
        config = configuration(root / "directory.db")
        identity = enrol(config, custody, clock=lambda: 10)
        with session(config, custody, identity, 10) as app:
            review(app, "map", "mock-a", Status.SUCCEEDED)
            gap = review(app, "atlas", "mock-b", Status.UNAVAILABLE)
            ex = app.learning
            before = ex.capture()
            feedback = Feedback(Origin.MISSING, gap.task_id, "synthetic-only", "librarian",
                                "desk", 1, "promote", "atlas", "local-review")
            ex.propose("revision", feedback)
            review(app, "atlas", "mock-a", Status.UNAVAILABLE)
            ex.verify("revision", "verifier")
            change, evidence = ex.evaluate("revision", "editor")
            record = operator / "review.json"
            record.write_bytes(evidence)
            apply(ex, change, ex.approve(change, "chair", 20))

        with session(configuration(config.storage), custody, identity, 11) as app:
            if app.learning.monitor(change, record.read_bytes()) != Status.SUCCEEDED:
                raise RuntimeError("promotion unavailable")
            review(app, "atlas", "mock-b", Status.SUCCEEDED)
            ex = app.learning
            withdraw = ex.withdrawal("withdraw", "booth", 1, "editor", "review")
            apply(ex, withdraw, ex.approve(withdraw, "chair", 20))
            review(app, "music", "mock-a", Status.UNAVAILABLE)
            rollback = ex.recovery(before, "editor")
            apply(ex, rollback, ex.approve(rollback, "chair", 20))

        with session(configuration(config.storage), custody, identity, 12) as app:
            if app.learning.monitor(change, record.read_bytes()) != Status.UNAVAILABLE:
                raise RuntimeError("rollback incomplete")
            review(app, "music", "mock-b", Status.UNAVAILABLE)
            review(app, "atlas", "mock-b", Status.UNAVAILABLE)
            review(app, "map", "mock-b", Status.SUCCEEDED)
            app.policy.revoke("team")
            review(app, "map", "mock-a", Status.DENIED)


if __name__ == "__main__":
    main()
