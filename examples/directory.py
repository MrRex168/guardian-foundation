"""Fictional independent directory. Only trusted operator code receives Application."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from threading import Event

from guardian.application import Application, ApplicationConfig
from guardian.contracts import Status
from guardian.governance import Authority, Institution, Issuer, Mandate, SyntheticCustody, enrol
from guardian.evaluation import Case, gate, report
from guardian.knowledge import Record
from guardian.learning import Feedback, Origin


def configuration() -> ApplicationConfig:
    scope = ("village", "local", "directory", "P0")
    grants = {
        "read-session": Mandate("reader", *scope, frozenset({"lookup"}), 90),
        "edit-session": Mandate("operator", *scope, frozenset({"correct"}), 90),
    }
    return ApplicationConfig(
        boundary="public", grants=grants, reader="read-session",
        records=(Record("desk", "map", "board", 1, 50),),
        checks=(Case("missing", "unavailable"),),
    )


def directory(issuer: Issuer) -> Application:
    return Application(configuration(), clock=lambda: 10, issuer=issuer,
                       references={("correct", "desk", "atlas", 1): "revision-two"},
                       contributors=frozenset({"editor"}), reviewers=frozenset({"reviewer"}))


def check(app: Application, current: str, absent: str) -> None:
    cases = (Case(current, "desk"), Case(absent, "unavailable"), Case("missing", "unavailable"))
    expected = report(cases, [(case.name, case.expected) for case in cases])
    observed = []
    for case in cases:
        result = app.lookup(case.name)
        if result.status == Status.SUCCEEDED:
            value = result.evidence[0].source
        elif result.status == Status.UNAVAILABLE:
            value = "unavailable"
        else:
            raise RuntimeError("unexpected lookup status")
        observed.append((case.name, value))
    if not gate(cases, expected, report(cases, observed)):
        raise RuntimeError("directory regression")


def open_directory(path, custody, store_id, session, tick):
    # Trusted synthetic operator supplies current grants for each new session.
    scope = ("village", "local", "directory", "P0")
    reader = Mandate("reader", *scope, frozenset({"lookup"}), 90)
    writer = Mandate("operator", *scope, frozenset({"correct", "revoke"}), 90)
    config = replace(configuration(), storage=path, records=(), reader=session,
                     grants={session: reader, "writer": writer})
    authority = Authority(store_id, 1, session, reader, frozenset())
    return Institution(config, custody, authority, clock=lambda: tick,
                       references={("correct", "desk", "atlas", 1): "revision-two"},
                       contributors=frozenset({"editor"}), reviewers=frozenset({"reviewer"}),
                       approvers={"chair"})


def main():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        operator = root / "operator"
        operator.mkdir()
        custody = SyntheticCustody(operator / "state.db")
        path = root / "directory.db"
        initial = configuration()
        config = replace(initial, storage=path, records=(
            *initial.records, Record("booth", "music", "board", 1, 50)))
        store_id = enrol(config, custody, clock=lambda: 10)

        with open_directory(path, custody, store_id, "initial", 10) as app:
            check(app, "map", "atlas")
            print("map → desk, missing → unavailable")
            effects = app.learning
            effects.propose("revision", Feedback(Origin.MISSING, app.lookup("atlas").task_id,
                            "synthetic-only", "editor", "desk", 1, "correct", "atlas", "local-review"))
            check(app, "map", "atlas")
            print("atlas → unavailable pending review and approval")
            effects.verify("revision", "reviewer")
            change, _ = effects.evaluate("revision", "operator")
            # Explicit fictional human decisions for two different actions.
            approval = effects.approve(change, "chair", 20)
            if effects.perform(change, "writer", approval, Event()) != Status.SUCCEEDED:
                raise RuntimeError("stop and reconcile correction")
            withdrawal = effects.withdrawal("withdraw", "booth", 1, "operator", "review")
            approval = effects.approve(withdrawal, "chair", 20)
            if effects.perform(withdrawal, "writer", approval, Event()) != Status.SUCCEEDED:
                raise RuntimeError("stop and reconcile withdrawal")

        with open_directory(path, custody, store_id, "fresh", 11) as reopened:
            check(reopened, "atlas", "map")
            if reopened.lookup("music").status != Status.UNAVAILABLE:
                raise RuntimeError("withdrawal lost")
            evidence, = reopened.lookup("atlas").evidence
            print(f"fresh authority → atlas → {evidence.source} v{evidence.version}")
            print("map → unavailable, withdrawn music → unavailable")


if __name__ == "__main__":
    main()
