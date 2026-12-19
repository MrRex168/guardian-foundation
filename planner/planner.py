"""Community Library Resource Planner. Fictional operator and explicit simulated chair."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from guardian.application import ApplicationConfig
from guardian.bounded import BoundedSession
from guardian.components import descriptor
from guardian.contracts import Status, canonical, decode
from guardian.evaluation import Case
from guardian.extensions import Admission, Catalogue, Component, Operation, Profile, Schema
from guardian.governance import Authority, Mandate, SyntheticCustody, enrol
from guardian.inference import Ledger, Permit
from guardian.knowledge import Record


def setup(root):
    here = Path(__file__).resolve().parent
    scope = ("library", "local", "demo", "P0")
    grants = {
        "read": Mandate("reader", *scope, frozenset({"lookup"}), 90),
        "team": Mandate("planner", *scope,
                        frozenset({"lookup", "review", "quality", "generate"}), 90),
        "write": Mandate("editor", *scope, frozenset({"local-draft"}), 90),
    }
    config = ApplicationConfig("public", grants, "read", (Record("stock", "books", "board", 1, 50),),
                               (Case("missing", "unavailable"),), root / "library.db",
                               tuple(descriptor(n) for n in ("knowledge", "quality")))
    operator = root / "operator"
    operator.mkdir()
    custody = SyntheticCustody(operator / "current.db")
    identity = enrol(config, custody, clock=lambda: 10)
    authority = Authority(identity, 1, "read", grants["read"], frozenset())
    ledger = Ledger(operator / "usage.db", scope)
    ledger.initialise((Permit("paper", "shelf-v3", 2, 20, 10, 80),))
    producer = Component("allocator", "analyse", here / "allocator.py",
                         "8124eaa7166047a90795d346a33811029e6b19f95b0a218f2c8c44caedb39bd3")
    validator = Component("checker", "validate", here / "checker.py",
                          "bdcb1b95c33aab94b2d3eca5707623b8d65d6cadc631618132f8ffd88bb97c7c")
    output = Schema("library.v1", (("pairs", "int"),))
    profile = Profile("library.stock", "paper", "shelf-v3", producer, validator,
                      Schema("stock.v1", (("books", "int"), ("stands", "int"))), output,
                      "books", "stock", 1, canonical(dict(books=8, stands=3)))
    operation = Operation("draft.exhibition", 1, output)
    # Simulated institutional review over fixed configuration, never user-supplied.
    analysis = Admission(profile.fingerprint, identity, 1, scope, "planner", "panel", 70)
    local = Admission(operation.fingerprint, identity, 1, scope, "editor", "panel", 70)
    return replace(config, records=()), dict(
        custody=custody, authority=authority, clock=lambda: 10, references={},
        contributors=frozenset(), reviewers=frozenset(), approvers={"chair"},
        extensions=Catalogue(profile, analysis, ledger, operation, local))


def main():
    with TemporaryDirectory() as tmp:
        config, options = setup(Path(tmp))
        catalogue = options["extensions"]
        registered = replace(catalogue, analysis_grant=None)
        with BoundedSession(config, **dict(options, extensions=registered)) as session:
            try:
                session.analyse("first", "books", "team")
            except PermissionError:
                pass
            else:
                raise RuntimeError("registration conferred authority")
        with BoundedSession(config, **options) as session:
            report = session.analyse("first", "books", "team")
            if report.result.status != Status.SUCCEEDED:
                raise RuntimeError(report.result.status)
            finding = decode(report.finding)
            if not decode(report.validation)["supported"] or report.validator != "checker":
                raise RuntimeError("missing validation")
            if finding["values"] != {"pairs": 3} or finding["uncertainty"] != "medium":
                raise RuntimeError("unexpected calculation")
            draft = session.prepare_draft("draft.exhibition", "display", canonical(finding["values"]), "write")
            if session.save_draft(draft, "write", None) != Status.DENIED:
                raise RuntimeError("expected approval requirement")
            approval = session.approve_draft(draft, "write", "chair", 20)
            for _ in range(2):
                if session.save_draft(draft, "write", approval) != Status.SUCCEEDED:
                    raise RuntimeError("stop and reconcile")
            session.revoke("write")
            try:
                session.save_draft(draft, "write", approval)
            except PermissionError:
                pass
            else:
                raise RuntimeError("revocation ignored")
        # Explicit fresh operator mandates at restart. Old approval cannot be reused.
        with BoundedSession(config, **options) as session:
            result = session.receipt(draft, "write")
            if (result.sequence != 1 or result.status != Status.SUCCEEDED
                    or session.save_draft(draft, "write", approval) != Status.DENIED):
                raise RuntimeError("receipt or session mismatch")
            options["extensions"].ledger.revoke("paper")
            if session.analyse("second", "books", "team").result.status != Status.DENIED:
                raise RuntimeError("permit revocation ignored")
            print("Synthetic library: 3 pairs, medium uncertainty, one recovered receipt, revocations enforced")


if __name__ == "__main__":
    main()
