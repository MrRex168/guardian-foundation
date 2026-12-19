"""Trusted, serial operator composition. Never give the operator object to clients."""
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import StrEnum
from secrets import token_hex
from hashlib import file_digest
from pathlib import Path
import os
import sqlite3
from time import monotonic

from guardian.contracts import Result, Status, Task, identifier
from guardian.core.execution import Checkpoint, Issuer
from guardian.core.policy import Mandate, Policy
from guardian.core.registry import Admission, Manifest, Registry, registered
from guardian.core.coordinator import Assessment, Coordinator, Participants
from guardian.evaluation import Case
from guardian.knowledge import KnowledgeStore, Record, database
from guardian.learning import Candidates, Learning, ReviewSession
from guardian.providers import SyntheticBudget
from guardian.workflows import Workflow


@dataclass(frozen=True)
class ApplicationConfig:
    boundary: str
    grants: dict[str, Mandate]
    reader: str
    records: tuple[Record, ...]
    checks: tuple[Case, ...]
    storage: Path | None = None
    components: tuple[Manifest | Admission, ...] | None = None
    mock_budget: SyntheticBudget | None = None


def _scope(grant: Mandate) -> tuple[str, str, str, str]:
    return grant.deployment, grant.jurisdiction, grant.purpose, grant.classification


def _validate(config: ApplicationConfig, *, reopening=False) -> None:
    if type(config) is not ApplicationConfig or config.boundary not in ("public", "professional"):
        raise ValueError("explicit boundary required")
    identifier(config.reader)
    if type(config.grants) is not dict or type(config.grants.get(config.reader)) is not Mandate:
        raise ValueError("missing reader mandate")
    reader = config.grants[config.reader]
    classification = "P0" if config.boundary == "public" else "P2"
    if reader.classification != classification or reader.operations != {"lookup"}:
        raise ValueError("scoped lookup-only reader required")
    teams, writers = set(), set()
    for ref, grant in config.grants.items():
        identifier(ref)
        if type(grant) is not Mandate or _scope(grant) != _scope(reader):
            raise ValueError("mixed boundaries")
        if (config.components is not None and classification == "P0" and reader.purpose == "demo"
                and grant.operations == {"lookup", "review", "generate", "quality"}
                and grant.principal != reader.principal):
            teams.add(grant.principal)
            continue
        if (classification == "P0" and reader.purpose == "demo"
                and grant.operations == {"local-draft"} and grant.principal != reader.principal):
            writers.add(grant.principal)
            continue
        if ref != config.reader and (grant.principal == reader.principal or
                not grant.operations or not grant.operations <= {"promote", "correct", "revoke", "rollback"}):
            raise ValueError("invalid operator mandate")
        if ref != config.reader:
            writers.add(grant.principal)
    if teams & writers:
        raise ValueError("collaboration cannot share a writer identity")
    if reopening and config.records != ():
        raise ValueError("reopen must not bootstrap records")
    if type(config.records) is not tuple or (not reopening and not config.records):
        raise ValueError("reviewed catalogue required")
    sources = set()
    for record in config.records:
        if (type(record) is not Record or record.claim != "verified"
                or type(record.start) is not int or type(record.expiry) is not int
                or not 0 <= record.start < record.expiry < 2**63
                or record.source == "unavailable" or record.source in sources):
            raise ValueError("invalid reviewed record")
        identifier(record.source)
        sources.add(record.source)
    if (type(config.checks) is not tuple or not 1 <= len(config.checks) < 240
            or any(type(c) is not Case or not c.critical for c in config.checks)
            or len({c.name for c in config.checks}) != len(config.checks)):
        raise ValueError("distinct critical cases required")


class _ReadExpired(TimeoutError):
    """The parent SQLite read exhausted its monotonic budget."""


class Lifecycle(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    FAILED = "failed"
    CLOSED = "closed"


# Ordinary stores support live sessions only. A fresh Application in this
# process cannot reset an unresolved dispatch in the same operator scope.
_session_dispatch = {}
_operation_owners = {}


@contextmanager
def _session_state(scope):
    if scope in _operation_owners:
        raise PermissionError("supervised operation outstanding")
    record = _session_dispatch.setdefault(scope, {})
    try:
        yield record
    finally:
        if not record:
            _session_dispatch.pop(scope, None)


class Application:
    """One operator, one scope. All capabilities are supplied by trusted code."""

    def __init__(self, config: ApplicationConfig, *, clock: Callable[[], int],
                 references: dict, contributors: frozenset[str],
                 reviewers: frozenset[str], issuer: Issuer):
        self._configure(config, clock, references, contributors, reviewers, issuer)
        self._bootstrap(config, references, contributors, reviewers, issuer)

    def _configure(self, config, clock, references, contributors, reviewers, issuer, *, reopening=False):
        _validate(config, reopening=reopening)
        if (not callable(clock) or type(issuer) is not Issuer or type(references) is not dict
                or type(contributors) is not frozenset or type(reviewers) is not frozenset):
            raise ValueError("explicit clock, review configuration and issuer required")
        operators = {m.principal for m in config.grants.values()}
        roles = (operators, contributors, reviewers, issuer.approvers)
        assigned = set()
        for role in roles:
            if role & assigned:
                raise ValueError("conflicting roles")
            for principal in role:
                identifier(principal)
            assigned.update(role)
        self._assigned_roles = frozenset(assigned)
        self._tick = 0

        def now() -> int:
            tick = clock()
            if type(tick) is not int or not self._tick <= tick < 2**63 - 10:
                raise PermissionError("clock unavailable")
            self._tick = tick
            return tick

        self.policy = Policy(config.grants, now)
        self.reader = config.reader
        self.scope = _scope(self.policy.mandate(self.reader))
        if not reopening and self.scope in _operation_owners:
            raise PermissionError("supervised operation outstanding")
        self.registry = (registered() if config.components is None
                         else Registry.configured(config.components))

        def dispatch_state():
            if reopening:
                return self.effects.store.current()
            return _session_state(self.scope)

        self._coordinator = Coordinator(self.registry, self.policy, self._review_lookup,
                                        reader=self.reader, dispatch_state=dispatch_state,
                                        read_scope=self._read_scope)
        if (config.mock_budget is None and any(type(entry) is Admission
                and entry.manifest.kind == "provider" for entry in config.components or ())):
            raise ValueError("external provider requires an operator budget")
        if config.mock_budget is not None:
            if type(config.mock_budget) is not SyntheticBudget:
                raise ValueError("synthetic quota required")
            self._coordinator.supervisor.quota = config.mock_budget
        self._path = config.storage
        self._closed_digest = None

    def _bootstrap(self, config, references, contributors, reviewers, issuer):
        if self._path is not None:
            if not isinstance(self._path, Path) or not self._path.is_absolute():
                raise ValueError("absolute private path required")
            # Only create new files in operator-controlled, unshared directories.
            os.close(os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        candidates = None
        db = database(self._path if self._path is not None else ":memory:")
        try:
            store = KnowledgeStore(db, self.policy, *self.scope)
            for record in config.records:
                store.bootstrap(record)
            candidates = Candidates(references, contributors, reviewers)
            self.effects = Learning(store, issuer, Checkpoint(), candidates,
                                    self._task, self.reader, config.checks,
                                    supervisor=self._coordinator.supervisor)
        except Exception:
            db.close()
            if candidates is not None:
                candidates.db.close()
            raise
        self._state = Lifecycle.ACTIVE

    def _digest(self) -> bytes:
        if self._path is None or self._path.is_symlink() or not self._path.is_file():
            raise PermissionError("local store unavailable")
        with self._path.open("rb") as stream:
            return file_digest(stream, "sha256").digest()

    @property
    def state(self) -> Lifecycle:
        return self._state

    def _finish(self, state: Lifecycle) -> None:
        self._state = state
        self._closed_digest = None
        try:
            self.effects.db.close()
        finally:
            self.effects.candidates.db.close()

    def suspend(self) -> None:
        """Release only the knowledge connection between operator requests."""
        if self._state != Lifecycle.ACTIVE:
            raise PermissionError("not active")
        if self._path is None:
            raise ValueError("in-memory session")
        if self.effects.db.in_transaction:
            raise PermissionError("uncommitted changes")
        try:
            self.effects.verify()
            self.effects.db.close()
            self._closed_digest = self._digest()
            self._state = Lifecycle.SUSPENDED
        except Exception:
            self._finish(Lifecycle.FAILED)
            raise

    def resume(self) -> None:
        """Reattach only this session's unchanged file. Failure ends access."""
        if self._state != Lifecycle.SUSPENDED:
            raise PermissionError("not suspended")
        prior = self.effects
        db = None
        try:
            if self._digest() != self._closed_digest:
                raise PermissionError("no matching suspended store")
            self.policy.mandate(self.reader)
            db = database(self._path)
            store = KnowledgeStore(db, self.policy, *self.scope)
            self.effects = Learning(store, prior.issuer, prior.anchor, prior.candidates,
                                    self._task, self.reader, prior.checks,
                                    supervisor=self._coordinator.supervisor)
            self._closed_digest = None
            self._state = Lifecycle.ACTIVE
        except Exception:
            if db is not None:
                db.close()
            self._finish(Lifecycle.FAILED)
            raise

    def _task(self, term: str) -> Task:
        deployment, zone, purpose, _ = self.scope
        key = token_hex(16)
        return Task(key, key, "lookup", purpose, self.reader, deployment, zone, term,
                    self.policy.clock() + 10, key, key, key)

    @property
    def incident(self):
        """Operator-only outstanding component, PID if known and dispatch token."""
        return self._coordinator.supervisor.incident

    def resolve_incident(self, token: str, *, exit_confirmed: bool):
        """Trusted operator attests independent exit confirmation for this dispatch."""
        if (self.state != Lifecycle.ACTIVE or type(token) is not str or exit_confirmed is not True
                or not self._coordinator.lock.acquire(False)):
            raise PermissionError("operator resolution unavailable")
        try:
            self._coordinator.supervisor._confirm(token)
        finally:
            self._coordinator.lock.release()

    @property
    def learning(self):
        """Trusted serial operator surface. Reacquire after resume or reopening."""
        if self.state != Lifecycle.ACTIVE:
            raise PermissionError("inactive")
        return ReviewSession(self.effects)

    @contextmanager
    def _read_scope(self, cancel, limit):
        # The serial session owns this connection, including its progress hook.
        db = self.effects.db

        def stop():
            return (cancel is not None and cancel.is_set()) or monotonic() >= limit

        db.set_progress_handler(stop, 256)
        try:
            yield
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_INTERRUPT:
                raise
            if cancel is not None and cancel.is_set():
                raise InterruptedError from error
            if monotonic() >= limit:
                raise _ReadExpired from error
            raise
        finally:
            db.set_progress_handler(None, 0)

    def _review_lookup(self, task, ref):
        self.policy.check(task, ref, "lookup")
        # Institutional reads still require the independent current reader.
        return self.effects.store.retrieve(replace(task, authority_ref=self.reader), self.reader)

    def run_workflow(self, workflow: Workflow, term: str, ref: str, cancel) -> Assessment:
        """Trusted operator selects a reviewed definition. User supplies only the query."""
        if type(workflow) is not Workflow:
            raise ValueError("workflow required")
        plan = workflow.compile()
        identifier(term)
        identifier(ref)
        if self._state == Lifecycle.ACTIVE:
            try:
                root = replace(self._task(term), operation="review", authority_ref=ref)
                return self._coordinator.workflow(root, ref, cancel, plan)
            except PermissionError:
                pass
        return Assessment("reviewed-resource-match", plan[1],
                          Result(token_hex(16), "coordinator:1", Status.UNAVAILABLE), (), plan[0])

    def review(self, term: str, ref: str, participants: Participants, cancel, budget=4) -> Assessment:
        """One scoped P0 exact-match review. No effects or alternative providers."""
        identifier(term)
        identifier(ref)
        if self._state == Lifecycle.ACTIVE:
            try:
                root = replace(self._task(term), operation="review", authority_ref=ref)
                return self._coordinator.review(root, ref, cancel, participants, budget)
            except PermissionError:
                pass
        return Assessment(term, participants, Result(token_hex(16), "coordinator:1", Status.UNAVAILABLE))

    def lookup(self, term: str) -> Result:
        """Only active sessions can disclose a unique eligible match."""
        if self._state != Lifecycle.ACTIVE:
            return Result(token_hex(16), "lookup:1", Status.UNAVAILABLE)
        identifier(term)
        try:
            task = self._task(term)
            limit = monotonic() + 10
            with self._read_scope(None, limit):
                rows = self.effects.store.retrieve(task, self.reader)
            if monotonic() >= limit:
                raise _ReadExpired
        except _ReadExpired:
            return Result(task.task_id, "lookup:1", Status.TIMED_OUT)
        except Exception:
            self._finish(Lifecycle.FAILED)
            raise
        if len(rows) != 1:
            return Result(task.task_id, "lookup:1", Status.UNAVAILABLE)
        return Result(task.task_id, "lookup:1", Status.SUCCEEDED, rows)

    def close(self) -> None:
        if self._state != Lifecycle.CLOSED:
            self._finish(Lifecycle.CLOSED)

    def __enter__(self):
        if self._state != Lifecycle.ACTIVE:
            raise PermissionError("not active")
        return self

    def __exit__(self, *_):
        self.close()
