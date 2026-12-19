"""Trusted offline collaboration. This module has no network or secret resolver."""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
import os
import re
import json
import math
from pathlib import Path
import sqlite3
from typing import Protocol
from urllib.parse import quote

from guardian.contracts import LIMIT, _unique, Result, Status, canonical, decode, digest, identifier
from guardian.core.coordinator import Incomplete
from guardian.learning import Feedback, Origin


@dataclass(frozen=True)
class Finding:
    provider: str
    model: str
    source: str
    revision: int
    context: str
    claim: str
    decision: str
    uncertainty: str
    schema: str = "finding.v1"


@dataclass(frozen=True)
class Challenge:
    provider: str
    model: str
    source: str
    revision: int
    context: str
    finding: str
    decision: str
    uncertainty: str
    schema: str = "challenge.v1"


@dataclass(frozen=True)
class Collaboration:
    result: Result
    finding: Finding | None = None
    challenge: Challenge | None = None

    def feedback(self, contributor, alias, retention):
        """Explicit operator input. Retain the matching transcript locally."""
        if self.result.status != Status.SUCCEEDED or not self.finding:
            raise PermissionError("no completed finding")
        evidence, = self.result.evidence
        return Feedback(Origin.EVALUATION, digest(asdict(self)), "synthetic-only",
                        contributor, evidence.source, evidence.version, "promote", alias, retention)


@dataclass(frozen=True)
class Context:
    """Operator-reviewed fictional fixture. Empty supported claim means insufficient."""
    term: str
    source: str
    revision: int
    question: str
    description: str
    supported_claim: str | None


@dataclass(frozen=True)
class Windows:
    """Rolling ceilings using a trusted nondecreasing seconds clock."""
    rpm: int
    tpm: int
    rpd: int
    tpd: int
    output: int


@dataclass(frozen=True)
class Permit:
    provider: str
    model: str
    requests: int
    tokens: int
    per_call: int
    expires: int
    windows: Windows | None = None


def _positive(n):
    return type(n) is int and 0 < n < 2**63


@dataclass(frozen=True)
class Ledger:
    path: Path
    scope: tuple

    def initialise(self, permits):
        if not self.path.is_absolute() or not permits:
            raise ValueError("private absolute path and explicit permits required")
        os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with self._transaction(creating=True) as db:
            db.execute("CREATE TABLE permits(provider TEXT PRIMARY KEY, model, requests, tokens,"
                       " per_call, expires, scope, active)")
            db.execute("CREATE TABLE calls(trial, stage, provider, model, reserved, used, binding,"
                       " PRIMARY KEY(trial,stage))")
            db.execute("CREATE TABLE windows(provider PRIMARY KEY,rpm,tpm,rpd,tpd,output)")
            db.execute("CREATE TABLE dispatch(provider,tick,ceiling)")
            for p in permits:
                identifier(p.provider)
                if (type(p.model) is not str or len(p.model) > 128
                        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)*", p.model)):
                    raise ValueError("invalid model")
                if not all(map(_positive, (p.requests, p.tokens, p.per_call, p.expires))):
                    raise ValueError("invalid limits")
                if p.windows is not None:
                    w = p.windows
                    if (type(w) is not Windows or not all(map(_positive, asdict(w).values()))
                            or w.output >= p.per_call):
                        raise ValueError("invalid windows")
                    db.execute("INSERT INTO windows VALUES(?,?,?,?,?,?)",
                               (p.provider, w.rpm, w.tpm, w.rpd, w.tpd, w.output))
                db.execute("INSERT INTO permits VALUES(?,?,?,?,?,?,?,1)",
                           (p.provider, p.model, p.requests, p.tokens, p.per_call,
                            p.expires, digest(self.scope)))

    @contextmanager
    def _transaction(self, *, creating=False):
        if self.path.is_symlink() or not self.path.is_file():
            raise PermissionError("missing ledger")
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                                     timeout=0, isolation_level=None)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN IMMEDIATE")
            if not creating and not db.execute("SELECT 1 FROM permits WHERE scope=?",
                                               (digest(self.scope),)).fetchone():
                raise PermissionError("wrong ledger scope")
            yield db
            db.commit()

    def revoke(self, provider):
        with self._transaction() as db:
            db.execute("UPDATE permits SET active=0 WHERE provider=? AND scope=?",
                       (provider, digest(self.scope)))

    def _permit(self, db, route, tick):
        row = db.execute("SELECT requests,tokens,per_call FROM permits WHERE provider=?"
                         " AND model=? AND scope=? AND active=1 AND expires>?",
                         (route.provider, route.model, digest(self.scope), tick)).fetchone()
        if not row:
            raise PermissionError("unapproved route")
        return row

    def check(self, routes, tick):
        with self._transaction() as db:
            for route in routes:
                self._permit(db, route, tick)

    def _window(self, db, provider):
        # PG010 ledgers retain their original offline-only limits.
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='windows'").fetchone():
            return None
        row = db.execute("SELECT rpm,tpm,rpd,tpd,output FROM windows WHERE provider=?",
                         (provider,)).fetchone()
        return Windows(*row) if row else None

    def ceilings(self, route, tick):
        with self._transaction() as db:
            limit = self._permit(db, route, tick)[2]
            return limit, self._window(db, route.provider)

    def reserve(self, trial, stage, route, binding, tick):
        with self._transaction() as db:
            requests, tokens, limit = self._permit(db, route, tick)
            if db.execute("SELECT 1 FROM calls WHERE used IS NULL").fetchone():
                raise Incomplete(Status.OUTCOME_UNKNOWN)
            if db.execute("SELECT 1 FROM calls WHERE trial=? AND stage=?", (trial, stage)).fetchone():
                raise PermissionError("replay")
            if requests < 1 or tokens < limit:
                raise PermissionError("quota exhausted")
            w = self._window(db, route.provider)
            if w:
                if (type(tick) is not int or tick < 0 or db.execute(
                        "SELECT 1 FROM dispatch WHERE tick>?", (tick,)).fetchone()):
                    raise PermissionError("clock rollback")
                for seconds, count, capacity in ((60, w.rpm, w.tpm), (86400, w.rpd, w.tpd)):
                    n, total = db.execute("SELECT COUNT(*),COALESCE(SUM(ceiling),0) FROM dispatch"
                                          " WHERE provider=? AND tick>?",
                                          (route.provider, tick - seconds)).fetchone()
                    if n >= count or total + limit > capacity:
                        raise PermissionError("rolling quota exhausted")
                db.execute("INSERT INTO dispatch VALUES(?,?,?)", (route.provider, tick, limit))
            db.execute("UPDATE permits SET requests=requests-1,tokens=tokens-? WHERE provider=?",
                       (limit, route.provider))
            db.execute("INSERT INTO calls VALUES(?,?,?,?,?,NULL,?)",
                       (trial, stage, route.provider, route.model, limit, binding))
            return limit

    def pending(self):
        with self._transaction() as db:
            return db.execute("SELECT trial,stage,provider,model,reserved,binding FROM calls"
                              " WHERE used IS NULL").fetchone()

    def reconcile(self, trial, stage, binding, *, confirmed_tokens):
        """Require independently established usage. A request slot is never refunded."""
        with self._transaction() as db:
            row = db.execute("SELECT provider,reserved FROM calls WHERE trial=? AND stage=?"
                             " AND binding=? AND used IS NULL", (trial, stage, binding)).fetchone()
            if (not row or type(confirmed_tokens) is not int
                    or not 0 <= confirmed_tokens <= row[1]):
                raise PermissionError("unconfirmed usage")
            db.execute("UPDATE calls SET used=? WHERE trial=? AND stage=?",
                       (confirmed_tokens, trial, stage))
            db.execute("UPDATE permits SET tokens=tokens+? WHERE provider=?",
                       (row[1] - confirmed_tokens, row[0]))


@dataclass(frozen=True)
class SyntheticRequest:
    provider: str
    model: str
    destination: str
    body: bytes


class Codec(Protocol):
    provider: str
    def destination(self, model: str) -> str: ...

    def encode(self, model: str, prompt: str, limit: int) -> bytes: ...
    def parse(self, raw: bytes) -> tuple[str, int, dict]: ...


def _envelope(raw):
    # Permit finite provider timing metadata only outside the strict model payload.
    def finite(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("nonfinite metadata")
        return number

    if type(raw) is not bytes or len(raw) > LIMIT:
        raise ValueError("invalid envelope")
    return json.loads(raw.decode(), object_pairs_hook=_unique, parse_float=finite, parse_constant=finite)


def _total(usage, total, parts):
    amount = usage[total]
    counts = [usage.get(k, 0) for k in parts]
    if (not _positive(amount) or any(type(n) is not int or n < 0 for n in counts)
            or sum(counts) > amount):
        raise ValueError("inconsistent total usage")
    return amount


class Groq:
    """Provisional chat completion JSON mapping. No HTTP client."""
    provider = "groq"

    def destination(self, model):
        return "https://api.groq.com/openai/v1/chat/completions"

    def encode(self, model, prompt, limit):
        return canonical(dict(model=model, messages=[dict(role="user", content=prompt)],
                              response_format={"type": "json_object"}, max_completion_tokens=limit))

    def parse(self, raw):
        doc = _envelope(raw)
        choice, = doc["choices"]
        if choice["finish_reason"] != "stop" or choice["message"].get("role") != "assistant":
            raise ValueError("incomplete reply")
        used = _total(doc["usage"], "total_tokens", ("prompt_tokens", "completion_tokens"))
        return doc["model"], used, decode(choice["message"]["content"].encode())


class Gemini:
    """Provisional generateContent JSON mapping. Model is a route parameter."""
    provider = "gemini"

    def destination(self, model):
        return "https://generativelanguage.googleapis.com/v1beta/models/" + quote(model, safe="") + ":generateContent"

    def encode(self, model, prompt, limit):
        return canonical(dict(contents=[dict(role="user", parts=[dict(text=prompt)])],
                              generationConfig=dict(responseMimeType="application/json",
                                                    maxOutputTokens=limit)))

    def parse(self, raw):
        doc = _envelope(raw)
        candidate, = doc["candidates"]
        part, = candidate["content"]["parts"]
        if candidate["finishReason"] != "STOP" or candidate["content"]["role"] != "model":
            raise ValueError("incomplete reply")
        used = _total(doc["usageMetadata"], "totalTokenCount",
                      ("promptTokenCount", "candidatesTokenCount", "thoughtsTokenCount"))
        return doc["modelVersion"], used, decode(part["text"].encode())


@dataclass(frozen=True)
class Route:
    provider: str
    model: str
    codec: Codec


@dataclass(frozen=True)
class OfflineProfile:
    ledger: Ledger
    routes: tuple[Route, ...]
    fixtures: tuple[Context, ...]
    simulate: object  # Operator-reviewed local fixture function, never supplied by a client.
    external_transfers: int = 0
    maximum_cost: int = 0

    def __post_init__(self):
        if (type(self.routes) is not tuple or len(self.routes) not in (1, 2)
                or len({r.provider for r in self.routes}) != len(self.routes)
                or len({r.model for r in self.routes}) != len(self.routes)
                or any(r.codec.provider != r.provider for r in self.routes)
                or self.external_transfers != 0 or self.maximum_cost != 0
                or not callable(self.simulate) or type(self.fixtures) is not tuple):
            raise ValueError("invalid offline profile")
        for item in self.fixtures:
            identifier(item.term)
            identifier(item.source)
            if item.supported_claim is not None:
                identifier(item.supported_claim)
            if not _positive(item.revision) or not all(
                    type(t) is str and 0 < len(t) <= 1024 for t in (item.question, item.description)):
                raise ValueError("invalid synthetic context")


class _Trial:
    @property
    def stages(self):
        return len(self.profile.routes)

    def __init__(self, profile, trial, term, policy):
        self.profile, self.trial, self.term, self.policy = profile, trial, term, policy
        self.finding = self.challenge = None

    def guard(self):
        self.profile.ledger.check(self.profile.routes, self.policy.clock())

    def step(self, index, record, guard):
        p = self.profile
        matches = [f for f in p.fixtures if (f.term, f.source, f.revision)
                   == (self.term, record.source, record.version)]
        if len(matches) != 1:
            raise Incomplete(Status.UNAVAILABLE)
        item = matches[0]
        route = p.routes[index]
        context = dict(question=item.question, description=item.description,
                       source=item.source, revision=item.revision)
        fixed = dict(provider=route.provider, model=route.model, context=digest(context),
                     source=item.source, revision=item.revision)
        if index:
            fixed.update(schema="challenge.v1", finding=digest(asdict(self.finding)))
            context["hypothesis"] = asdict(self.finding)
            decisions = ("supported", "contradicted", "insufficient", "clarify", "unknown")
        else:
            fixed.update(schema="finding.v1")
            decisions = ("match", "abstain")
        prompt = canonical(dict(input=context, required=fixed, decisions=decisions,
                                instruction="Return one JSON object copying required fields and "
                                "adding decision and uncertainty (low/high). For finding.v1 also "
                                "supply claim as a short identifier. Use only cited support. "
                                "For challenge.v1 independently check the hypothesis.")).decode()
        binding = digest([self.trial, index, prompt])
        limit, window = p.ledger.ceilings(route, self.policy.clock())
        body = route.codec.encode(route.model, prompt, window.output if window else limit)
        if window and len(body) + window.output > limit:
            raise PermissionError("insufficient input and output reservation")
        p.ledger.reserve(self.trial, index, route, binding, self.policy.clock())
        try:
            if type(body) is not bytes or len(body) > LIMIT:
                raise ValueError("invalid request")
            guard()
            self.guard()
            request = SyntheticRequest(route.provider, route.model, route.codec.destination(route.model), body)
            raw = p.simulate(request)
            if type(raw) is not bytes or len(raw) > LIMIT:
                raise ValueError("invalid response")
            model, used, data = route.codec.parse(raw)
            if model != route.model or not _positive(used) or used > limit:
                raise ValueError("unexpected accounting")
            p.ledger.reconcile(self.trial, index, binding, confirmed_tokens=used)
        except Exception:
            raise Incomplete(Status.OUTCOME_UNKNOWN) from None
        guard()
        self.guard()
        keys = set(fixed) | {"decision", "uncertainty"}
        if not index:
            keys.add("claim")
        if (type(data) is not dict or set(data) != keys or data["decision"] not in decisions
                or data["uncertainty"] not in ("low", "high")
                or canonical({k: data[k] for k in fixed}) != canonical(fixed)):
            raise Incomplete(Status.ABSTAINED)
        if index:
            self.challenge = Challenge(**data)
            if self.challenge.decision != "supported" or self.challenge.uncertainty != "low":
                raise Incomplete(Status.ABSTAINED)
        else:
            identifier(data["claim"])
            self.finding = Finding(**data)
            if self.finding.decision != "match" or self.finding.uncertainty != "low":
                raise Incomplete(Status.ABSTAINED)
        # A challenger may see a disputed hypothesis, but agreement cannot verify it.
        if index == len(p.routes) - 1 and self.finding.claim != item.supported_claim:
            raise Incomplete(Status.ABSTAINED)


def _collaborate(app, profile, trial, term, ref, cancel):
    identifier(trial)
    identifier(term)
    identifier(ref)
    if (type(profile) is not OfflineProfile or profile.ledger.scope != app.scope
            or app.scope[2:] != ("demo", "P0") or app.incident is not None):
        raise PermissionError("offline collaboration unavailable")
    root = replace(app._task(term), operation="review", authority_ref=ref)
    run = _Trial(profile, trial, term, app.policy)
    outcome = app._coordinator._run(root, ref, cancel, (), "quality", 4, [], trial=run)
    if outcome.status != Status.SUCCEEDED:
        return Collaboration(outcome)
    return Collaboration(outcome, run.finding, run.challenge)
