"""Run as a module from the admitted source tree. No secrets, SDK or HTTP client."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from examples.reviewed_directory import configuration
from guardian.bounded import BoundedSession
from guardian.contracts import Status, canonical, decode, digest
from guardian.inference import Context, Gemini, Groq, Ledger, OfflineProfile, Permit, Route

SCOPE = ("village", "local", "demo", "P0")
ROUTES = (Route("groq", "fictional-alpha", Groq()),
          Route("gemini", "fictional-beta", Gemini()))
MAP = Context("map", "desk", 1, "Is a map available?", "Desk offers a printed map.", "printed-map")


def reply(request, *, claim="printed-map", decision="supported", wrong_source=False):
    """Local synthetic response envelopes. No connection to either provider."""
    body = decode(request.body)
    first = request.provider == "groq"
    text = body["messages"][0]["content"] if first else body["contents"][0]["parts"][0]["text"]
    prompt = decode(text.encode())
    answer = dict(prompt["required"], uncertainty="low")
    if wrong_source:
        answer["source"] = "invented"
    if first:
        answer.update(claim=claim, decision="match")
        return canonical(dict(model=request.model, usage=dict(total_tokens=17), choices=[
            dict(finish_reason="stop", message=dict(role="assistant", content=canonical(answer).decode()))]))
    hypothesis = prompt["input"]["hypothesis"]
    if digest(hypothesis) != answer["finding"] or hypothesis["schema"] != "finding.v1":
        raise ValueError("missing or substituted finding")
    answer.update(decision=decision)
    return canonical(dict(modelVersion=request.model, usageMetadata=dict(totalTokenCount=22),
                          candidates=[dict(finishReason="STOP", content=dict(role="model",
                          parts=[dict(text=canonical(answer).decode())]))]))


def profile(path):
    ledger = Ledger(path, SCOPE)
    ledger.initialise([Permit(r.provider, r.model, 8, 8192, 1024, 80) for r in ROUTES])
    return OfflineProfile(ledger, ROUTES, (MAP,), reply)


def operator(cfg, plan, **options):
    return BoundedSession(cfg, offline_profile=plan, clock=lambda: 10,
                          references={("promote", "desk", "atlas", 1): "reviewed-entry"},
                          contributors=frozenset({"author"}), reviewers=frozenset({"peer"}),
                          approvers={"chair"}, **options)


def main():
    with TemporaryDirectory() as root:
        plan = profile(Path(root) / "usage")
        with operator(configuration(), plan) as session:
            outcome = session.collaborate("demo-01", "map", "team", Event())
            if outcome.result.status != Status.SUCCEEDED:
                raise RuntimeError("withhold and review")
            print("Synthetic only", outcome.finding.claim, outcome.challenge.decision)
            review = session.learning
            review.propose("candidate", outcome.feedback("author", "atlas", "local"))
            if session.lookup("atlas").status != Status.UNAVAILABLE:
                raise RuntimeError("proposal escaped review")


if __name__ == "__main__":
    main()
