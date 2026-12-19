# Use an offline adapter

Keep the deterministic path available with no reasoning participant. For a custom provider use [the extension exercise](components.md) and this standalone adapter. It echoes reviewed records as a synthetic proposal.

```python
from guardian.providers import InferenceResponse
from guardian.contracts import Status

class Component:
    def infer(self, r):
        return InferenceResponse(r.request_id, r.provider_ref, r.model_ref,
                                 Status.SUCCEEDED, r.evidence, "mock", 2)
```

Use the exact request identity, provider, model, evidence and positive synthetic usage. Unknown outcomes block replay. Configure SyntheticBudget(requests=8, tokens=32, units=8) for the cooperative example only. Never use these units for billing.

## Structured handoff

[offline_collaboration.py](../examples/offline_collaboration.py) shows operator configuration. Define a reviewed Context, an absolute private Ledger path and scope, and one Permit per provider. Permit(provider, model, requests, tokens, per_call, expires, windows) reserves lifetime capacity. Optional Windows(rpm, tpm, rpd, tpd, output) adds rolling 60 and 86400 second caps using trusted nondecreasing seconds. Reserve full per-call capacity including input and output. Byte sizing is a local check only.

Use one Route for interpretation or two distinct routes for interpretation then challenge. A Codec supplies destination(model), encode(model, prompt, limit) returning bytes and parse(raw) returning model, total usage and a dict. See test_independent_local_codec_and_limits in [test_inference.py](../tests/test_inference.py) for a custom local mapping. Provide only trusted local fixture responses. The challenge cites the finding digest. Low uncertainty and agreement still require authoritative evidence and a current independent decision.

Keep a single ledger across restarts. Preserve pending reservations through knowledge rollback. After confirmed exit inspect pending(). Reconcile the exact trial, stage and binding only with independently confirmed usage. Never retry a consumed stage or replace the ledger to escape uncertainty.

## Model choice and credentials

Map your preferred local or hosted model's identity, limits, JSON envelope and errors to a separately reviewed adapter using fictional fixtures first. Groq and Gemini mappings are provisional. No genuine model execution has been validated. The HTTPS transport is excluded. Do not override the gate or attach network clients to simulators. No credential is needed or permitted in this version. Any future approved deployment must use the institution's own infrastructure, scoped secrets outside workers, independent transfer permission, enforceable cost controls and verified usage reconciliation.
