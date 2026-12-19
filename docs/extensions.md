# Add a synthetic analytical workflow and a reviewed local operation

These opt-in v1 contracts belong to guardian.extensions. Use a trusted Linux operator, the [supported environment](compatibility.md), private directories and a fresh [installation](installation.md). Keep networking disabled and credentials absent. Workers are supervised for lifetime only. Review every standalone file and its imports before use. Never run untrusted plugins.

## Compose outside Guardian

1. Build a public ApplicationConfig with demo/P0 scope, reviewed records, critical cases, a lookup reader and a distinct team with lookup, review, generate and quality. Select descriptor("knowledge") and descriptor("quality"). To enable drafts, add a distinct writer whose sole mandate is local-draft **before** enrolment. Use guardian.governance.enrol once with a separate SyntheticCustody directory. Keep the returned store ID independently.
2. Choose immutable Schema(name, fields) definitions. Use 1–16 unique identifier keys and id, bool or int (±10⁹) values. Use guardian.contracts.canonical for object bytes up to 4096 bytes. Use versioned names. No nested objects, arbitrary text or code. Schema.read checks exact keys, canonical representation and types.
3. Register two distinct Component(name, role, path, checksum) records. Use absolute regular file paths and independently pinned SHA-256 hex digests. Profile(purpose, provider, model, producer, validator, inputs, outputs, term, source, revision, context) binds both files and the canonical fictional inputs to one reviewed record. The purpose label only refines demo. Provider and model are synthetic identifiers. No backend is selected by naming it.
4. The institution independently reviews the complete profile. Supply Admission(profile.fingerprint, store_id, epoch, scope, principal, reviewer, expires) from trusted configuration. Pin approved values outside application requests. Never issue a grant from an incoming descriptor. Use a separate reviewer outside session roles and a team principal matching the team mandate. Create a dedicated guardian.inference.Ledger(path, scope) once with Permit(provider, model, requests, tokens, per_call, expires). Fixed simulation units only, no Windows. One producer call consumes the entire per-call allowance. Keep the ledger across restarts.
5. For an optional local operation declare Operation("draft.display", 1, schema) and a separate Admission over operation.fingerprint for the writer. Supply Catalogue(profile, analysis_grant, ledger, operation, operation_grant) as extensions to guardian.bounded.BoundedSession. Omit unused entries. Reopen with empty records, current Authority, custody, trusted clock, explicit contributor and reviewer sets, references and separate approvers. One exclusive session at a time. Never hand that session to a worker.

## Analyse

Call session.analyse(trial, term, team_ref) with a fresh identifier. Lookup, producer, independent validator and quality have four attempts in total within the bounded command. Each file defines a no-argument Component. Its analyse(request) or validate(request) method receives a plain dictionary with name, trial, profile fingerprint, provider, model, evidence, inputs and output schema name. The producer returns a dictionary as below.

```python
return dict(profile=request["profile"], trial=request["trial"],
            source=request["evidence"]["source"], revision=request["evidence"]["version"],
            schema=request["schema"], uncertainty="medium",
            values={"total": 2 * request["inputs"]["count"]})
```

The validator receives finding and its binding digest in addition. Independently check inputs, semantics and calculation. Return dict(binding=request["binding"], supported=valid) with a strict boolean. Only low or medium uncertainty, exact citation, schema compliance, explicit support, current evidence and independent quality permit disclosure. Use uncertainty="unknown" to abstain. On Analysis.result.status other than Status.SUCCEEDED withhold everything. Otherwise inspect result.evidence, profile, provider, model and validator. Decode finding and validation with guardian.contracts.decode. Preserve both and the reviewed profile. Agreement cannot establish factual truth or authorise an effect.

## Save a fictional draft

An operator separately chooses the content and calls prepare_draft(operation_name, stable_item, canonical_payload, writer_ref). Retain the exact Draft independently before submission. Present it to an authorised human. Only after an explicit decision call approve_draft(draft, writer_ref, actor, expiry) and save_draft(draft, writer_ref, approval). Actor names simulate operator roles. Real identity, review and permissions remain institutional responsibilities. Analysis never automatically triggers approval, learning or execution.

Only insert is supported, up to 128 rows. Namespace and item identify one effect across operation revisions. A matching, currently approved replay returns the prior success. Substitution fails. No overwrite, arbitrary handler, external call or dispatch. The shared generation advances on commit, so re-evaluate other stale proposals. Preserve knowledge, drafts, signed receipts, custody and restrictions together. No migration or draft rollback. Older stores without the table cannot accept drafts.

## Stop and recover

Revoke session mandates with revoke(ref), withdraw provider permission with Ledger.revoke(provider), and omit withdrawn grants from future composition. Use existing institutional epoch controls for persistent invalidation. Withhold on any error or unresolved incident. Follow [operator incident handling](security-and-governance.md) before reopening. Never retry an uncertain call or clear a marker automatically. For ledger uncertainty use [usage reconciliation](providers.md) with independent evidence. After a lost commit acknowledgement reopen under current authority and use receipt(draft, writer_ref) with the exact original grant and request. Require matching fingerprint, SUCCEEDED and sequence. A pending prior head, unavailable grant or stale epoch requires operator review. Old session approvals cannot be reused.

See [contract checks](../tests/test_extensions16.py) for fixture values and rejection cases. Test-only storage inspection and fault injection are outside the developer API.
