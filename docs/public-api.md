# Python interface map

Import from guardian followed by the module below. Treat guardian.core, storage internals and private names as implementation details. Version 1.0 contracts accept only reviewed schemas.

| Module | Surface and responsibilities |
|---|---|
| application | ApplicationConfig and Application. Enter once per serial session. lookup(term), review(term, ref, participants, cancel), run_workflow(workflow, term, ref, cancel). Close on exit. |
| contracts | Task, Result, Evidence, Status. Check result.status against Status.SUCCEEDED before reading evidence. For assessments inspect assessment.result first. |
| components | Agent.execute, Manifest, Availability and descriptor. Admission and Registry are trusted operator configuration. |
| workflows | Workflow, Participants, Assessment and Exchange for compiled serial plans. |
| providers | Adapter.infer, InferenceRequest, InferenceResponse and SyntheticBudget. |
| knowledge, learning | Record, Feedback, Origin, Proposal and ReviewSession through app.learning. |
| governance | Authority, Mandate, Institution, SyntheticCustody, enrol, Issuer and Approval belong to operators. |
| bounded | BoundedSession, OperationStopped and resolve_operation. See [incident handling](security-and-governance.md). |
| inference | OfflineProfile, Ledger, Permit, Windows, Route, Context, Codec and Collaboration for synthetic trials. |
| conformance, evaluation | Probe and check for workflow behaviour. Case, report and gate for local evaluation. |

Keep cancellation objects such as threading.Event available for the entire call. Denied, unavailable, cancelled, timed out, ambiguous and uncertain outcomes require withholding. Never treat an exception or empty exchange as acceptance.

## Institutional extensions v1

Import the following records from guardian.extensions. Use [the guide](extensions.md) for field constraints and [the planner](planner.md) for a complete composition. These are distinct from legacy guardian.components.Admission and the application-owned worker class named Component.

| Contract | Purpose |
|---|---|
| Component(name, role, path, checksum) | Pin one reviewed standalone implementation |
| Profile(purpose, provider, model, producer, validator, inputs, outputs, term, source, revision, context) | Bind a synthetic analysis to one reviewed revision |
| Admission(fingerprint, store_id, epoch, scope, principal, reviewer, expires) | Trusted institutional review for one exact specification |
| Catalogue(profile=None, analysis_grant=None, ledger=None, operation=None, operation_grant=None) | Operator composition for BoundedSession via extensions= |
| Schema(name, fields) | Closed, typed flat record |
| Analysis | result, profile, provider, model, validator, finding and validation. Withhold unless successful |
| Operation(name, revision, schema) | Versioned draft namespace |
| Draft | Exact target, version, item, payload, generation, requester, scope and binding. Keep key and fingerprint |
| Receipt | status, key, fingerprint and optional sequence |

Use guardian.bounded.BoundedSession with institutional custody and current authority. Methods below omit self.

| Call | Returns |
|---|---|
| analyse(trial, term, ref, cancel=None) | Analysis |
| prepare_draft(operation, item, payload, writer) | Draft |
| approve_draft(draft, writer, actor, expiry) | Synthetic Approval |
| save_draft(draft, writer, approval, cancel=None) | Status |
| receipt(draft, writer) | Receipt after reconciliation |

Use guardian.contracts.canonical and decode for object bytes. PermissionError, ValueError or OperationStopped must stop the affected path. A missing sequence cannot confirm a commit. Session revoke(ref) affects that session. Preserve institutional restrictions on reopen.
