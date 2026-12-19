# Operator boundaries

Use synthetic P0 records and identifier-only queries. Only a trusted operator configures registries, policies, storage, authority, reviewers, approvals and effects. Keep data, prompts, audit and temporary paths private. Minimise retention. No worker receives secrets. Reject unreviewed extensions. Enforce transfer denial outside the application too.

Start BoundedSession in a clean, single-threaded Linux process with standard streams open, no other sessions, inherited stores, credentials or unrelated handles. Use separate private paths for data and independent state. Do not silently initialise missing or incomplete institutional files. Close sessions deterministically. Default outer command cap is ten seconds with a cleanup reserve. Direct calls do not inherit it.

On OperationStopped retain the token and status. Stop effects, confirm termination independently, inspect current authority, durable receipts, reservations and custody. A timeout cannot establish that nothing happened. An unknown outcome may have no outstanding reservation. Only an authorised operator with evidence may use resolve_operation after confirmed exit. Handle component incidents separately through resolve_incident. Never delete markers, reuse stale approvals or retry uncertain effects. Missing state, failed cleanup or unresolved conflicts require withholding and escalation.

See [security reporting](../SECURITY.md) and [safeguarding reporting](../SAFEGUARDING.md).
