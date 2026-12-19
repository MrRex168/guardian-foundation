# Try the fictional directory

Continue in the extracted source root after [installation](installation.md). Use the same shell and private temporary storage. All three examples discard their synthetic state on exit.

```sh
"$PY" -B -m examples.directory
"$PY" -B -m examples.reviewed_directory
"$PY" -B -m examples.offline_collaboration
```

1. Look for `map → desk, missing → unavailable`. The atlas alias stays unavailable pending review. Recovery keeps withdrawals.
2. The reviewed directory starts with map supported, demonstrates promotion and rollback, then denies a map review after team revocation. Inspect the component and source identifiers printed below each successful result.
3. Expect `Synthetic only printed-map supported`. Two local fixtures exchange a hypothesis. No request leaves the process boundary for a provider.

For a minimal read using the first example's neighbour:

```python
from examples.reviewed_directory import configuration
from guardian.application import Application
from guardian.governance import Issuer

with Application(configuration(), clock=lambda: 10, issuer=Issuer({"chair"}),
                 contributors=frozenset(), reviewers=frozenset(), references={}) as app:
    print(app.lookup("map").status.value)
```

The clock is frozen for this fixture only. On missing evidence, inspect the query identifier, version, grant and expiry. Never supply a positive answer on failure.
