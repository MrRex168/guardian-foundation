# Build a Community Library Resource Planner

The application answers a small question. How many displays can a fictional library assemble if each needs one book and one stand? Follow [installation](installation.md). From the extracted root, copy only the application to a separate empty directory.

```sh
app=$(mktemp -d)
cp planner/allocator.py planner/checker.py planner/planner.py "$app/"
(cd "$app" && "$PY" -I -B planner.py)
```

Expect **Synthetic library: 3 pairs, medium uncertainty, one recovered receipt, revocations enforced**. The app uses temporary fictional stores. No editable installation, Core change, credentials or live services are needed.

1. **Write a component.** In [allocator.py](../planner/allocator.py) a standalone Component.analyse reads the reviewed inputs and returns the smaller quantity. Eight books and three stands allow three pairs. In [checker.py](../planner/checker.py) a different implementation checks that neither stock is exceeded and at least one is exhausted. Both files use the [extension contract](extensions.md).
2. **Compose as the operator.** Read setup in [planner.py](../planner/planner.py). Compare the two SHA-256 pins with independently reviewed files. The fictional paper provider and shelf-v3 model use fixed synthetic units. The named panel simulates review. A missing grant prevents execution even with the files registered.
3. **Check the workflow.** Follow main through lookup, calculation, independent validation and quality. The library.v1 record has a single integer field, pairs. Inspect finding only after success. Incorrect arithmetic, unsupported uncertainty or wrong source must withhold the result. See [negative checks](../tests/test_extensions16.py).
4. **Review the draft.** The operator explicitly chooses the values for draft.exhibition and item display. Saving without approval fails. A simulated chair approves the exact request. Two submissions leave one receipt. Revoking the writer prevents another save.
5. **Reopen under fresh authority.** Check receipt sequence one and reject the prior approval. Revoke the provider and observe denial. Keep the exact grant and request when reconciling. The example simulates restart of the session owner and does not demonstrate total-loss recovery.

For your own fictional application, keep source and configuration outside the library. Define a new versioned schema, purpose label and independently reviewed computation. Obtain fresh pins and separate institutional grants before use. Do not automatically trust new files. This is same-operator integration evidence. Independent reproduction remains open.
