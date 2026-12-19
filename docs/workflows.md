# Configure a serial plan

For a built-in review, use the team mandate and configured mocks from [reviewed_directory.py](../examples/reviewed_directory.py).

```python
from threading import Event
from guardian.workflows import Participants
assessment = app.review("map", "team", Participants("mock-a", "quality"), Event())
```

For a declarative plan copy PLAN from [test_extensions.py](../tests/test_extensions.py) into your own operator configuration. Bind knowledge and quality to their admitted identifiers as in setUp. Bind reasoning to alpha and optionally challenge to beta. The test_two_providers example shows the required dependency edits. Encode using guardian.contracts.canonical and pass Workflow(encoded) to app.run_workflow with term, mandate reference and cancellation event.

Keep workflow.v1, task.v1, assessment.v1 and the approved evidence, quality, failure and approval policies. Lookup precedes zero to two serial reasoning steps, then independent quality. No branches, loops or model-selected participants. Maximum four attempts, 30 seconds per root, 10 per component and zero transfers. Outer supervision can impose shorter limits. A caller-owned SyntheticBudget requires the cooperative path. Escalate unresolved evidence to human review. No plan may approve its own changes.
