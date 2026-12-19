# Admit a trusted component

Start with the complete executable adapter in [test_extensions.py](../tests/test_extensions.py). Its ADAPTER literal is an independent file created in a temporary directory. Replace that literal in your own integration fixture with a reviewed standalone implementation. Keep the class name Component and the operation's contract. An agent implements execute(task, context) returning Result. A provider implements infer(request) returning InferenceResponse.

For a reviewed synthetic provider file, an operator can construct an admission as follows.

```python
from pathlib import Path
from hashlib import sha256
from guardian.components import Admission, Manifest

path = Path("adapter.py").resolve(strict=True)
pin = sha256(path.read_bytes()).hexdigest()
manifest = Manifest("alpha", "provider", "generate", pin)
entry = Admission(manifest, path, ("village", "local", "demo", "P0"),
                  "signed-review", 1, 80, "mock-a")
```

Independently review and pin bytes before launch. The example review label and ticks stand in for operator records. Reject changed files, unsupported versions, duplicates, dependencies, expired approvals and scope mismatches. No automatic discovery. Supply the entry alongside descriptor("knowledge") and descriptor("quality") in ApplicationConfig.components. Use the test's setUp and run_plan for the full composition. Registration alone grants no execution permission.
