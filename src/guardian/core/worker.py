"""One trusted call. External binding comes only from the operator launch channel."""
import sys
from pathlib import Path
from dataclasses import asdict
from types import ModuleType

from guardian.contracts import LIMIT, Evidence, Task, canonical, decode
from guardian.core.registry import CATALOGUE, Manifest, verified_source
from guardian.providers import request_for


def request(name, task, records, manifest=None):
    return canonical(dict(name=name, manifest=asdict(manifest or CATALOGUE[name][0]),
                          task=asdict(task), context=[asdict(row) for row in records]))


def main():
    raw = sys.stdin.buffer.read(LIMIT + 1)
    data = decode(raw)
    name = data["name"]
    binding = sys.argv[2:]
    if binding:
        path, checksum, approved, kind, operation, model = binding
        if name != approved or name in CATALOGUE:
            raise ValueError("wrong installation")
        if kind == "analysis":
            if operation not in ("analyse", "validate") or model != "synthetic":
                raise ValueError("invalid role")
            module = ModuleType("guardian_analysis")
            exec(compile(verified_source(Path(path), checksum), path, "exec"), module.__dict__)
            result = getattr(module.Component(), operation)(data)
            sys.stdout.buffer.write(canonical(result))
            return 0
        manifest = Manifest(name, kind, operation, checksum)
    else:
        manifest, component = CATALOGUE[name]
    task = Task.parse(canonical(data["task"]))
    context = tuple(Evidence(**item) for item in data["context"])
    if (len(context) > 10 or manifest.operation != task.operation
            or not task.parent_id or task.purpose != manifest.purpose
            or request(name, task, context, manifest) != raw):
        raise ValueError("invalid component request")
    if binding:
        # Use the exact reviewed bytes. No ambient plugin search or bytecode cache.
        source = verified_source(Path(path), checksum)
        module = ModuleType("guardian_extension")
        sys.modules[module.__name__] = module
        exec(compile(source, path, "exec"), module.__dict__)
        component = module.Component
    instance = component()
    try:
        if binding and manifest.kind == "provider":
            raw = canonical(asdict(instance.infer(request_for(task, name, model, context))))
        else:
            call = instance.generate if manifest.kind == "provider" else instance.execute
            raw = call(task, context).encode()
    except BlockingIOError:
        return 75
    if len(raw) > LIMIT:
        raise ValueError("oversized result")
    sys.stdout.buffer.write(raw)
    return 0
