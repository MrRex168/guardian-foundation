"""Linux process lifetime control for trusted pure components, not a sandbox."""
from contextlib import nullcontext
import os
from pathlib import Path
from secrets import token_hex
import selectors
import subprocess
import sys
from time import monotonic

from guardian.contracts import LIMIT, Result
from guardian.core.registry import Admission, CATALOGUE, verified_source
from guardian.providers import SyntheticBudget, request_for
from guardian.core.worker import request


class TransientLookup(Exception):
    pass


def _launch(*binding):
    root = str(Path(__file__).resolve().parents[2])
    entry = ("import sys; sys.path.insert(0,sys.argv[1]); "
             "from guardian.core.worker import main; sys.exit(main())")
    return subprocess.Popen([sys.executable, "-I", "-B", "-S", "-c", entry, root, *binding],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env={}, cwd=root, bufsize=0)


def _exchange(proc, payload, cutoff, guard):
    pending = memoryview(payload)
    output = bytearray()
    with selectors.DefaultSelector() as poll:
        for pipe, mode in ((proc.stdin, selectors.EVENT_WRITE), (proc.stdout, selectors.EVENT_READ)):
            os.set_blocking(pipe.fileno(), False)
            poll.register(pipe, mode)
        while True:
            guard()
            left = cutoff - monotonic()
            if left <= 0:
                raise TimeoutError
            if not poll.get_map():
                try:
                    return proc.wait(timeout=min(left, .05)), bytes(output)
                except subprocess.TimeoutExpired:
                    continue
            for key, _ in poll.select(min(.05, left)):
                try:
                    if key.fileobj is proc.stdin:
                        pending = pending[os.write(key.fd, pending):]
                        if pending:
                            continue
                    else:
                        chunk = os.read(key.fd, LIMIT + 1 - len(output))
                        if chunk:
                            output.extend(chunk)
                            if len(output) > LIMIT:
                                raise ValueError("oversized response")
                            continue
                except BlockingIOError:
                    continue
                poll.unregister(key.fileobj)
                key.fileobj.close()


def _reap(proc, end):
    proc.stdin.close()
    proc.stdout.close()
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=max(0, min(.1, end - monotonic())))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=max(0, end - monotonic()))


class Supervisor:
    def __init__(self, state=None):
        self.quota = SyntheticBudget(0, 0, 0)
        local = {}
        self._state = state if state is not None else lambda: nullcontext(local)

    @property
    def incident(self):
        """An outstanding dispatch has no confirmed exit. Never infer exit from time."""
        with self._state() as state:
            if "dispatch" not in state:
                return None
            name, pid, token = state["dispatch"]
            return name, pid, token

    def _begin(self, name):
        # Persist before launch. A failed cleanup or interrupted parent must not
        # depend on a subsequent successful write to withhold effects.
        token = token_hex(16)
        with self._state() as state:
            if "dispatch" in state or state.get("pending") is not None:
                raise PermissionError("dispatch suspended")
            state["dispatch"] = [name, None, token]
        return token

    def _confirm(self, token):
        with self._state() as state:
            if "dispatch" not in state or state["dispatch"][2] != token:
                raise PermissionError("dispatch changed")
            del state["dispatch"]

    def call(self, name, task, records, component, guard, root_end):
        start = monotonic()
        binding = ()
        inference = None
        if type(component) is Admission:
            manifest = component.manifest
            if name != manifest.component_id or task.operation != manifest.operation:
                raise PermissionError("wrong binding")
            verified_source(component.path, manifest.artifact_digest)
            binding = (str(component.path), manifest.artifact_digest, name,
                       manifest.kind, manifest.operation, component.model)
            if manifest.kind == "provider":
                inference = request_for(task, name, component.model, records)
        else:
            manifest, implementation = CATALOGUE[name]
            if type(component) is not implementation or vars(component):
                raise ValueError("modified catalogue instance")
        end = min(root_end, start + min(10, manifest.limits[0]))
        cutoff = end - .5
        payload = request(name, task, records, manifest)
        if len(payload) > min(LIMIT, manifest.limits[1]):
            raise ValueError("oversized request")
        output = self._dispatch(name, payload, binding, guard, end, cutoff, task.operation, inference)
        if inference:
            return self.quota.accept(inference, output)
        response = Result.parse(output)
        if response.encode() != output:
            raise ValueError("invalid frame")
        return response

    def analytical(self, entry, payload, guard, root_end):
        if len(payload) > LIMIT:
            raise ValueError("oversized input")
        end = min(root_end, monotonic() + 10)
        binding = (str(entry.path), entry.checksum, entry.name, "analysis", entry.role, "synthetic")
        return self._dispatch(entry.name, payload, binding, guard, end, end - .5, entry.role)

    def _dispatch(self, name, payload, binding, guard, end, cutoff, operation, inference=None):
        guard()
        if monotonic() >= cutoff:
            raise TimeoutError
        token = self._begin(name)
        try:
            guard()  # The independent custody write may have taken time.
            if monotonic() >= cutoff:
                raise TimeoutError
            if inference:
                self.quota.reserve(inference)
        except Exception:
            self._confirm(token)  # No worker was launched.
            raise
        proc = _launch(*binding)
        try:
            code, output = _exchange(proc, payload, cutoff, guard)
        finally:
            try:
                _reap(proc, end)
            except (OSError, subprocess.TimeoutExpired) as exc:
                with self._state() as state:
                    if state["dispatch"][2] == token:
                        state["dispatch"][1] = proc.pid
                raise RuntimeError("cleanup failed") from exc
            self._confirm(token)
        guard()
        if monotonic() >= cutoff:
            raise TimeoutError
        if code == 75 and not output and operation == "lookup":
            raise TransientLookup
        if code:
            raise ValueError("worker failed")
        return output
