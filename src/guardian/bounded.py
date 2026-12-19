"""Linux-only trusted serial operator session. Never pass this handle to agents."""
from dataclasses import fields
import fcntl
import os
import resource
from secrets import token_hex
from selectors import DefaultSelector, EVENT_READ, EVENT_WRITE
import signal
import threading
from time import monotonic, sleep

from guardian.application import Application, _operation_owners, _scope, _session_dispatch
from guardian.contracts import LIMIT, Evidence, Result, Status, canonical, decode
from guardian.core.execution import Approval, Change, Issuer
from guardian.extensions import Analysis, Draft, Receipt, _extensions
from guardian.inference import Challenge, Collaboration, Finding, _collaborate
from guardian.learning import Feedback, Origin, Proposal
from guardian.recovery import Backup
from guardian.restart import Institution, SyntheticCustody
from guardian.workflows import Assessment, Exchange, Participants, Workflow


class OperationStopped(RuntimeError):
    """An interrupted command never delivers partial data."""
    def __init__(self, status, confirmed, overrun, token):
        super().__init__(status.value)
        self.status = status
        self.exit_confirmed = confirmed
        self.bound_failed = overrun or (token is not None and not confirmed)
        self.token = token


# Fixed internal values, never arbitrary objects or executable names.
_TYPES = {t.__name__: t for t in (Analysis, Draft, Receipt, Challenge, Collaboration, Finding,
                                  Evidence, Result, Approval, Change, Feedback, Proposal,
                                  Backup, Assessment, Exchange, Participants, Workflow)}


def _pack(value):
    kind = type(value)
    if kind in (str, int, bool, type(None)):
        return value
    if kind in (Status, Origin):
        return [kind.__name__, value.value]
    if kind is bytes:
        return ["bytes", value.hex()]
    if kind is tuple:
        return ["tuple", *map(_pack, value)]
    if kind in _TYPES.values():
        return [kind.__name__, *(_pack(getattr(value, f.name)) for f in fields(value))]
    raise ValueError("unsupported operation value")


def _unpack(value):
    if type(value) is not list:
        if type(value) not in (str, int, bool, type(None)):
            raise ValueError("invalid operation value")
        return value
    tag, *args = value
    if tag == "tuple":
        return tuple(map(_unpack, args))
    if tag in ("bytes", "Status", "Origin"):
        item, = args
        return {"bytes": bytes.fromhex, "Status": Status, "Origin": Origin}[tag](item)
    return _TYPES[tag](*map(_unpack, args))


def _frame(value):
    body = canonical({"value": _pack(value)})
    if len(body) > LIMIT:
        raise ValueError("operation too large")
    return len(body).to_bytes(4, "big") + body


def _read(fd, wait):
    def take(size):
        buf = bytearray()
        while len(buf) < size:
            wait()
            chunk = os.read(fd, size - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    size = int.from_bytes(take(4), "big")
    if not 0 < size <= LIMIT:
        raise ValueError("invalid operation length")
    return _unpack(decode(take(size))["value"])


def _write(fd, payload, wait):
    data = memoryview(payload)
    while data:
        wait()
        data = data[os.write(fd, data):]


def _ready():
    pass


class _Cancellation:
    """Read-only cancellation channel. Parent loss also cancels the operation."""
    def __init__(self, fd):
        self.fd = fd
        self.deadline = 0

    def is_set(self):
        if monotonic() >= self.deadline:
            return True
        try:
            os.read(self.fd, 1)
            return True
        except BlockingIOError:
            return False


def _serve(app, request, reply, cancel, profile, extensions):
    review = app.learning
    methods = {name: getattr(review, name) for name in (
        "propose", "verify", "reject", "evaluate", "approve", "perform", "monitor",
        "reconcile", "withdrawal", "capture", "recovery")}
    methods.update(lookup=app.lookup, review=app.review, run_workflow=app.run_workflow,
                   revoke=app.policy.revoke, retire=app.registry.revoke)
    _write(reply, _frame(True), _ready)
    while True:
        name, args, cutoff = _read(request, _ready)
        cancel.deadline = cutoff / 1_000_000_000
        if cancel.is_set():
            raise TimeoutError
        if name == "close":
            if app.effects.anchor.pending:
                _write(reply, _frame(("unsettled", None)), _ready)
                return
            if not isinstance(app, Institution) and app.incident is not None:
                raise PermissionError("unconfirmed worker")
            return
        try:
            if name in ("analyse", "prepare_draft", "approve_draft", "save_draft", "receipt"):
                value = _extensions(app, extensions, name, args, cancel)
            elif any(type(a) is Draft for a in args):
                raise PermissionError("draft outside operation boundary")
            elif name == "collaborate":
                value = _collaborate(app, profile, *args, cancel)
            elif name == "perform":
                value = app.effects.perform(*args, cancel=cancel, deadline=cancel.deadline)
            elif name == "review":
                term, ref, participants, budget = args
                value = app.review(term, ref, participants, cancel, budget)
            elif name == "run_workflow":
                value = methods[name](*args, cancel=cancel)
            else:
                value = methods[name](*args)
            response = _frame(("ok", value))
        except PermissionError:
            response = _frame(("denied", None))
        except ValueError:
            response = _frame(("invalid", None))
        _write(reply, response, _ready)


def _sync_directory(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _claim(scope, custody, token):
    if custody is None:
        if scope in _operation_owners or _session_dispatch.get(scope):
            raise PermissionError("outstanding ordinary session")
        _operation_owners[scope] = token
        return None
    path = custody._marker
    file = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        file.write(token.encode())
        file.flush()
        os.fsync(file)
        _sync_directory(path)
        return file
    except BaseException:
        file.close()
        raise


_live = set()


def _isolate(*keep):
    # Only the admitted single-threaded operator may fork before opening SQLite.
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    first = 3
    for fd in sorted(keep):
        os.closerange(first, fd)
        first = fd + 1
    os.closerange(first, resource.getrlimit(resource.RLIMIT_NOFILE)[0])


def _reap(pid, end, abort):
    if abort:
        end = min(end, monotonic() + .5)
        for sig, until in ((signal.SIGTERM, min(end, monotonic() + .1)),
                           (signal.SIGKILL, end)):
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                # Before setsid, only the unreaped child can exist.
                os.kill(pid, sig)
            while monotonic() < until:
                if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                    break
                sleep(.005)
    while True:
        child, status = os.waitpid(pid, os.WNOHANG)
        if child:
            break
        if not abort and monotonic() >= end - .25:
            _reap(pid, end, True)
            return False
        if monotonic() >= end:
            return False
        sleep(.005)
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return abort or status == 0
    return False


def _release(config, custody, token, end):
    # Independent filesystem cleanup must not stall the supervisor.
    if custody is None:
        resolve_operation(config, token, exit_confirmed=True)
        return
    pid = os.fork()
    if pid == 0:
        try:
            _isolate()
            resolve_operation(config, token, exit_confirmed=True, custody=custody)
            os._exit(0)
        except BaseException:
            os._exit(1)
    try:
        while monotonic() < end - .25:
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                if _reap(pid, end, False) and monotonic() <= end:
                    return
                raise OperationStopped(Status.FAILED, False, True, token)
            sleep(.005)
    except OperationStopped:
        raise
    except BaseException:
        _reap(pid, end, True)
        raise
    confirmed = _reap(pid, end, True)
    raise OperationStopped(Status.TIMED_OUT, confirmed, monotonic() > end, token)


def operation_incident(config, custody=None):
    """Operator-only outstanding marker. Presence alone does not prove a commit."""
    if custody is None:
        return _operation_owners.get(_scope(config.grants[config.reader]))
    try:
        return custody._marker.read_text(encoding="ascii")
    except FileNotFoundError:
        return None


def resolve_operation(config, token, *, exit_confirmed, custody=None):
    """Require independent operator confirmation for the whole process group."""
    if (exit_confirmed is not True or type(token) is not str or len(token) != 32
            or token in _live):
        raise PermissionError("unconfirmed exit")
    if custody is None:
        scope = _scope(config.grants[config.reader])
        if _operation_owners.get(scope) != token:
            raise PermissionError("wrong session")
        del _operation_owners[scope]
    else:
        with custody._marker.open("rb") as marker:
            fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if (marker.read() != token.encode()
                    or not os.path.samestat(os.fstat(marker.fileno()), custody._marker.stat())):
                raise PermissionError("wrong session")
            custody._marker.unlink()
            _sync_directory(custody._marker)


class BoundedSession:
    """One dedicated trusted owner, constructed at clean single-threaded startup."""
    def __init__(self, config, *, clock, references, contributors, reviewers, approvers,
                 custody=None, authority=None, seconds=10, offline_profile=None, extensions=None):
        if (threading.current_thread() is not threading.main_thread()
                or threading.active_count() != 1 or (custody is None) != (authority is None)
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL or _live
                or config.mock_budget is not None
                or type(seconds) not in (float, int) or not .5 < seconds <= 10):
            raise ValueError("unsupported session profile")
        self.config, self.custody, self.seconds = config, custody, seconds
        self.closed = False
        self.token = token_hex(16)
        self._lock = threading.Lock()
        scope = _scope(config.grants[config.reader])
        end = monotonic() + seconds
        if custody is None:
            _claim(scope, custody, self.token)
        _live.add(self.token)
        self._fds = set()
        self.pid = None
        try:
            request, self._tx = os.pipe()
            self._fds.update((request, self._tx))
            self._rx, reply = os.pipe()
            self._fds.update((self._rx, reply))
            stop, self._cancel = os.pipe()
            self._fds.update((stop, self._cancel))
            if monotonic() >= end - .5:
                raise TimeoutError
            self.pid = os.fork()
            if self.pid == 0:
                try:
                    _isolate(request, reply, stop)
                    os.set_blocking(stop, False)
                    options = dict(clock=clock, references=references,
                                   contributors=contributors, reviewers=reviewers)
                    if custody is None:
                        del _operation_owners[scope]
                        app = Application(config, issuer=Issuer(approvers), **options)
                    else:
                        try:
                            marker = _claim(scope, custody, self.token)
                        except FileExistsError:
                            _write(reply, _frame("busy"), _ready)
                            os._exit(1)
                        # No trusted store access before durable claim and authorisation.
                        _write(reply, _frame("claimed"), _ready)
                        if _read(request, _ready) != self.token:
                            os._exit(1)
                        owner = SyntheticCustody(custody.path)
                        owner._owner = self.token.encode()
                        app = Institution(config, owner, authority, approvers=approvers, **options)
                    with app:
                        _serve(app, request, reply, _Cancellation(stop), offline_profile, extensions)
                    _write(reply, _frame(("ok", None)), _ready)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            for fd in (request, reply, stop):
                os.close(fd)
                self._fds.remove(fd)
            os.set_blocking(self._rx, False)
            os.set_blocking(self._tx, False)
            response = self._exchange(None, None, end)
            if custody is not None:
                if response == "busy":
                    raise FileExistsError("outstanding owner")
                if response != "claimed":
                    raise EOFError
                response = self._exchange(_frame(self.token), None, end)
            if response is not True:
                raise EOFError
        except FileExistsError:
            self._finish(end, True)
            raise
        except BaseException as exc:
            self._abort(exc, end, False)

    def _exchange(self, payload, cancel, end):
        def guard():
            if cancel is not None and cancel.is_set():
                raise InterruptedError
            left = end - .5 - monotonic()
            if left <= 0:
                raise TimeoutError
            return min(.05, left)

        with DefaultSelector() as poll:
            def wait():
                while not poll.select(guard()):
                    pass
                guard()

            if payload:
                poll.register(self._tx, EVENT_WRITE)
                _write(self._tx, payload, wait)
                poll.unregister(self._tx)
            poll.register(self._rx, EVENT_READ)
            response = _read(self._rx, wait)
            guard()
            return response

    def _finish(self, end, abort):
        self.closed = True
        for fd in self._fds:
            os.close(fd)
        self._fds.clear()
        try:
            if self.pid is None:
                return True
            return _reap(self.pid, end, abort)
        except OSError:
            return False
        finally:
            _live.discard(self.token)

    def _abort(self, exc, end, effect):
        confirmed = self._finish(end, True)
        status = (Status.OUTCOME_UNKNOWN if effect else
                  Status.CANCELLED if isinstance(exc, InterruptedError) else
                  Status.TIMED_OUT if isinstance(exc, TimeoutError) else Status.FAILED)
        raise OperationStopped(status, confirmed, monotonic() > end, self.token) from exc

    def _call(self, name, *args, cancel=None, seconds=None):
        end = monotonic() + (self.seconds if seconds is None else min(self.seconds, seconds))
        if not self._lock.acquire(False):
            raise PermissionError("serial owner busy")
        try:
            if self.closed:
                raise PermissionError("session stopped")
            payload = _frame((name, args, int((end - .5) * 1_000_000_000)))
            if cancel is not None and cancel.is_set():
                raise OperationStopped(Status.CANCELLED, False, False, None)
            try:
                tag, value = self._exchange(payload, cancel, end)
            except BaseException as exc:
                self._abort(exc, end, name in ("perform", "collaborate", "analyse", "save_draft"))
            if tag == "denied":
                raise PermissionError("operation denied")
            if tag == "invalid":
                raise ValueError("invalid request")
            if tag == "unsettled":
                self._abort(RuntimeError("unsettled receipt"), end, True)
            if tag != "ok":
                self._abort(ValueError("invalid reply"), end, name in ("perform", "save_draft", "analyse", "collaborate"))
            if name == "close":
                confirmed = self._finish(end, False)
                if not confirmed or monotonic() > end:
                    raise OperationStopped(Status.FAILED, confirmed, True, self.token)
                _release(self.config, self.custody, self.token, end)
            return value
        finally:
            self._lock.release()

    def analyse(self, trial, term, ref, cancel=None):
        return self._call("analyse", trial, term, ref, cancel=cancel)

    def prepare_draft(self, operation, item, payload, writer):
        return self._call("prepare_draft", operation, item, payload, writer)

    def approve_draft(self, draft, writer, actor, expiry):
        return self._call("approve_draft", draft, writer, actor, expiry)

    def save_draft(self, draft, writer, approval, cancel=None):
        return self._call("save_draft", draft, writer, approval, cancel=cancel)

    def receipt(self, draft, writer):
        return self._call("receipt", draft, writer)

    def collaborate(self, trial, term, ref, cancel):
        return self._call("collaborate", trial, term, ref, cancel=cancel)

    def lookup(self, term, cancel=None):
        return self._call("lookup", term, cancel=cancel)

    def review(self, term, ref, participants, cancel, budget=4):
        return self._call("review", term, ref, participants, budget, cancel=cancel)

    def run_workflow(self, workflow, term, ref, cancel):
        if type(workflow) is not Workflow:
            raise ValueError("workflow required")
        limits = workflow.compile()[2]
        return self._call("run_workflow", workflow, term, ref, cancel=cancel,
                          seconds=min(limits["workflow_seconds"], limits["component_seconds"]))

    def revoke(self, ref):
        return self._call("revoke", ref)

    def retire(self, name):
        return self._call("retire", name)

    @property
    def learning(self):
        return _Review(self)

    def close(self):
        if not self.closed:
            self._call("close")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class _Review:
    def __init__(self, session):
        self._session = session

    def perform(self, change, writer, approval, cancel):
        return self._session._call("perform", change, writer, approval, cancel=cancel)

    def __getattr__(self, name):
        if name not in ("propose", "verify", "reject", "evaluate", "approve", "monitor",
                        "reconcile", "withdrawal", "capture", "recovery"):
            raise AttributeError(name)
        return lambda *args: self._session._call(name, *args)
