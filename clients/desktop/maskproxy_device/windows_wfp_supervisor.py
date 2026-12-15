"""Fixed empty-WFP parent; inactive until an explicit caller constructs it.

Pipe phase deadlines do not cancel synchronous Win32 approval/launch/retire calls.
Original process retirement and a child engine-close record are distinct facts.
"""

import json
import os
import platform
import re
import secrets
import threading
import time

from .errors import ClientError
from .json_contract import decode_json
from .key_process import clean_environment, defer_worker_interrupt
from .vpn_process import single_threaded
from .vpn_process_windows import NativeWindowsProcess, normal_job_closed
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_capsule import BOOTSTRAP, source_capsule
from .windows_wfp_runtime import ApprovedWorkerRuntime

_OWNERS = {}  # Strong original (runtime, child) bindings, never caller affiliation.
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_supervisor_unavailable", "The original empty filtering worker is unavailable."
    ) from None


def _ready(value, run, hold):
    if (
        type(value) is not dict
        or set(value) != {"v", "stage", "run", "hold_ms", "session_key_le_hex"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["stage"] != "ready"
        or value["run"] != run
        or type(value["hold_ms"]) is not int
        or value["hold_ms"] != hold
        or type(value["session_key_le_hex"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["session_key_le_hex"]) is None
    ):
        fail()


def _terminal(value, run):
    if (
        type(value) is not dict
        or set(value) != {"v", "stage", "run", "reason", "normal", "engine_closed"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["stage"] != "closed"
        or value["run"] != run
        or type(value["reason"]) is not str
        or value["reason"] not in {"released", "peer_eof", "timeout", "invalid_control"}
        or type(value["normal"]) is not bool
        or value["normal"] != (value["reason"] == "released")
        or value["engine_closed"] is not True
    ):
        fail()


class EmptyWfpWorker:
    """One original approved runtime, fixed child, and terminal lifecycle.

    This is an empty engine component, never connected/VPN/filter authority.
    Runtime and child handles stay internal; no saved owner can be adopted.
    """

    def __init__(self, runtime_root, *, hold_ms=60000):
        if (
            type(self) is not EmptyWfpWorker
            or hasattr(self, "closed")
            or os.name != "nt"
            or platform.machine().lower() not in {"amd64", "x86_64"}
            or not single_threaded()
            or type(hold_ms) is not int
            or hold_ms not in (1000, 60000)
            or _OWNERS
        ):
            fail()
        self.pid, self.thread = os.getpid(), threading.current_thread()
        self.closed = self.closing = False
        self.run, self.hold_ms = secrets.token_hex(16), hold_ms
        self.engine_close_confirmed = self.normal_release = self.job_normal = False
        self.exit_code = None
        self._records, self._buffer = [], bytearray()
        self._received, self._eof = 0, False
        self._ready_record = self._terminal_record = None
        self._ready_at = self._reader = None
        self._control_attempted = False
        self._protocol_complete = False
        self._resource_failure = None
        self._retired = (None, None)
        try:
            with defer_worker_interrupt(), _LOCK:
                if _OWNERS:
                    fail()
                _OWNERS[self] = (None, None)
                context = ApprovedWorkerRuntime.__new__(ApprovedWorkerRuntime)
                _OWNERS[self] = (context, None)
                context.__init__(runtime_root)
            initial = source_capsule() + (
                json.dumps(dict(v=1, run=self.run, hold_ms=hold_ms), separators=(",", ":")) + "\n"
            ).encode("ascii")
            with defer_worker_interrupt(), _LOCK:
                child = NativeWindowsProcess.__new__(NativeWindowsProcess)
                _OWNERS[self] = (context, child)
                child.__init__(
                    [str(context.executable), "-I", "-B", "-c", BOOTSTRAP],
                    clean_environment(),
                    capture_output=True,
                )
            os.set_blocking(child.stdin.fileno(), False)
            self._reader = NativeReadPipe(child.stdout)
            deadline = time.monotonic() + 15
            self._write_initial(initial, deadline)
            while self._ready_record is None:
                self._deadline(deadline)
                self._pump()
                if self._ready_record is not None:
                    break
                if child.poll() is not None or self._eof:
                    fail()
                time.sleep(0.005)
        except BaseException as error:
            self._remember(error)
            if self in _OWNERS:
                try:
                    self._retire()
                except BaseException as cleanup:
                    error.cleanup_error = cleanup
                    error.add_note("Original empty worker cleanup did not complete normally.")
            error.worker_owner = self
            raise

    def _remember(self, error):
        if self._resource_failure is None:
            self._resource_failure = error

    def _owner(self):
        if (
            type(self) is not EmptyWfpWorker
            or self not in _OWNERS
            or os.getpid() != self.pid
            or threading.current_thread() is not self.thread
            or not single_threaded()
        ):
            fail()
        return _OWNERS[self]

    @staticmethod
    def _deadline(deadline):
        if time.monotonic() >= deadline:
            fail()

    def _pump(self):
        self._owner()
        raw = self._reader.read(4096)
        if raw is None:
            return
        if type(raw) is not bytes:
            fail()
        if raw == b"":
            self._eof = True
            return
        self._received += len(raw)
        if self._received > 2048:
            fail()
        self._buffer.extend(raw)
        while b"\n" in self._buffer:
            end = self._buffer.index(10) + 1
            line = bytes(self._buffer[:end])
            del self._buffer[:end]
            if len(line) > 1024 or len(self._records) >= 2:
                fail()
            value = decode_json(line[:-1], limit=1024)
            if not self._records:
                _ready(value, self.run, self.hold_ms)
                self._ready_record, self._ready_at = value, time.monotonic()
            else:
                _terminal(value, self.run)
                self._terminal_record = value
                self.engine_close_confirmed = True
            self._records.append(value)
        if len(self._buffer) > 1024:
            fail()

    @staticmethod
    def _no_partial_exception(error):
        count = getattr(error, "characters_written", 0)
        if type(count) is not int or count != 0:
            fail()

    def _write_initial(self, initial, deadline):
        sent = 0
        _, child = self._owner()
        while sent < len(initial):
            self._deadline(deadline)
            try:
                count = os.write(child.stdin.fileno(), initial[sent : sent + 512])
                if type(count) is not int or not 0 < count <= min(512, len(initial) - sent):
                    fail()
                sent += count
            except BlockingIOError as error:
                self._no_partial_exception(error)
            self._pump()
            if child.poll() is not None or self._eof:
                fail()
            time.sleep(0.005)

    def _control(self, action):
        _, child = self._owner()
        if self._control_attempted:
            fail()
        with defer_worker_interrupt():
            self._control_attempted = True  # Unknown/partial write is never replayed.
            if action == "release":
                count = os.write(child.stdin.fileno(), b"q")
                if type(count) is not int or count != 1:
                    fail()
            elif action != "disconnect":
                fail()
            child.stdin.close()

    def _wait_terminal(self, deadline, allowed):
        _, child = self._owner()
        while True:
            self._deadline(deadline)
            self._pump()
            observed = child.poll()
            if observed is not None and self._eof:
                if self._buffer or len(self._records) != 2 or self._terminal_record is None:
                    fail()
                terminal = self._terminal_record
                expected = 2 if terminal["reason"] == "invalid_control" else 0
                if (
                    type(observed) is not int
                    or observed != expected
                    or terminal["reason"] not in allowed
                ):
                    fail()
                self._protocol_complete = True
                return
            time.sleep(0.005)

    def _complete(self, action):
        if self.closed:
            return
        self._owner()
        if self.closing:
            self._retire()  # Only original resource cleanup; no protocol replay.
            return
        self.closing = True
        primary = None
        try:
            if action != "abort":
                if self._ready_record is None:
                    fail()
                self._pump()  # Observe an already elapsed fixed hold before writing control.
                if action in {"release", "disconnect"} and self._terminal_record is None:
                    self._control(action)
                allowed = {
                    "release": {"released", "timeout"},
                    "disconnect": {"peer_eof", "timeout"},
                    "wait": {"timeout"},
                }[action]
                deadline = (
                    self._ready_at + self.hold_ms / 1000 + 10
                    if action == "wait"
                    else time.monotonic() + 10
                )
                self._wait_terminal(deadline, allowed)
        except BaseException as error:
            self._remember(error)
            primary = error
        try:
            self._retire()
        except BaseException as cleanup:
            self._remember(cleanup)
            if primary is None:
                primary = cleanup
            else:
                primary.cleanup_error = cleanup
        if primary is not None:
            primary.worker_owner = self
            raise primary

    def _retire(self):
        if self.closed:
            return
        context, child = self._owner()
        first = None
        with defer_worker_interrupt(), _LOCK:
            self.closing = True
            if child is not None:
                try:
                    child.close()
                except BaseException as error:
                    self._remember(error)
                    first = error
                retired = all(
                    getattr(child, name, None) is True
                    for name in ("closed", "exit_confirmed", "job_drained")
                )
                if not retired:
                    if first is not None:
                        first.worker_owner = self
                        raise first
                    fail()  # Runtime pins stay held while original child is uncertain.
                self.exit_code = getattr(child, "exit_code", None)
                self.job_normal = normal_job_closed(child)
            if context is not None:
                try:
                    context.close()
                except BaseException as error:
                    self._remember(error)
                    if first is None:
                        first = error
                if getattr(context, "closed", None) is not True:
                    if first is not None:
                        first.worker_owner = self
                        raise first
                    fail()
            self.normal_release = bool(
                self._protocol_complete
                and self.engine_close_confirmed
                and self._terminal_record["reason"] == "released"
                and self.job_normal
                and type(self.exit_code) is int
                and self.exit_code == 0
            )
            self._retired = (context, child)
            self.closed = True
            del _OWNERS[self]
            if first is not None:
                first.worker_owner = self
                raise first

    def close(self):
        self._complete("release")

    def disconnect(self):
        self._complete("disconnect")

    def wait(self):
        self._complete("wait")

    def abort(self):
        self._complete("abort")

    def __enter__(self):
        self._owner()
        return self

    def __exit__(self, _kind, error, _traceback):
        try:
            self.close() if error is None else self.abort()
        except BaseException as cleanup:
            if error is None:
                raise
            self._remember(cleanup)
            error.worker_owner = self
            error.cleanup_error = cleanup
