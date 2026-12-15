"""Fixed durable WFP parent; reuses proven finite control/IO, never caller resources.

Original Job retirement differs from worker engine/durable completion. Pipe
deadlines do not cancel synchronous file approval, native RPC or SQL operations.
"""

import json
import os
import platform
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

from .errors import ClientError
from .json_contract import decode_json
from .key_process import clean_environment, defer_worker_interrupt
from .private_storage import private_directory
from .vpn_process import single_threaded
from .vpn_process_windows import NativeWindowsProcess, normal_job_closed
from .vpn_runtime_windows import PinnedPath
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_durable_capsule import BOOTSTRAP, source_capsule
from .windows_wfp_runtime import ApprovedWorkerRuntime
from .windows_wfp_supervisor import EmptyWfpWorker

_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_durable_supervisor_unavailable",
        "The original durable filtering worker is unavailable.",
    ) from None


@dataclass(slots=True)
class _Binding:
    context: object = None
    child: object = None
    root: object = None
    pins: list = field(default_factory=list)
    pin_history: list = field(default_factory=list)
    pin_attempts: list = field(default_factory=list)
    nested: list = field(default_factory=list)


def _ready(value, run, hold):
    if (
        type(value) is not dict
        or set(value) != {"v", "stage", "run", "hold_ms", "key_le_hex", "operation_id", "revision"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["stage"] != "ready"
        or type(value["run"]) is not str
        or value["run"] != run
        or type(value["hold_ms"]) is not int
        or value["hold_ms"] != hold
        or type(value["revision"]) is not int
        or value["revision"] != 1
        or type(value["key_le_hex"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["key_le_hex"]) is None
        or value["key_le_hex"] == "0" * 32
        or type(value["operation_id"]) is not str
        or re.fullmatch("[a-f0-9]{64}", value["operation_id"]) is None
    ):
        fail()


def _terminal(value, run):
    if (
        type(value) is not dict
        or set(value)
        != {
            "v",
            "stage",
            "run",
            "reason",
            "normal",
            "original_resources_retired",
            "engine_close_confirmed",
            "durable_closed",
        }
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["stage"] != "closed"
        or type(value["run"]) is not str
        or value["run"] != run
        or type(value["reason"]) is not str
        or value["reason"] not in {"released", "peer_eof", "timeout", "invalid_control"}
        or type(value["normal"]) is not bool
        or value["normal"] != (value["reason"] == "released")
        or value["original_resources_retired"] is not True
        or value["engine_close_confirmed"] is not True
        or value["durable_closed"] is not True
    ):
        fail()


class DurableWfpWorker(EmptyWfpWorker):
    """One exact approved runtime/child and pinned private journal-root binding.

    Only unchanged base control/IO/wait/context methods are reused. Construction,
    ownership, parsing and retirement are specific to this fixed worker. No caller
    child, context, manifest, source, command or saved receipt can affiliate it.
    """

    def __init__(self, runtime_root, journal_root, *, hold_ms=60000):
        if (
            type(self) is not DurableWfpWorker
            or hasattr(self, "closed")
            or os.name != "nt"
            or platform.machine().lower() not in {"amd64", "x86_64"}
            or not single_threaded()
            or type(hold_ms) is not int
            or hold_ms not in (1000, 60000)
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            self.pid, self.thread = os.getpid(), threading.current_thread()
            self.closed = self.closing = False
            self.run, self.hold_ms = secrets.token_hex(16), hold_ms
            self.engine_close_confirmed = self.durable_close_confirmed = False
            self.worker_resources_retired = self.normal_release = self.job_normal = False
            self.exit_code = None
            self._records, self._buffer = [], bytearray()
            self._received, self._eof = 0, False
            self._ready_record = self._terminal_record = None
            self._ready_at = self._reader = None
            self._control_attempted = False
            self._protocol_complete = False
            self._resource_failure = None
            self._retired = (None, None)
            self._retired_root_pins = ()
            binding = _Binding()
            _OWNERS[self] = binding
        try:
            # Existing policy does lexical/profile checks before any target probe.
            binding.root = private_directory(journal_root)
            for path in (*reversed(binding.root.parents), binding.root):
                with defer_worker_interrupt(), _LOCK:
                    pin = PinnedPath.__new__(PinnedPath)
                    binding.pins.append(pin)
                    binding.pin_history.append(pin)
                    pin.__init__(path, directory=True)
                    if getattr(pin, "handle", None) is None:
                        fail()
            private_directory(binding.root)
            with defer_worker_interrupt(), _LOCK:
                context = ApprovedWorkerRuntime.__new__(ApprovedWorkerRuntime)
                binding.context = context
                context.__init__(runtime_root)
            runtime = context.executable.parent
            if binding.root.is_relative_to(runtime) or runtime.is_relative_to(binding.root):
                fail()  # Never put mutable journals in/around the exact vendor inventory.
            root_text = str(binding.root)
            header = (
                json.dumps(
                    dict(v=1, run=self.run, root=root_text, hold_ms=hold_ms), separators=(",", ":")
                )
                + "\n"
            ).encode("ascii")
            if not 1 <= len(root_text) <= 512 or len(header) > 1024:
                fail()
            initial = source_capsule() + header
            with defer_worker_interrupt(), _LOCK:
                child = NativeWindowsProcess.__new__(NativeWindowsProcess)
                binding.child = child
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
            try:
                self._retire()
            except BaseException as cleanup:
                error.cleanup_error = cleanup
                error.add_note("Original durable worker cleanup remains uncertain.")
            error.worker_owner = self
            raise

    def _remember(self, error):
        super()._remember(error)
        binding = _OWNERS.get(self)
        if type(binding) is _Binding:
            pin = getattr(error, "pin_owner", None)
            if any(pin is original for original in binding.pins) and all(
                pin is not original for original in binding.pin_attempts
            ):
                binding.pin_attempts.append(pin)
            for owner in getattr(error, "security_owners", ()):
                if all(owner is not existing for existing in binding.nested):
                    binding.nested.append(owner)

    def _binding(self):
        if (
            type(self) is not DurableWfpWorker
            or self not in _OWNERS
            or os.getpid() != self.pid
            or threading.current_thread() is not self.thread
            or not single_threaded()
        ):
            fail()
        binding = _OWNERS[self]
        if type(binding) is not _Binding:
            fail()
        return binding

    def _owner(self):
        binding = self._binding()
        if binding.child is not None and getattr(binding.child, "closed", None) is not True:
            if any(getattr(pin, "handle", None) is None for pin in binding.pins):
                fail()
        return binding.context, binding.child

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
                self.engine_close_confirmed = self.durable_close_confirmed = True
                self.worker_resources_retired = True
            self._records.append(value)
        if len(self._buffer) > 1024:
            fail()

    def _retire(self):
        if self.closed:
            return
        binding = self._binding()
        context, child = binding.context, binding.child
        first = None
        with defer_worker_interrupt(), _LOCK:
            self.closing = True
            if child is not None:
                try:
                    child.close()
                except BaseException as error:
                    self._remember(error)
                    first = error
                if not all(
                    getattr(child, n, None) is True
                    for n in ("closed", "exit_confirmed", "job_drained")
                ):
                    if first is not None:
                        first.worker_owner = self
                        raise first
                    fail()
                self.exit_code = getattr(child, "exit_code", None)
                self.job_normal = normal_job_closed(child)
            remaining = []
            for pin in reversed(binding.pins):
                try:
                    if getattr(pin, "handle", object()) is None:
                        continue
                    if any(original is pin for original in binding.pin_attempts):
                        fail()  # Never replay an uncertain root-pin native close.
                    binding.pin_attempts.append(pin)
                    pin.close()
                    if getattr(pin, "handle", object()) is not None:
                        fail()
                except BaseException as error:
                    self._remember(error)
                    if getattr(pin, "handle", object()) is not None:
                        remaining.append(pin)
                    if first is None:
                        first = error
            binding.pins = list(reversed(remaining))
            pending = any(getattr(owner, "pending", None) is not False for owner in binding.nested)
            if binding.pins or pending:
                if first is not None:
                    first.worker_owner = self
                    raise first
                fail()  # Runtime and strong error owners remain retained.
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
                and self.durable_close_confirmed
                and self.worker_resources_retired
                and self._terminal_record["reason"] == "released"
                and self.job_normal
                and type(self.exit_code) is int
                and self.exit_code == 0
            )
            self._retired = (context, child)
            self._retired_root_pins = tuple(binding.pin_history)
            self.closed = True
            del _OWNERS[self]
            if first is not None:
                first.worker_owner = self
                raise first

    def _wait_terminal(self, deadline, allowed):
        super()._wait_terminal(deadline, allowed)
        # A valid record followed by malformed/extra output is not success.
        self._protocol_complete = True
