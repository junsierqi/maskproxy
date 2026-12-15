"""Inactive original fixed UDP BLOCK supervisor, not a global VPN killswitch.

Takes a trusted internal original Stage affiliation, never an arbitrary command
or saved proof. Parent crash ordering and controller/network activation remain
unresolved. Polling limits are not universal synchronous native RPC deadlines.
"""

import hashlib
import json
import os
import platform
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

from . import windows_runtime_stage as stages
from . import windows_udp_filter_journal as journal
from . import windows_wfp_app_id_capsule as app_capsule
from . import windows_wfp_udp_capsule as policy_capsule
from . import windows_wfp_udp_query_capsule as query_capsule
from .errors import ClientError
from .json_contract import decode_json
from .key_process import clean_environment, defer_worker_interrupt
from .private_storage import _security_ready, private_directory
from .vpn_process import single_threaded
from .vpn_process_windows import (
    ChildIdentity,
    NativeWindowsProcess,
    ResumeReceipt,
    normal_job_closed,
)
from .vpn_runtime import ApprovedRuntime
from .vpn_runtime_windows import PinnedPath
from .windows_message_pipe import MessagePipe
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_runtime import ApprovedWorkerRuntime
from .windows_wfp_session import _identity
from .windows_wfp_udp_intent import UdpBlockCandidate

_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_udp_parent_unavailable", "The original UDP policy remains unavailable."
    )


def _equal(value, expected):
    if type(value) is not type(expected):
        fail()
    if type(expected) is dict:
        if set(value) != set(expected):
            fail()
        for key in expected:
            _equal(value[key], expected[key])
    elif value != expected:
        fail()


def _stage_core(stage):
    if type(stage) is not stages.RuntimeStage or stage not in stages._OWNERS:
        fail()
    stage._live()
    pair = stage._child_pair
    if (
        type(pair) is not tuple
        or len(pair) != 2
        or stage._child_retirement_started is not False
        or stage._child_retired is not False
        or getattr(stage, "_udp_policy_owner", None) is not None
        or type(stage._runtime) is not ApprovedRuntime
        or stage._runtime.closed is not False
        or stage._runtime.closing is not False
    ):
        fail()
    core, channel = pair
    if (
        type(core) is not NativeWindowsProcess
        or type(channel) is not MessagePipe
        or core.closed is not False
        or core.closing is not False
        or core.suspended is not True
        or core.resume_attempted is not False
        or not core.handle
        or not core.job
        or not core.primary_thread
        or core._approved_runtime_owner is not stage._runtime
        or core.message_pipe is not channel
        or channel._child_owner is not core
        or channel.closed is not False
        or channel._failed is not False
        or stage._runtime._pending_child is not core
        or stage._runtime._pending_channel is not channel
    ):
        fail()
    _stage_pins_live(stage)
    return core, channel


def _stage_pins_live(stage):
    pins = list(stage._pins)
    for runtime in (stage._source, stage._runtime):
        if (
            type(runtime) is not ApprovedRuntime
            or runtime.closed
            or runtime.closing
            or not runtime.pins
        ):
            fail()
        pins.extend(runtime.pins)
    if not pins or any(
        type(pin) is not PinnedPath or getattr(pin, "handle", None) is None for pin in pins
    ):
        fail()


@dataclass(frozen=True, slots=True)
class UdpPolicyOutcome:
    run: str
    operation_id: str | None
    absence_kind: str
    core_resume_attempted: bool
    core_resumed: bool
    normal_release: bool
    durable_closed: bool
    engine_close_confirmed: bool

    def __post_init__(self):
        if (
            type(self.run) is not str
            or re.fullmatch("[a-f0-9]{32}", self.run) is None
            or type(self.absence_kind) is not str
            or self.absence_kind not in ("queried", "never_authorized")
            or any(
                type(getattr(self, name)) is not bool
                for name in (
                    "core_resume_attempted",
                    "core_resumed",
                    "normal_release",
                    "durable_closed",
                    "engine_close_confirmed",
                )
            )
            or (
                self.operation_id is not None
                and (
                    type(self.operation_id) is not str
                    or re.fullmatch("[a-f0-9]{64}", self.operation_id) is None
                )
            )
            or self.durable_closed is not self.engine_close_confirmed
            or self.normal_release
            and not self.durable_closed
            or self.core_resumed
            and not self.core_resume_attempted
            or self.absence_kind == "never_authorized"
            and (self.operation_id is not None or self.core_resumed or self.durable_closed)
        ):
            fail()


@dataclass(slots=True)
class _Dependency:
    owner: object
    close_attempted: bool = False


@dataclass(slots=True)
class _Child:
    owner: object
    close_attempted: bool = False
    identity: object = None
    reader: object = None
    buffer: bytearray = field(default_factory=bytearray)
    received: int = 0
    records: int = 0
    eof: bool = False


@dataclass(slots=True)
class _Binding:
    stage: object
    core: object
    channel: object
    candidate: object
    runtime: object = None
    root: object = None
    pins: list = field(default_factory=list)
    children: list = field(default_factory=list)
    policy: object = None
    application_id: bytes = b""
    prepared: bytes | None = None
    ready: bytes | None = None
    ack_attempted: bool = False
    quit_attempted: bool = False
    stage_release: bool = False
    stage_close_attempted: bool = False
    absence_kind: str | None = None
    terminal: bytes | None = None


def _permit_stage_close(stage, owner):
    """Typed original affiliation, never an externally supplied cleanup receipt."""
    if type(owner) is not UdpPolicyParent or owner not in _OWNERS:
        fail()
    binding = _OWNERS[owner]
    owner._caller()
    if (
        type(binding) is not _Binding
        or binding.stage is not stage
        or stage._udp_policy_owner is not owner
        or binding.stage_release is not True
        or stage.windows_child_retired is not True
        or not owner._jobs_retired(binding)
        or binding.absence_kind not in ("queried", "never_authorized")
        or (binding.absence_kind == "never_authorized" and binding.ack_attempted)
        or (binding.runtime is not None and binding.runtime.owner.closed is not True)
        or any(getattr(pin.owner, "handle", object()) is not None for pin in binding.pins)
    ):
        fail()


class UdpPolicyParent:
    """One trusted original Stage transfer and fixed worker graph; inactive in CLI."""

    def __init__(
        self, stage, worker_runtime, journal_root, remote_address, remote_port, *, hold_ms=60000
    ):
        if (
            type(self) is not UdpPolicyParent
            or hasattr(self, "closed")
            or os.name != "nt"
            or platform.machine().lower() not in ("amd64", "x86_64")
            or not single_threaded()
            or type(hold_ms) is not int
            or hold_ms not in (1000, 60000)
        ):
            fail()
        core, channel = _stage_core(stage)
        candidate = UdpBlockCandidate(
            str(stage.executable), stage.sha256, remote_address, remote_port
        )
        with _LOCK, defer_worker_interrupt():
            if _OWNERS:
                fail()
            self.closed = self.ready = self._close_attempted = False
            self._identity_uncertain = self._resumed = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self.run, self.hold_ms = secrets.token_hex(16), hold_ms
            self._actor = self._first_error = self._outcome = self._retired = None
            self._phase, self._errors = "initializing", {}
            binding = _Binding(stage, core, channel, candidate)
            _OWNERS[self] = binding
            stage._udp_policy_owner = self
        try:
            self._actor = _identity()
            self._check_core(binding)
            self._phase = "journal-root"
            binding.root = private_directory(journal_root)
            if len(str(binding.root)) > 512:
                fail()
            for path in (*reversed(binding.root.parents), binding.root):
                with defer_worker_interrupt():
                    dependency = _Dependency(PinnedPath.__new__(PinnedPath))
                    binding.pins.append(dependency)
                    try:
                        dependency.owner.__init__(path, directory=True)
                    except BaseException:
                        dependency.close_attempted = True
                        raise
            private_directory(binding.root)
            self._phase = "worker-runtime"
            with defer_worker_interrupt():
                dependency = _Dependency(ApprovedWorkerRuntime.__new__(ApprovedWorkerRuntime))
                binding.runtime = dependency
                try:
                    dependency.owner.__init__(worker_runtime)
                except BaseException:
                    dependency.close_attempted = True
                    raise
            runtime = dependency.owner.executable.parent
            if binding.root.is_relative_to(runtime) or runtime.is_relative_to(binding.root):
                fail()
            self._phase = "application-id"
            request = dict(v=1, run=secrets.token_hex(16), path=str(stage.executable))
            value = self._exchange(binding, "app", request, time.monotonic() + 15)
            data = value.get("app_id_hex") if type(value) is dict else None
            if type(data) is not str or re.fullmatch("(?:[a-f0-9]{2}){1,2048}", data) is None:
                fail()
            _equal(
                value,
                dict(
                    v=1,
                    stage="observed",
                    run=request["run"],
                    path=request["path"],
                    app_id_hex=data,
                    allocation_freed=True,
                ),
            )
            binding.application_id = bytes.fromhex(data)
            self._phase = "policy"
            request = dict(
                v=1,
                run=self.run,
                root=str(binding.root),
                hold_ms=hold_ms,
                candidate=candidate.value(),
                application_id=data,
            )
            payload = self._header(request, 8192)
            binding.policy = self._spawn(binding, "policy")
            slot = binding.policy
            self._write(slot, policy_capsule.source_capsule() + payload, time.monotonic() + 15)
            self._phase = "prepared"
            prepared = self._record(slot, 8192, 16384, 3, time.monotonic() + 15)
            self._prepared(binding, prepared)
            binding.prepared = journal.canonical(prepared)
            self._phase = "authorize"
            binding.ack_attempted = True
            self._control(slot, b"a")
            self._phase = "ready"
            ready = self._record(slot, 8192, 16384, 3, time.monotonic() + 15)
            self._ready(binding, ready)
            binding.ready = journal.canonical(ready)
            self._phase = "present"
            self._query(binding, False, time.monotonic() + 15)
            self._policy_live(binding)
            self._check_core(binding)
            self.ready = True
            self._phase = "ready"
        except BaseException as error:
            self._remember(error)
            try:
                self.close()
            except BaseException as cleanup:
                self._remember(cleanup)
                error.cleanup_error = cleanup
            error.udp_parent_owner = self
            raise

    def _caller(self, *, data_only=False):
        if (
            type(self) is not UdpPolicyParent
            or os.getpid() != self._pid
            or (threading.current_thread() is not self._thread or not single_threaded())
        ):
            fail()
        if not data_only:
            if self._identity_uncertain or self.closed is not False or self not in _OWNERS:
                fail()
            try:
                if self._actor is None or _identity() != self._actor:
                    fail()
            except BaseException:
                self._identity_uncertain = True
                raise

    def _binding(self):
        self._caller()
        binding = _OWNERS.get(self)
        if type(binding) is not _Binding or binding.stage._udp_policy_owner is not self:
            fail()
        return binding

    def _remember(self, error):
        if self._first_error is None:
            self._first_error = error
        self._errors.setdefault(self._phase, error)

    def _check_core(self, binding):
        self._caller()
        _stage_pins_live(binding.stage)
        if binding.core.suspended is not True or binding.core.resume_attempted is not False:
            fail()
        original = binding.core.observe_identity(binding.stage.executable)
        if type(original) is not ChildIdentity:
            fail()
        identity = original.as_record()
        actor = json.loads(self._actor)
        if identity["boot"] != actor["boot"] or identity["owner"] != actor["owner"]:
            fail()
        return original

    @staticmethod
    def _header(value, limit):
        raw = (
            json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("ascii")
        if not 0 < len(raw) <= limit:
            fail()
        return raw

    def _spawn(self, binding, kind):
        self._caller()
        if binding is not _OWNERS.get(self) or len(binding.children) >= 12:
            fail()
        profile = {"app": app_capsule, "query": query_capsule, "policy": policy_capsule}.get(kind)
        if profile is None:
            fail()
        image = binding.runtime.owner.executable
        with defer_worker_interrupt():
            slot = _Child(NativeWindowsProcess.__new__(NativeWindowsProcess))
            binding.children.append(slot)
            try:
                slot.owner.__init__(
                    [str(image), "-I", "-B", "-S", "-c", profile.BOOTSTRAP],
                    clean_environment(),
                    capture_output=True,
                )
            except BaseException:
                slot.close_attempted = True
                raise
        slot.identity = slot.owner.observe_identity(image).as_record()
        actor = json.loads(self._actor)
        if slot.identity["boot"] != actor["boot"] or slot.identity["owner"] != actor["owner"]:
            fail()
        slot.reader = NativeReadPipe(slot.owner.stdout)
        os.set_blocking(slot.owner.stdin.fileno(), False)
        return slot

    def _write(self, slot, raw, deadline):
        offset = 0
        while offset < len(raw):
            self._caller()
            if time.monotonic() >= deadline or slot.owner.poll() is not None:
                fail()
            try:
                count = os.write(slot.owner.stdin.fileno(), raw[offset : offset + 4096])
            except BlockingIOError as error:
                count = getattr(error, "characters_written", 0)
                if type(count) is not int or count != 0:
                    fail()
            if type(count) is not int or not 0 <= count <= min(4096, len(raw) - offset):
                fail()
            offset += count
            if not count:
                time.sleep(0.005)

    def _control(self, slot, raw):
        self._caller()
        with defer_worker_interrupt():
            result = os.write(slot.owner.stdin.fileno(), raw)
            if type(result) is not int or result != 1:
                fail()

    def _pump(self, slot, line_limit, total_limit):
        self._caller()
        raw = slot.reader.read(4096)
        if raw is None:
            return
        if type(raw) is not bytes:
            fail()
        if raw == b"":
            slot.eof = True
            return
        slot.received += len(raw)
        if slot.received > total_limit:
            fail()
        slot.buffer.extend(raw)
        if b"\n" not in slot.buffer and len(slot.buffer) > line_limit:
            fail()

    def _record(self, slot, line_limit, total_limit, records_limit, deadline):
        while True:
            if b"\n" in slot.buffer:
                end = slot.buffer.index(10) + 1
                if end > line_limit or slot.records >= records_limit:
                    fail()
                raw = bytes(slot.buffer[: end - 1])
                del slot.buffer[:end]
                slot.records += 1
                return decode_json(raw, limit=line_limit)
            if time.monotonic() >= deadline or slot.eof:
                fail()
            self._pump(slot, line_limit, total_limit)
            if b"\n" not in slot.buffer:
                time.sleep(0.005)

    def _end(self, slot, line_limit, total_limit, deadline):
        while True:
            self._pump(slot, line_limit, total_limit)
            status = slot.owner.poll()
            if slot.buffer:
                fail()
            if status is not None and slot.eof:
                if type(status) is not int or status != 0:
                    fail()
                return
            if time.monotonic() >= deadline:
                fail()
            time.sleep(0.005)

    def _close_child(self, slot):
        self._caller()
        if slot.owner.closed is not True:
            if slot.close_attempted:
                fail()
            slot.close_attempted = True
            slot.owner.close()
        if not all(
            getattr(slot.owner, name, None) is True
            for name in ("closed", "exit_confirmed", "job_drained")
        ):
            fail()

    def _exchange(self, binding, kind, request, deadline):
        profile, limit = {"app": (app_capsule, 12288), "query": (query_capsule, 1024)}[kind]
        slot = None
        primary = None
        try:
            slot = self._spawn(binding, kind)
            self._write(
                slot,
                profile.source_capsule() + self._header(request, 8192 if kind == "app" else 1024),
                deadline,
            )
            slot.owner.stdin.close()
            value = self._record(slot, limit, limit, 1, deadline)
            self._end(slot, limit, limit, deadline)
        except BaseException as error:
            primary = error
            raise
        finally:
            if slot is not None:
                try:
                    self._close_child(slot)
                except BaseException as cleanup:
                    if primary is None:
                        raise
                    primary.cleanup_error = cleanup
        if not normal_job_closed(slot.owner):
            fail()
        return value

    def _prepared(self, binding, value):
        if type(value) is not dict or set(value) != {
            "v",
            "stage",
            "run",
            "operation_id",
            "revision",
            "intent",
            "hold_ms",
        }:
            fail()
        raw = journal.canonical(value["intent"])
        intent = journal.validate_intent(raw)
        _equal(intent["candidate"], binding.candidate.value())
        _equal(intent["process"], binding.policy.identity)
        _equal(intent["application_id_sha256"], hashlib.sha256(binding.application_id).hexdigest())
        _equal(
            value,
            dict(
                v=1,
                stage="prepared",
                run=self.run,
                operation_id=journal.identity_for(raw),
                revision=0,
                intent=intent,
                hold_ms=self.hold_ms,
            ),
        )

    def _ready(self, binding, value):
        prepared = journal.decode(binding.prepared)
        if type(value) is not dict or set(value) != {
            "v",
            "stage",
            "run",
            "operation_id",
            "revision",
            "report",
        }:
            fail()
        journal._entry(
            prepared["operation_id"],
            1,
            dict(
                v=1,
                revision=1,
                phase="active",
                intent=prepared["intent"],
                report=value["report"],
                closure=None,
            ),
        )
        _equal(
            value,
            dict(
                v=1,
                stage="ready",
                run=self.run,
                operation_id=prepared["operation_id"],
                revision=1,
                report=value["report"],
            ),
        )

    def _query(self, binding, absent, deadline):
        prepared = journal.decode(binding.prepared)
        intent = prepared["intent"]
        request = dict(
            v=1,
            run=secrets.token_hex(16),
            filter_key_le=intent["filter_key_le"],
            sublayer_key_le=intent["sublayer_key_le"],
        )
        value = self._exchange(binding, "query", request, deadline)
        if type(value) is not dict or set(value) != {
            "v",
            "stage",
            "run",
            "filter_key_le",
            "sublayer_key_le",
            "filter_absent",
            "sublayer_absent",
            "query_engine_closed",
        }:
            fail()
        if type(value["filter_absent"]) is not bool or type(value["sublayer_absent"]) is not bool:
            fail()
        _equal(
            value,
            dict(
                v=1,
                stage="observed",
                run=request["run"],
                filter_key_le=request["filter_key_le"],
                sublayer_key_le=request["sublayer_key_le"],
                filter_absent=value["filter_absent"],
                sublayer_absent=value["sublayer_absent"],
                query_engine_closed=True,
            ),
        )
        if absent:
            return value["filter_absent"] and value["sublayer_absent"]
        if value["filter_absent"] or value["sublayer_absent"]:
            fail()
        return False

    def _policy_live(self, binding):
        self._pump(binding.policy, 8192, 16384)
        if binding.policy.eof or binding.policy.buffer or binding.policy.owner.poll() is not None:
            fail()

    def resume_core(self):
        with _LOCK:
            binding = self._binding()
            if (
                not self.ready
                or self._close_attempted
                or self._first_error is not None
                or self._resumed
            ):
                fail()
            self._phase = "resume"
            try:
                self._policy_live(binding)
                self._query(binding, False, time.monotonic() + 15)
                self._policy_live(binding)
                identity = self._check_core(binding)
                receipt = binding.core.resume(identity)
                if (
                    type(receipt) is not ResumeReceipt
                    or type(receipt.identity) is not ChildIdentity
                    or receipt.identity != identity
                    or type(receipt.previous_count) is not int
                    or receipt.previous_count != 1
                    or binding.core.suspended is not False
                    or binding.core.primary_thread is not None
                    or binding.core.resume_attempted is not True
                    or type(binding.core.resume_result) is not int
                    or binding.core.resume_result != 1
                ):
                    fail()
                self._resumed = True
                self._phase = "ready"
            except BaseException as error:
                self._remember(error)
                self.ready = False
                try:
                    self.close()
                except BaseException as cleanup:
                    error.cleanup_error = cleanup
                error.udp_parent_owner = self
                raise

    @staticmethod
    def _jobs_retired(binding):
        return all(
            all(
                getattr(slot.owner, name, None) is True
                for name in ("closed", "exit_confirmed", "job_drained")
            )
            for slot in binding.children
        )

    def close(self):
        with _LOCK:
            self._caller(data_only=self.closed)
            if self.closed:
                return self._outcome
            binding = self._binding()
            if self._close_attempted:
                fail()
            self._close_attempted = True
            self.ready = False
            try:
                self._phase = "retire-core"
                binding.stage.retire_windows_child()
                if binding.stage.windows_child_retired is not True:
                    fail()
                normal = False
                self._phase = "retire-policy"
                slot = binding.policy
                if slot is not None and binding.ready is not None:
                    try:
                        self._policy_live(binding)
                        binding.quit_attempted = True
                        self._control(slot, b"q")
                        slot.owner.stdin.close()
                        terminal = self._record(slot, 8192, 16384, 3, time.monotonic() + 15)
                        prepared = journal.decode(binding.prepared)
                        _equal(
                            terminal,
                            dict(
                                v=1,
                                stage="closed",
                                run=self.run,
                                operation_id=prepared["operation_id"],
                                revision=3,
                                original_resources_retired=True,
                                engine_close_confirmed=True,
                                durable_closed=True,
                                never_started=False,
                            ),
                        )
                        self._end(slot, 8192, 16384, time.monotonic() + 15)
                        binding.terminal = journal.canonical(terminal)
                    except BaseException as error:
                        self._remember(error)
                for child in binding.children:
                    self._close_child(child)
                if not self._jobs_retired(binding):
                    fail()
                if slot is not None and binding.terminal is not None:
                    normal = normal_job_closed(slot.owner)
                    if not normal:
                        fail()
                self._phase = "absence"
                if binding.prepared is None:
                    if binding.ack_attempted:
                        fail()
                    binding.absence_kind = "never_authorized"
                else:
                    deadline = time.monotonic() + 15
                    for _ in range(8):
                        if time.monotonic() >= deadline:
                            fail()
                        if self._query(binding, True, deadline):
                            binding.absence_kind = "queried"
                            break
                        time.sleep(0.05)
                    if binding.absence_kind is None:
                        fail()
                durable = False
                operation = None
                self._phase = "journal"
                if binding.prepared is not None:
                    prepared = journal.decode(binding.prepared)
                    operation = prepared["operation_id"]
                    entries = journal.UdpFilterJournal.inspect_readonly(binding.root)
                    own = [entry for entry in entries if entry.identity == operation]
                    if len(own) != 1:
                        fail()
                    entry = own[0]
                    value = entry.value()
                    journal._entry(entry.identity, entry.revision, value)
                    _equal(value["intent"], prepared["intent"])
                    if binding.ready is not None:
                        if value["report"] is None or entry.revision < 1:
                            fail()
                        _equal(value["report"], journal.decode(binding.ready)["report"])
                    if binding.terminal is not None:
                        _equal(value["revision"], 3)
                        _equal(value["phase"], "closed")
                        _equal(value["report"], journal.decode(binding.ready)["report"])
                        _equal(
                            value["closure"],
                            dict(original_closed=True, engine_close_confirmed=True),
                        )
                        durable = True
                if not self._jobs_retired(binding):
                    fail()
                _security_ready()
                self._phase = "retire-runtime"
                dependency = binding.runtime
                if dependency is not None and dependency.owner.closed is not True:
                    if dependency.close_attempted:
                        fail()
                    dependency.close_attempted = True
                    dependency.owner.close()
                    if dependency.owner.closed is not True:
                        fail()
                self._phase = "retire-journal-pins"
                for dependency in reversed(binding.pins):
                    if getattr(dependency.owner, "handle", object()) is not None:
                        if dependency.close_attempted:
                            fail()
                        dependency.close_attempted = True
                        dependency.owner.close()
                    if getattr(dependency.owner, "handle", object()) is not None:
                        fail()
                self._phase = "retire-stage"
                binding.stage_release = True
                binding.stage_close_attempted = True
                binding.stage.close()
                if binding.stage.closed is not True:
                    fail()
                self._outcome = UdpPolicyOutcome(
                    self.run,
                    operation,
                    binding.absence_kind,
                    binding.core.resume_attempted is True,
                    self._resumed,
                    normal and self._first_error is None,
                    durable,
                    durable,
                )
                self._retired = binding
                self.closed = True
                self._phase = "closed"
                del _OWNERS[self]
                return self._outcome
            except BaseException as error:
                self._remember(error)
                error.udp_parent_owner = self
                raise

    @property
    def outcome(self):
        self._caller(data_only=True)
        if self.closed is not True or type(self._outcome) is not UdpPolicyOutcome:
            fail()
        return self._outcome
