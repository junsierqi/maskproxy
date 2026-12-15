"""Inactive private message transport, never core/peer or network-operation authority."""

import ctypes
import os
import secrets
import threading
import time
from dataclasses import dataclass

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import (
    _SECURITY_LOCK,
    WindowsSecurity,
    _security_ready,
    _SecurityResource,
)

MAX_MESSAGE = 4096
D, H, P = ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p
INVALID_HANDLE = ctypes.c_void_p(-1).value
_CREATION_LOCK = threading.RLock()
_CREATION_OWNERS = set()  # Original unknown creator lives until its process exits.


class Attributes(ctypes.Structure):
    _fields_ = [("size", D), ("descriptor", P), ("inherit", ctypes.c_int32)]


class Overlapped(ctypes.Structure):
    _fields_ = [
        ("internal", ctypes.c_size_t),
        ("internal_high", ctypes.c_size_t),
        ("offset", D),
        ("offset_high", D),
        ("event", H),
    ]


@dataclass(slots=True, repr=False)
class PendingIO:
    handle: int
    kind: str
    buffer: object
    overlapped: Overlapped
    event: int | None = None
    started: bool = False
    finished: bool = False
    count: int = 0
    error: int = 0


def fail():
    raise ClientError(
        "windows_message_pipe_unavailable", "The private Windows message transport is unavailable."
    ) from None


def _api():
    if os.name != "nt" or ctypes.sizeof(H) != 8:
        fail()
    api = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    pd = ctypes.POINTER(D)
    definitions = {
        "CreateNamedPipeW": ([ctypes.c_wchar_p, D, D, D, D, D, D, P], H),
        "CreateFileW": ([ctypes.c_wchar_p, D, D, P, D, D, H], H),
        "CreateEventW": ([P, ctypes.c_int32, ctypes.c_int32, ctypes.c_wchar_p], H),
        "ConnectNamedPipe": ([H, P], ctypes.c_int32),
        "SetNamedPipeHandleState": ([H, pd, pd, pd], ctypes.c_int32),
        "ReadFile": ([H, P, D, pd, P], ctypes.c_int32),
        "WriteFile": ([H, P, D, pd, P], ctypes.c_int32),
        "GetOverlappedResult": ([H, P, pd, ctypes.c_int32], ctypes.c_int32),
        "CancelIoEx": ([H, P], ctypes.c_int32),
        "SetHandleInformation": ([H, D, D], ctypes.c_int32),
        "CloseHandle": ([H], ctypes.c_int32),
        "LocalFree": ([P], P),
    }
    for name, (arguments, result) in definitions.items():
        function = getattr(api, name)
        function.argtypes, function.restype = arguments, result
    return api


def _timeout(value):
    if type(value) not in (int, float) or not 0 < value <= 30:
        fail()
    return value


def _creation_ready():
    with _CREATION_LOCK:
        if _CREATION_OWNERS:
            fail()


class MessagePipe:
    """Own original endpoints and a one-use child launch, never peer-operation authority."""

    def __init__(self, *, for_child=False):
        if type(for_child) is not bool:
            fail()
        self._lock = threading.RLock()
        self._api = self._server = self._client = self._descriptor = self._pending = None
        self._descriptor_owner = None
        self._handle_owners = {}
        self._acquisition_unknown = self._acquisition_pending = None
        self.closed, self._failed = False, False
        self._for_child, self._launch_attempted, self._child_owner = for_child, False, None
        try:
            _creation_ready()
            self._api = _api()
            security = WindowsSecurity()
            with defer_worker_interrupt(), _SECURITY_LOCK:
                _security_ready()
                owner = _SecurityResource(self._api, "local")
                self._descriptor_owner = owner  # Original output before allocation can run.
                converted = owner.acquire(
                    lambda output: (
                        security.api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                            "O:" + security.sid + "D:P(A;;GA;;;SY)(A;;GA;;;" + security.sid + ")",
                            1,
                            ctypes.byref(output),
                            None,
                        )
                    )
                )
                self._descriptor = owner.output.value
                if not converted or self._descriptor is None:
                    fail()
            attributes = Attributes(ctypes.sizeof(Attributes), self._descriptor, False)
            name = "\\\\.\\pipe\\maskproxy-message-" + secrets.token_hex(32)
            with defer_worker_interrupt():
                self._create_handle(
                    "server",
                    (name, 0x40080003, 0x0E, 1, 65536, 65536, 0, ctypes.byref(attributes)),
                )  # DUPLEX/FIRST_INSTANCE/OVERLAPPED; MESSAGE/READMODE/REJECT_REMOTE.
            self._start("connect", self._server)
            with defer_worker_interrupt():
                self._create_handle(
                    "client",
                    (
                        name,
                        0xC0000000,
                        0,
                        ctypes.byref(attributes),
                        3,
                        0x00110000 | (0 if for_child else 0x40000000),
                        None,
                    ),
                )  # OPEN_EXISTING/SQOS_IDENTIFICATION, async only for an in-process client.
            self._wait(5)
            self._release_pending()
            mode = D(2)  # PIPE_READMODE_MESSAGE; blocking semantics, asynchronous handles.
            if not self._api.SetNamedPipeHandleState(self._client, ctypes.byref(mode), None, None):
                fail()
            self._free_descriptor()
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                error.add_note("Original pipe cleanup remains unconfirmed.")
            self._raise(error)

    def _raise(self, error):
        if isinstance(
            error, (OSError, AttributeError, TypeError, ValueError, ctypes.ArgumentError)
        ):
            error = ClientError(
                "windows_message_pipe_unavailable",
                "The private Windows message transport is unavailable.",
            )
        if not self.closed:
            error.pipe_owner = self
        raise error from None

    def _create_handle(self, kind, arguments):
        with defer_worker_interrupt(), self._lock, _CREATION_LOCK:
            definitions = {
                "server": ("CreateNamedPipeW", 8),
                "client": ("CreateFileW", 7),
                "event": ("CreateEventW", 4),
            }
            if (
                type(kind) is not str
                or kind not in definitions
                or type(arguments) is not tuple
                or len(arguments) != definitions[kind][1]
                or self.closed
                or self._failed
            ):
                fail()
            _creation_ready()
            if kind == "event":
                target, attribute = self._pending, "event"
                if target is None or target.started or target.finished or target.event is not None:
                    fail()
            else:
                target, attribute = self, "_" + kind
                if getattr(target, attribute) is not None or self._launch_attempted:
                    fail()
            function = getattr(self._api, definitions[kind][0])
            self._acquisition_unknown = kind
            self._acquisition_pending = target if kind == "event" else None
            _CREATION_OWNERS.add(self)  # Before the synchronous creator may allocate.
            try:
                value = function(*arguments)
                if value is not None and (
                    type(value) is not int or not 0 <= value <= INVALID_HANDLE
                ):
                    fail()  # An unexpected result is not proof that nothing was created.
                valid = value not in (None, 0, INVALID_HANDLE)
                setattr(target, attribute, value if valid else None)
                self._acquisition_unknown = self._acquisition_pending = None
                _CREATION_OWNERS.discard(self)  # Only the original known result retires its marker.
                if not valid:
                    fail()
            except BaseException:
                self._failed = True
                raise

    def _start(self, kind, handle, raw=None):
        if self._pending is not None:
            fail()
        buffer = ctypes.create_string_buffer(raw if raw is not None else MAX_MESSAGE)
        pending = PendingIO(handle, kind, buffer, Overlapped())
        self._pending = pending  # Original event/buffer/OVERLAPPED owner before any native IO.
        with defer_worker_interrupt():
            self._create_handle("event", (None, True, False, None))
            pending.overlapped.event = pending.event
            count = D()
            pending.started = True
            if kind == "connect":
                ok = self._api.ConnectNamedPipe(handle, ctypes.byref(pending.overlapped))
            else:
                function = self._api.WriteFile if kind == "write" else self._api.ReadFile
                length = len(raw) if raw is not None else MAX_MESSAGE
                ok = function(
                    handle, buffer, length, ctypes.byref(count), ctypes.byref(pending.overlapped)
                )
            if not ok:
                status = ctypes.get_last_error()
                if status != 997:  # Only ERROR_IO_PENDING leaves an initial FALSE outstanding.
                    pending.finished, pending.error = True, status
                    fail()

    def _completion(self):
        pending = self._pending
        if pending is None:
            fail()
        if not pending.started or pending.finished:
            return True
        with defer_worker_interrupt():
            # Save the native result/error and ownership together before a returning
            # Python signal handler can call ctypes and replace its last-error slot.
            count = D()
            if self._api.GetOverlappedResult(
                pending.handle, ctypes.byref(pending.overlapped), ctypes.byref(count), False
            ):
                pending.finished, pending.count = True, count.value
                return True
            status = ctypes.get_last_error()
            if status == 996:  # ERROR_IO_INCOMPLETE: all original resources remain owned.
                return False
            if status in (
                995,
                234,
                109,
                232,
            ):  # ABORTED/MORE_DATA/BROKEN_PIPE/NO_DATA are terminal.
                pending.finished, pending.error = True, status
                return True
            fail()  # Unknown/invalid-handle is not a completion receipt; retain everything.

    def _wait(self, timeout):
        deadline = time.monotonic() + timeout
        while not self._completion():
            if time.monotonic() >= deadline:
                fail()
            time.sleep(0.005)
        if self._pending.error:
            fail()

    def _release_pending(self):
        if self._acquisition_unknown == "event":
            fail()  # Original pending context remains held even without a returned event value.
        pending = self._pending
        if pending is None:
            return
        if pending.started and not pending.finished:
            fail()
        if pending.event is not None:
            with defer_worker_interrupt():
                value = pending.event
                self._close_handle(value)
                pending.event = None
                del self._handle_owners[value]
        self._pending = None  # Buffer and OVERLAPPED released only after terminal IO/event close.

    def _cancel_pending(self):
        pending = self._pending
        if pending is None:
            return
        if pending.started and not pending.finished:
            with defer_worker_interrupt():
                ok = self._api.CancelIoEx(pending.handle, ctypes.byref(pending.overlapped))
                if not ok and ctypes.get_last_error() != 1168:  # NOT_FOUND can race completion.
                    fail()
            deadline = time.monotonic() + 5
            while not self._completion():
                if time.monotonic() >= deadline:
                    fail()
                time.sleep(0.005)
        self._release_pending()

    def _close_handle(self, value):
        with self._lock:
            try:
                aliases = (
                    self._client,
                    self._server,
                    None if self._pending is None else self._pending.event,
                )
                if type(value) is not int or not 0 < value < INVALID_HANDLE or value not in aliases:
                    fail()
                if (
                    self._pending is not None
                    and self._pending.started
                    and not self._pending.finished
                ):
                    fail()
                with defer_worker_interrupt(), _SECURITY_LOCK:
                    owner = self._handle_owners.get(value)
                    if owner is None:
                        owner = _SecurityResource(self._api, "handle")
                        self._handle_owners[value] = owner
                        owner.acquire(lambda output: setattr(output, "value", value))
                    if type(owner) is not _SecurityResource:
                        fail()
                    if not owner.closed and ctypes.cast(owner.output, P).value != value:
                        fail()
                    owner.close()  # A lost CloseHandle return never repeats this call.
                    if not owner.closed:
                        fail()
                    # Keep the closed original until its raw alias clears in the caller.
            except BaseException:
                self._failed = True
                raise

    def _free_descriptor(self):
        owner = self._descriptor_owner
        if owner is None:
            if self._descriptor is not None:
                fail()
            return
        if type(owner) is not _SecurityResource:
            fail()
        if not owner.closed and self._descriptor is not None:
            if self._descriptor != ctypes.cast(owner.output, P).value:
                fail()
        try:
            owner.close()  # Unknown result stays strongly owned and is never retried.
        except ClientError:
            fail()
        if not owner.closed:
            fail()
        self._descriptor = self._descriptor_owner = None

    def _transfer(self, kind, *, raw=None, timeout=5, client=False):
        _timeout(timeout)
        if kind not in ("read", "write") or type(client) is not bool:
            fail()
        if kind == "write" and (type(raw) is not bytes or not 1 <= len(raw) <= MAX_MESSAGE):
            fail()
        if kind == "read" and raw is not None:
            fail()
        if client and self._for_child:
            fail()  # Never use an OVERLAPPED operation on the synchronous child endpoint.
        with self._lock:
            if self.closed or self._failed or self._pending is not None:
                fail()
            try:
                self._start(kind, self._client if client else self._server, raw)
                self._wait(timeout)
                pending = self._pending
                length = len(raw) if kind == "write" else MAX_MESSAGE
                if not 1 <= pending.count <= length or (
                    kind == "write" and pending.count != length
                ):
                    fail()
                output = bytes(pending.buffer.raw[: pending.count]) if kind == "read" else None
                self._release_pending()
                return output
            except BaseException as error:
                self._failed = True  # Never resynchronize/reuse after an ambiguous/partial failure.
                try:
                    self._cancel_pending()
                except BaseException:
                    error.add_note("Original asynchronous pipe IO remains owned.")
                self._raise(error)

    def read_message(self, *, timeout=5):
        return self._transfer("read", timeout=timeout)

    def write_message(self, raw, *, timeout=5):
        self._transfer("write", raw=raw, timeout=timeout)

    @property
    def child_handle_argument(self):
        """Launch metadata only; the launcher must claim the exact live capability."""
        with self._lock:
            if (
                not self._for_child
                or self.closed
                or self._failed
                or self._launch_attempted
                or self._client is None
            ):
                fail()
            return str(self._client)

    def _claim_child(self, owner, command):
        from .vpn_process_windows import NativeWindowsProcess

        with self._lock:
            if type(owner) is not NativeWindowsProcess or type(command) is not tuple:
                fail()
            argument = self.child_handle_argument
            if (
                command.count("--msg-channel") != 1
                or command.index("--msg-channel") + 1 >= len(command)
                or command[command.index("--msg-channel") + 1] != argument
                or self._pending is not None
            ):
                fail()
            # A failed/unknown launch is never retried using this capability.
            self._launch_attempted, self._child_owner = True, owner
            try:
                with defer_worker_interrupt():
                    if not self._api.SetHandleInformation(self._client, 1, 1):
                        fail()
                return self._client
            except BaseException as error:
                self._raise(error)

    def _close_parent_client(self, owner):
        with self._lock:
            if self._child_owner is not owner or not self._launch_attempted:
                fail()
            try:
                if self._client is not None:
                    with defer_worker_interrupt():
                        value = self._client
                        original = self._handle_owners.get(value)
                        if original is not None and original.release_unknown:
                            fail()  # Even metadata must not touch a possibly reused raw value.
                        if original is None or not original.closed:
                            if not self._api.SetHandleInformation(value, 1, 0):
                                fail()
                        self._close_handle(value)
                        if not self._handle_owners[value].closed:
                            fail()
                        self._client = None
                        del self._handle_owners[value]
            except BaseException as error:
                self._raise(error)

    def close(self):
        with self._lock:
            if self.closed:
                return
            try:
                if self._child_owner is not None and self._child_owner.closed is not True:
                    fail()  # Retire the exact original Job/child before touching its channel.
                self._failed = True
                self._cancel_pending()
                # No endpoint closes while an operation/buffer might still be referenced by the OS.
                for name in ("_client", "_server"):
                    value = getattr(self, name)
                    if value is not None:
                        with defer_worker_interrupt():
                            self._close_handle(value)
                            setattr(self, name, None)
                            del self._handle_owners[value]
                self._free_descriptor()
                if self._acquisition_unknown is not None:
                    fail()  # Missing aliases do not prove that a synchronous creator had no effect.
                self._child_owner = None
                self.closed = True
            except BaseException as error:
                self._raise(error)
