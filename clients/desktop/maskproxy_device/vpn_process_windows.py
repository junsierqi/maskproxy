"""Create a child in its kill-on-close Job, before its first instruction."""

import ctypes
import os
import re
import subprocess
import time
from ctypes import wintypes as w
from dataclasses import asdict, dataclass

from .errors import ClientError
from .private_storage import local_windows_path
from .vpn_runtime_windows import defer_interrupt

_IDENTITY_RELEASE_OWNERS = set()  # Original allocation owners survive remapped exceptions.


class BasicLimits(ctypes.Structure):
    _fields_ = [
        ("process_time", ctypes.c_longlong),
        ("job_time", ctypes.c_longlong),
        ("flags", w.DWORD),
        ("minimum", ctypes.c_size_t),
        ("maximum", ctypes.c_size_t),
        ("active", w.DWORD),
        ("affinity", ctypes.c_size_t),
        ("priority", w.DWORD),
        ("scheduling", w.DWORD),
    ]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("basic", BasicLimits),
        ("io", ctypes.c_ulonglong * 6),
        ("memory", ctypes.c_size_t * 4),
    ]


class Attributes(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", w.BOOL)]


class Startup(ctypes.Structure):
    _fields_ = [
        ("size", w.DWORD),
        ("reserved", w.LPWSTR),
        ("desktop", w.LPWSTR),
        ("title", w.LPWSTR),
        ("x", w.DWORD),
        ("y", w.DWORD),
        ("width", w.DWORD),
        ("height", w.DWORD),
        ("chars_x", w.DWORD),
        ("chars_y", w.DWORD),
        ("fill", w.DWORD),
        ("flags", w.DWORD),
        ("show", w.WORD),
        ("reserved_size", w.WORD),
        ("reserved_data", ctypes.c_void_p),
        ("stdin", w.HANDLE),
        ("stdout", w.HANDLE),
        ("stderr", w.HANDLE),
    ]


class StartupEx(ctypes.Structure):
    _fields_ = [("startup", Startup), ("attributes", ctypes.c_void_p)]


class ProcessInformation(ctypes.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


class JobAccounting(ctypes.Structure):
    _fields_ = [
        ("user_time", ctypes.c_int64),
        ("kernel_time", ctypes.c_int64),
        ("period_user_time", ctypes.c_int64),
        ("period_kernel_time", ctypes.c_int64),
        ("page_faults", ctypes.c_uint32),
        ("total_processes", ctypes.c_uint32),
        ("active_processes", ctypes.c_uint32),
        ("terminated_processes", ctypes.c_uint32),
    ]


class JobCompletionPort(ctypes.Structure):
    _fields_ = [("key", ctypes.c_void_p), ("port", w.HANDLE)]


def identity_unavailable():
    raise ClientError(
        "windows_child_identity_unavailable", "The original Windows child identity is unavailable."
    ) from None


@dataclass(frozen=True, slots=True, repr=False)
class ChildIdentity:
    """Finite private observation, never ongoing liveness or operation authority."""

    pid: int
    boot: str
    start: str
    owner: str
    executable: str

    def as_record(self):
        return asdict(self)


@dataclass(frozen=True, slots=True, repr=False)
class ResumeReceipt:
    """Observed primary-thread transition only, never operation authorization."""

    identity: ChildIdentity
    previous_count: int


def _checked_identity(value):
    if (
        type(value) is not ChildIdentity
        or type(value.pid) is not int
        or not 1 < value.pid < 2**31
        or any(
            type(item) is not str
            for item in (value.boot, value.start, value.owner, value.executable)
        )
        or re.fullmatch(r"[1-9][0-9]{0,19}", value.start) is None
        or int(value.start) >= 2**64
        or re.fullmatch(r"win-system-v1:[1-9][0-9]{0,19}", value.boot) is None
        or int(value.boot.split(":")[1]) >= 2**64
        or re.fullmatch(r"S-[0-9]+(?:-[0-9]+){2,17}", value.owner) is None
        or len(value.owner) > 128
        or len(value.executable) > 4096
    ):
        identity_unavailable()
    try:
        if str(local_windows_path(value.executable)) != value.executable:
            identity_unavailable()
    except (OSError, ValueError, TypeError, ClientError):
        identity_unavailable()
    return value


def resume_unavailable():
    raise ClientError(
        "windows_child_resume_uncertain", "The original Windows child could not be resumed safely."
    ) from None


def _identity_api():
    api = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    p, d, h = ctypes.c_void_p, w.DWORD, w.HANDLE
    definitions = {
        "OpenProcessToken": ([h, d, ctypes.POINTER(h)], w.BOOL),
        "GetTokenInformation": ([h, d, p, d, ctypes.POINTER(d)], w.BOOL),
        "ConvertSidToStringSidW": ([p, ctypes.POINTER(w.LPWSTR)], w.BOOL),
    }
    for name, (arguments, result) in definitions.items():
        function = getattr(api, name)
        function.argtypes, function.restype = arguments, result
    return api


def _identity_supported():
    return os.name == "nt" and ctypes.sizeof(ctypes.c_void_p) == 8


class NativeWindowsProcess:
    def __init__(
        self,
        command,
        environment,
        *,
        capture_output=False,
        message_pipe=None,
        start_suspended=False,
    ):
        if _IDENTITY_RELEASE_OWNERS:
            # Do not attach another child's cleanup_owner to this new constructor.
            identity_unavailable()
        if type(capture_output) is not bool:
            raise ValueError("Invalid native output mode")
        if type(start_suspended) is not bool or (start_suspended and message_pipe is None):
            raise ValueError("Invalid suspended child mode")
        if message_pipe is not None:
            from .windows_message_pipe import MessagePipe

            if (
                type(message_pipe) is not MessagePipe
                or type(command) not in (list, tuple)
                or not 1 <= len(command) <= 64
                or any(
                    type(arg) is not str or not arg or "\0" in arg or len(arg) > 4096
                    for arg in command
                )
                or sum(map(len, command)) > 16384
            ):
                raise ValueError("Invalid native message channel")
            command = tuple(command)  # Do not retain a caller-mutable argument list across claim.
        self.api = a = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        p, size = ctypes.c_void_p, ctypes.c_size_t
        definitions = {
            "CreateJobObjectW": ([p, w.LPCWSTR], w.HANDLE),
            "SetInformationJobObject": ([w.HANDLE, ctypes.c_int, p, w.DWORD], w.BOOL),
            "CreatePipe": (
                [ctypes.POINTER(w.HANDLE), ctypes.POINTER(w.HANDLE), p, w.DWORD],
                w.BOOL,
            ),
            "SetHandleInformation": ([w.HANDLE, w.DWORD, w.DWORD], w.BOOL),
            "CreateFileW": ([w.LPCWSTR, w.DWORD, w.DWORD, p, w.DWORD, w.DWORD, w.HANDLE], w.HANDLE),
            "InitializeProcThreadAttributeList": (
                [p, w.DWORD, w.DWORD, ctypes.POINTER(size)],
                w.BOOL,
            ),
            "UpdateProcThreadAttribute": ([p, w.DWORD, size, p, size, p, p], w.BOOL),
            "DeleteProcThreadAttributeList": ([p], None),
            "CreateProcessW": (
                [w.LPCWSTR, w.LPWSTR, p, p, w.BOOL, w.DWORD, p, w.LPCWSTR, p, p],
                w.BOOL,
            ),
            "GetExitCodeProcess": ([w.HANDLE, ctypes.POINTER(w.DWORD)], w.BOOL),
            "WaitForSingleObject": ([w.HANDLE, w.DWORD], w.DWORD),
            "TerminateJobObject": ([w.HANDLE, w.UINT], w.BOOL),
            "QueryInformationJobObject": (
                [w.HANDLE, ctypes.c_int, p, w.DWORD, ctypes.POINTER(w.DWORD)],
                w.BOOL,
            ),
            "GetSystemWindowsDirectoryW": ([w.LPWSTR, w.UINT], w.UINT),
            "CreateIoCompletionPort": ([w.HANDLE, w.HANDLE, size, w.DWORD], w.HANDLE),
            "GetQueuedCompletionStatus": (
                [
                    w.HANDLE,
                    ctypes.POINTER(w.DWORD),
                    ctypes.POINTER(size),
                    ctypes.POINTER(p),
                    w.DWORD,
                ],
                w.BOOL,
            ),
            "OpenProcess": ([w.DWORD, w.BOOL, w.DWORD], w.HANDLE),
            "GetCurrentProcess": ([], w.HANDLE),
            "ResumeThread": ([w.HANDLE], w.DWORD),
            "GetProcessId": ([w.HANDLE], w.DWORD),
            "GetProcessTimes": ([w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)], w.BOOL),
            "QueryFullProcessImageNameW": (
                [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)],
                w.BOOL,
            ),
            "LocalFree": ([p], p),
            "CloseHandle": ([w.HANDLE], w.BOOL),
        }
        for name, (arguments, result) in definitions.items():
            getattr(a, name).argtypes = arguments
            getattr(a, name).restype = result
        self.job, self.handle, self.stdin, self.stdout = None, None, None, None
        self.primary_thread = None
        self.suspended, self.resume_attempted = start_suspended, False
        self.resume_result = self.resume_error = None
        self.message_pipe = message_pipe
        self.port = self.pending_new = self.tracking_error = None
        self.members = {}
        self.observed_children = 0
        self.pid = None
        self.closed, self.closing, self.exit_confirmed = False, False, False
        self.job_terminated = self.job_drained = False
        self.exit_code = None
        self.job_empty_before_close = False
        self.auxiliary = []
        self._identity_allocations = []
        self._identity_release_unknown = set()
        creation_error = None
        child_read, parent_write, null = w.HANDLE(), w.HANDLE(), None
        parent_read, child_write = w.HANDLE(), w.HANDLE()
        attribute_list = None
        initialized = False
        try:
            environment = self._environment(environment)
            self.job = a.CreateJobObjectW(None, None)  # noninherited and unnamed
            if not self.job:
                raise OSError("job")
            limits = ExtendedLimits()
            limits.basic.flags = 0x2000  # KILL_ON_JOB_CLOSE; no breakaway.
            if not a.SetInformationJobObject(
                self.job, 9, ctypes.byref(limits), ctypes.sizeof(limits)
            ):
                raise OSError("job limits")
            self.port = a.CreateIoCompletionPort(ctypes.c_void_p(-1).value, None, 0, 1)
            if not self.port:
                raise OSError("owned job completion port")
            association = JobCompletionPort(0x4D504A31, self.port)
            if not a.SetInformationJobObject(
                self.job, 7, ctypes.byref(association), ctypes.sizeof(association)
            ):
                raise OSError("owned job completion association")
            attributes = Attributes(ctypes.sizeof(Attributes), None, True)
            if not a.CreatePipe(
                ctypes.byref(child_read), ctypes.byref(parent_write), ctypes.byref(attributes), 0
            ):
                raise OSError("pipe")
            self.auxiliary.extend((child_read.value, parent_write.value))
            if not a.SetHandleInformation(parent_write, 1, 0):
                raise OSError("inheritance")
            if capture_output:
                if not a.CreatePipe(
                    ctypes.byref(parent_read),
                    ctypes.byref(child_write),
                    ctypes.byref(attributes),
                    0,
                ):
                    raise OSError("output pipe")
                self.auxiliary.extend((parent_read.value, child_write.value))
                if not a.SetHandleInformation(parent_read, 1, 0):
                    raise OSError("output inheritance")
            null = a.CreateFileW("NUL", 0x40000000, 3, ctypes.byref(attributes), 3, 0, None)
            if null == ctypes.c_void_p(-1).value:
                null = None
                raise OSError("null output")
            self.auxiliary.append(null)
            needed = size()
            a.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(needed))
            if not 0 < needed.value <= 65536:
                raise OSError("attribute size")
            buffer = ctypes.create_string_buffer(needed.value)
            attribute_list = ctypes.cast(buffer, p)
            if not a.InitializeProcThreadAttributeList(attribute_list, 2, 0, ctypes.byref(needed)):
                raise OSError("attributes")
            initialized = True
            jobs = (w.HANDLE * 1)(self.job)
            inherited = [child_read.value, null]
            if capture_output:
                inherited.append(child_write.value)
            if message_pipe is not None:
                inherited.append(message_pipe._claim_child(self, command))
            handles = (w.HANDLE * len(inherited))(*inherited)
            self._attribute(attribute_list, 0x2000D, jobs)
            self._attribute(attribute_list, 0x20002, handles)
            startup = StartupEx()
            startup.startup.size = ctypes.sizeof(startup)
            startup.startup.flags = 0x101  # USESTDHANDLES | USESHOWWINDOW
            startup.startup.show = 0
            startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = (
                child_read.value,
                child_write.value if capture_output else null,
                null,
            )
            startup.attributes = attribute_list
            command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
            environment_block = ctypes.create_unicode_buffer(
                "\0".join(
                    f"{k}={v}"
                    for k, v in sorted(environment.items(), key=lambda item: item[0].lower())
                )
                + "\0\0"
            )
            information = ProcessInformation()
            # JOB_LIST assignment is part of CreateProcess. No AssignJob,
            # suspension/assignment/resume window, or fallback exists.
            with defer_interrupt():
                if not a.CreateProcessW(
                    command[0],
                    command_line,
                    None,
                    None,
                    True,
                    0x08080400 | (4 if start_suspended else 0),
                    environment_block,
                    os.path.dirname(command[0]),
                    ctypes.byref(startup),
                    ctypes.byref(information),
                ):
                    raise OSError("guarded process creation")
                self.handle, self.pid = information.process, information.pid
                if start_suspended:
                    self.primary_thread = information.thread
                else:
                    self.auxiliary.append(information.thread)
            if message_pipe is not None:
                message_pipe._close_parent_client(self)
            import msvcrt

            descriptor = msvcrt.open_osfhandle(parent_write.value, os.O_WRONLY | os.O_BINARY)
            self.auxiliary.remove(parent_write.value)  # ownership transferred to descriptor
            parent_write = w.HANDLE()
            try:
                self.stdin = os.fdopen(descriptor, "wb", buffering=0)
            except BaseException:
                os.close(descriptor)
                raise
            if capture_output:
                descriptor = msvcrt.open_osfhandle(parent_read.value, os.O_RDONLY | os.O_BINARY)
                self.auxiliary.remove(parent_read.value)
                parent_read = w.HANDLE()
                try:
                    self.stdout = os.fdopen(descriptor, "rb", buffering=0)
                except BaseException:
                    os.close(descriptor)
                    raise
        except BaseException as error:
            creation_error = error
        finally:
            if initialized:
                a.DeleteProcThreadAttributeList(attribute_list)
            try:
                self._close_auxiliary()
            except BaseException as error:
                if creation_error is None:
                    creation_error = error
        if creation_error is not None:
            try:
                self.close()
            except BaseException:
                creation_error.add_note("Native process cleanup could not be confirmed.")
            if not self.closed:
                creation_error.cleanup_owner = self
            raise creation_error

    def _environment(self, environment):
        buffer = ctypes.create_unicode_buffer(32768)
        length = self.api.GetSystemWindowsDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer) or length != len(buffer.value):
            raise OSError("native system directory unavailable")
        directory = buffer.value
        if len(directory) == 2 and directory[1] == ":":
            directory += "\\"  # Documented root-drive Windows installation.
        try:
            native = str(local_windows_path(directory))
        except ClientError:
            raise OSError("native system directory invalid") from None
        normalized = {
            key: value
            for key, value in environment.items()
            if key.casefold() not in {"systemroot", "windir"}
        }
        normalized.update(SystemRoot=native, WINDIR=native)
        return normalized

    def _job_accounting(self):
        accounting, length = JobAccounting(), w.DWORD()
        if (
            not self.api.QueryInformationJobObject(
                self.job,
                1,
                ctypes.byref(accounting),
                ctypes.sizeof(accounting),
                ctypes.byref(length),
            )
            or length.value != ctypes.sizeof(accounting)
            or accounting.active_processes > accounting.total_processes
            or accounting.terminated_processes > accounting.total_processes
            or (self.pid is not None and accounting.total_processes < 1)
        ):
            raise OSError("owned job state unconfirmed")
        return accounting

    def _drain_job(self):
        if self.job_drained:
            return
        deadline = time.monotonic() + 5
        if not self.job_terminated:
            self.job_empty_before_close = False
            # This is independent of the post-TerminateJob drain below.
            # Failure supplies no natural-exit receipt and never bypasses
            # ordinary hard close or its mandatory accounting checks.
            if type(self.exit_code) is int and self.exit_code == 0:
                natural_deadline = min(deadline, time.monotonic() + 1)
                while True:
                    try:
                        self._pump_job()
                        before = self._job_accounting()
                        if before.active_processes == 0:
                            self.job_empty_before_close = True
                            break
                        remaining = natural_deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        time.sleep(min(0.005, remaining))
                    except OSError:
                        self.job_empty_before_close = False
                        break
            if not self.api.TerminateJobObject(self.job, 99):
                raise OSError("owned job termination unconfirmed")
            self.job_terminated = True
        while True:
            self._pump_job()
            if self.handle and not self.exit_confirmed:
                wait = self.api.WaitForSingleObject(self.handle, 0)
                if wait == 0:
                    self.exit_confirmed = True
                elif wait != 258:
                    raise OSError("owned process exit unconfirmed")
            accounting = self._job_accounting()
            known = (self.pid is not None) + self.observed_children
            if (
                accounting.active_processes == 0
                and accounting.total_processes == known
                and (self.handle is None or self.exit_confirmed)
                and not self.members
                and self.pending_new is None
            ):
                self.job_drained = True
                return
            if time.monotonic() >= deadline:
                raise OSError("owned job exit unconfirmed")
            time.sleep(0.01)

    def _reap_members(self):
        for pid, handle in tuple(self.members.items()):
            with defer_interrupt():
                result = self.api.WaitForSingleObject(handle, 0)
                if result == 0:
                    if not self.api.CloseHandle(handle):
                        raise OSError("owned child handle close")
                    del self.members[pid]
                elif result != 258:
                    raise OSError("owned child exit unconfirmed")

    def _track_pending(self):
        if self.pending_new is None:
            return
        pid = self.pending_new
        with defer_interrupt():
            if pid in self.members:
                self.tracking_error = OSError("owned job creation notification repeated")
                raise self.tracking_error
            # Wait-only handles cannot signal a numerically reused PID. If the
            # identifier already belongs to a replacement, waiting can only
            # conservatively delay cleanup; it cannot terminate that process.
            handle = self.api.OpenProcess(0x100000, False, pid)
            if not handle:
                if ctypes.get_last_error() != 87:
                    raise OSError("owned child handle unavailable")
                # Only invalid positive process ID establishes object absence.
            else:
                self.members[pid] = handle
            self.observed_children += 1
            self.pending_new = None

    def _pump_job(self):
        if self.tracking_error is not None:
            raise self.tracking_error
        if not self.port:
            return  # Constructor may have failed before any process creation.
        self._reap_members()
        for _index in range(128):
            if len(self.members) >= 64:
                break  # Pending event remains owned; close will kill and reap.
            self._track_pending()
            message, key, value = w.DWORD(), ctypes.c_size_t(), ctypes.c_void_p()
            with defer_interrupt():
                result = self.api.GetQueuedCompletionStatus(
                    self.port,
                    ctypes.byref(message),
                    ctypes.byref(key),
                    ctypes.byref(value),
                    0,
                )
                if not result:
                    if ctypes.get_last_error() == 258 and value.value is None:
                        break
                    raise OSError("owned job notification unavailable")
                if key.value != 0x4D504A31 or message.value not in {4, 6, 7, 8}:
                    self.tracking_error = OSError("owned job notification invalid")
                    raise self.tracking_error
                if message.value == 6:
                    pid = value.value
                    if pid is None or not 0 < pid < 2**32:
                        self.tracking_error = OSError("owned job child identity invalid")
                        raise self.tracking_error
                    if pid != self.pid:
                        self.pending_new = pid
        if len(self.members) < 64:
            self._track_pending()
        self._reap_members()

    def _attribute(self, attributes, name, values):
        if not self.api.UpdateProcThreadAttribute(
            attributes, 0, name, values, ctypes.sizeof(values), None, None
        ):
            raise OSError("guarded process attributes")

    def poll(self):
        if self.closing or not self.handle:
            raise OSError("closed process")
        self._pump_job()
        result = self.api.WaitForSingleObject(self.handle, 0)
        if result == 258:
            return None
        if result != 0:
            raise OSError("process wait")
        code = w.DWORD()
        if not self.api.GetExitCodeProcess(self.handle, ctypes.byref(code)):
            raise OSError("process result")
        self.exit_code = code.value
        return code.value

    def _identity_created(self, handle):
        created, ended, kernel, user = (w.FILETIME() for _ in range(4))
        if not self.api.GetProcessTimes(
            handle,
            ctypes.byref(created),
            ctypes.byref(ended),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            identity_unavailable()
        value = (created.dwHighDateTime << 32) | created.dwLowDateTime
        if not 0 < value < 2**64:
            identity_unavailable()
        # Exit time is undefined for a live process; never inspect it as a liveness flag.
        return value

    def _identity_token_owner(self, api, handle):
        from .key_process import defer_worker_interrupt

        token = w.HANDLE()
        with defer_worker_interrupt():
            if not api.OpenProcessToken(handle, 8, ctypes.byref(token)) or not token.value:
                identity_unavailable()
            self.auxiliary.append(token.value)
        buffer, needed = ctypes.create_string_buffer(4096), w.DWORD()
        if not api.GetTokenInformation(
            token, 1, buffer, len(buffer), ctypes.byref(needed)
        ) or not ctypes.sizeof(ctypes.c_void_p) <= needed.value <= len(buffer):
            identity_unavailable()
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents
        begin, end = ctypes.addressof(buffer), ctypes.addressof(buffer) + needed.value
        if sid.value is None or not begin <= sid.value <= end - 8:
            identity_unavailable()
        header = ctypes.string_at(sid.value, 8)
        if header[0] != 1 or header[1] > 15 or sid.value + 8 + 4 * header[1] > end:
            identity_unavailable()
        text = w.LPWSTR()
        with defer_worker_interrupt():
            if not api.ConvertSidToStringSidW(sid, ctypes.byref(text)) or not text:
                identity_unavailable()
            self._identity_allocations.append(ctypes.cast(text, ctypes.c_void_p).value)
        value = text.value
        if type(value) is not str or re.fullmatch(r"S-[0-9]+(?:-[0-9]+){2,17}", value) is None:
            identity_unavailable()
        if len(value) > 128:
            identity_unavailable()
        return value

    def _close_identity_allocations(self):
        from .key_process import defer_worker_interrupt

        first = None
        for value in tuple(self._identity_allocations):
            try:
                with defer_worker_interrupt():
                    if value in self._identity_release_unknown:
                        identity_unavailable()
                    _IDENTITY_RELEASE_OWNERS.add(self)
                    self._identity_release_unknown.add(value)
                    result = self.api.LocalFree(value)
                    # Only an actual returned result distinguishes failure from
                    # a lost return after successful release. Unknown never retries.
                    self._identity_release_unknown.remove(value)
                    if result:
                        identity_unavailable()
                    self._identity_allocations.remove(value)
                    if not self._identity_allocations:
                        _IDENTITY_RELEASE_OWNERS.discard(self)
            except BaseException as error:
                if first is None:
                    first = error
        if first is not None:
            raise first

    def observe_identity(self, expected_executable):
        """Use the original live HANDLE, never reopen a saved child PID."""
        from .key_process import defer_worker_interrupt
        from .vpn_process import single_threaded

        try:
            expected = str(local_windows_path(expected_executable))
            if len(expected) > 4096:
                identity_unavailable()
        except (OSError, ValueError, TypeError, ClientError):
            identity_unavailable()
        try:
            if (
                not _identity_supported()
                or not single_threaded()
                or self.closed
                or self.closing
                or not self.handle
                or self.auxiliary
                or self._identity_allocations
                or type(self.pid) is not int
                or not 1 < self.pid < 2**31
            ):
                identity_unavailable()
            with defer_worker_interrupt():
                result, primary = None, None
                try:
                    if self.api.WaitForSingleObject(self.handle, 0) != 258:
                        identity_unavailable()
                    pid = self.api.GetProcessId(self.handle)
                    if type(pid) is not int or pid != self.pid:
                        identity_unavailable()
                    start = self._identity_created(self.handle)
                    count, image = w.DWORD(4096), ctypes.create_unicode_buffer(4096)
                    if (
                        not self.api.QueryFullProcessImageNameW(
                            self.handle, 0, image, ctypes.byref(count)
                        )
                        or not 0 < count.value < len(image)
                        or len(image.value) != count.value
                    ):
                        identity_unavailable()
                    # Exact lexical Win32 selector; no filesystem resolution or case folding.
                    executable = str(local_windows_path(image.value))
                    if executable != expected:
                        identity_unavailable()
                    api = _identity_api()
                    owner = self._identity_token_owner(api, self.handle)
                    current = self._identity_token_owner(api, self.api.GetCurrentProcess())
                    if owner != current:
                        identity_unavailable()
                    # Fixed System process lifetime is the existing trusted Windows boot contract.
                    # This fresh QUERY_LIMITED_INFORMATION handle is owned, not a saved child PID.
                    boot_handle = self.api.OpenProcess(0x1000, False, 4)
                    if not boot_handle:
                        identity_unavailable()
                    self.auxiliary.append(boot_handle)
                    boot = "win-system-v1:" + str(self._identity_created(boot_handle))
                    if (
                        self.api.GetProcessId(self.handle) != pid
                        or self.api.WaitForSingleObject(self.handle, 0) != 258
                    ):
                        identity_unavailable()
                    result = ChildIdentity(pid, boot, str(start), owner, executable)
                except BaseException as error:
                    primary = error
                try:
                    self._close_identity_allocations()
                except BaseException as error:
                    if primary is None:
                        primary = error
                    else:
                        primary.add_note(
                            "Original identity allocation cleanup remains unconfirmed."
                        )
                try:
                    self._close_auxiliary()
                except BaseException as error:
                    if primary is None:
                        primary = error
                    else:
                        primary.add_note("Original identity handle cleanup remains unconfirmed.")
                if primary is not None:
                    raise primary
                return result
        except BaseException as error:
            if isinstance(error, Exception):
                error = ClientError(
                    "windows_child_identity_unavailable",
                    "The original Windows child identity is unavailable.",
                )
            if not self.closed:
                error.cleanup_owner = self
            raise error from None

    def _close_auxiliary(self):
        first = None
        for handle in tuple(self.auxiliary):
            try:
                with defer_interrupt():
                    if not self.api.CloseHandle(handle):
                        raise OSError("owned auxiliary handle close")
                    self.auxiliary.remove(handle)
            except BaseException as error:
                if first is None:
                    first = error
        if first is not None:
            raise first

    def resume(self, expected):
        """One explicit primary-thread transition after fresh original identity checks."""
        from .key_process import defer_worker_interrupt
        from .vpn_process import single_threaded
        from .windows_message_pipe import MessagePipe

        _checked_identity(expected)
        try:
            pipe = self.message_pipe
            if (
                not _identity_supported()
                or not single_threaded()
                or self.closed
                or self.closing
                or not self.suspended
                or self.resume_attempted
                or not self.primary_thread
                or type(pipe) is not MessagePipe
                or pipe.closed
                or pipe._failed
                or not pipe._for_child
                or not pipe._launch_attempted
                or pipe._child_owner is not self
                or pipe._client is not None
                or pipe._pending is not None
                or self.auxiliary
                or self._identity_allocations
            ):
                resume_unavailable()
            with defer_worker_interrupt():
                observed = self.observe_identity(expected.executable)
                if observed != expected:
                    identity_unavailable()
                self.resume_attempted = True
                previous = self.api.ResumeThread(self.primary_thread)
                self.resume_result = previous
                if previous == 0xFFFFFFFF:
                    self.resume_error = ctypes.get_last_error()
                if type(previous) is not int or previous != 1:
                    resume_unavailable()  # No retry loop and no foreign suspension adoption.
                self.suspended = False
                if not self.api.CloseHandle(self.primary_thread):
                    resume_unavailable()
                self.primary_thread = None
                return ResumeReceipt(observed, previous)
        except BaseException as error:
            if isinstance(error, Exception):
                error = ClientError(
                    "windows_child_resume_uncertain",
                    "The original Windows child could not be resumed safely.",
                )
            if not self.closed:
                error.cleanup_owner = self
            raise error from None

    def close(self):
        if self.closed:
            return
        self.closing = True
        first = None
        for name in ("stdin", "stdout"):
            stream = getattr(self, name)
            if stream is not None:
                try:
                    try:
                        stream.close()
                    finally:
                        if stream.closed:
                            setattr(self, name, None)
                except BaseException as error:
                    if first is None:
                        first = error
        try:
            with defer_interrupt():
                if self.job:
                    self._drain_job()
                    if not self.api.CloseHandle(self.job):
                        raise OSError("owned job close")
                    self.job = None
                if self.port:
                    if not self.api.CloseHandle(self.port):
                        raise OSError("owned completion port close")
                    self.port = None
                if self.primary_thread is not None:
                    if not self.api.CloseHandle(self.primary_thread):
                        raise OSError("original primary thread handle close")
                    self.primary_thread = None
                if self.handle:
                    if not self.exit_confirmed:
                        if self.api.WaitForSingleObject(self.handle, 5000) != 0:
                            raise OSError("owned process exit unconfirmed")
                        self.exit_confirmed = True
                    if not self.api.CloseHandle(self.handle):
                        raise OSError("owned process handle close")
                    self.handle = None
                else:
                    self.exit_confirmed = True  # no child was created
        except BaseException as error:
            if first is None:
                first = error
        try:
            self._close_auxiliary()
        except BaseException as error:
            if first is None:
                first = error
        try:
            self._close_identity_allocations()
        except BaseException as error:
            if first is None:
                first = error
        self.closed = (
            self.exit_confirmed
            and not self.job
            and not self.handle
            and self.primary_thread is None
            and not self.port
            and not self.members
            and self.pending_new is None
            and self.stdin is None
            and self.stdout is None
            and not self.auxiliary
            and not self._identity_allocations
        )
        if first is not None:
            if not self.closed:
                first.cleanup_owner = self
            raise first


def normal_job_closed(value):
    """Observed leader exit0 and empty Job before our forced-close fallback.

    This is owned-process proof, not successful OS restoration or a receipt
    for arbitrary external service queues. All ordinary close checks still run.
    """
    return (
        isinstance(value, NativeWindowsProcess)
        and value.closed is True
        and value.exit_confirmed is True
        and value.job_drained is True
        and value.job_empty_before_close is True
        and type(value.exit_code) is int
        and value.exit_code == 0
    )
