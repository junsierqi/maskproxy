"""One original native AppID allocation; path/bytes are data, never file approval.

Native RPC and OS allocation need a separately bounded approved worker. A
trusted successful OS blob is dereferenced; this is not an arbitrary-pointer
validator or a hostile same-process sandbox. No filtering engine is opened.
"""

import ctypes
import os
import threading
from dataclasses import dataclass, field
from functools import lru_cache

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import local_windows_path
from .windows_wfp_session import _identity

MAX_BYTES = 2048
_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError("windows_app_id_unavailable", "The application identifier is unavailable.")


def _path(value):
    if type(value) is not str or not 4 <= len(value) <= 512:
        fail()
    try:
        value.encode("utf8")
        path = local_windows_path(value)
        if (
            str(path) != value
            or path.suffix.lower() != ".exe"
            or any(sum(2 if ord(c) > 0xFFFF else 1 for c in part) > 255 for part in path.parts[1:])
        ):
            fail()
    except (ClientError, UnicodeError):
        fail()
    return value


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_Blob) != 16
        or ctypes.alignment(_Blob) != 8
        or _Blob.data.offset != 8
    ):
        fail()
    try:
        api = ctypes.WinDLL("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        api.FwpmGetAppIdFromFileName0.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        api.FwpmGetAppIdFromFileName0.restype = ctypes.c_uint32
        api.FwpmFreeMemory0.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        api.FwpmFreeMemory0.restype = None
        return api
    except (OSError, AttributeError):
        fail()


@dataclass(frozen=True, slots=True)
class ApplicationId:
    path: str
    data: bytes

    def __post_init__(self):
        _path(self.path)
        if type(self.data) is not bytes or not 1 <= len(self.data) <= MAX_BYTES:
            fail()


@dataclass(slots=True)
class _Output:
    pointer: object = field(default_factory=ctypes.c_void_p)
    api: object = None
    attempted: bool = False
    owned: bool = False
    free_attempted: bool = False
    freed: bool = False


class ApplicationIdFromPath:
    """One consumed Get/free pair with original ownership retained on every error."""

    def __init__(self, path):
        _path(path)
        if (
            type(self) is not ApplicationIdFromPath
            or hasattr(self, "closed")
            or os.name != "nt"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or threading.current_thread() is not threading.main_thread()
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            self.closed = self._identity_uncertain = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self._actor = self._result = self._retired = self._first_error = None
            self._phase, self._errors = "initializing", {}
            output = _Output()
            _OWNERS[self] = output
            try:
                with defer_worker_interrupt():
                    self._actor = _identity()
                    output.api = _api()
                    self._phase = "get"
                    self._check(output)
                    output.attempted = True
                    status = output.api.FwpmGetAppIdFromFileName0(
                        path, ctypes.byref(output.pointer)
                    )
                    if type(status) is not int or status != 0 or not output.pointer.value:
                        fail()  # Unknown native status never grants read/free authority.
                    output.owned = True
                    self._phase = "copy"
                    self._check(output)
                    blob = ctypes.cast(output.pointer, ctypes.POINTER(_Blob)).contents
                    size, address = blob.size, blob.data
                    if not 1 <= size <= MAX_BYTES or not address:
                        fail()
                    data = ctypes.string_at(address, size)
                    if type(data) is not bytes or len(data) != size:
                        fail()
                    self._free(output)
                    self._result = ApplicationId(path, data)
                    self._retired = output
                    self.closed = True
                    self._phase = "closed"
                    del _OWNERS[self]
            except BaseException as error:
                _OWNERS.setdefault(self, output)
                self._remember(error)
                if output.owned and not output.free_attempted and not output.freed:
                    try:
                        self._free(output)
                    except BaseException as cleanup:
                        self._remember(cleanup)
                        error.cleanup_error = cleanup
                error.wfp_app_id_owner = self
                raise

    def _remember(self, error):
        if self._first_error is None:
            self._first_error = error
        self._errors.setdefault(self._phase, error)

    def _caller(self):
        if (
            type(self) is not ApplicationIdFromPath
            or os.getpid() != self._pid
            or threading.current_thread() is not self._thread
        ):
            fail()

    def _check(self, output):
        self._caller()
        if self._identity_uncertain or _OWNERS.get(self) is not output:
            fail()
        try:
            if self._actor is None or _identity() != self._actor:
                fail()
        except BaseException:
            self._identity_uncertain = True
            raise

    def _free(self, output):
        self._phase = "free"
        self._check(output)
        if (
            output.owned is not True
            or output.free_attempted
            or output.freed
            or type(output.pointer) is not ctypes.c_void_p
            or not output.pointer.value
        ):
            fail()
        output.free_attempted = True
        result = output.api.FwpmFreeMemory0(ctypes.byref(output.pointer))
        if result is not None:
            fail()  # Declared void; status aliases are not release proof.
        output.pointer.value = None  # Retire our slot, not a documented API guarantee.
        output.freed = True

    @property
    def observation(self):
        with _LOCK:
            self._caller()
            if (
                self.closed is not True
                or self._first_error is not None
                or type(self._retired) is not _Output
                or self._retired.freed is not True
                or self._retired.pointer.value is not None
                or type(self._result) is not ApplicationId
            ):
                fail()
            return self._result
