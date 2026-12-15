"""Inactive original WFP engine lifetime; no filters or network mutation APIs."""

import ctypes
import json
import os
import threading
import uuid
from functools import lru_cache
from types import SimpleNamespace

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .process_identity import process_identity, valid_record
from .windows_interface_ids import Guid

_OWNERS = set()
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_session_unavailable",
        "The original Windows filtering session is unavailable.",
    ) from None


class _DisplayData(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("description", ctypes.c_void_p)]


class _Session(ctypes.Structure):
    _fields_ = [
        ("sessionKey", Guid),
        ("displayData", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("txnWaitTimeoutInMSec", ctypes.c_uint32),
        ("processId", ctypes.c_uint32),
        ("sid", ctypes.c_void_p),
        ("username", ctypes.c_void_p),
        ("kernelMode", ctypes.c_int32),
    ]


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_Session) != 72
        or ctypes.alignment(_Session) != 8
    ):
        fail()
    try:
        fwp = ctypes.WinDLL("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        security = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
        fwp.FwpmEngineOpen0.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(_Session),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        fwp.FwpmEngineOpen0.restype = ctypes.c_uint32
        fwp.FwpmEngineClose0.argtypes = [ctypes.c_void_p]
        fwp.FwpmEngineClose0.restype = ctypes.c_uint32
        kernel.GetCurrentThread.argtypes = []
        kernel.GetCurrentThread.restype = ctypes.c_void_p
        kernel.GetCurrentThreadId.argtypes = []
        kernel.GetCurrentThreadId.restype = ctypes.c_uint32
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel.CloseHandle.restype = ctypes.c_int32
        security.OpenThreadToken.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        security.OpenThreadToken.restype = ctypes.c_int32
        return SimpleNamespace(fwp=fwp, kernel=kernel, security=security)
    except (OSError, AttributeError):
        fail()


def _identity():
    value = process_identity(os.getpid())
    if not valid_record(value) or not value["boot"].startswith("win-system-v1:"):
        fail()
    return json.dumps(value, sort_keys=True).encode("ascii")


class WfpSession:
    """An original dynamic engine context, never a reconstructible handle authority.

    This component has no filter methods. Native RPC calls have no worker deadline
    here; the transaction wait field does not provide one. Activation needs its
    own bounded worker and original-child retirement integration.
    """

    def __init__(self):
        if (
            type(self) is not WfpSession
            or os.name != "nt"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or threading.current_thread() is not threading.main_thread()
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            self.closed = False
            self._phase = "initializing"
            self._engine = ctypes.c_void_p()
            self._token = ctypes.c_void_p()
            self._failure = None
            self._resource_failure = None
            self._engine_open_attempted = self._engine_open_confirmed = False
            _OWNERS.add(self)  # Retain even nested native-reference errors.
            try:
                with defer_worker_interrupt():
                    self._api = _api()
                    self._identity = _identity()
                    self._thread = self._api.kernel.GetCurrentThreadId()
                    if type(self._thread) is not int or not 0 < self._thread < 2**32:
                        fail()
                    self._nonimpersonated()
                    self._session = _Session()
                    self._label = ctypes.create_unicode_buffer("Maskproxy device network session")
                    self._session.displayData.name = ctypes.cast(self._label, ctypes.c_void_p).value
                    self._session.sessionKey = Guid.from_buffer_copy(uuid.uuid4().bytes_le)
                    self._session.flags = 1  # FWPM_SESSION_FLAG_DYNAMIC, no reserved flags.
                    self._session.txnWaitTimeoutInMSec = 1000  # Not a native RPC deadline.
                    self._phase = "open-uncertain"
                    self._engine_open_attempted = True
                    status = self._api.fwp.FwpmEngineOpen0(
                        None, 10, None, ctypes.byref(self._session), ctypes.byref(self._engine)
                    )
                    if type(status) is not int or status != 0 or not self._engine.value:
                        fail()
                    self._engine_open_confirmed = True
                    self._phase = "ready"
                    self._check_identity()
            except BaseException as error:
                self._raise(error)

    def _raise(self, error):
        if self._phase not in ("ready", "closed") and self._resource_failure is None:
            # Later rejected close attempts must not replace nested native owners.
            self._resource_failure = error
        self._failure = error
        error.wfp_session_owner = self
        error.wfp_retired = self.closed
        raise error

    @property
    def engine_open_attempted(self):
        """Readonly lifetime data, not permission to adopt or close a context."""
        if type(self) is not WfpSession or type(self._engine_open_attempted) is not bool:
            fail()
        return self._engine_open_attempted

    @property
    def engine_open_confirmed(self):
        """True only after this original EngineOpen returned exact0/non-null."""
        if type(self) is not WfpSession or type(self._engine_open_confirmed) is not bool:
            fail()
        return self._engine_open_confirmed

    def _nonimpersonated(self):
        self._phase = "token-uncertain"
        thread = self._api.kernel.GetCurrentThread()
        if thread != ctypes.c_void_p(-2).value:
            fail()
        opened = self._api.security.OpenThreadToken(thread, 8, 1, ctypes.byref(self._token))
        code = ctypes.get_last_error()
        if type(opened) is not int or opened not in (0, 1):
            fail()
        if opened:
            if not self._token.value:
                fail()
            closed = self._api.kernel.CloseHandle(self._token)
            if type(closed) is not int or closed != 1:
                fail()
            self._token.value = None
            # A known closed query token and no engine permit retiring the empty object.
            self.closed = True
            self._phase = "closed"
            _OWNERS.remove(self)
            fail()  # EngineOpen is explicitly non-impersonated only.
        if code != 1008 or self._token.value:  # ERROR_NO_TOKEN, not an arbitrary error.
            fail()

    def _check_identity(self):
        thread = self._api.kernel.GetCurrentThreadId()
        if (
            threading.current_thread() is not threading.main_thread()
            or type(thread) is not int
            or thread != self._thread
        ):
            fail()
        try:
            if _identity() != self._identity:
                fail()
        except BaseException:
            self._phase = "owner-uncertain"
            raise

    def close(self):
        with _LOCK:
            if self.closed:
                return
            try:
                if self not in _OWNERS or self._phase != "ready":
                    fail()
                self._check_identity()
                with defer_worker_interrupt():
                    self._phase = "close-uncertain"
                    status = self._api.fwp.FwpmEngineClose0(self._engine)
                    if type(status) is not int or status != 0:
                        fail()
                    self._engine.value = None
                    self._phase = "closed"
                    self.closed = True
                    _OWNERS.remove(self)
            except BaseException as error:
                self._raise(error)


def _closed_engine_state(engine):
    """Observe a retained original, without lookup, native calls or adoption.

    True means an opened context is known closed; false means a known empty
    closed session whose engine-open call was never attempted. Unknown/mixed
    state refuses rather than becoming a false native close witness.
    """
    if (
        type(engine) is not WfpSession
        or getattr(engine, "closed", None) is not True
        or getattr(engine, "_phase", None) != "closed"
        or type(getattr(engine, "_engine", None)) is not ctypes.c_void_p
        or engine._engine.value is not None
        or type(getattr(engine, "_token", None)) is not ctypes.c_void_p
        or engine._token.value is not None
    ):
        fail()
    attempted, confirmed = engine.engine_open_attempted, engine.engine_open_confirmed
    if attempted is not confirmed:
        fail()
    return confirmed
