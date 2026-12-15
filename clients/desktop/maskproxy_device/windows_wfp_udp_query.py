"""Exact-key read-only WFP observations; never policy ownership or cleanup authority.

Native RPC/free/close calls require a separately approved bounded Job. Only
internally returned objects from known successful Gets can be freed here.
"""

import ctypes
import os
import re
import threading
from dataclasses import dataclass, field
from functools import lru_cache

from . import windows_wfp_session as session
from .errors import ClientError
from .key_process import defer_worker_interrupt
from .windows_interface_ids import Guid

FILTER_NOT_FOUND = 0x80320003
SUBLAYER_NOT_FOUND = 0x80320007
_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_udp_query_unavailable", "The read-only UDP query is unavailable."
    )


def _key(value):
    if type(value) is not str or re.fullmatch("[a-f0-9]{32}", value) is None or value == "0" * 32:
        fail()
    return value


@lru_cache(maxsize=1)
def _api():
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8 or ctypes.sizeof(Guid) != 16:
        fail()
    try:
        api = ctypes.WinDLL("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        for name in ("FwpmFilterGetByKey0", "FwpmSubLayerGetByKey0"):
            function = getattr(api, name)
            function.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(Guid),
                ctypes.POINTER(ctypes.c_void_p),
            ]
            function.restype = ctypes.c_uint32
        api.FwpmFreeMemory0.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        api.FwpmFreeMemory0.restype = None
        return api
    except (OSError, AttributeError):
        fail()


@dataclass(frozen=True, slots=True)
class UdpKeyObservation:
    filter_key_le: str
    sublayer_key_le: str
    filter_absent: bool
    sublayer_absent: bool
    query_engine_closed: bool

    def __post_init__(self):
        _key(self.filter_key_le)
        _key(self.sublayer_key_le)
        if (
            type(self.filter_absent) is not bool
            or type(self.sublayer_absent) is not bool
            or self.query_engine_closed is not True
        ):
            fail()

    def value(self):
        return dict(
            filter_key_le=self.filter_key_le,
            sublayer_key_le=self.sublayer_key_le,
            filter_absent=self.filter_absent,
            sublayer_absent=self.sublayer_absent,
            query_engine_closed=True,
        )


@dataclass(slots=True)
class _Output:
    pointer: object = field(default_factory=ctypes.c_void_p)
    attempted: bool = False
    owned: bool = False
    free_attempted: bool = False
    freed: bool = False
    known: bool = False


@dataclass(slots=True)
class _Binding:
    engine: object = None
    api: object = None
    filter_key: object = None
    sublayer_key: object = None
    filter_output: _Output = field(default_factory=_Output)
    sublayer_output: _Output = field(default_factory=_Output)


class ReadOnlyUdpKeys:
    """One original query engine and two opaque outputs; no caller handles or retries."""

    def __init__(self, filter_key_le, sublayer_key_le):
        _key(filter_key_le)
        _key(sublayer_key_le)
        if (
            type(self) is not ReadOnlyUdpKeys
            or hasattr(self, "closed")
            or os.name != "nt"
            or threading.current_thread() is not threading.main_thread()
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            self.closed = self.engine_close_confirmed = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self._identity_uncertain = self._engine_close_attempted = False
            self._phase = "preparing"
            self._first_error = self._observation = self._retired = None
            self._errors = {}
            binding = _Binding()
            _OWNERS[self] = binding
            try:
                with defer_worker_interrupt():
                    binding.filter_key = Guid.from_buffer_copy(bytes.fromhex(filter_key_le))
                    binding.sublayer_key = Guid.from_buffer_copy(bytes.fromhex(sublayer_key_le))
                    self._phase = "api"
                    binding.api = _api()
                    binding.engine = session.WfpSession.__new__(session.WfpSession)
                    self._phase = "session"
                    binding.engine.__init__()
                    absent_filter = self._get(
                        binding,
                        binding.filter_output,
                        binding.filter_key,
                        binding.api.FwpmFilterGetByKey0,
                        FILTER_NOT_FOUND,
                        "filter",
                    )
                    absent_sub = self._get(
                        binding,
                        binding.sublayer_output,
                        binding.sublayer_key,
                        binding.api.FwpmSubLayerGetByKey0,
                        SUBLAYER_NOT_FOUND,
                        "sublayer",
                    )
                    self._close_engine(binding)
                    if self.engine_close_confirmed is not True or any(
                        not output.known
                        or output.pointer.value is not None
                        or (output.owned and not output.freed)
                        for output in (binding.filter_output, binding.sublayer_output)
                    ):
                        fail()
                    self._observation = UdpKeyObservation(
                        filter_key_le, sublayer_key_le, absent_filter, absent_sub, True
                    )
                    self._phase, self.closed, self._retired = "closed", True, binding
                    del _OWNERS[self]
            except BaseException as error:
                _OWNERS.setdefault(self, binding)  # Also retain an interrupted known retirement.
                self._remember(error)
                if not self._engine_close_attempted:
                    try:
                        self._close_engine(binding)
                    except BaseException as cleanup:
                        self._remember(cleanup)
                        error.cleanup_error = cleanup
                error.wfp_udp_query_owner = self
                error.wfp_udp_query_engine_close_confirmed = self.engine_close_confirmed
                raise

    def _caller(self):
        if (
            type(self) is not ReadOnlyUdpKeys
            or os.getpid() != self._pid
            or threading.current_thread() is not self._thread
        ):
            fail()

    def _remember(self, error):
        if self._first_error is None:
            self._first_error = error
        self._errors.setdefault(self._phase, error)
        binding = _OWNERS.get(self)
        if (
            type(binding) is _Binding
            and getattr(binding.engine, "_phase", None) == "owner-uncertain"
        ):
            self._identity_uncertain = True

    def _check(self, binding):
        self._caller()
        if (
            self._identity_uncertain
            or _OWNERS.get(self) is not binding
            or type(binding.engine) is not session.WfpSession
            or binding.engine not in session._OWNERS
            or binding.engine.closed is not False
            or binding.engine._phase != "ready"
            or type(binding.engine._engine) is not ctypes.c_void_p
            or not binding.engine._engine.value
        ):
            fail()
        try:
            binding.engine._check_identity()
        except BaseException:
            self._identity_uncertain = True
            raise

    def _get(self, binding, output, key, function, missing, label):
        self._phase = label + "-get"
        self._check(binding)
        if (
            not any(output is held for held in (binding.filter_output, binding.sublayer_output))
            or output.attempted
            or output.pointer.value is not None
        ):
            fail()
        output.attempted = True
        status = function(binding.engine._engine, ctypes.byref(key), ctypes.byref(output.pointer))
        if type(status) is not int:
            fail()
        if status == missing and output.pointer.value is None:
            output.known = True
            return True
        if status != 0 or output.pointer.value is None:
            fail()  # Unknown status/output does not grant a free or absence claim.
        output.owned = True
        self._phase = label + "-free"
        self._free(binding, output)
        output.known = True
        return False

    def _free(self, binding, output):
        self._check(binding)
        if (
            not any(output is held for held in (binding.filter_output, binding.sublayer_output))
            or output.owned is not True
            or output.free_attempted
            or output.freed
            or type(output.pointer) is not ctypes.c_void_p
            or output.pointer.value is None
        ):
            fail()
        output.free_attempted = True
        result = binding.api.FwpmFreeMemory0(ctypes.byref(output.pointer))
        if result is not None:  # Actual declared void function returns None, not success0.
            fail()
        # The API documents freeing a valid original object, not zeroing its slot.
        output.pointer.value = None
        output.freed = True

    def _close_engine(self, binding):
        self._phase = "engine-close"
        self._caller()
        if self._identity_uncertain or _OWNERS.get(self) is not binding:
            fail()
        engine = binding.engine
        if engine is None:
            return
        if type(engine) is not session.WfpSession:
            fail()
        if engine.closed is not True:
            if self._engine_close_attempted:
                fail()
            self._engine_close_attempted = True
            engine.close()
        self.engine_close_confirmed = session._closed_engine_state(engine)

    @property
    def observation(self):
        with _LOCK:
            self._caller()
            if (
                self.closed is not True
                or self._first_error is not None
                or type(self._retired) is not _Binding
                or type(self._observation) is not UdpKeyObservation
            ):
                fail()
            return self._observation  # Detached data, never original policy close authority.
