"""Fixed dynamic UDP BLOCK primitive; bounded durable integration is separate.

Candidate/AppID bytes are copied data, not target approval or cleanup authority.
Only the original internally created engine can be closed. No delete-by-key API.
"""

import ctypes
import hashlib
import json
import os
import threading
import uuid
from dataclasses import dataclass
from functools import lru_cache

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .windows_interface_ids import Guid
from .windows_udp_filter_journal import canonical, validate_intent
from .windows_wfp_session import WfpSession, _closed_engine_state, _identity
from .windows_wfp_sublayer import _Sublayer
from .windows_wfp_udp_intent import UdpBlockCandidate
from .windows_wfp_udp_projection import UdpBlockProjection, _Filter

_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_udp_filter_unavailable",
        "The original fixed UDP filtering operation is unavailable.",
    ) from None


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_Sublayer) != 72
        or ctypes.sizeof(_Filter) != 200
    ):
        fail()
    try:
        api = ctypes.WinDLL("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        api.FwpmSubLayerAdd0.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_Sublayer),
            ctypes.c_void_p,
        ]
        api.FwpmSubLayerAdd0.restype = ctypes.c_uint32
        api.FwpmFilterAdd0.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_Filter),
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint64),
        ]
        api.FwpmFilterAdd0.restype = ctypes.c_uint32
        return api
    except (OSError, AttributeError):
        fail()


@dataclass(slots=True)
class _Binding:
    identity: bytes | None
    intent: bytes | None
    projection: object
    sublayer: object
    label: object
    sublayer_seal: bytes
    label_seal: bytes
    engine: object = None
    report: bytes | None = None
    filter_id: object = None


class DynamicUdpBlock:
    """Prepare owned buffers, explicitly add once, retire the original engine.

    This primitive does not obtain AppID from a path, approve/retain a runtime,
    persist intent, launch/retire a core, bound native RPC or prove absence.
    A fixed integrating writer/worker must supply those missing guarantees.
    It never accepts an engine/handle/source/callback/saved cleanup receipt.
    """

    def __init__(self, candidate, application_id):
        if (
            type(self) is not DynamicUdpBlock
            or hasattr(self, "closed")
            or os.name != "nt"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or threading.current_thread() is not threading.main_thread()
            or type(candidate) is not UdpBlockCandidate
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            # Validate/copy data before registering: no WFP resource exists yet.
            candidate = UdpBlockCandidate.from_intent(candidate.intent)
            filter_key, sublayer_key = uuid.uuid4().bytes_le, uuid.uuid4().bytes_le
            projection = UdpBlockProjection(candidate, application_id, filter_key, sublayer_key)
            label = ctypes.create_unicode_buffer("Maskproxy fixed dynamic UDP sublayer")
            sublayer = _Sublayer()
            sublayer.subLayerKey = Guid.from_buffer_copy(sublayer_key)
            sublayer.displayData.name = ctypes.cast(label, ctypes.c_void_p).value
            self.closed = self.ready = self.engine_close_confirmed = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self._phase = "initializing"
            self._close_attempted = False
            self._first_error = self._failure = None
            self._resource_errors = {}  # At most one original exception per finite phase.
            self._retired = None
            try:
                with defer_worker_interrupt():
                    binding = _Binding(
                        None, None, projection, sublayer, label, bytes(sublayer), bytes(label)
                    )
                    _OWNERS[self] = binding  # Before the first native identity query.
                    identity = _identity()
                    intent = canonical(
                        dict(
                            v=1,
                            operation="add_dynamic_udp_block",
                            candidate=candidate.value(),
                            application_id_sha256=hashlib.sha256(application_id).hexdigest(),
                            filter_key_le=filter_key.hex(),
                            sublayer_key_le=sublayer_key.hex(),
                            process=json.loads(identity),
                        )
                    )
                    validate_intent(intent)
                    binding.identity, binding.intent = identity, intent
                    self._phase = "prepared"
            except BaseException as error:
                self._raise(error)

    def _caller(self):
        if (
            type(self) is not DynamicUdpBlock
            or os.getpid() != self._pid
            or threading.current_thread() is not self._thread
        ):
            fail()

    def _binding(self):
        self._caller()
        binding = _OWNERS.get(self)
        if (
            type(binding) is not _Binding
            or type(binding.identity) is not bytes
            or self._phase in ("initializing", "identity-uncertain")
        ):
            fail()
        try:
            if _identity() != binding.identity:
                fail()
        except BaseException as error:
            self._phase = "identity-uncertain"
            self._raise(error)
        if binding.engine is not None and type(binding.engine) is not WfpSession:
            fail()
        return binding

    @staticmethod
    def _buffers(binding):
        if (
            type(binding.projection) is not UdpBlockProjection
            or type(binding.sublayer) is not _Sublayer
            or bytes(binding.sublayer) != binding.sublayer_seal
            or bytes(binding.label) != binding.label_seal
        ):
            fail()
        binding.projection.snapshot()  # Compare every byte; never follow stored pointers.

    def _raise(self, error):
        self.ready = False
        if self._first_error is None:
            self._first_error = error
        self._failure = error
        if self._phase in (
            "initializing",
            "identity-uncertain",
            "opening",
            "sublayer-add-uncertain",
            "filter-add-uncertain",
            "close-uncertain",
        ):
            self._resource_errors.setdefault(self._phase, error)
        error.wfp_udp_owner = self
        error.wfp_udp_retired = self.closed
        raise error

    @property
    def intent(self):
        with _LOCK:
            if (
                self.closed
                or self._phase not in ("prepared", "ready")
                or self._first_error is not None
            ):
                fail()
            binding = self._binding()
            self._buffers(binding)
            return binding.intent

    @property
    def report(self):
        with _LOCK:
            if (
                self.closed
                or self.ready is not True
                or self._phase != "ready"
                or self._first_error is not None
            ):
                fail()
            binding = self._binding()
            self._buffers(binding)
            binding.engine._check_identity()
            return json.loads(binding.report)  # Detached data, not a capability.

    def add(self):
        """Integrating writer must durably commit this intent before this call."""
        with _LOCK:
            try:
                if self.closed or self._phase != "prepared" or self._first_error is not None:
                    fail()
                binding = self._binding()
                if binding.engine is not None:
                    fail()
                self._buffers(binding)
                with defer_worker_interrupt():
                    self._phase = "opening"  # Consume the attempt before any native uncertainty.
                    api = _api()
                    engine = WfpSession.__new__(WfpSession)
                    binding.engine = engine
                    engine.__init__()
                    engine._check_identity()
                    self._buffers(binding)
                    self._phase = "sublayer-add-uncertain"
                    status = api.FwpmSubLayerAdd0(
                        engine._engine, ctypes.byref(binding.sublayer), None
                    )
                    if type(status) is not int or status != 0:
                        fail()
                    engine._check_identity()
                    self._buffers(binding)
                    binding.filter_id = ctypes.c_uint64()
                    self._phase = "filter-add-uncertain"
                    status = api.FwpmFilterAdd0(
                        engine._engine,
                        ctypes.byref(binding.projection._buffers[0]),
                        None,
                        ctypes.byref(binding.filter_id),
                    )
                    if type(status) is not int or status != 0 or not binding.filter_id.value:
                        fail()
                    self._buffers(binding)
                    engine._check_identity()
                    key = bytes(engine._session.sessionKey).hex()
                    if len(key) != 32 or key == "0" * 32:
                        fail()
                    binding.report = canonical(
                        dict(status=0, filter_id=binding.filter_id.value, engine_key_le=key)
                    )
                    self._phase, self.ready = "ready", True
            except BaseException as error:
                self._raise(error)

    def close(self):
        with _LOCK:
            self._caller()
            if self.closed:
                return
            try:
                binding = self._binding()
                if self._close_attempted:
                    fail()
                with defer_worker_interrupt():
                    self._close_attempted, self.ready = True, False
                    self._phase = "close-uncertain"
                    engine = binding.engine
                    if engine is not None:
                        # Already-retired original can be observed, never reconstructed.
                        if getattr(engine, "closed", None) is not True:
                            engine.close()
                        if engine.closed is not True:
                            fail()
                        self.engine_close_confirmed = _closed_engine_state(engine)
                    self._phase, self.closed = "closed", True
                    self._retired = binding
                    del _OWNERS[self]
            except BaseException as error:
                self._raise(error)
