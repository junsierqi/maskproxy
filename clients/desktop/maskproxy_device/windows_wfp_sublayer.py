"""One empty dynamic WFP sublayer; no filters, traffic policy or delete-by-key API.

Native RPC calls require a separately approved bounded original worker context.
Closing its original engine retires the dynamic object, including uncertain adds.
"""

import ctypes
import json
import os
import threading
import uuid
from dataclasses import dataclass
from functools import lru_cache

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .windows_interface_ids import Guid
from .windows_wfp_session import WfpSession, _closed_engine_state, _DisplayData, _identity

_OWNERS = {}  # Exact original engine stored before initialization, never adopted.
_LOCK = threading.RLock()


@dataclass(frozen=True, slots=True)
class _Prepared:
    key: bytes
    identity: bytes
    intent: bytes


def fail():
    raise ClientError(
        "windows_wfp_sublayer_unavailable", "The original empty filtering sublayer is unavailable."
    ) from None


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


class _Sublayer(ctypes.Structure):
    _fields_ = [
        ("subLayerKey", Guid),
        ("displayData", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.c_void_p),
        ("providerData", _Blob),
        ("weight", ctypes.c_uint16),
    ]


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_Sublayer) != 72
        or ctypes.alignment(_Sublayer) != 8
        or ctypes.sizeof(_Blob) != 16
        or ctypes.alignment(_Blob) != 8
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
        return api
    except (OSError, AttributeError):
        fail()


class DynamicWfpSublayer:
    """Prepare fixed intent first; explicitly add once in an approved writer.

    The observation key is not authority to adopt or delete an object. This class
    never inserts filters or changes packet decisions. Its original engine and
    uncertain errors remain strongly retained until positively closed. Intent
    bytes do not establish journal durability or authorize reconstructing owners.
    """

    def __init__(self):
        if (
            type(self) is not DynamicWfpSublayer
            or hasattr(self, "closed")
            or os.name != "nt"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or threading.current_thread() is not threading.main_thread()
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            self.closed = False
            self.engine_close_confirmed = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self._phase = "preparing"
            self._failure = self._resource_failure = None
            _OWNERS[self] = (None, None)
            try:
                with defer_worker_interrupt():
                    identity = _identity()
                    key = uuid.uuid4().bytes_le
                    intent = json.dumps(
                        dict(
                            v=1,
                            operation="add_empty_dynamic_sublayer",
                            key=key.hex(),
                            process=json.loads(identity),
                            flags=0,
                            provider_key=None,
                            provider_data_bytes=0,
                            weight=0,
                            no_filters=True,
                        ),
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False,
                    ).encode("ascii")
                    _OWNERS[self] = (_Prepared(key, identity, intent), None)
                    self._phase = "prepared"  # No WFP library or engine touched.
            except BaseException as error:
                self._raise(error)

    def add(self):
        """Attempt the prepared operation once, after the writer persists intent.

        This primitive neither commits a journal nor accepts a caller's receipt
        as authority. The integrating executor must enforce that ordering.
        """
        with _LOCK:
            try:
                prepared, engine = self._binding()
                if self.closed or self._phase != "prepared" or engine is not None:
                    fail()
                with defer_worker_interrupt():
                    self._phase = "opening"  # Consume before any native uncertainty.
                    self._api = _api()
                    engine = WfpSession.__new__(WfpSession)
                    _OWNERS[self] = (prepared, engine)
                    engine.__init__()
                    self._label = ctypes.create_unicode_buffer("Maskproxy empty dynamic sublayer")
                    self._row = _Sublayer()
                    self._row.subLayerKey = Guid.from_buffer_copy(prepared.key)
                    self._row.displayData.name = ctypes.cast(self._label, ctypes.c_void_p).value
                    # Zero flags/provider/blob/weight: no persistence or packet rules.
                    engine._check_identity()
                    self._phase = "add-uncertain"
                    status = self._api.FwpmSubLayerAdd0(
                        engine._engine, ctypes.byref(self._row), None
                    )
                    if type(status) is not int or status != 0:
                        fail()
                    self._phase = "ready"
                    engine._check_identity()
            except BaseException as error:
                self._raise(error)

    def _caller(self):
        if os.getpid() != self._pid or threading.current_thread() is not self._thread:
            fail()

    def _binding(self):
        self._caller()
        value = _OWNERS.get(self)
        if type(value) is not tuple or len(value) != 2:
            fail()
        prepared, engine = value
        if (
            type(prepared) is not _Prepared
            or (engine is not None and type(engine) is not WfpSession)
            or _identity() != prepared.identity
        ):
            fail()
        return prepared, engine

    def _raise(self, error):
        if self._phase not in ("prepared", "ready", "closed") and self._resource_failure is None:
            self._resource_failure = error
        self._failure = error
        error.wfp_sublayer_owner = self
        error.wfp_sublayer_retired = self.closed
        raise error

    @property
    def key_le_hex(self):
        with _LOCK:
            if self.closed or self._phase not in ("prepared", "ready"):
                fail()
            prepared, engine = self._binding()
            if engine is not None:
                engine._check_identity()
            return prepared.key.hex()

    @property
    def intent(self):
        """Immutable canonical planned data, never a saved execution capability."""
        with _LOCK:
            if self.closed or self._phase not in ("prepared", "ready"):
                fail()
            return self._binding()[0].intent

    def close(self):
        with _LOCK:
            self._caller()
            if self.closed:
                return
            _, engine = self._binding()
            try:
                with defer_worker_interrupt():
                    self._phase = "closing"
                    try:
                        if engine is not None:
                            engine.close()  # No key deletion and never another add attempt.
                    finally:
                        if engine is None or engine.closed is True:
                            self.engine_close_confirmed = (
                                _closed_engine_state(engine) if engine is not None else False
                            )
                            self.closed = True
                            self._phase = "closed"
                            del _OWNERS[self]
                    if not self.closed:
                        fail()
            except BaseException as error:
                self._raise(error)
