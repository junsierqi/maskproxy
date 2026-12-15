"""Inactive owned WFP memory; opaque AppID/path data never grants authority."""

import ctypes
import ipaddress
import sys
import uuid

from .errors import ClientError
from .windows_interface_ids import Guid
from .windows_wfp_session import _DisplayData
from .windows_wfp_sublayer import _Blob
from .windows_wfp_udp_intent import UdpBlockCandidate

MAX_APPLICATION_ID = 65536
_LABEL = "MaskProxy UDP block candidate"
_LAYER = "c38d57d1-05a7-4c33-904f-7fbceee60e82"
_FIELDS = (
    "d78e1e87-8644-4ea5-9437-d809ecefc971",
    "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7",
    "b235ae9a-1d64-49b8-a44c-5ff3d9095045",
    "c35a604d-d22b-4e1a-91b4-68f674ee674b",
)


class _ValueData(ctypes.Union):
    # Native UINT64 is a pointer variant, not an inline integer variant.
    _fields_ = [
        ("uint8", ctypes.c_uint8),
        ("uint16", ctypes.c_uint16),
        ("uint32", ctypes.c_uint32),
        ("pointer", ctypes.c_void_p),
        ("storage", ctypes.c_uint64),
    ]


class _Value(ctypes.Structure):
    _anonymous_ = ("data",)
    _fields_ = [("type", ctypes.c_uint32), ("data", _ValueData)]


class _Condition(ctypes.Structure):
    _fields_ = [("fieldKey", Guid), ("matchType", ctypes.c_uint32), ("conditionValue", _Value)]


class _Action(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("key", Guid)]


class _Context(ctypes.Union):
    _fields_ = [("rawContext", ctypes.c_uint64), ("providerContextKey", Guid)]


class _Filter(ctypes.Structure):
    _fields_ = [
        ("filterKey", Guid),
        ("displayData", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.c_void_p),
        ("providerData", _Blob),
        ("layerKey", Guid),
        ("subLayerKey", Guid),
        ("weight", _Value),
        ("numFilterConditions", ctypes.c_uint32),
        ("filterCondition", ctypes.c_void_p),
        ("action", _Action),
        ("context", _Context),
        ("reserved", ctypes.c_void_p),
        ("filterId", ctypes.c_uint64),
        ("effectiveWeight", _Value),
    ]


_Conditions = _Condition * 4
_Label = ctypes.c_uint16 * (len(_LABEL) + 1)  # Windows WCHAR, even on Linux.


def fail():
    raise ClientError(
        "invalid_wfp_udp_projection", "The inactive UDP filtering projection is invalid."
    ) from None


def _guid(raw):
    return Guid.from_buffer_copy(raw)


def _guid_text(value):
    return str(uuid.UUID(bytes_le=bytes(value)))


def _layout():
    return dict(
        sizes={
            "value": ctypes.sizeof(_Value),
            "condition": ctypes.sizeof(_Condition),
            "action": ctypes.sizeof(_Action),
            "filter": ctypes.sizeof(_Filter),
        },
        filter_offsets={name: getattr(_Filter, name).offset for name, _ in _Filter._fields_},
    )


class UdpBlockProjection:
    """Fixed memory representation with no engine, pointer export or execution.

    Private byte seals detect accidental corruption before field observations;
    they are not protection against Python code replacing private state/globals.
    Caller-supplied AppID bytes and GUID keys are data, never ownership proof.
    """

    __slots__ = ("_buffers", "_seals")

    def __init__(self, candidate, application_id, filter_key, sublayer_key):
        if (
            type(self) is not UdpBlockProjection
            or sys.byteorder != "little"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or _layout()["sizes"] != dict(value=16, condition=40, action=20, filter=200)
            or type(candidate) is not UdpBlockCandidate
            or type(application_id) is not bytes
            or not 1 <= len(application_id) <= MAX_APPLICATION_ID
            or any(
                type(key) is not bytes or len(key) != 16 or not any(key)
                for key in (filter_key, sublayer_key)
            )
            or filter_key == sublayer_key
        ):
            fail()
        try:
            candidate = UdpBlockCandidate.from_intent(candidate.intent)
        except ClientError:
            fail()
        app = (ctypes.c_ubyte * len(application_id)).from_buffer_copy(application_id)
        label = _Label(*map(ord, _LABEL), 0)
        blob = _Blob(len(application_id), ctypes.addressof(app))
        conditions = _Conditions()
        for condition, key, kind in zip(conditions, _FIELDS, (12, 1, 3, 2), strict=True):
            condition.fieldKey = _guid(uuid.UUID(key).bytes_le)
            condition.conditionValue.type = kind  # equality and unused union bytes remain zero.
        conditions[0].conditionValue.pointer = ctypes.addressof(blob)
        conditions[1].conditionValue.uint8 = 17
        conditions[2].conditionValue.uint32 = int(ipaddress.IPv4Address(candidate.remote_address))
        conditions[3].conditionValue.uint16 = candidate.remote_port
        row = _Filter()
        row.filterKey = _guid(filter_key)
        row.displayData.name = ctypes.addressof(label)
        row.layerKey = _guid(uuid.UUID(_LAYER).bytes_le)
        row.subLayerKey = _guid(sublayer_key)
        row.numFilterConditions = 4
        row.filterCondition = ctypes.addressof(conditions)
        row.action.type = 0x1001
        self._buffers = (row, conditions, blob, app, label)
        self._seals = tuple(bytes(item) for item in self._buffers)

    def snapshot(self):
        """Detached semantic observations; never follow any stored pointer."""
        if type(self) is not UdpBlockProjection:
            fail()
        try:
            buffers, seals = self._buffers, self._seals
            if (
                type(buffers) is not tuple
                or len(buffers) != 5
                or type(seals) is not tuple
                or len(seals) != 5
                or any(type(value) is not bytes for value in seals)
                or type(buffers[0]) is not _Filter
                or type(buffers[1]) is not _Conditions
                or type(buffers[2]) is not _Blob
                or not isinstance(buffers[3], ctypes.Array)
                or not 1 <= len(buffers[3]) <= MAX_APPLICATION_ID
                or type(buffers[3]) is not ctypes.c_ubyte * len(buffers[3])
                or type(buffers[4]) is not _Label
                or any(bytes(item) != seal for item, seal in zip(buffers, seals, strict=True))
            ):
                fail()
            row, conditions, blob, app, _ = buffers
            return dict(
                filter_key=_guid_text(row.filterKey),
                sublayer_key=_guid_text(row.subLayerKey),
                layer=_guid_text(row.layerKey),
                label=_LABEL,
                flags=row.flags,
                provider_absent=row.providerKey is None,
                provider_data_empty=blob.size > 0
                and row.providerData.size == 0
                and row.providerData.data is None,
                weight_type=row.weight.type,
                condition_count=row.numFilterConditions,
                action=row.action.type,
                context_zero=bytes(row.context) == bytes(16),
                reserved_absent=row.reserved is None,
                filter_id=row.filterId,
                effective_weight_type=row.effectiveWeight.type,
                conditions=[
                    dict(
                        field=_guid_text(item.fieldKey),
                        match=item.matchType,
                        type=item.conditionValue.type,
                        value=value,
                    )
                    for item, value in zip(
                        conditions,
                        (
                            bytes(app).hex(),
                            conditions[1].conditionValue.uint8,
                            conditions[2].conditionValue.uint32,
                            conditions[3].conditionValue.uint16,
                        ),
                        strict=True,
                    )
                ],
            )
        except (AttributeError, TypeError, ValueError, IndexError):
            fail()
