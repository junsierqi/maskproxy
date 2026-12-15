"""Readonly complete IP-interface rows; observations grant no mutation authority."""

import ctypes
import os
from dataclasses import dataclass
from functools import lru_cache

from . import windows_interface_ids as identifiers
from .errors import ClientError


def fail(code="invalid_windows_ip_interface"):
    raise ClientError(
        code,
        {
            "invalid_windows_ip_interface": "IP interface observations are invalid.",
            "windows_ip_interface_unavailable": "IP interface observations are unavailable.",
            "windows_ip_interface_changed": "IP interface observations changed.",
        }[code],
    ) from None


class _IpInterfaceRow(ctypes.Structure):
    # SDK netioapi.h MIB_IPINTERFACE_ROW, Windows-amd64; no pointer-owned fields.
    _fields_ = [
        ("Family", ctypes.c_uint16),
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("MaxReassemblySize", ctypes.c_uint32),
        ("InterfaceIdentifier", ctypes.c_uint64),
        ("MinRouterAdvertisementInterval", ctypes.c_uint32),
        ("MaxRouterAdvertisementInterval", ctypes.c_uint32),
        ("AdvertisingEnabled", ctypes.c_uint8),
        ("ForwardingEnabled", ctypes.c_uint8),
        ("WeakHostSend", ctypes.c_uint8),
        ("WeakHostReceive", ctypes.c_uint8),
        ("UseAutomaticMetric", ctypes.c_uint8),
        ("UseNeighborUnreachabilityDetection", ctypes.c_uint8),
        ("ManagedAddressConfigurationSupported", ctypes.c_uint8),
        ("OtherStatefulConfigurationSupported", ctypes.c_uint8),
        ("AdvertiseDefaultRoute", ctypes.c_uint8),
        ("RouterDiscoveryBehavior", ctypes.c_int32),
        ("DadTransmits", ctypes.c_uint32),
        ("BaseReachableTime", ctypes.c_uint32),
        ("RetransmitTime", ctypes.c_uint32),
        ("PathMtuDiscoveryTimeout", ctypes.c_uint32),
        ("LinkLocalAddressBehavior", ctypes.c_int32),
        ("LinkLocalAddressTimeout", ctypes.c_uint32),
        ("ZoneIndices", ctypes.c_uint32 * 16),
        ("SitePrefixLength", ctypes.c_uint32),
        ("Metric", ctypes.c_uint32),
        ("NlMtu", ctypes.c_uint32),
        ("Connected", ctypes.c_uint8),
        ("SupportsWakeUpPatterns", ctypes.c_uint8),
        ("SupportsNeighborDiscovery", ctypes.c_uint8),
        ("SupportsRouterDiscovery", ctypes.c_uint8),
        ("ReachableTime", ctypes.c_uint32),
        ("TransmitOffload", ctypes.c_uint8),
        ("ReceiveOffload", ctypes.c_uint8),
        ("DisableDefaultRoutes", ctypes.c_uint8),
    ]


_OFFLOAD = ("TransmitOffload", "ReceiveOffload")
_ENUMS = ("RouterDiscoveryBehavior", "LinkLocalAddressBehavior")
_NAMES = tuple(name for name, _ in _IpInterfaceRow._fields_[3:])
_BOOLS = frozenset(
    name
    for name, kind in _IpInterfaceRow._fields_
    if kind is ctypes.c_uint8 and name not in _OFFLOAD
)


def _family(value):
    if type(value) is not int or value not in (2, 23):
        fail()
    return value


def _values(values):
    if (
        type(values) is not tuple
        or len(values) != len(_NAMES)
        or any(
            type(item) is not tuple or len(item) != 2 or type(item[0]) is not str for item in values
        )
        or tuple(item[0] for item in values) != _NAMES
    ):
        fail()
    for name, value in values:
        if name == "ZoneIndices":
            if (
                type(value) is not tuple
                or len(value) != 16
                or any(type(item) is not int or not 0 <= item < 2**32 for item in value)
            ):
                fail()
        elif type(value) is not int:
            fail()
        elif name in _BOOLS:
            if value not in (0, 1):
                fail()
        elif name in _ENUMS:
            if value not in (-1, 0, 1, 2):
                fail()
        elif (
            not 0
            <= value
            < 2 ** (64 if name == "InterfaceIdentifier" else 8 if name in _OFFLOAD else 32)
        ):
            fail()
        if name == "NlMtu" and not value:
            fail()


@dataclass(frozen=True, slots=True, repr=False)
class IpInterface:
    interface: identifiers.InterfaceIds
    family: int
    fields: tuple

    @property
    def mtu(self):
        _validate(self)
        return dict(self.fields)["NlMtu"]

    @property
    def metric(self):
        _validate(self)
        return dict(self.fields)["Metric"]

    def value(self):
        """Defensive data only; uint64 identifier uses exact decimal JSON-safe text."""
        _validate(self)
        return dict(
            interface=dict(
                guid=self.interface.guid, luid=self.interface.luid, index=self.interface.index
            ),
            family=self.family,
            fields={
                name: str(value)
                if name == "InterfaceIdentifier"
                else list(value)
                if name == "ZoneIndices"
                else value
                for name, value in self.fields
            },
        )


def _validate(value):
    if type(value) is not IpInterface:
        fail()
    identifiers._validate(value.interface)
    _family(value.family)
    _values(value.fields)
    return value


def _row_snapshot(row, identity, family):
    identifiers._validate(identity)
    _family(family)
    if (
        row.Family != family
        or row.InterfaceLuid != int(identity.luid)
        or row.InterfaceIndex != identity.index
    ):
        fail("windows_ip_interface_changed")
    fields = tuple(
        (name, tuple(row.ZoneIndices) if name == "ZoneIndices" else getattr(row, name))
        for name in _NAMES
    )
    try:
        return _validate(IpInterface(identity, family, fields))
    except ClientError:
        fail("windows_ip_interface_unavailable")


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_IpInterfaceRow) != 168
        or ctypes.alignment(_IpInterfaceRow) != 8
    ):
        fail("windows_ip_interface_unavailable")
    try:
        api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
        api.GetIpInterfaceEntry.argtypes = [ctypes.POINTER(_IpInterfaceRow)]
        api.GetIpInterfaceEntry.restype = ctypes.c_uint32
        return api
    except (OSError, AttributeError):
        fail("windows_ip_interface_unavailable")


def _sample(api, identity, family):
    identifiers._validate(identity)
    _family(family)
    row = _IpInterfaceRow()  # Caller-owned, zeroed memory; no OS allocation/free.
    row.Family, row.InterfaceLuid = family, int(identity.luid)
    # LUID takes precedence; index is zero on input and must match on output.
    status = api.GetIpInterfaceEntry(ctypes.byref(row))
    if type(status) is not int or status != 0:
        fail("windows_ip_interface_unavailable")
    return _row_snapshot(row, identity, family)


def observe_ip_interface(guid, family, *, expected=None):
    """Two equal complete rows, never an atomic snapshot, pin or ownership proof."""
    guid, family = identifiers._guid(guid), _family(family)
    if expected is not None:
        _validate(expected)
        if expected.interface.guid != guid or expected.family != family:
            fail("windows_ip_interface_changed")
    try:
        api = _api()
        identity = identifiers.observe_interface(guid)
        identifiers._validate(identity)
        if identity.guid != guid:
            fail("windows_ip_interface_changed")
        first = _sample(api, identity, family)
        if identifiers.observe_interface(guid, expected=identity) != identity:
            fail("windows_ip_interface_changed")
        second = _sample(api, identity, family)
        if identifiers.observe_interface(guid, expected=identity) != identity:
            fail("windows_ip_interface_changed")
    except (OSError, AttributeError, TypeError, ValueError, ctypes.ArgumentError):
        fail("windows_ip_interface_unavailable")
    if first != second or (expected is not None and first != expected):
        fail("windows_ip_interface_changed")
    return first
