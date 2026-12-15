"""Readonly single native route observations; never ownership or write authority."""

import ctypes
import ipaddress
import os
from dataclasses import asdict, dataclass
from functools import lru_cache

from . import windows_interface_ids as identifiers
from . import windows_network_messages as wire
from .errors import ClientError


def fail(code="invalid_windows_ip_route"):
    raise ClientError(
        code,
        {
            "invalid_windows_ip_route": "IP route observations are invalid.",
            "windows_ip_route_unavailable": "IP route observations are unavailable.",
            "windows_ip_route_changed": "IP route selectors changed.",
        }[code],
    ) from None


class _InAddr(ctypes.Union):
    _fields_ = [("Bytes", ctypes.c_uint8 * 4), ("Bits", ctypes.c_uint32)]


class _Sockaddr4(ctypes.Structure):
    _fields_ = [
        ("Family", ctypes.c_uint16),
        ("Port", ctypes.c_uint16),
        ("Address", _InAddr),
        ("Reserved", ctypes.c_uint8 * 8),
    ]


class _Sockaddr6(ctypes.Structure):
    _fields_ = [
        ("Family", ctypes.c_uint16),
        ("Port", ctypes.c_uint16),
        ("FlowInfo", ctypes.c_uint32),
        ("Address", ctypes.c_uint8 * 16),
        ("ScopeId", ctypes.c_uint32),
    ]


class _SockaddrInet(ctypes.Union):
    _fields_ = [("Ipv4", _Sockaddr4), ("Ipv6", _Sockaddr6), ("Family", ctypes.c_uint16)]


class _IpPrefix(ctypes.Structure):
    _fields_ = [("Prefix", _SockaddrInet), ("PrefixLength", ctypes.c_uint8)]


class _IpRouteRow(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("DestinationPrefix", _IpPrefix),
        ("NextHop", _SockaddrInet),
        ("SitePrefixLength", ctypes.c_uint8),
        ("ValidLifetime", ctypes.c_uint32),
        ("PreferredLifetime", ctypes.c_uint32),
        ("Metric", ctypes.c_uint32),
        ("Protocol", ctypes.c_int32),
        ("Loopback", ctypes.c_uint8),
        ("AutoconfigureAddress", ctypes.c_uint8),
        ("Publish", ctypes.c_uint8),
        ("Immortal", ctypes.c_uint8),
        ("Age", ctypes.c_uint32),
        ("Origin", ctypes.c_int32),
    ]


_NAMES = tuple(name for name, _ in _IpRouteRow._fields_[4:])
_BOOLS = frozenset(("Loopback", "AutoconfigureAddress", "Publish", "Immortal"))


@dataclass(frozen=True, slots=True, repr=False)
class IpRoute:
    interface: identifiers.InterfaceIds
    family: int
    destination: str
    gateway: str
    prefix_metadata: tuple | None
    gateway_metadata: tuple | None
    fields: tuple

    def value(self):
        _validate(self)

        def metadata(value):
            return None if value is None else dict(flow_info_bits=value[0], scope_id=value[1])

        return dict(
            interface=asdict(self.interface),
            family=self.family,
            destination=self.destination,
            gateway=self.gateway,
            prefix_metadata=metadata(self.prefix_metadata),
            gateway_metadata=metadata(self.gateway_metadata),
            fields=dict(self.fields),
        )


def _validate(value):
    if type(value) is not IpRoute:
        fail()
    identifiers._validate(value.interface)
    wire.validate_request(
        wire.RouteRequest(
            "add", 0, value.family, value.destination, value.gateway, value.interface.index, -1
        )
    )
    for item in (value.prefix_metadata, value.gateway_metadata):
        if value.family == 2:
            if item is not None:
                fail()
        elif (
            type(item) is not tuple
            or len(item) != 2
            or any(type(n) is not int or not 0 <= n < 2**32 for n in item)
            or item[1] not in (0, value.interface.index)
        ):
            fail()
    if (
        type(value.fields) is not tuple
        or len(value.fields) != len(_NAMES)
        or any(type(item) is not tuple or len(item) != 2 for item in value.fields)
        or tuple(item[0] for item in value.fields) != _NAMES
    ):
        fail()
    for name, scalar in value.fields:
        limit = (
            256
            if name == "SitePrefixLength"
            else (2**31 if name in ("Protocol", "Origin") else 2**32)
        )
        if type(scalar) is not int or not 0 <= scalar < limit:
            fail()
        if name in _BOOLS and scalar not in (0, 1):
            fail()
    return value


def _address(raw, family):
    if raw.Family != family:
        fail("windows_ip_route_changed")
    selected = raw.Ipv4 if family == 2 else raw.Ipv6
    if selected.Port != 0:
        fail("windows_ip_route_unavailable")
    return str(ipaddress.ip_address(bytes(selected.Address))), (
        None if family == 2 else (selected.FlowInfo, selected.ScopeId)
    )


def _row_snapshot(row, identity, request):
    if row.InterfaceLuid != int(identity.luid) or row.InterfaceIndex != identity.index:
        fail("windows_ip_route_changed")
    address, prefix_metadata = _address(row.DestinationPrefix.Prefix, request.family)
    gateway, gateway_metadata = _address(row.NextHop, request.family)
    try:
        destination = str(
            ipaddress.ip_network(f"{address}/{row.DestinationPrefix.PrefixLength}", strict=True)
        )
    except ValueError:
        fail("windows_ip_route_unavailable")
    if destination != request.destination or gateway != request.gateway:
        fail("windows_ip_route_changed")
    try:
        return _validate(
            IpRoute(
                identity,
                request.family,
                destination,
                gateway,
                prefix_metadata,
                gateway_metadata,
                tuple((name, getattr(row, name)) for name in _NAMES),
            )
        )
    except ClientError:
        fail("windows_ip_route_unavailable")


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_IpRouteRow) != 104
        or ctypes.alignment(_IpRouteRow) != 8
        or ctypes.sizeof(_SockaddrInet) != 28
        or ctypes.sizeof(_IpPrefix) != 32
    ):
        fail("windows_ip_route_unavailable")
    try:
        api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
        api.GetIpForwardEntry2.argtypes = [ctypes.POINTER(_IpRouteRow)]
        api.GetIpForwardEntry2.restype = ctypes.c_uint32
        return api
    except (OSError, AttributeError):
        fail("windows_ip_route_unavailable")


def _put_address(target, family, address):
    selected = target.Ipv4 if family == 2 else target.Ipv6
    selected.Family = family
    output = selected.Address.Bytes if family == 2 else selected.Address
    output[:] = ipaddress.ip_address(address).packed


def _sample(api, identity, request):
    row = _IpRouteRow()  # Caller-owned zeroed memory; no allocation/free API.
    row.InterfaceLuid = int(identity.luid)  # LUID precedence; index stays zero until output.
    network = ipaddress.ip_network(request.destination)
    _put_address(row.DestinationPrefix.Prefix, request.family, str(network.network_address))
    row.DestinationPrefix.PrefixLength = network.prefixlen
    _put_address(row.NextHop, request.family, request.gateway)
    status = api.GetIpForwardEntry2(ctypes.byref(row))
    if type(status) is not int:
        fail("windows_ip_route_unavailable")
    if status == 1168:
        return None  # Finite observation, never a durable no-effect or zero-counter receipt.
    if status != 0:
        fail("windows_ip_route_unavailable")
    return _row_snapshot(row, identity, request)


def observe_route(guid, request):
    """One complete row or finite absence, with identity checks; not atomic ownership."""
    guid = identifiers._guid(guid)
    wire.validate_request(request)
    try:
        identity = identifiers.observe_interface(guid)
        identifiers._validate(identity)
        if identity.guid != guid or identity.index != request.interface_index:
            fail("windows_ip_route_changed")
        value = _sample(_api(), identity, request)
        if identifiers.observe_interface(guid, expected=identity) != identity:
            fail("windows_ip_route_changed")
    except (OSError, AttributeError, TypeError, ValueError, OverflowError, ctypes.ArgumentError):
        fail("windows_ip_route_unavailable")
    return value
