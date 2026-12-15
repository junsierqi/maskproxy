"""Complete readonly unicast address observations, never mutation authority."""

import ctypes
import os
from dataclasses import asdict, dataclass
from functools import lru_cache

from . import windows_interface_ids as identifiers
from . import windows_ip_route as route
from . import windows_network_messages as wire
from .errors import ClientError


def fail(code="invalid_windows_ip_address"):
    raise ClientError(
        code,
        {
            "invalid_windows_ip_address": "IP address observations are invalid.",
            "windows_ip_address_unavailable": "IP address observations are unavailable.",
            "windows_ip_address_changed": "IP address selectors changed.",
        }[code],
    ) from None


class _IpAddressRow(ctypes.Structure):
    # SDK MIB_UNICASTIPADDRESS_ROW, Windows-amd64, caller-owned storage.
    _fields_ = [
        ("Address", route._SockaddrInet),
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("PrefixOrigin", ctypes.c_int32),
        ("SuffixOrigin", ctypes.c_int32),
        ("ValidLifetime", ctypes.c_uint32),
        ("PreferredLifetime", ctypes.c_uint32),
        ("OnLinkPrefixLength", ctypes.c_uint8),
        ("SkipAsSource", ctypes.c_uint8),
        ("DadState", ctypes.c_int32),
        ("ScopeId", ctypes.c_uint32),
        ("CreationTimeStamp", ctypes.c_int64),
    ]


_NAMES = tuple(name for name, _ in _IpAddressRow._fields_[3:])


@dataclass(frozen=True, slots=True, repr=False)
class IpAddress:
    interface: identifiers.InterfaceIds
    family: int
    address: str
    address_metadata: tuple | None
    fields: tuple

    def value(self):
        _validate(self)
        return dict(
            interface=asdict(self.interface),
            family=self.family,
            address=self.address,
            address_metadata=(
                None
                if self.address_metadata is None
                else dict(
                    flow_info_bits=self.address_metadata[0], scope_id=self.address_metadata[1]
                )
            ),
            fields=dict(self.fields),
        )


def _validate(value):
    if type(value) is not IpAddress:
        fail()
    identifiers._validate(value.interface)
    wire.validate_address(
        wire.AddressRequest("add", 0, value.family, value.address, 0, value.interface.index)
    )
    metadata = value.address_metadata
    if value.family == 2:
        if metadata is not None:
            fail()
    elif (
        type(metadata) is not tuple
        or len(metadata) != 2
        or any(type(n) is not int or not 0 <= n < 2**32 for n in metadata)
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
        lower, upper = 0, 2**32
        if name in ("PrefixOrigin", "SuffixOrigin", "DadState"):
            upper = 2**31
        elif name == "CreationTimeStamp":
            lower, upper = -(2**63), 2**63
        elif name == "OnLinkPrefixLength":
            upper = 33 if value.family == 2 else 129
        elif name == "SkipAsSource":
            upper = 2
        if type(scalar) is not int or not lower <= scalar < upper:
            fail()
    return value


def _row_snapshot(row, identity, request):
    if row.InterfaceLuid != int(identity.luid) or row.InterfaceIndex != identity.index:
        fail("windows_ip_address_changed")
    try:
        address, metadata = route._address(row.Address, request.family)
        if address != request.address:
            fail("windows_ip_address_changed")
        return _validate(
            IpAddress(
                identity,
                request.family,
                address,
                metadata,
                tuple((name, getattr(row, name)) for name in _NAMES),
            )
        )
    except ClientError:
        fail("windows_ip_address_unavailable")


@lru_cache(maxsize=1)
def _api():
    if (
        os.name != "nt"
        or ctypes.sizeof(ctypes.c_void_p) != 8
        or ctypes.sizeof(_IpAddressRow) != 80
        or ctypes.alignment(_IpAddressRow) != 8
        or ctypes.sizeof(route._SockaddrInet) != 28
    ):
        fail("windows_ip_address_unavailable")
    try:
        api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
        api.GetUnicastIpAddressEntry.argtypes = [ctypes.POINTER(_IpAddressRow)]
        api.GetUnicastIpAddressEntry.restype = ctypes.c_uint32
        return api
    except (OSError, AttributeError):
        fail("windows_ip_address_unavailable")


def _sample(api, identity, request):
    row = _IpAddressRow()
    row.InterfaceLuid = int(identity.luid)  # LUID precedence; input index stays zero.
    route._put_address(row.Address, request.family, request.address)
    status = api.GetUnicastIpAddressEntry(ctypes.byref(row))
    if type(status) is not int:
        fail("windows_ip_address_unavailable")
    if status == 1168:
        return None  # Finite absence, not a no-effect/ownership/usage receipt.
    if status != 0:  # In particular 2 means the interface was not found.
        fail("windows_ip_address_unavailable")
    return _row_snapshot(row, identity, request)


def observe_address(guid, request):
    """Observe one address; request prefix/action are not query keys or write authority."""
    guid = identifiers._guid(guid)
    wire.validate_address(request)
    try:
        identity = identifiers.observe_interface(guid)
        identifiers._validate(identity)
        if identity.guid != guid or identity.index != request.interface_index:
            fail("windows_ip_address_changed")
        value = _sample(_api(), identity, request)
        if identifiers.observe_interface(guid, expected=identity) != identity:
            fail("windows_ip_address_changed")
    except (OSError, AttributeError, TypeError, ValueError, OverflowError, ctypes.ArgumentError):
        fail("windows_ip_address_unavailable")
    return value
