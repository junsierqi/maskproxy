"""Inactive OpenVPN 2.7.10 Windows-amd64 service wire contracts.

This module performs no I/O and grants no mutation or ownership authority.
See the upstream include/openvpn-msg.h and the independent native ABI fixture.
Route/address/MTU retain numeric interfaces; DNS/NRPT add bounded alias metadata,
never current interface identity or operational DNS/domain/registry authority.
Other operations need their own typed contracts before a broker can accept them.
"""

import ipaddress
import re
import struct
from dataclasses import dataclass

from .errors import ClientError

ABI = "openvpn-2.7.10-windows-amd64"
HEADER_SIZE, ROUTE_SIZE, ACK_SIZE = 24, 328, 32
ADDRESS_SIZE, MTU_SIZE = 312, 296
_HEADER = struct.Struct("<I4xQi4x")
_ACK = struct.Struct("<I4xQi4xI4x")
_I32 = struct.Struct("<i")
_U16 = struct.Struct("<H")
_ACTIONS = {3: "add", 4: "delete"}


def fail():
    raise ClientError(
        "invalid_windows_network_message",
        "The supported Windows network request could not be verified.",
    ) from None


@dataclass(frozen=True, slots=True, repr=False)
class RouteRequest:
    """Normalized request data only; neither a verified peer nor a native result."""

    action: str
    message_id: int
    family: int
    destination: str
    gateway: str
    interface_index: int
    metric: int


def validate_request(value):
    if (
        type(value) is not RouteRequest
        or type(value.action) is not str
        or value.action not in _ACTIONS.values()
        or type(value.message_id) is not int
        or not 0 <= value.message_id < 2**31
        or type(value.family) is not int
        or value.family not in (2, 23)
        or type(value.destination) is not str
        or not 3 <= len(value.destination) <= 43
        or "%" in value.destination
        or type(value.gateway) is not str
        or not 1 <= len(value.gateway) <= 39
        or "%" in value.gateway
        or type(value.interface_index) is not int
        or not 0 < value.interface_index < 2**31
        or type(value.metric) is not int
        or not -1 <= value.metric < 2**31
    ):
        fail()
    try:
        network = ipaddress.ip_network(value.destination, strict=True)
        gateway = ipaddress.ip_address(value.gateway)
        version = 4 if value.family == 2 else 6
        if (
            network.version != version
            or gateway.version != version
            or str(network) != value.destination
            or str(gateway) != value.gateway
            or gateway.is_multicast
        ):
            fail()
    except ValueError:
        fail()
    return value


def decode_route(raw):
    # Check immutable exact size before unpacking or interpreting any field.
    if type(raw) is not bytes or len(raw) != ROUTE_SIZE:
        fail()
    kind, size, message_id = _HEADER.unpack_from(raw)
    if kind not in _ACTIONS or size != ROUTE_SIZE or message_id < 0:
        fail()
    family = _U16.unpack_from(raw, 24)[0]
    if family not in (2, 23):
        fail()
    length = _I32.unpack_from(raw, 44)[0]
    if not 0 <= length <= (32 if family == 2 else 128):
        fail()
    index, metric = _I32.unpack_from(raw, 64)[0], _I32.unpack_from(raw, 324)[0]
    # The future broker must bind this index to native GUID/LUID ownership.
    # Do not resolve a peer-supplied alias or treat an index as stable identity.
    if raw[68] != 0:
        fail()
    count = 4 if family == 2 else 16
    address = ipaddress.ip_address(raw[28 : 28 + count])
    gateway = ipaddress.ip_address(raw[48 : 48 + count])
    return validate_request(
        RouteRequest(
            action=_ACTIONS[kind],
            message_id=message_id,
            family=family,
            destination=f"{address}/{length}",
            gateway=str(gateway),
            interface_index=index,
            metric=metric,
        )
    )


@dataclass(frozen=True, slots=True, repr=False)
class AddressRequest:
    """Address wire data, not an operational policy or owned native result."""

    action: str
    message_id: int
    family: int
    address: str
    prefix_length: int
    interface_index: int


@dataclass(frozen=True, slots=True, repr=False)
class MtuRequest:
    """Positive signed MTU wire data; actual API/platform policy is separate."""

    message_id: int
    family: int
    interface_index: int
    mtu: int


def _validate_common(value):
    if (
        type(value.message_id) is not int
        or not 0 <= value.message_id < 2**31
        or type(value.family) is not int
        or value.family not in (2, 23)
        or type(value.interface_index) is not int
        or not 0 < value.interface_index < 2**31
    ):
        fail()


def validate_address(value):
    if type(value) is not AddressRequest:
        fail()
    _validate_common(value)
    if (
        type(value.action) is not str
        or value.action not in ("add", "delete")
        or type(value.address) is not str
        or not 2 <= len(value.address) <= 39
        or "%" in value.address
        or type(value.prefix_length) is not int
        or not 0 <= value.prefix_length <= (32 if value.family == 2 else 128)
    ):
        fail()
    try:
        address = ipaddress.ip_address(value.address)
        if (
            str(address) != value.address
            or address.version != (4 if value.family == 2 else 6)
            or address.is_multicast
            or address.is_unspecified
        ):
            fail()
    except ValueError:
        fail()
    return value


def validate_mtu(value):
    if type(value) is not MtuRequest:
        fail()
    _validate_common(value)
    if type(value.mtu) is not int or not 0 < value.mtu < 2**31:
        fail()
    return value


def _decode_header(raw, length, kinds):
    if type(raw) is not bytes or len(raw) != length:
        fail()
    kind, size, message_id = _HEADER.unpack_from(raw)
    if kind not in kinds or size != length or message_id < 0:
        fail()
    return kind, message_id


def _numeric_interface(raw, offset):
    index = _I32.unpack_from(raw, offset)[0]
    if not 0 < index < 2**31 or raw[offset + 4] != 0:
        fail()
    return index


def decode_address(raw):
    kind, message_id = _decode_header(raw, ADDRESS_SIZE, (1, 2))
    family = _U16.unpack_from(raw, 24)[0]
    if family not in (2, 23):
        fail()
    address = str(ipaddress.ip_address(raw[28 : 32 if family == 2 else 44]))
    return validate_address(
        AddressRequest(
            "add" if kind == 1 else "delete",
            message_id,
            family,
            address,
            _I32.unpack_from(raw, 44)[0],
            _numeric_interface(raw, 48),
        )
    )


def decode_mtu(raw):
    _, message_id = _decode_header(raw, MTU_SIZE, (17,))
    return validate_mtu(
        MtuRequest(
            message_id,
            _U16.unpack_from(raw, 284)[0],
            _numeric_interface(raw, 24),
            _I32.unpack_from(raw, 288)[0],
        )
    )


def validate_service_request(value):
    if type(value) is RouteRequest:
        return validate_request(value)
    if type(value) is AddressRequest:
        return validate_address(value)
    if type(value) is MtuRequest:
        return validate_mtu(value)
    if type(value) is DnsRequest:
        return validate_dns(value)
    if type(value) is NrptRequest:
        return validate_nrpt(value)
    if type(value) is FlushNeighborsRequest:
        return validate_flush_neighbors(value)
    if type(value) is WfpBlockRequest:
        return validate_wfp_block(value)
    fail()


def encode_ack(request, error_number):
    """Encode an observed status, never permission to run an operation.

    A future broker must persist its exact native result before sending this.
    Existing-object or unknown outcomes cannot become an owned-create receipt.
    """
    validate_service_request(request)
    if type(error_number) is not int or not 0 <= error_number < 2**32:
        fail()
    return _ACK.pack(0, ACK_SIZE, request.message_id, error_number)


FLUSH_NEIGHBORS_SIZE, WFP_BLOCK_SIZE = 288, 288


@dataclass(frozen=True, slots=True, repr=False)
class FlushNeighborsRequest:
    """Untrusted cache-flush data; cannot prove scope or restore discarded entries."""

    message_id: int
    family: int
    interface_index: int


@dataclass(frozen=True, slots=True, repr=False)
class WfpBlockRequest:
    """Untrusted session-filter data; deletion is not per-interface ownership proof."""

    action: str
    message_id: int
    interface_index: int
    flags: int


def validate_flush_neighbors(value):
    if type(value) is not FlushNeighborsRequest:
        fail()
    _validate_common(value)
    return value


def validate_wfp_block(value):
    if (
        type(value) is not WfpBlockRequest
        or type(value.action) is not str
        or value.action not in ("add", "delete")
        or type(value.message_id) is not int
        or not 0 <= value.message_id < 2**31
        or type(value.interface_index) is not int
        or not 0 < value.interface_index < 2**31
        or type(value.flags) is not int
        or value.flags not in (1, 2)
    ):
        fail()
    return value


def _scoped_header(raw, length, kinds):
    kind, message_id = _decode_header(raw, length, kinds)
    # These sender forms have no alias and no other payload after numeric index.
    if any(raw[4:8]) or any(raw[20:24]) or any(raw[32:]):
        fail()
    return kind, message_id


def decode_flush_neighbors(raw):
    _, message_id = _scoped_header(raw, FLUSH_NEIGHBORS_SIZE, (11,))
    if any(raw[26:28]):
        fail()
    return validate_flush_neighbors(
        FlushNeighborsRequest(
            message_id, _U16.unpack_from(raw, 24)[0], _I32.unpack_from(raw, 28)[0]
        )
    )


def decode_wfp_block(raw):
    kind, message_id = _scoped_header(raw, WFP_BLOCK_SIZE, (12, 13))
    return validate_wfp_block(
        WfpBlockRequest(
            "add" if kind == 12 else "delete",
            message_id,
            _I32.unpack_from(raw, 28)[0],
            struct.unpack_from("<I", raw, 24)[0],
        )
    )


DNS_SIZE, NRPT_SIZE = 872, 1696


@dataclass(frozen=True, slots=True, repr=False)
class DnsRequest:
    action: str
    message_id: int
    family: int
    interface_index: int
    interface_alias: str
    addresses: tuple[str, ...]
    domains: tuple[str, ...]


@dataclass(frozen=True, slots=True, repr=False)
class NrptRequest:
    action: str
    message_id: int
    interface_index: int
    interface_alias: str
    addresses: tuple[str, ...]
    resolve_domains: tuple[str, ...]
    search_domains: tuple[str, ...]
    flags: int


def _dns_common(value):
    if (
        type(value.action) is not str
        or value.action not in ("add", "delete")
        or type(value.message_id) is not int
        or not 0 <= value.message_id < 2**31
        or type(value.interface_index) is not int
        or not 0 < value.interface_index < 2**31
        or type(value.interface_alias) is not str
        or not value.interface_alias
        or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value.interface_alias)
    ):
        fail()
    try:
        if len(value.interface_alias.encode("utf-8")) > 255:
            fail()
    except UnicodeError:
        fail()


def _dns_addresses(values, maximum, *, minimum=0, family=None):
    if type(values) is not tuple or not minimum <= len(values) <= maximum:
        fail()
    seen = set()
    for value in values:
        if type(value) is not str or len(value) > 45 or "%" in value:
            fail()
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            fail()
        if (
            str(address) != value
            or address.is_unspecified
            or address.is_multicast
            or value == "255.255.255.255"
            or value in seen
            or (family is not None and address.version != (4 if family == 2 else 6))
        ):
            fail()
        seen.add(value)


def _dns_domains(values, *, resolve=False):
    # Conservative wire subset: ASCII labels, no trailing root dot/wildcards/IDNA conversion.
    if type(values) is not tuple or len(values) > 32:
        fail()
    seen = set()
    for value in values:
        if type(value) is not str or not value.isascii() or not 0 < len(value) <= 254:
            fail()
        if resolve:
            if not value.startswith("."):
                fail()
            domain = value[1:]
            if value == ".":
                domain = ""
        else:
            domain = value
        if not domain and not (resolve and value == "."):
            fail()
        if domain and (
            len(domain) > 253
            or any(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) is None
                for label in domain.split(".")
            )
        ):
            fail()
        if value.lower() in seen:
            fail()
        seen.add(value.lower())
    if len(",".join(values).encode("ascii")) > 511:
        fail()


def validate_dns(value):
    if type(value) is not DnsRequest:
        fail()
    _dns_common(value)
    if type(value.family) is not int or value.family not in (2, 23):
        fail()
    _dns_addresses(value.addresses, 4, family=value.family)
    _dns_domains(value.domains)
    return value


def validate_nrpt(value):
    if type(value) is not NrptRequest:
        fail()
    _dns_common(value)
    _dns_addresses(value.addresses, 8, minimum=1)
    _dns_domains(value.resolve_domains, resolve=True)
    _dns_domains(value.search_domains)
    if type(value.flags) is not int or value.flags not in (0, 1):
        fail()
    return value


def _dns_string(raw):
    end = raw.find(b"\0")
    if end < 0 or any(raw[end:]):
        fail()
    try:
        return raw[:end].decode("utf-8")
    except UnicodeError:
        fail()


def _dns_interface(raw):
    return _I32.unpack_from(raw, 24)[0], _dns_string(raw[28:284])


def _domain_field(raw):
    text = _dns_string(raw)
    return tuple(text.split(",")) if text else ()


def decode_dns(raw):
    kind, message_id = _decode_header(raw, DNS_SIZE, (5, 6))
    family, count = _U16.unpack_from(raw, 796)[0], _I32.unpack_from(raw, 800)[0]
    if family not in (2, 23) or not 0 <= count <= 4:
        fail()
    width = 4 if family == 2 else 16
    addresses = []
    for index in range(4):
        item = raw[804 + 16 * index : 820 + 16 * index]
        if index < count:
            if any(item[width:]):
                fail()
            addresses.append(str(ipaddress.ip_address(item[:width])))
        elif any(item):
            fail()
    index, alias = _dns_interface(raw)
    return validate_dns(
        DnsRequest(
            "add" if kind == 5 else "delete",
            message_id,
            family,
            index,
            alias,
            tuple(addresses),
            _domain_field(raw[284:796]),
        )
    )


def decode_nrpt(raw):
    kind, message_id = _decode_header(raw, NRPT_SIZE, (7, 8))
    index, alias = _dns_interface(raw)
    addresses, ended = [], False
    for offset in range(284, 668, 48):
        item = _dns_string(raw[offset : offset + 48])
        if not item:
            ended = True
        elif ended:
            fail()
        else:
            addresses.append(item)
    return validate_nrpt(
        NrptRequest(
            "add" if kind == 7 else "delete",
            message_id,
            index,
            alias,
            tuple(addresses),
            _domain_field(raw[668:1180]),
            _domain_field(raw[1180:1692]),
            struct.unpack_from("<I", raw, 1692)[0],
        )
    )
