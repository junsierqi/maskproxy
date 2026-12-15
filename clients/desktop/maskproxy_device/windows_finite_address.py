"""Inactive finite IPv4 input data; no native execution or ownership authority."""

import ipaddress
import json
from dataclasses import asdict, dataclass

from .errors import ClientError
from .json_contract import decode_json
from .windows_interface_ids import InterfaceIds
from .windows_interface_ids import _validate as validate_interface

MAX_INTENT = 1024
MAX_LIFETIME = 60
_FIXED = dict(
    v=1,
    kind="finite-ipv4-create-candidate",
    prefix_length=32,
    prefix_origin=1,
    suffix_origin=1,
    skip_as_source=True,
)
_KEYS = frozenset(_FIXED) | {"interface", "address", "valid_lifetime", "preferred_lifetime"}


def fail():
    raise ClientError(
        "invalid_finite_ipv4_candidate", "The finite IPv4 candidate is invalid."
    ) from None


def _validate(candidate):
    if (
        type(candidate) is not FiniteIpv4Address
        or type(candidate.interface) is not InterfaceIds
        or type(candidate.interface.guid) is not str
        or type(candidate.address) is not str
        or type(candidate.valid_seconds) is not int
        or not 1 <= candidate.valid_seconds <= MAX_LIFETIME
        or type(candidate.preferred_seconds) is not int
        or not 1 <= candidate.preferred_seconds <= candidate.valid_seconds
    ):
        fail()
    try:
        validate_interface(candidate.interface)
        address = ipaddress.IPv4Address(candidate.address)
    except (ValueError, TypeError, ClientError):
        fail()
    if (
        str(address) != candidate.address
        or address.packed[0] == 0
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
    ):
        fail()


@dataclass(frozen=True, slots=True, repr=False)
class FiniteIpv4Address:
    """Selectors and finite requested lifetimes, never an execution permit.

    No row snapshot, operation identity, timestamp, pin or durable journal is
    supplied. Equal intent bytes authorize no native replay, renewal or deletion.
    """

    interface: InterfaceIds
    address: str
    valid_seconds: int
    preferred_seconds: int

    def __post_init__(self):
        _validate(self)

    def value(self):
        _validate(self)
        return dict(
            _FIXED,
            interface=asdict(self.interface),
            address=self.address,
            valid_lifetime=self.valid_seconds,
            preferred_lifetime=self.preferred_seconds,
        )

    @property
    def intent(self):
        raw = json.dumps(self.value(), sort_keys=True, separators=(",", ":")).encode("ascii")
        if not 1 <= len(raw) <= MAX_INTENT:
            fail()
        return raw

    @classmethod
    def from_intent(cls, raw):
        if cls is not FiniteIpv4Address or type(raw) is not bytes:
            fail()
        try:
            value = decode_json(raw, limit=MAX_INTENT)
            if set(value) != _KEYS or any(
                type(value[key]) is not type(expected) or value[key] != expected
                for key, expected in _FIXED.items()
            ):
                fail()
            interface = value["interface"]
            if type(interface) is not dict or set(interface) != {"guid", "luid", "index"}:
                fail()
            candidate = cls(
                InterfaceIds(**interface),
                value["address"],
                value["valid_lifetime"],
                value["preferred_lifetime"],
            )
            if candidate.intent != raw:
                fail()
            return candidate
        except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, RecursionError):
            fail()
