"""Inactive fixed UDP filtering data; expected paths/hashes grant no authority."""

import ipaddress
import json
import re
from dataclasses import dataclass

from .errors import ClientError
from .json_contract import decode_json
from .private_storage import local_windows_path

MAX_INTENT = 4096
MAX_PATH = 512
_FIXED = dict(
    v=1,
    kind="dynamic-wfp-app-udp-block-candidate",
    layer="ale-auth-connect-v4",
    action="block",
    protocol=17,
    condition_count=4,
    dynamic=True,
    filter_flags=0,
    provider_key=None,
)
_KEYS = frozenset(_FIXED) | {"application", "remote"}


def fail():
    raise ClientError(
        "invalid_wfp_udp_candidate", "The fixed UDP filtering candidate is invalid."
    ) from None


def _value(candidate):
    return dict(
        _FIXED,
        application=dict(path=candidate.application_path, sha256=candidate.application_sha256),
        remote=dict(address=candidate.remote_address, port=candidate.remote_port),
    )


def _encode(candidate):
    return json.dumps(
        _value(candidate), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _validate(candidate):
    if type(candidate) is not UdpBlockCandidate or any(
        not hasattr(candidate, field)
        for field in ("application_path", "application_sha256", "remote_address", "remote_port")
    ):
        fail()
    if (
        type(candidate.application_path) is not str
        or not 4 <= len(candidate.application_path) <= MAX_PATH
        or type(candidate.application_sha256) is not str
        or re.fullmatch("[a-f0-9]{64}", candidate.application_sha256) is None
        or candidate.application_sha256 == "0" * 64
        or type(candidate.remote_address) is not str
        or not 7 <= len(candidate.remote_address) <= 15
        or type(candidate.remote_port) is not int
        or not 1 <= candidate.remote_port <= 65535
    ):
        fail()
    try:
        candidate.application_path.encode("utf8")
        path = local_windows_path(candidate.application_path)  # Lexical; no target probe.
        address = ipaddress.IPv4Address(candidate.remote_address)
        if (
            str(path) != candidate.application_path
            or path.suffix.lower() != ".exe"
            or any(
                sum(2 if ord(char) > 0xFFFF else 1 for char in part) > 255
                for part in path.parts[1:]
            )
            or str(address) != candidate.remote_address
            or address.packed[0] == 0
            or address.is_unspecified
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or not 1 <= len(_encode(candidate)) <= MAX_INTENT
        ):
            fail()
    except (ValueError, TypeError, UnicodeError, ClientError):
        fail()


@dataclass(frozen=True, slots=True, repr=False)
class UdpBlockCandidate:
    """Fixed four-condition input, without native execution or journal authority.

    The expected executable bytes are not observed here. Neither canonical data
    nor a matching hash/path establishes private storage, an approved runtime,
    process identity, original object ownership, or a native application ID.
    """

    application_path: str
    application_sha256: str
    remote_address: str
    remote_port: int

    def __post_init__(self):
        _validate(self)

    def value(self):
        _validate(self)
        return _value(self)

    @property
    def intent(self):
        _validate(self)
        return _encode(self)

    @classmethod
    def from_intent(cls, raw):
        if cls is not UdpBlockCandidate or type(raw) is not bytes:
            fail()
        try:
            value = decode_json(raw, limit=MAX_INTENT)
            if set(value) != _KEYS or any(
                type(value[key]) is not type(expected) or value[key] != expected
                for key, expected in _FIXED.items()
            ):
                fail()
            application, remote = value["application"], value["remote"]
            if (
                type(application) is not dict
                or set(application) != {"path", "sha256"}
                or type(remote) is not dict
                or set(remote) != {"address", "port"}
            ):
                fail()
            candidate = cls(
                application["path"], application["sha256"], remote["address"], remote["port"]
            )
            if candidate.intent != raw:
                fail()
            return candidate
        except (ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
            fail()
