"""An explicitly trusted portal origin, never discovered from imported profiles."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import ClientError


def canonical_host(host):
    """Canonical numeric address or ASCII DNS name; no resolution or URL syntax."""
    if not isinstance(host, str) or not host or len(host) > 253 or not host.isascii():
        raise ValueError
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        # Do not reinterpret legacy numeric IPv4 forms as DNS names.
        if re.fullmatch(r"[0-9.]+", host) or ":" in host or "%" in host:
            raise ValueError from None
    labels = host.lower().split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels):
        raise ValueError
    # Reject resolver-specific hexadecimal/octal/single-integer address spellings.
    if all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", x) for x in labels):
        raise ValueError
    return ".".join(labels)


@dataclass(frozen=True, slots=True)
class ControlOrigin:
    value: str

    @classmethod
    def parse(cls, value):
        try:
            if (
                not isinstance(value, str)
                or not 1 <= len(value) <= 512
                or not value.isascii()
                or any(ord(c) <= 32 or ord(c) == 127 for c in value)
                or any(c in value for c in "\\%?#@")
            ):
                raise ValueError
            url = urlsplit(value)
            if url.scheme not in ("https", "http") or url.path not in ("", "/"):
                raise ValueError
            host = canonical_host(url.hostname)
            port = url.port
            if port is not None and not 1 <= port <= 65535:
                raise ValueError
            # Reconstruct authority, rejecting empty ports, unbracketed IPv6, etc.
            display = f"[{host}]" if ":" in host else host
            raw_display = f"[{url.hostname}]" if ":" in host else url.hostname
            authority = url.netloc.lower()
            if authority not in (raw_display, f"{raw_display}:{port}"):
                raise ValueError
            if url.scheme == "http" and host not in ("127.0.0.1", "::1"):
                raise ValueError
            default = 443 if url.scheme == "https" else 80
            suffix = f":{port}" if port is not None and port != default else ""
            return cls(f"{url.scheme}://{display}{suffix}")
        except (ValueError, TypeError):
            raise ClientError(
                "invalid_control_origin",
                "Specify a trusted HTTPS portal origin; HTTP is allowed only on numeric loopback.",
            ) from None
