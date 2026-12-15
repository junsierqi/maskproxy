"""Private node control transport: explicit origins, no redirects, bounded bodies."""

import ipaddress
import json
import re
import ssl
import time
import urllib.parse
import urllib.request

MAX_CONTROL_RESPONSE = 1024 * 1024
CONTROL_TIMEOUT = 2


def control_origin(value):
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or not value.isascii()
        or any(ord(char) <= 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("Control requires a valid HTTP loopback or verified HTTPS origin")
    try:
        parts = urllib.parse.urlsplit(value)
        host, port = parts.hostname, parts.port
        if (
            parts.scheme not in ("http", "https")
            or not host
            or parts.username is not None
            or parts.password is not None
            or parts.path not in ("", "/")
            or "?" in value
            or "#" in value
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError
        if ":" in host:
            ipaddress.IPv6Address(host)
            if "%" in host:
                raise ValueError
        elif not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
            raise ValueError
        if parts.scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError
    except ValueError:
        raise ValueError(
            "Control requires loopback HTTP or verified HTTPS without userinfo, path or query"
        ) from None
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class ControlTransport:
    def __init__(self, url, token):
        self.url = control_origin(url)
        if (
            not isinstance(token, str)
            or not 32 <= len(token) <= 512
            or any(not 33 <= ord(char) <= 126 for char in token)
        ):
            raise ValueError(
                "A private printable ASCII node token of32..512 characters is required"
            )
        self.token = token
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            NoRedirect(),
        )

    def post(self, path, data):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Expected a relative control API path")
        request = urllib.request.Request(
            self.url + path,
            data=json.dumps(data).encode(),
            headers={
                "Authorization": "Bearer " + self.token,
                "X-Maskproxy-Request": "1",
                "Content-Type": "application/json",
            },
        )
        with self.opener.open(request, timeout=CONTROL_TIMEOUT) as response:
            # Connection/address fallback has socket timeouts; DNS uses the
            # system resolver. Start the
            # body deadline only after headers arrive, so localhost IPv6 fallback
            # cannot consume the entire allowance before the first body read.
            deadline = time.monotonic() + CONTROL_TIMEOUT
            length = response.getheader("Content-Length")
            if length is not None and not 0 <= int(length) <= MAX_CONTROL_RESPONSE:
                raise ValueError("Control response too large or invalid length")
            expected = int(length) if length is not None else None
            raw = bytearray()
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Control response body exceeded deadline")
                chunk = response.read1(min(65536, MAX_CONTROL_RESPONSE + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > MAX_CONTROL_RESPONSE:
                    raise ValueError("Control response too large")
            if expected is not None and len(raw) != expected:
                raise ValueError("Incomplete control response")
        if time.monotonic() >= deadline:
            raise TimeoutError("Control response body exceeded deadline")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("Control response must be a JSON object")
        return result
