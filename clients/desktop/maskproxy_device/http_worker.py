"""Private device-control HTTP worker. No network work before complete stdin."""

import http.client
import json
import re
import ssl
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.key_process import parent_death  # noqa: E402
from maskproxy_device.transport import (  # noqa: E402
    BUSINESS_ERRORS,
    ERROR_MESSAGES,
    MAX_BODY,
    MAX_CONTROL_INPUT,
    decode_json,
    fail,
    validate_request,
)


def read_chunked(response):
    """Strict bounded subset: plain hexadecimal chunks, no extensions/trailers.

    HTTPResponse.read deliberately tolerates bad separators and premature
    trailer EOF. Authorization must wait for the actual terminating frame.
    Keep the mature status/header/TLS implementation; validate only this body.
    """
    output = bytearray()
    for _ in range(1025):
        line = response.fp.readline(16)
        if not re.fullmatch(rb"[0-9a-fA-F]{1,4}\r\n", line):
            fail("control_invalid_response")
        size = int(line[:-2], 16)
        if size == 0:
            if response.fp.read(2) != b"\r\n":
                fail("control_invalid_response")
            return bytes(output)
        if len(output) + size > MAX_BODY:
            fail("control_invalid_response")
        chunk = response.fp.read(size)
        if len(chunk) != size or response.fp.read(2) != b"\r\n":
            fail("control_invalid_response")
        output.extend(chunk)
    fail("control_invalid_response")


def exchange(data):
    origin, ca, body = validate_request(data)
    url = urlsplit(origin.value)
    connection, response = None, None
    try:
        if url.scheme == "https":
            context = ssl.create_default_context(cadata=ca)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = http.client.HTTPSConnection(
                url.hostname, url.port, timeout=4, context=context
            )
        else:
            connection = http.client.HTTPConnection(url.hostname, url.port, timeout=4)
        connection.request(
            "POST",
            "/api/v1/device-auth/" + data["operation"],
            body=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Maskproxy-Request": "1",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if 300 <= response.status <= 399:
            fail("control_redirect_refused")
        if response.status != 200 and not 400 <= response.status <= 599:
            fail("control_invalid_response")
        lengths = response.headers.get_all("Content-Length", [])
        transfers = response.headers.get_all("Transfer-Encoding", [])
        types = response.headers.get_all("Content-Type", [])
        encodings = response.headers.get_all("Content-Encoding", [])
        if len(lengths) > 1 or len(transfers) > 1 or (lengths and transfers) or len(types) != 1:
            fail("control_invalid_response")
        if len(encodings) > 1 or (encodings and encodings[0].lower() != "identity"):
            fail("control_invalid_response")
        content_type = types[0].lower().replace(" ", "")
        if content_type not in ("application/json", "application/json;charset=utf-8"):
            fail("control_invalid_response")
        length = None
        if lengths:
            if not re.fullmatch(r"[0-9]{1,5}", lengths[0]) or not 1 <= int(lengths[0]) <= MAX_BODY:
                fail("control_invalid_response")
            length = int(lengths[0])
        if transfers and transfers[0].lower() != "chunked":
            fail("control_invalid_response")
        if transfers and response.version != 11:
            fail("control_invalid_response")
        raw = read_chunked(response) if transfers else response.read(MAX_BODY + 1)
        if length is not None and len(raw) != length:
            fail("control_invalid_response")
        value = decode_json(raw)
        if response.status != 200:
            error = value.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            fail(
                code
                if isinstance(code, str) and code in BUSINESS_ERRORS
                else "control_request_rejected"
            )
        return value
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        return 2
    parent_death(int(sys.argv[1]))
    try:
        raw = sys.stdin.buffer.read(MAX_CONTROL_INPUT + 1)
        if not raw or len(raw) > MAX_CONTROL_INPUT:
            return 2
        data = decode_json(raw, limit=MAX_CONTROL_INPUT)
        result = {"v": 1, "ok": True, "data": exchange(data)}
    except ClientError as error:
        code = error.code if error.code in ERROR_MESSAGES else "invalid_control_request"
        result = {"v": 1, "ok": False, "code": code}
    except ssl.SSLError:
        result = {"v": 1, "ok": False, "code": "control_tls_failed"}
    except TimeoutError:
        result = {"v": 1, "ok": False, "code": "control_timeout"}
    except (ValueError, TypeError, UnicodeError, RecursionError, http.client.HTTPException):
        result = {"v": 1, "ok": False, "code": "control_invalid_response"}
    except OSError:
        result = {"v": 1, "ok": False, "code": "control_unavailable"}
    print(json.dumps(result, ensure_ascii=False, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
