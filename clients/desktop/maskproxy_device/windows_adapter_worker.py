"""One bounded EOF request; no native device work before validation completes."""

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.private_storage import private_directory  # noqa: E402
from maskproxy_device.windows_adapter_native import (  # noqa: E402
    NativeAdapters,
    canonical_guid,
    valid_driver,
    valid_instance,
)

ERRORS = {
    "adapter_native_failed",
    "adapter_identity_changed",
    "adapter_driver_unavailable",
    "adapter_reboot_required",
}


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate adapter request field")
        result[key] = value
    return result


def read_request():
    raw = sys.stdin.buffer.read(8193)
    if not raw:
        return None
    if len(raw) > 8192:
        raise ValueError("Oversized adapter request")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    if (
        not isinstance(value, dict)
        or set(value)
        != {"v", "operation", "nonce", "result_directory", "instance", "driver", "guid"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["operation"] not in ("driver", "create", "remove", "query")
        or not isinstance(value["nonce"], str)
        or re.fullmatch("[a-f0-9]{32}", value["nonce"]) is None
        or not isinstance(value["result_directory"], str)
        or (
            not valid_instance(value["instance"])
            if value["operation"] != "driver"
            else value["instance"] is not None
        )
        or (
            not valid_driver(value["driver"])
            if value["operation"] == "create"
            else value["driver"] is not None
        )
        or (value["guid"] is not None and value["operation"] != "remove")
    ):
        raise ValueError("Invalid adapter request")
    if value["guid"] is not None:
        canonical_guid(value["guid"])
    root = private_directory(value["result_directory"])
    if root.name != "adapter-result-" + value["nonce"] or any(root.iterdir()):
        raise ValueError("Invalid private adapter result directory")
    return value


def respond(request, *, data=None, code=""):
    value = dict(v=1, nonce=request["nonce"], ok=not code, code=code, data=data)
    raw = json.dumps(value, ensure_ascii=True, allow_nan=False).encode("ascii")
    if len(raw) > 16384:
        raise ValueError("Oversized adapter result")
    root = private_directory(request["result_directory"])
    descriptor = os.open(root / "result.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def execute(request, native):
    operation = request["operation"]
    if operation == "driver":
        return native.discover_driver()
    if operation == "create":
        return native.create(request["instance"], request["driver"])
    if operation == "query":
        return native.query(request["instance"])
    native.remove(request["instance"], request["guid"])
    return None


def main():
    request = read_request()
    if request is None:
        return 0  # EOF/request handshake: no native work, including enumeration.
    try:
        data = execute(request, NativeAdapters())
    except ClientError as error:
        respond(request, code=error.code if error.code in ERRORS else "adapter_native_failed")
    except (OSError, ValueError, TypeError, UnicodeError):
        respond(request, code="adapter_native_failed")
    else:
        respond(request, data=data)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ClientError, OSError, ValueError, TypeError, UnicodeError):
        sys.exit(1)  # Never print input, native exception detail or private paths.
