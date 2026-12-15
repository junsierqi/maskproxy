"""Private bounded-process entrypoint; never perform provider work before stdin EOF."""

import base64
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.key_process import MAX_INPUT, parent_death  # noqa: E402
from maskproxy_device.keys import (  # noqa: E402
    ERRORS,
    fingerprint,
    public_key,
    validate_alias,
    validate_message,
)


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        return 2
    parent_death(int(sys.argv[1]))
    key = None
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if not raw or len(raw) > MAX_INPUT:
            return 2
        data = json.loads(raw)
        if not isinstance(data, dict) or type(data.get("v")) is not int or data["v"] != 1:
            raise ValueError
        operation = data["operation"]
        fields = {"v", "operation", "alias", "directory"}
        if operation in ("sign", "export-check", "delete"):
            fields.add("expected")
        if operation == "sign":
            fields.add("message")
        if set(data) != fields or operation not in (
            "create",
            "public",
            "sign",
            "export-check",
            "delete",
        ):
            raise ValueError
        validate_alias(data["alias"])
        if os.name == "nt":
            if data["directory"] is not None:
                raise ValueError
            from maskproxy_device.cng import CngKey

            key = CngKey(data["alias"], create=operation == "create")
            protection = "windows-tpm"
        else:
            if not isinstance(data["directory"], str) or len(data["directory"]) > 1024:
                raise ValueError
            from maskproxy_device.tpm2 import TpmKey

            key = TpmKey(data["alias"], data["directory"], create=operation == "create")
            protection = "linux-tpm2"
        pem = key.public()
        public_key(pem)
        if "expected" in data and data["expected"] != fingerprint(pem):
            raise ClientError("device_key_changed", ERRORS["device_key_changed"])
        result = {"v": 1, "ok": True, "public_key": pem, "key_protection": protection}
        if operation == "sign":
            message = base64.b64decode(data["message"], validate=True)
            validate_message(message)
            result["signature"] = base64.b64encode(key.sign(message)).decode("ascii")
        elif operation == "export-check":
            result["export_rejected"] = key.export_rejected()
        elif operation == "delete":
            key.delete()
        print(json.dumps(result))
        return 0
    except ClientError as error:
        print(
            json.dumps(
                {
                    "v": 1,
                    "ok": False,
                    "code": error.code if error.code in ERRORS else "key_operation_failed",
                }
            )
        )
        return 0
    except (ValueError, KeyError, TypeError, OSError):
        print(json.dumps({"v": 1, "ok": False, "code": "key_provider_unavailable"}))
        return 0
    finally:
        if key is not None:
            key.close()


if __name__ == "__main__":
    sys.exit(main())
