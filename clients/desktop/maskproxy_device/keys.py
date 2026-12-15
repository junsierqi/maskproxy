"""Protected key API. Explicit creation, never automatic replacement on failure."""

import base64
import hashlib
import json
import os
import re
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .errors import ClientError
from .key_process import run_bounded

PROOF_PREFIX = b"maskproxy-device-proof-v1\n"
ALIAS = re.compile(r"maskproxy-device-v1-[a-f0-9]{64}")
ERRORS = {
    "device_key_exists": "Device key already exists; open it instead of replacing it.",
    "device_key_missing": "Device key is missing; it will not be regenerated automatically.",
    "device_key_changed": "Device key changed; authorization was stopped.",
    "key_not_protected": "A TPM-protected P256 device key is required.",
    "key_provider_unavailable": (
        "The TPM device key provider is unavailable or denied this operation."
    ),
    "unsafe_key_storage": "Device key storage is unsafe; check its ownership and permissions.",
    "invalid_key_request": "Invalid device key operation.",
    "key_operation_timeout": "Device key operation timed out; restart the tool before retrying.",
    "key_operation_failed": "Device key provider could not complete the operation.",
    "key_operation_output": "Device key operation exceeded its output limit.",
}


def validate_alias(alias):
    if not isinstance(alias, str) or not ALIAS.fullmatch(alias):
        raise ClientError("invalid_key_request", ERRORS["invalid_key_request"])


def validate_message(message):
    if (
        not isinstance(message, bytes)
        or not message.startswith(PROOF_PREFIX)
        or not re.fullmatch(rb"[A-Za-z0-9_:.-]{1,4096}", message[len(PROOF_PREFIX) :])
    ):
        raise ClientError("invalid_key_request", ERRORS["invalid_key_request"])


def public_key(pem):
    if not isinstance(pem, str) or len(pem) > 1024:
        raise ValueError
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError
    encoded = key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    if pem != encoded:
        raise ValueError
    return key


def fingerprint(pem):
    key = public_key(pem)
    return hashlib.sha256(
        key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class DeviceKey:
    alias: str
    public_key_pem: str = field(repr=False)
    key_protection: str
    client: object = field(repr=False, compare=False)

    @property
    def fingerprint(self):
        return fingerprint(self.public_key_pem)

    def sign(self, message):
        validate_message(message)
        result = self.client.call("sign", self.alias, message=message, expected=self.fingerprint)
        return base64.b64decode(result["signature"], validate=True)

    def export_rejected(self):
        return self.client.call("export-check", self.alias, expected=self.fingerprint)[
            "export_rejected"
        ]

    def delete(self):
        """Explicit local removal; never unbinds or changes server authorization."""
        self.client.call("delete", self.alias, expected=self.fingerprint)


class ProviderClient:
    def __init__(self, directory=None, *, timeout=15, _command=None):
        if not 0 < timeout <= 30:
            raise ClientError("invalid_key_request", ERRORS["invalid_key_request"])
        self.directory = str(directory) if directory is not None else None
        self.timeout, self.poisoned = timeout, False
        self.lock = threading.Lock()
        self.command = _command

    def call(self, operation, alias, *, message=None, expected=None):
        validate_alias(alias)
        if operation not in ("create", "public", "sign", "export-check", "delete"):
            raise ClientError("invalid_key_request", ERRORS["invalid_key_request"])
        if self.poisoned:
            raise ClientError(
                "key_client_unusable",
                "Device key state is uncertain; restart the tool before retrying.",
            )
        if not self.lock.acquire(blocking=False):
            raise ClientError("key_operation_busy", "A device key operation is already running.")
        try:
            if self.poisoned:
                raise ClientError(
                    "key_client_unusable",
                    "Device key state is uncertain; restart the tool before retrying.",
                )
            request = {"v": 1, "operation": operation, "alias": alias, "directory": self.directory}
            if expected is not None:
                if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
                    raise ValueError
                request["expected"] = expected
            if message is not None:
                validate_message(message)
                request["message"] = base64.b64encode(message).decode("ascii")
            command = self.command or [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("key_worker.py")),
                str(os.getpid()),
            ]
            output = run_bounded(command, json.dumps(request).encode("ascii"), timeout=self.timeout)
            result = json.loads(output)
            if (
                not isinstance(result, dict)
                or type(result.get("v")) is not int
                or result["v"] != 1
                or type(result.get("ok")) is not bool
            ):
                raise ValueError
            if not result["ok"]:
                if set(result) != {"v", "ok", "code"} or result["code"] not in ERRORS:
                    raise ValueError
                raise ClientError(result["code"], ERRORS[result["code"]])
            fields = {"v", "ok", "public_key", "key_protection"}
            if operation == "sign":
                fields.add("signature")
            if operation == "export-check":
                fields.add("export_rejected")
            if set(result) != fields or result["key_protection"] != (
                "windows-tpm" if os.name == "nt" else "linux-tpm2"
            ):
                raise ValueError
            key = public_key(result["public_key"])
            if expected is not None and fingerprint(result["public_key"]) != expected:
                raise ValueError
            if operation == "sign":
                signature = base64.b64decode(result["signature"], validate=True)
                if not 8 <= len(signature) <= 80:
                    raise ValueError
                key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            if operation == "export-check" and result["export_rejected"] is not True:
                raise ValueError
            return result
        except ClientError as error:
            if error.code not in ("device_key_exists", "device_key_missing", "invalid_key_request"):
                self.poisoned = True
            raise
        except (ValueError, TypeError, UnicodeError, RecursionError, InvalidSignature):
            self.poisoned = True
            raise ClientError(
                "invalid_key_response",
                "Device key provider returned an invalid response; authorization was stopped.",
            ) from None
        except BaseException:
            # Cancellation may arrive after a create/sign operation completed.
            # Preserve the original exception, but never reuse unknown state.
            self.poisoned = True
            raise
        finally:
            self.lock.release()

    def _key(self, operation, alias):
        result = self.call(operation, alias)
        return DeviceKey(alias, result["public_key"], result["key_protection"], self)

    def create(self, alias):
        return self._key("create", alias)

    def open(self, alias):
        return self._key("public", alias)
