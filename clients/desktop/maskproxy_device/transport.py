"""Bounded control HTTP, with explicit trust and no automatic request replay."""

import json
import os
import sys
import threading
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from .errors import ClientError
from .json_contract import MAX_BODY as MAX_BODY
from .json_contract import _pairs as _pairs
from .json_contract import _safe_json as _safe_json
from .json_contract import decode_json as decode_json
from .key_process import run_bounded
from .origin import ControlOrigin

MAX_CONTROL_INPUT = 32768
OPERATIONS = {"challenge", "enroll", "ticket"}
ERROR_MESSAGES = {
    "invalid_control_request": "Invalid device authorization request.",
    "control_unavailable": "The trusted portal could not be reached; restart before retrying.",
    "control_tls_failed": "The portal TLS certificate could not be verified.",
    "control_timeout": "Portal request timed out; restart before retrying an uncertain operation.",
    "control_invalid_response": "The portal returned an invalid or incomplete response.",
    "control_redirect_refused": (
        "Portal redirects are not allowed; verify the trusted portal origin."
    ),
    "control_request_rejected": "The portal rejected the authorization request.",
    "rate_limited": "Too many device requests; retry later.",
    "device_already_bound": (
        "This profile is bound to another device; unbind it in your account first."
    ),
    "device_binding_conflict": "This profile or device key already has an active binding.",
    "device_switch_pending": "The previous device disconnect is still pending.",
    "device_unbound": "The device is unbound; an explicit connection is required.",
    "device_owner_approval_required": (
        "Confirm this device key fingerprint in your account before rebinding."
    ),
    "certificate_revoked": "The shared profile certificate is expired or revoked.",
    "account_disabled": "The account is disabled.",
    "service_unavailable": "An active node and traffic allowance are required.",
    "vpn_node_unavailable": "The VPN node is not ready; retry later.",
    "invalid_device_proof": "Device proof was rejected; authorization was stopped.",
    "device_proof_replayed": "The device challenge was already used.",
    "stale_device_generation": "The device authorization changed; reconnect explicitly.",
    "invalid_field": "The portal rejected the authorization fields.",
    "invalid_device_key": "The device key was rejected.",
    "separate_device_key_required": "The device key must be separate from the shared profile key.",
    "device_ticket_limit": "Too many unused device tickets; wait before reconnecting.",
    "invalid_certificate": "The shared profile certificate identity was rejected.",
}
BUSINESS_ERRORS = set(ERROR_MESSAGES) - {
    name
    for name in ERROR_MESSAGES
    if name.startswith("control_") or name == "invalid_control_request"
}


def fail(code):
    raise ClientError(code, ERROR_MESSAGES[code]) from None


def encode_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError
    _safe_json(payload)
    body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if not 1 <= len(body) <= MAX_BODY:
        raise ValueError
    return body


def trusted_ca(value):
    if value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= 16384:
        raise ValueError
    try:
        certificate = x509.load_pem_x509_certificate(value.encode("ascii"))
        canonical = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        if (
            value.strip() != canonical.strip()
            or not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        ):
            raise ValueError
        return canonical
    except (
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        x509.InvalidVersion,
        x509.UnsupportedGeneralNameType,
        UnsupportedAlgorithm,
    ):
        raise ValueError from None


def validate_request(data):
    if (
        not isinstance(data, dict)
        or set(data) != {"v", "origin", "operation", "ca_pem", "payload"}
        or type(data["v"]) is not int
        or data["v"] != 1
    ):
        raise ValueError
    if not isinstance(data["operation"], str) or data["operation"] not in OPERATIONS:
        raise ValueError
    origin = ControlOrigin.parse(data["origin"])
    ca = trusted_ca(data["ca_pem"])
    if origin.value.startswith("http:") and ca is not None:
        raise ValueError
    return origin, ca, encode_payload(data["payload"])


class ControlClient:
    """One in-flight request; uncertain results never lead to automatic retries."""

    def __init__(self, origin, *, ca_pem=None, timeout=6, _command=None):
        try:
            self.origin = ControlOrigin.parse(
                origin.value if isinstance(origin, ControlOrigin) else origin
            )
            self.ca_pem = trusted_ca(ca_pem)
            if self.origin.value.startswith("http:") and self.ca_pem is not None:
                raise ValueError
            if not 0 < timeout <= 30:
                raise ValueError
        except (
            ValueError,
            TypeError,
            UnicodeError,
            x509.ExtensionNotFound,
            x509.DuplicateExtension,
        ):
            fail("invalid_control_request")
        self.timeout, self.command = timeout, _command
        self.lock = threading.Lock()
        self.poisoned = False

    def post(self, operation, payload):
        if not self.lock.acquire(blocking=False):
            raise ClientError("control_busy", "A portal request is already running.")
        try:
            if self.poisoned:
                raise ClientError(
                    "control_client_unusable",
                    "The prior portal result is uncertain; restart before retrying.",
                )
            data = dict(
                v=1,
                origin=self.origin.value,
                ca_pem=self.ca_pem,
                operation=operation,
                payload=payload,
            )
            try:
                validate_request(data)
                raw = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
                if len(raw) > MAX_CONTROL_INPUT:
                    raise ValueError
            except (ValueError, TypeError, UnicodeError, RecursionError):
                fail("invalid_control_request")
            command = self.command or [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("http_worker.py")),
                str(os.getpid()),
            ]
            try:
                output = run_bounded(
                    command, raw, timeout=self.timeout, input_limit=MAX_CONTROL_INPUT
                )
            except ClientError as error:
                self.poisoned = True
                code = (
                    "control_timeout"
                    if error.code == "key_operation_timeout"
                    else "control_unavailable"
                )
                failure = ClientError(code, ERROR_MESSAGES[code])
                owner = getattr(error, "cleanup_owner", None)
                if owner is not None:
                    failure.cleanup_owner = owner
                raise failure from None
            except BaseException:
                # An interrupted helper may already have sent a mutating
                # request. Preserve cancellation, but forbid reuse afterward.
                self.poisoned = True
                raise
            try:
                result = decode_json(output, limit=16384)
                if (
                    type(result.get("v")) is not int
                    or result["v"] != 1
                    or type(result.get("ok")) is not bool
                ):
                    raise ValueError
                if result["ok"]:
                    if set(result) != {"v", "ok", "data"} or not isinstance(result["data"], dict):
                        raise ValueError
                    return result["data"]
                if (
                    set(result) != {"v", "ok", "code"}
                    or not isinstance(result["code"], str)
                    or result["code"] not in ERROR_MESSAGES
                ):
                    raise ValueError
            except (ValueError, TypeError, UnicodeError, RecursionError):
                self.poisoned = True
                fail("control_invalid_response")
            if result["code"] not in BUSINESS_ERRORS:
                self.poisoned = True
            fail(result["code"])
        finally:
            self.lock.release()
