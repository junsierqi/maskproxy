"""Explicit enrollment and ticket-only reconnect over the v1 proof protocol."""

import base64
import re
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .errors import ClientError
from .keys import PROOF_PREFIX, fingerprint, public_key
from .profiles import Profile
from .transport import ERROR_MESSAGES, decode_json

PAYLOAD_FIELDS = {
    "v",
    "purpose",
    "nonce",
    "device_id",
    "serial",
    "generation",
    "approval_revision",
    "node_instance",
    "public_key",
    "public_key_hash",
    "label",
    "platform",
    "key_protection",
    "binding_id",
    "issued_at",
    "expires_at",
}
PROTECTIONS = {"windows-tpm", "linux-tpm2", "os-keystore", "software"}
PLATFORMS = {"windows", "linux", "macos", "android", "ios"}


def reject():
    raise ClientError(
        "invalid_authorization_response", "Device authorization context or response was rejected."
    ) from None


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{32}", value) is not None


def generation(value):
    return type(value) is int and 0 <= value < 2**63


def label_valid(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value.encode("utf-8")) <= 80
        and not any(ord(c) < 32 for c in value)
    )


@dataclass(frozen=True, slots=True)
class Binding:
    id: str
    device_id: str
    serial: str
    generation: int
    public_key_hash: str
    label: str
    platform: str
    key_protection: str


@dataclass(frozen=True, slots=True)
class Ticket:
    username: str
    password: str = field(repr=False)
    expires_at: int
    binding_id: str
    generation: int


class AuthorizationSession:
    """Never generates keys, retries requests, or enrolls from ticket().

    A caller must explicitly choose enroll() for a first claim. After any
    uncertain/failed authorization, use a new explicit user flow, not a
    background reclaim loop. Signer metadata is not remote attestation.
    """

    def __init__(self, profile, signer, control, *, label="Desktop", platform=None, binding=None):
        try:
            if not isinstance(profile, Profile) or not label_valid(label):
                raise ValueError
            self.platform = platform or ("windows" if sys.platform == "win32" else "linux")
            self.protection = signer.key_protection
            self.public_pem = signer.public_key_pem
            self.public = public_key(self.public_pem)
            self.key_hash = fingerprint(self.public_pem)
            if self.platform not in PLATFORMS or self.protection not in PROTECTIONS:
                raise ValueError
            if self.public.public_numbers() == profile.private_key.public_key().public_numbers():
                raise ValueError
            self.profile, self.signer, self.control, self.label = profile, signer, control, label
            self.binding = binding
            if binding is not None:
                self._binding_context(binding)
        except (ValueError, TypeError, AttributeError, UnicodeError):
            raise ClientError(
                "invalid_device_state", "Use a valid shared profile and its separate device key."
            ) from None
        self.lock = threading.Lock()
        self.ended = False
        self.nonces = deque(maxlen=32)

    def _binding_context(self, binding):
        if (
            not isinstance(binding, Binding)
            or not identifier(binding.id)
            or binding.device_id != self.profile.device_id
            or binding.serial != self.profile.serial
            or binding.public_key_hash != self.key_hash
            or not generation(binding.generation)
        ):
            raise ValueError

    def _challenge(self, purpose, binding=None):
        request = dict(
            device_id=self.profile.device_id,
            serial=self.profile.serial,
            purpose=purpose,
            public_key=self.public_pem,
            label=self.label,
            platform=self.platform,
            key_protection=self.protection,
        )
        if binding is not None:
            request["binding_id"] = binding.id
        response = self.control.post("challenge", request)
        try:
            if not isinstance(response, dict) or set(response) != {
                "challenge",
                "expires_at",
                "purpose",
                "device_id",
                "public_key_hash",
            }:
                raise ValueError
            challenge = response["challenge"]
            if (
                not isinstance(challenge, str)
                or len(challenge) > 4096
                or not re.fullmatch(
                    r"[A-Za-z0-9_-]+:[A-Za-z0-9]{1,16}:[A-Za-z0-9_-]{43}", challenge
                )
            ):
                raise ValueError
            encoded = challenge.split(":", 1)[0]
            raw = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
            )
            if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != encoded:
                raise ValueError
            payload = decode_json(raw)
            now = time.time()
            if (
                set(payload) != PAYLOAD_FIELDS
                or type(payload["v"]) is not int
                or payload["v"] != 1
                or payload["purpose"] != purpose
                or response["purpose"] != purpose
                or payload["device_id"] != self.profile.device_id
                or response["device_id"] != self.profile.device_id
                or payload["serial"] != self.profile.serial
                or payload["public_key"] != self.public_pem
                or payload["public_key_hash"] != self.key_hash
                or response["public_key_hash"] != self.key_hash
                or payload["label"] != self.label
                or payload["platform"] != self.platform
                or payload["key_protection"] != self.protection
                or payload["binding_id"] != (binding.id if binding else "")
                or not generation(payload["generation"])
                or not generation(payload["approval_revision"])
                or (purpose == "ticket" and payload["approval_revision"] != 0)
                or (binding is not None and payload["generation"] != binding.generation)
                or not identifier(payload["nonce"])
                or not identifier(payload["node_instance"])
                or type(payload["issued_at"]) is not int
                or type(payload["expires_at"]) is not int
                or type(response["expires_at"]) is not int
                or response["expires_at"] != payload["expires_at"]
                or payload["expires_at"] - payload["issued_at"] != 60
                or payload["issued_at"] > now + 5
                or payload["expires_at"] <= now
                or payload["nonce"] in self.nonces
            ):
                raise ValueError
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
            reject()
        # The HMAC is opaque here. Only the trusted manager can verify it;
        # authenticated transport plus these context checks precede signing.
        self.nonces.append(payload["nonce"])
        return challenge, payload

    def _proof(self, challenge):
        message = PROOF_PREFIX + challenge.encode("ascii")
        signature = self.signer.sign(message)
        try:
            if not isinstance(signature, bytes) or not 8 <= len(signature) <= 80:
                raise ValueError
            self.public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        except (ValueError, TypeError, InvalidSignature):
            raise ClientError(
                "invalid_device_signature", "The device signer returned an invalid signature."
            ) from None
        return dict(
            challenge=challenge,
            profile_signature=base64.b64encode(
                self.profile.private_key.sign(message, ec.ECDSA(hashes.SHA256()))
            ).decode("ascii"),
            device_signature=base64.b64encode(signature).decode("ascii"),
        )

    def _enrollment(self, response, payload):
        try:
            if isinstance(response, dict) and response.get("state") == "revoking":
                if (
                    set(response) != {"state", "switch_id", "binding"}
                    or response["binding"] is not None
                    or not identifier(response["switch_id"])
                ):
                    raise ValueError
                raise ClientError("device_switch_pending", ERROR_MESSAGES["device_switch_pending"])
            if (
                not isinstance(response, dict)
                or set(response) != {"state", "binding", "already_bound"}
                or response["state"] != "bound"
                or type(response["already_bound"]) is not bool
            ):
                raise ValueError
            value = response["binding"]
            if not isinstance(value, dict) or set(value) != {
                "id",
                "device_id",
                "generation",
                "label",
                "platform",
                "public_key_hash",
                "asserted_key_protection",
                "assurance",
                "hardware_attestation_verified",
                "revoked",
            }:
                raise ValueError
            if (
                value["assurance"] != "registered-key-possession"
                or value["hardware_attestation_verified"] is not False
                or value["revoked"] is not False
                or value["generation"] != payload["generation"]
                or not label_valid(value["label"])
                or value["platform"] not in PLATFORMS
                or value["asserted_key_protection"] not in PROTECTIONS
            ):
                raise ValueError
            if not response["already_bound"] and (
                value["label"] != self.label
                or value["platform"] != self.platform
                or value["asserted_key_protection"] != self.protection
            ):
                raise ValueError
            binding = Binding(
                value["id"],
                value["device_id"],
                self.profile.serial,
                value["generation"],
                value["public_key_hash"],
                value["label"],
                value["platform"],
                value["asserted_key_protection"],
            )
            self._binding_context(binding)
            return binding
        except (ValueError, TypeError, KeyError, UnicodeError):
            reject()

    def _enter(self):
        if not self.lock.acquire(blocking=False):
            raise ClientError(
                "authorization_busy", "A device authorization operation is already running."
            )
        if self.ended:
            self.lock.release()
            raise ClientError(
                "authorization_ended", "Device authorization ended; reconnect explicitly."
            )

    def enroll(self):
        self._enter()
        try:
            challenge, payload = self._challenge("enroll")
            result = self.control.post("enroll", self._proof(challenge))
            self.binding = self._enrollment(result, payload)
            return self.binding
        except BaseException:
            self.ended = True
            raise
        finally:
            self.lock.release()

    def ticket(self):
        self._enter()
        try:
            if self.binding is None:
                raise ClientError(
                    "explicit_enrollment_required",
                    "Explicit device enrollment is required before connecting.",
                )
            challenge, _payload = self._challenge("ticket", self.binding)
            response = self.control.post("ticket", self._proof(challenge))
            try:
                if not isinstance(response, dict) or set(response) != {
                    "username",
                    "password",
                    "expires_at",
                    "binding_id",
                    "generation",
                }:
                    raise ValueError
                if (
                    response["username"] != "mpd_" + self.binding.id
                    or response["binding_id"] != self.binding.id
                    or not generation(response["generation"])
                    or response["generation"] != self.binding.generation
                    or not isinstance(response["password"], str)
                    or not re.fullmatch(r"[a-f0-9]{64}", response["password"])
                    or type(response["expires_at"]) is not int
                    or not time.time() < response["expires_at"] <= time.time() + 50
                ):
                    raise ValueError
                return Ticket(**response)
            except (ValueError, TypeError, KeyError):
                reject()
        except BaseException:
            self.ended = True
            raise
        finally:
            self.lock.release()
