"""Device-key state primitives; public routes and real daemon enforcement follow separately.

Call ticket redemption inside the same outer transaction that creates/adopts its
OpenVPN session. A returned model object is not a reusable authorization cache.
Only the trusted node may supply actual disconnect and applied-policy evidence.
"""

import base64
import binascii
import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.core import signing
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.utils import timezone

from .commerce import entitlement_json, integer
from .models import (
    AccountEntitlement,
    AuditEvent,
    Device,
    DeviceAuthTicket,
    DeviceBinding,
    DeviceProofReceipt,
    DeviceRebindApproval,
    DeviceSwitch,
    OpenVpnCertificate,
    OpenVpnNode,
    OpenVpnPeer,
    OpenVpnSession,
    OpenVpnSyncReceipt,
    User,
)
from .openvpn_service import fresh_node
from .security import ApiError, digest
from .vpn_service import identifier

PROOF_PREFIX = b"maskproxy-device-proof-v1\n"
PROOF_SALT = "maskproxy.device-proof.v1"
CHALLENGE_SECONDS = 60
TICKET_SECONDS = 45
REBIND_APPROVAL_SECONDS = 600
PLATFORMS = {"windows", "linux", "macos", "android", "ios"}
PROTECTIONS = {"windows-tpm", "linux-tpm2", "os-keystore", "software"}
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


def _fail(code="invalid_device_proof", message="Device proof was rejected", status=403):
    raise ApiError(status, code, message)


def _text(value, limit, field):
    try:
        valid = (
            isinstance(value, str)
            and bool(value.strip())
            and len(value.encode("utf-8")) <= limit
            and not any(ord(character) < 32 for character in value)
        )
    except UnicodeError:
        valid = False
    if not valid:
        _fail("invalid_field", f"Invalid {field}", 422)
    return value


def _public_key(value):
    if not isinstance(value, str) or len(value) > 1024:
        _fail("invalid_device_key", "A public P256 PEM key is required", 422)
    try:
        key = serialization.load_pem_public_key(value.encode("ascii"))
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError
        pem = key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if pem.strip() != value.encode("ascii").strip():
            raise ValueError
    except (ValueError, TypeError, UnicodeError) as error:
        raise ApiError(
            422, "invalid_device_key", "A single public P256 PEM key is required"
        ) from error
    fingerprint = hashlib.sha256(
        key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()
    return key, pem.decode("ascii"), fingerprint


def _context(device_id, serial, instance=None):
    node = fresh_node(instance, ready=True)
    identifier(device_id)
    if not isinstance(serial, str) or not re.fullmatch(r"[a-f0-9]{1,40}", serial):
        _fail("invalid_certificate", "Invalid certificate serial", 422)
    candidate = OpenVpnCertificate.objects.select_related("device").filter(pk=serial).first()
    if candidate is None or candidate.device_id != device_id:
        _fail("certificate_revoked", "Profile certificate is not active")
    user = (
        User.objects.select_for_update().filter(pk=candidate.device.user_id, is_active=True).first()
    )
    if user is None:
        _fail("account_disabled", "Account is disabled")
    device = (
        Device.objects.select_for_update()
        .filter(pk=device_id, user=user, deleted_at__isnull=True)
        .first()
    )
    now = timezone.now()
    cert = (
        OpenVpnCertificate.objects.select_for_update()
        .filter(
            pk=serial,
            device=device,
            revoked_at__isnull=True,
            expires_at__gt=now + timedelta(seconds=3),
        )
        .first()
    )
    if device is None or cert is None:
        _fail("certificate_revoked", "Profile certificate is not active")
    account = AccountEntitlement.objects.select_for_update().filter(user=user).first()
    if entitlement_json(user, account)["status"] not in ("active", "allocated"):
        _fail("service_unavailable", "Active traffic allowance required")
    return node, device, cert, user, account


def _limit_challenges(device_id, source, now):
    if not isinstance(source, str) or len(source) > 64:
        _fail("invalid_field", "Invalid request source", 422)
    bucket = int(now.timestamp()) // 60
    for scope, maximum in (("profile:" + device_id, 60), ("source:" + source, 300)):
        key = f"device-proof:{scope}:{bucket}"
        cache.add(key, 0, timeout=61)
        try:
            count = cache.incr(key)
        except ValueError:
            # A vanished/evicted bucket must not cause a server error.
            cache.add(key, 1, timeout=61)
            count = 1
        if count > maximum:
            _fail("rate_limited", "Too many device challenges; retry later", 429)


def _pending(device):
    return DeviceSwitch.objects.filter(device=device, completed_at__isnull=True).first()


def _binding(device):
    return DeviceBinding.objects.filter(device=device, revoked_at__isnull=True).first()


def _rebind_approval(device, cert, fingerprint):
    # History, rather than current certificate or a client flag, determines
    # whether a new claim requires account-owner intent. Never blacklist keys.
    if not DeviceBinding.objects.filter(device=device).exists():
        return None
    approval = DeviceRebindApproval.objects.select_for_update().filter(device=device).first()
    if (
        approval is None
        or approval.certificate_id != cert.pk
        or approval.generation != device.auth_generation
        or approval.public_key_hash != fingerprint
        or approval.consumed_at is not None
        or approval.expires_at <= timezone.now()
    ):
        _fail(
            "device_owner_approval_required",
            "Confirm this device key in your account before rebinding",
            403,
        )
    return approval


def _assert_binding(device, cert, binding_id, fingerprint):
    binding = _binding(device)
    if _pending(device):
        _fail("device_switch_pending", "Previous device disconnect is still pending", 409)
    if (
        binding is None
        or binding.pk != binding_id
        or binding.certificate_id != cert.pk
        or binding.generation != device.auth_generation
        or binding.public_key_hash != fingerprint
    ):
        _fail("device_unbound", "Explicit enrollment of this device key is required")
    return binding


@transaction.atomic
def registration_challenge(data, source="local"):
    expected = {
        "device_id",
        "serial",
        "purpose",
        "public_key",
        "label",
        "platform",
        "key_protection",
    }
    if not isinstance(data, dict) or set(data) not in (expected, expected | {"binding_id"}):
        _fail("invalid_field", "Send the declared device challenge fields only", 422)
    purpose = data["purpose"]
    if purpose not in ("enroll", "ticket"):
        _fail("invalid_field", "Invalid challenge purpose", 422)
    _, pem, fingerprint = _public_key(data["public_key"])
    label = _text(data["label"], 80, "device label")
    if (
        not isinstance(data["platform"], str)
        or data["platform"] not in PLATFORMS
        or not isinstance(data["key_protection"], str)
        or data["key_protection"] not in PROTECTIONS
    ):
        _fail("invalid_field", "Invalid platform or asserted key protection", 422)
    node, device, cert, _, _ = _context(data["device_id"], data["serial"])
    if fingerprint == cert.public_key_hash:
        _fail(
            "separate_device_key_required", "The shared profile key cannot be the device key", 422
        )
    now = timezone.now()
    _limit_challenges(device.pk, source, now)
    if _pending(device):
        _fail("device_switch_pending", "Previous device disconnect is still pending", 409)
    binding_id = data.get("binding_id", "")
    if purpose == "ticket":
        identifier(binding_id)
        _assert_binding(device, cert, binding_id, fingerprint)
    elif binding_id:
        _fail("invalid_field", "Enrollment does not accept a binding ID", 422)
    binding = _binding(device)
    if binding and (binding.public_key_hash != fingerprint or binding.certificate_id != cert.pk):
        _fail("device_already_bound", "This profile is bound to another device key", 409)
    approval = (
        _rebind_approval(device, cert, fingerprint)
        if purpose == "enroll" and binding is None
        else None
    )
    payload = dict(
        v=1,
        purpose=purpose,
        nonce=secrets.token_hex(16),
        device_id=device.pk,
        serial=cert.pk,
        generation=device.auth_generation,
        approval_revision=approval.revision if approval else 0,
        node_instance=node.instance_id,
        public_key=pem,
        public_key_hash=fingerprint,
        label=label,
        platform=data["platform"],
        key_protection=data["key_protection"],
        binding_id=binding_id,
        issued_at=int(now.timestamp()),
        expires_at=int(now.timestamp()) + CHALLENGE_SECONDS,
    )
    challenge = signing.TimestampSigner(salt=PROOF_SALT).sign_object(payload, compress=False)
    return {
        "challenge": challenge,
        "expires_at": payload["expires_at"],
        "purpose": purpose,
        "device_id": device.pk,
        "public_key_hash": fingerprint,
    }


def _signature(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        _fail("invalid_device_proof", "Invalid signature encoding", 422)
    try:
        raw = base64.b64decode(value, validate=True)
        if not 8 <= len(raw) <= 80 or base64.b64encode(raw).decode("ascii") != value:
            raise ValueError
        return raw
    except (ValueError, binascii.Error) as error:
        raise ApiError(422, "invalid_device_proof", "Invalid signature encoding") from error


def _verify_proof(data, purpose):
    if not isinstance(data, dict) or set(data) != {
        "challenge",
        "profile_signature",
        "device_signature",
    }:
        _fail("invalid_field", "Send only the challenge and both signatures", 422)
    challenge = data["challenge"]
    if not isinstance(challenge, str) or len(challenge) > 4096 or not challenge.isascii():
        _fail()
    try:
        payload = signing.TimestampSigner(salt=PROOF_SALT).unsign_object(
            challenge, max_age=CHALLENGE_SECONDS
        )
    except (signing.BadSignature, ValueError, TypeError, UnicodeError) as error:
        raise ApiError(403, "invalid_device_proof", "Challenge is invalid or expired") from error
    now = timezone.now()
    if (
        not isinstance(payload, dict)
        or set(payload) != PAYLOAD_FIELDS
        or type(payload["v"]) is not int
        or payload["v"] != 1
        or payload["purpose"] != purpose
        or type(payload["issued_at"]) is not int
        or type(payload["expires_at"]) is not int
        or payload["issued_at"] > now.timestamp() + 5
        or payload["expires_at"] <= now.timestamp()
        or payload["expires_at"] - payload["issued_at"] != CHALLENGE_SECONDS
        or type(payload["generation"]) is not int
        or not 0 <= payload["generation"] < 2**63
        or type(payload["approval_revision"]) is not int
        or not 0 <= payload["approval_revision"] < 2**63
        or (purpose == "ticket" and payload["approval_revision"] != 0)
    ):
        _fail()
    identifier(payload["nonce"])
    node, device, cert, user, account = _context(
        payload["device_id"], payload["serial"], payload["node_instance"]
    )
    if payload["generation"] != device.auth_generation:
        _fail("stale_device_generation", "Device authorization generation changed")
    key, pem, fingerprint = _public_key(payload["public_key"])
    if fingerprint != payload["public_key_hash"]:
        _fail()
    if fingerprint == cert.public_key_hash:
        _fail(
            "separate_device_key_required", "The shared profile key cannot be the device key", 422
        )
    if DeviceProofReceipt.objects.filter(pk=payload["nonce"]).exists():
        _fail("device_proof_replayed", "Device challenge has already been used", 409)
    message = PROOF_PREFIX + challenge.encode("ascii")
    try:
        cert_key = x509.load_pem_x509_certificate(cert.certificate_pem.encode("ascii")).public_key()
        if not isinstance(cert_key, ec.EllipticCurvePublicKey) or not isinstance(
            cert_key.curve, ec.SECP256R1
        ):
            raise ValueError
        cert_key.verify(_signature(data["profile_signature"]), message, ec.ECDSA(hashes.SHA256()))
        key.verify(_signature(data["device_signature"]), message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError, UnicodeError) as error:
        raise ApiError(
            403, "invalid_device_proof", "Both profile and device key proofs are required"
        ) from error
    return payload, node, device, cert, user, account, pem


def _consume_proof(payload, device, cert):
    try:
        with transaction.atomic():
            DeviceProofReceipt.objects.create(
                id=payload["nonce"],
                device=device,
                certificate=cert,
                purpose=payload["purpose"],
                public_key_hash=payload["public_key_hash"],
                generation=payload["generation"],
                expires_at=datetime.fromtimestamp(payload["expires_at"], UTC),
            )
    except IntegrityError as error:
        raise ApiError(
            409, "device_proof_replayed", "Device challenge has already been used"
        ) from error


def binding_json(binding):
    return dict(
        id=binding.pk,
        device_id=binding.device_id,
        generation=binding.generation,
        label=binding.label,
        platform=binding.platform,
        public_key_hash=binding.public_key_hash,
        asserted_key_protection=binding.key_protection,
        assurance="registered-key-possession",
        hardware_attestation_verified=False,
        revoked=binding.revoked_at is not None,
    )


def device_binding_state(device):
    pending, binding = _pending(device), _binding(device)
    approval = DeviceRebindApproval.objects.filter(device=device).first()
    return dict(
        state="revoking" if pending else "bound" if binding else "unbound",
        generation=device.auth_generation,
        binding=binding_json(binding) if binding else None,
        switch_id=pending.pk if pending else None,
        approval_required=binding is None and DeviceBinding.objects.filter(device=device).exists(),
        approval_revision=approval.revision if approval else 0,
        rebind_approval=(
            dict(
                serial=approval.certificate_id,
                generation=approval.generation,
                public_key_hash=approval.public_key_hash,
                expires_at=int(approval.expires_at.timestamp()),
                consumed=approval.consumed_at is not None,
            )
            if approval
            else None
        ),
    )


def _begin_switch(device, binding, reason):
    now = timezone.now()
    if device.auth_generation >= 2**63 - 1:
        _fail("device_generation_exhausted", "Create a new profile to continue", 409)
    device.auth_generation += 1
    device.save(update_fields=["auth_generation"])
    device.bindings.filter(revoked_at__isnull=True).update(revoked_at=now)
    DeviceAuthTicket.objects.filter(binding__device=device, revoked_at__isnull=True).update(
        revoked_at=now
    )
    OpenVpnSession.objects.filter(certificate__device=device, expires_at__gt=now).update(
        expires_at=now
    )
    node = OpenVpnNode.objects.filter(pk="primary").first()
    peer = OpenVpnPeer.objects.filter(device=device).first()
    pending = _pending(device)
    values = dict(
        binding=binding if binding is not None else pending.binding if pending else None,
        generation=device.auth_generation,
        reason=reason,
        node_instance_id=node.instance_id if node else "",
        tunnel_address=peer.address if peer else None,
        requested_at=now,
        policy_request_id="",
    )
    if pending:
        for name, value in values.items():
            setattr(pending, name, value)
        pending.save(update_fields=list(values))
        return pending
    return DeviceSwitch.objects.create(device=device, **values)


def invalidate_profile_authorization(device, reason):
    """Trusted caller holds the profile write transaction for reissue/deletion."""
    return _begin_switch(device, _binding(device), reason)


@transaction.atomic
def enroll_device(data):
    payload, _, device, cert, user, _, pem = _verify_proof(data, "enroll")
    if _pending(device):
        _fail("device_switch_pending", "Previous device disconnect is still pending", 409)
    binding = _binding(device)
    if binding and (
        binding.public_key_hash != payload["public_key_hash"] or binding.certificate_id != cert.pk
    ):
        _fail("device_already_bound", "This profile is bound to another device key", 409)
    approval = _rebind_approval(device, cert, payload["public_key_hash"]) if not binding else None
    if payload["approval_revision"] != (approval.revision if approval else 0):
        _fail(
            "device_owner_approval_required",
            "Device approval changed; request a fresh challenge",
        )
    _consume_proof(payload, device, cert)
    if binding:
        return {"state": "bound", "binding": binding_json(binding), "already_bound": True}
    # Unknown/legacy sessions need actual node closure and address-fence evidence.
    if OpenVpnSession.objects.filter(
        certificate__device=device, disconnected_at__isnull=True
    ).exists():
        pending = _begin_switch(device, None, "enrollment_cleanup")
        return {"state": "revoking", "switch_id": pending.pk, "binding": None}
    try:
        with transaction.atomic():
            binding = DeviceBinding.objects.create(
                device=device,
                certificate=cert,
                generation=device.auth_generation,
                public_key_pem=pem,
                public_key_hash=payload["public_key_hash"],
                label=payload["label"],
                platform=payload["platform"],
                key_protection=payload["key_protection"],
            )
    except IntegrityError as error:
        raise ApiError(
            409, "device_binding_conflict", "Profile or device key is already bound"
        ) from error
    if approval is not None:
        approval.consumed_at = timezone.now()
        approval.save(update_fields=["consumed_at"])
    AuditEvent.objects.create(
        subject=user,
        action="device.binding_enrolled",
        object_id=device.pk,
        details={
            "binding_id": binding.pk,
            "generation": binding.generation,
            "key_hash": binding.public_key_hash,
            "assurance": "registered-key-possession",
        },
    )
    return {"state": "bound", "binding": binding_json(binding), "already_bound": False}


@transaction.atomic
def issue_device_ticket(data):
    payload, node, device, cert, _, account, _ = _verify_proof(data, "ticket")
    binding = _assert_binding(device, cert, payload["binding_id"], payload["public_key_hash"])
    now = timezone.now()
    if (
        binding.tickets.filter(
            expires_at__gt=now, revoked_at__isnull=True, used_session_id=""
        ).count()
        >= 8
    ):
        _fail("device_ticket_limit", "Too many unused device tickets; retry later", 429)
    _consume_proof(payload, device, cert)
    secret = secrets.token_hex(32)
    ticket = DeviceAuthTicket.objects.create(
        binding=binding,
        certificate=cert,
        generation=device.auth_generation,
        node_instance_id=node.instance_id,
        secret_hash=digest(secret),
        expires_at=min(
            now + timedelta(seconds=TICKET_SECONDS), cert.expires_at, account.valid_until
        ),
    )
    return {
        "username": "mpd_" + binding.pk,
        "password": secret,
        "expires_at": int(ticket.expires_at.timestamp()),
        "binding_id": binding.pk,
        "generation": binding.generation,
    }


@transaction.atomic
def redeem_device_ticket(username, password, serial, instance, client_id, key_id, session_id):
    """The admission caller must keep its outer transaction through session creation."""
    if not isinstance(username, str) or not re.fullmatch(r"mpd_[a-f0-9]{32}", username):
        _fail("device_auth_required", "A fresh device authorization ticket is required")
    if not isinstance(password, str) or not re.fullmatch(r"[a-f0-9]{64}", password):
        _fail("device_auth_required", "A fresh device authorization ticket is required")
    identifier(instance)
    identifier(session_id)
    integer(client_id, 0, 2**32 - 1, "client_id")
    integer(key_id, 0, 2**32 - 1, "key_id")
    ticket = (
        DeviceAuthTicket.objects.select_for_update()
        .select_related("binding")
        .filter(secret_hash=digest(password))
        .first()
    )
    now = timezone.now()
    if ticket is None or ticket.revoked_at or ticket.expires_at <= now:
        _fail("device_ticket_invalid", "Device authorization ticket is invalid or expired")
    _, device, cert, _, _ = _context(ticket.binding.device_id, serial, instance)
    binding = _assert_binding(device, cert, username[4:], ticket.binding.public_key_hash)
    if (ticket.binding_id, ticket.certificate_id, ticket.generation, ticket.node_instance_id) != (
        binding.pk,
        cert.pk,
        device.auth_generation,
        instance,
    ):
        _fail("device_ticket_invalid", "Device authorization ticket scope does not match")
    if ticket.used_session_id:
        if (ticket.used_session_id, ticket.used_client_id, ticket.used_key_id) != (
            session_id,
            client_id,
            key_id,
        ):
            _fail(
                "device_ticket_replayed",
                "Device authorization ticket has already been redeemed",
                409,
            )
    else:
        ticket.used_session_id, ticket.used_client_id, ticket.used_key_id = (
            session_id,
            client_id,
            key_id,
        )
        ticket.save(update_fields=["used_session_id", "used_client_id", "used_key_id"])
    return binding


def _owned_device(actor, device_id):
    user = User.objects.select_for_update().filter(pk=actor.pk, is_active=True).first()
    if user is None:
        _fail("account_disabled", "Account is disabled")
    device = (
        Device.objects.select_for_update()
        .filter(pk=identifier(device_id), user=user, deleted_at__isnull=True)
        .first()
    )
    if device is None:
        _fail("not_found", "Profile not found", 404)
    return user, device


@transaction.atomic
def approve_device_rebind(actor, device_id, data):
    user, device = _owned_device(actor, device_id)
    if not isinstance(data, dict) or set(data) != {
        "serial",
        "generation",
        "public_key_hash",
        "approval_revision",
    }:
        _fail("invalid_field", "Send only the declared rebind approval fields", 422)
    fingerprint = data["public_key_hash"]
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        _fail("invalid_device_key", "A lowercase SHA256 device key fingerprint is required", 422)
    for field in ("generation", "approval_revision"):
        if type(data[field]) is not int or not 0 <= data[field] < 2**63:
            _fail("invalid_field", "Invalid rebind approval version", 422)
    _, device, cert, _, _ = _context(device.pk, data["serial"])
    if data["generation"] != device.auth_generation:
        _fail("stale_device_generation", "Device authorization generation changed", 409)
    if _pending(device):
        _fail("device_switch_pending", "Previous device disconnect is still pending", 409)
    if _binding(device) or not DeviceBinding.objects.filter(device=device).exists():
        _fail(
            "device_rebind_not_required",
            "Only an unbound previously bound profile can be approved",
            409,
        )
    if fingerprint == cert.public_key_hash:
        _fail(
            "separate_device_key_required", "The shared profile key cannot be the device key", 422
        )
    approval = DeviceRebindApproval.objects.select_for_update().filter(device=device).first()
    revision = approval.revision if approval else 0
    if data["approval_revision"] != revision:
        _fail("stale_device_approval", "Reload the current device approval before changing it", 409)
    now = timezone.now()
    if (
        approval is not None
        and approval.certificate_id == cert.pk
        and approval.generation == device.auth_generation
        and approval.public_key_hash == fingerprint
        and approval.consumed_at is None
        and approval.expires_at > now
    ):
        return device_binding_state(device)
    if revision >= 2**63 - 1:
        _fail("device_generation_exhausted", "Create a new profile to continue", 409)
    approval, _ = DeviceRebindApproval.objects.update_or_create(
        device=device,
        defaults=dict(
            certificate=cert,
            generation=device.auth_generation,
            public_key_hash=fingerprint,
            revision=revision + 1,
            expires_at=now + timedelta(seconds=REBIND_APPROVAL_SECONDS),
            consumed_at=None,
        ),
    )
    AuditEvent.objects.create(
        actor=user,
        subject=user,
        action="device.rebind_approved",
        object_id=device.pk,
        details=dict(
            serial=cert.pk,
            generation=device.auth_generation,
            key_hash=fingerprint,
            revision=approval.revision,
        ),
    )
    return device_binding_state(device)


@transaction.atomic
def unbind_device(actor, device_id, binding_id):
    user, device = _owned_device(actor, device_id)
    binding = DeviceBinding.objects.filter(pk=identifier(binding_id), device=device).first()
    if binding is None:
        _fail("not_found", "Binding not found", 404)
    if binding.revoked_at is None:
        pending = _begin_switch(device, binding, "owner_unbind")
        AuditEvent.objects.create(
            actor=user,
            subject=user,
            action="device.binding_unbound",
            object_id=device.pk,
            details={
                "binding_id": binding.pk,
                "switch_id": pending.pk,
                "generation": device.auth_generation,
                "certificate_revoked": False,
            },
        )
    return device_binding_state(device)


@transaction.atomic
def revoke_profile_certificate(actor, device_id, serial):
    user, device = _owned_device(actor, device_id)
    if not isinstance(serial, str) or not re.fullmatch(r"[a-f0-9]{1,40}", serial):
        _fail("invalid_certificate", "Invalid certificate serial", 422)
    cert = OpenVpnCertificate.objects.filter(pk=serial, device=device).first()
    if cert is None:
        _fail("not_found", "Certificate not found", 404)
    if cert.revoked_at is None:
        pending = _begin_switch(device, _binding(device), "owner_certificate_revoke")
        cert.revoked_at = timezone.now()
        cert.save(update_fields=["revoked_at"])
        AuditEvent.objects.create(
            actor=user,
            subject=user,
            action="openvpn.certificate_revoked",
            object_id=device.pk,
            details={
                "serial": cert.pk,
                "switch_id": pending.pk,
                "generation": device.auth_generation,
            },
        )
    return {"serial": cert.pk, "revoked": True, **device_binding_state(device)}


@transaction.atomic
def complete_device_switch(device_id, generation):
    """Trusted-node primitive: never substitute a kill command ACK for closure evidence."""
    if type(generation) is not int or not 0 <= generation < 2**63:
        return False
    device = Device.objects.select_for_update().filter(pk=identifier(device_id)).first()
    if device is None:
        return False
    pending = _pending(device)
    if pending is None or pending.generation != generation or device.auth_generation != generation:
        return False
    try:
        node = fresh_node(ready=True)
    except ApiError:
        return False
    receipt = OpenVpnSyncReceipt.objects.filter(
        pk=node.applied_request_id,
        instance_id=node.instance_id,
        created_at__gte=pending.requested_at,
    ).first()
    if receipt is None or not isinstance(receipt.result, dict):
        return False
    result = receipt.result
    expected = {"device_id": device.pk, "generation": generation, "switch_id": pending.pk}
    if (
        result.get("fingerprint") != node.fingerprint
        or not isinstance(result.get("switch_fences"), list)
        or expected not in result["switch_fences"]
        or not isinstance(result.get("grants"), list)
        or not isinstance(result.get("sessions"), list)
    ):
        return False
    for grant in result["grants"]:
        if not isinstance(grant, dict) or not isinstance(grant.get("peers"), list):
            return False
        if any(
            not isinstance(peer, dict) or peer.get("address") == pending.tunnel_address
            for peer in grant["peers"]
        ):
            return False
    if len(result["sessions"]) > 1000 or any(
        not isinstance(item, dict) or not isinstance(item.get("id"), str)
        for item in result["sessions"]
    ):
        return False
    if OpenVpnSession.objects.filter(
        certificate__device=device, pk__in=[item["id"] for item in result["sessions"]]
    ).exists():
        return False
    if OpenVpnSession.objects.filter(
        certificate__device=device, disconnected_at__isnull=True
    ).exists():
        return False
    pending.completed_at, pending.policy_request_id = timezone.now(), receipt.pk
    pending.save(update_fields=["completed_at", "policy_request_id"])
    return True
