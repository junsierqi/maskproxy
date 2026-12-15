"""Device-bound TLS identities. Session and packet authorization remain separate."""

import hashlib
import ipaddress
import json
import re
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone

from . import pki
from .commerce import entitlement_json, integer
from .connection_service import normalized_ip
from .models import (
    AccountEntitlement,
    AuditEvent,
    Device,
    DeviceSwitch,
    OpenVpnCertificate,
    OpenVpnLease,
    OpenVpnNode,
    OpenVpnPeer,
    OpenVpnSession,
    OpenVpnSyncReceipt,
    User,
    VpnNode,
)
from .security import ApiError, digest
from .vpn_service import expire_leases, identifier, settle_lease

VPN_LEASE_SECONDS = 30
# Fresh applied-node readiness plus this delay fences any pre-deletion grant.
ADDRESS_REUSE_DELAY = timedelta(seconds=VPN_LEASE_SECONDS + 5)


def _free_address(interface):
    used = set(OpenVpnPeer.objects.values_list("address", flat=True)) | {str(interface.ip)}
    return next((str(ip) for ip in interface.network.hosts() if str(ip) not in used), None)


def _reclaim_retired_peers(now):
    # Called only under profile's transaction and fresh applied-policy gate.
    # Removing the address mapping must not remove certificates or audit history.
    valid_identities = OpenVpnCertificate.objects.filter(
        revoked_at__isnull=True, expires_at__gt=now
    ).values("device_id")
    live_identities = OpenVpnSession.objects.filter(disconnected_at__isnull=True).values(
        "certificate__device_id"
    )
    OpenVpnPeer.objects.filter(device__deleted_at__lte=now - ADDRESS_REUSE_DELAY).exclude(
        device_id__in=valid_identities
    ).exclude(device_id__in=live_identities).delete()


def csr_key(value):
    if (
        not isinstance(value, str)
        or len(value) > 4096
        or not value.startswith("-----BEGIN CERTIFICATE REQUEST-----")
    ):
        raise ApiError(422, "invalid_csr", "Send only a public PKCS10 certificate request")
    try:
        request = x509.load_pem_x509_csr(value.encode("ascii"))
        key = request.public_key()
        if not request.is_signature_valid or not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError
        # Reject appended private material or multiple requests.
        if request.public_bytes(serialization.Encoding.PEM).strip() != value.encode().strip():
            raise ValueError
    except (ValueError, TypeError, UnicodeError) as error:
        raise ApiError(422, "invalid_csr", "A valid P256 signed CSR is required") from error
    fingerprint = hashlib.sha256(
        key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()
    return key, fingerprint


@transaction.atomic
def issue_certificate(user, device_id, csr):
    key, fingerprint = csr_key(csr)
    current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
    if current is None:
        raise ApiError(403, "account_disabled", "Account is disabled")
    device = (
        Device.objects.select_for_update()
        .filter(pk=device_id, user=current, deleted_at__isnull=True)
        .first()
    )
    if device is None:
        raise ApiError(404, "not_found", "Device not found")
    if entitlement_json(current)["status"] not in ("active", "allocated"):
        raise ApiError(403, "subscription_required", "Active package required")
    now = timezone.now()
    previous = OpenVpnCertificate.objects.filter(device=device, revoked_at__isnull=True).first()
    if previous and previous.public_key_hash == fingerprint and previous.expires_at > now:
        return previous
    if (
        OpenVpnCertificate.objects.filter(public_key_hash=fingerprint, revoked_at__isnull=True)
        .exclude(device=device)
        .exists()
    ):
        raise ApiError(409, "certificate_key_in_use", "Use a separate key for each device")
    try:
        ca, ca_key = pki.load_authority()
        expires = min(now + timedelta(days=90), ca.not_valid_after_utc)
        issued = pki.certificate(pki.name(device.pk), key, ca.subject, ca_key, now, expires)
    except (OSError, ValueError) as error:
        raise ApiError(
            503, "pki_unavailable", "Private certificate authority unavailable"
        ) from error
    try:
        with transaction.atomic():
            if previous:
                from .device_registration import invalidate_profile_authorization

                invalidate_profile_authorization(device, "certificate_reissued")
                previous.revoked_at = now
                previous.save(update_fields=["revoked_at"])
            item = OpenVpnCertificate.objects.create(
                serial=format(issued.serial_number, "x"),
                device=device,
                certificate_pem=issued.public_bytes(serialization.Encoding.PEM).decode(),
                public_key_hash=fingerprint,
                expires_at=expires,
            )
    except IntegrityError as error:
        raise ApiError(409, "certificate_conflict", "Device certificate changed; retry") from error
    AuditEvent.objects.create(
        actor=current,
        subject=current,
        action="openvpn.certificate_issued",
        object_id=device.pk,
        details={"serial": item.serial, "replaces": previous.serial if previous else None},
    )
    return item


def fresh_node(instance=None, ready=False):
    node = OpenVpnNode.objects.select_for_update().filter(pk="primary").first()
    recent = timezone.now() - timedelta(seconds=8)
    if node is None or node.updated_at < recent or (instance and node.instance_id != instance):
        raise ApiError(503, "vpn_node_unavailable", "OpenVPN node is not connected")
    if ready and (node.ready_at is None or node.ready_at < recent):
        raise ApiError(503, "vpn_node_unavailable", "OpenVPN node has not applied policy")
    return node


@transaction.atomic
def profile(user, device_id, csr=None):
    node = fresh_node(ready=True)
    device = Device.objects.filter(pk=device_id, user=user, deleted_at__isnull=True).first()
    if device is None:
        raise ApiError(404, "not_found", "Device not found")
    if csr is not None:
        issued = issue_certificate(user, device_id, csr)
    else:
        issued = OpenVpnCertificate.objects.filter(
            device=device, revoked_at__isnull=True, expires_at__gt=timezone.now()
        ).first()
        if issued is None:
            raise ApiError(404, "vpn_not_configured", "Issue a device certificate first")
    peer = OpenVpnPeer.objects.filter(device=device).first()
    if peer is None:
        interface = ipaddress.IPv4Interface(node.server_address)
        address = _free_address(interface)
        if address is None:
            _reclaim_retired_peers(timezone.now())
            address = _free_address(interface)
        if address is None:
            raise ApiError(409, "vpn_address_limit", "OpenVPN address pool is full")
        OpenVpnPeer.objects.create(device=device, address=address)
    return {
        "device_id": device.pk,
        "serial": issued.serial,
        "certificate_pem": issued.certificate_pem,
        "ca_certificate_pem": pki.private_read(pki.pki_directory() / "ca.crt").decode(),
        "endpoint": node.endpoint,
        "protocol": node.protocol,
        "dns": node.dns,
        "expires_at": int(issued.expires_at.timestamp()),
    }


def live_sessions(now=None):
    return OpenVpnSession.objects.filter(
        expires_at__gt=now or timezone.now(),
        certificate__revoked_at__isnull=True,
        certificate__expires_at__gt=now or timezone.now(),
        certificate__device__deleted_at__isnull=True,
        disconnected_at__isnull=True,
        binding__revoked_at__isnull=True,
        binding__isnull=False,
        binding__certificate_id=F("certificate_id"),
        binding__generation=F("certificate__device__auth_generation"),
        auth_generation=F("certificate__device__auth_generation"),
    ).select_related("certificate__device__user")


def vpn_session_allowed(session, now):
    if DeviceSwitch.objects.filter(
        device=session.certificate.device, completed_at__isnull=True
    ).exists():
        return False
    user = session.certificate.device.user
    account = AccountEntitlement.objects.filter(user=user).first()
    if account is None or not user.is_active or account.valid_until <= now + timedelta(seconds=3):
        return False
    allowed = list(
        live_sessions(now)
        .filter(certificate__device__user=user)
        .order_by("created_at", "id")
        .values_list("id", flat=True)[: account.max_devices]
    )
    return session.pk in allowed


@transaction.atomic
def admit_vpn(data):
    from .device_registration import redeem_device_ticket

    node = fresh_node(identifier(data.get("instance_id")))
    session_id = identifier(data.get("session_id"))
    client_id = integer(data.get("client_id"), 0, 2**32 - 1, "client_id")
    serial, device_id = data.get("serial"), identifier(data.get("device_id"))
    if not isinstance(serial, str) or not re.fullmatch(r"[a-f0-9]{1,40}", serial):
        raise ApiError(422, "invalid_certificate", "Expected certificate serial")
    source = normalized_ip(data.get("source_ip"))
    now = timezone.now()
    cert = (
        OpenVpnCertificate.objects.select_related("device__user")
        .filter(
            pk=serial,
            device_id=device_id,
            revoked_at__isnull=True,
            expires_at__gt=now + timedelta(seconds=3),
            device__deleted_at__isnull=True,
        )
        .first()
    )
    if cert is None:
        raise ApiError(403, "certificate_revoked", "Device certificate is not active")
    user = User.objects.select_for_update().get(pk=cert.device.user_id)
    account = AccountEntitlement.objects.select_for_update().filter(user=user).first()
    if entitlement_json(user, account)["status"] not in ("active", "allocated"):
        raise ApiError(403, "service_unavailable", "Active traffic allowance required")
    peer = OpenVpnPeer.objects.filter(device=cert.device).first()
    if peer is None:
        raise ApiError(403, "vpn_not_configured", "Device has no assigned tunnel address")
    binding = redeem_device_ticket(
        data.get("username"),
        data.get("password"),
        serial,
        node.instance_id,
        client_id,
        data.get("key_id"),
        session_id,
    )
    previous = OpenVpnSession.objects.filter(pk=session_id).first()
    if previous:
        if (
            (
                previous.instance_id,
                previous.client_id,
                previous.certificate_id,
                previous.source_ip,
            )
            != (node.instance_id, client_id, serial, source)
            or previous.expires_at <= now
            or (
                previous.disconnected_at is not None
                or previous.binding_id != binding.pk
                or previous.auth_generation != binding.generation
            )
        ):
            raise ApiError(409, "session_conflict", "Session request does not match")
        return {"session_id": previous.pk, "address": peer.address, "device_auth_version": 1}
    if OpenVpnSession.objects.filter(
        certificate__device=cert.device, disconnected_at__isnull=True
    ).exists():
        raise ApiError(409, "vpn_device_online", "Certificate already has a live VPN session")
    if live_sessions(now).filter(certificate__device__user=user).count() >= account.max_devices:
        raise ApiError(409, "vpn_session_limit", "Concurrent VPN device limit reached")
    if OpenVpnSession.objects.filter(instance_id=node.instance_id, client_id=client_id).exists():
        raise ApiError(409, "session_conflict", "OpenVPN client identity was already used")
    session = OpenVpnSession.objects.create(
        id=session_id,
        node=node,
        instance_id=node.instance_id,
        client_id=client_id,
        certificate=cert,
        source_ip=source,
        binding=binding,
        auth_generation=binding.generation,
        expires_at=min(now + timedelta(seconds=15), cert.expires_at, account.valid_until),
    )
    return {"session_id": session.pk, "address": peer.address, "device_auth_version": 1}


@transaction.atomic
def close_vpn(data):
    instance, session = identifier(data.get("instance_id")), identifier(data.get("session_id"))
    OpenVpnSession.objects.filter(pk=session, instance_id=instance).update(
        expires_at=timezone.now()
    )
    if data.get("disconnected") is True:
        cid = integer(data.get("client_id"), 0, 2**32 - 1, "client_id")
        OpenVpnSession.objects.filter(
            pk=session, instance_id=instance, client_id=cid, disconnected_at__isnull=True
        ).update(disconnected_at=timezone.now())
    return {"closed": True}


@transaction.atomic
def sync_openvpn(data):
    from .device_registration import complete_device_switch

    request_id = identifier(data.get("request_id"))
    payload_hash = digest(json.dumps(data, sort_keys=True, separators=(",", ":")))
    previous = OpenVpnSyncReceipt.objects.filter(pk=request_id).first()
    if previous:
        if previous.payload_hash != payload_hash:
            raise ApiError(409, "idempotency_conflict", "Node sync request changed")
        return previous.result
    instance = identifier(data.get("instance_id"))
    stopping = data.get("stopping", False)
    if type(stopping) is not bool:
        raise ApiError(422, "invalid_field", "Expected stopping boolean")
    mode = data.get("mode", "policy")
    reset = data.get("daemon_reset", False)
    if mode not in ("policy", "settlement") or type(reset) is not bool:
        raise ApiError(422, "invalid_field", "Invalid sync mode or daemon reset proof")
    fingerprint, endpoint = data.get("fingerprint"), data.get("endpoint")
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        raise ApiError(422, "invalid_field", "Expected server certificate fingerprint")
    if not isinstance(endpoint, str) or not re.fullmatch(r"[a-zA-Z0-9.-]+:[0-9]{1,5}", endpoint):
        raise ApiError(422, "invalid_field", "Expected OpenVPN hostname and port")
    if not 1 <= int(endpoint.rsplit(":", 1)[1]) <= 65535 or data.get("protocol") not in (
        "udp",
        "tcp",
    ):
        raise ApiError(422, "invalid_field", "Invalid OpenVPN transport")
    try:
        network = ipaddress.IPv4Interface(data.get("server_address"))
        dns = str(ipaddress.IPv4Address(data.get("dns")))
        if not 16 <= network.network.prefixlen <= 24 or network.ip != network.network[1]:
            raise ValueError
        expected = (
            x509.load_pem_x509_certificate(pki.private_read(pki.pki_directory() / "server.crt"))
            .fingerprint(hashes.SHA256())
            .hex()
        )
    except (ValueError, TypeError, OSError) as error:
        raise ApiError(
            422, "invalid_node_configuration", "Check private PKI and VPN subnet"
        ) from error
    if fingerprint != expected:
        raise ApiError(409, "server_identity_mismatch", "Node certificate differs from private PKI")
    now = timezone.now()
    if VpnNode.objects.filter(updated_at__gt=now - timedelta(seconds=10)).exists():
        raise ApiError(
            409, "legacy_vpn_active", "Stop the legacy WireGuard adapter before migration"
        )
    node = OpenVpnNode.objects.select_for_update().filter(pk="primary").first()
    if node and node.instance_id != instance and node.updated_at > now - timedelta(seconds=10):
        raise ApiError(409, "vpn_node_busy", "Another OpenVPN agent is active")
    if node and node.server_address != str(network) and OpenVpnPeer.objects.exists():
        raise ApiError(409, "vpn_network_in_use", "Reassign devices before changing VPN subnet")
    node = node or OpenVpnNode(id="primary")
    if node.instance_id != instance or node.fingerprint != fingerprint:
        node.ready_at, node.applied_request_id = None, ""
        if node.pk:
            OpenVpnSession.objects.filter(node=node).update(expires_at=now)
            if reset:
                # Trusted agent verified death of every precisely owned old
                # daemon before this new instance was launched. New ID alone
                # never constitutes this proof.
                OpenVpnSession.objects.filter(node=node).exclude(instance_id=instance).filter(
                    disconnected_at__isnull=True
                ).update(disconnected_at=now)
    node.instance_id, node.fingerprint = instance, fingerprint
    node.endpoint, node.protocol = endpoint, data["protocol"]
    node.server_address, node.dns, node.updated_at = str(network), dns, now
    acknowledgement = data.get("applied_request_id", "")
    if not isinstance(acknowledgement, str):
        raise ApiError(422, "invalid_field", "Expected applied request ID string")
    if acknowledgement:
        identifier(acknowledgement)
        receipt = OpenVpnSyncReceipt.objects.filter(
            pk=acknowledgement, instance_id=instance, created_at__gte=now - timedelta(seconds=5)
        ).first()
        if (
            receipt
            and receipt.result["fingerprint"] == fingerprint
            and receipt.result.get("mode", "policy") == "policy"
            and node.applied_request_id != acknowledgement
        ):
            node.ready_at, node.applied_request_id = now, acknowledgement
    node.save()
    closed = data.get("closed_sessions", [])
    if not isinstance(closed, list) or len(closed) > 1000:
        raise ApiError(422, "invalid_field", "Bounded closed-session list required")
    for item in closed:
        if not isinstance(item, dict) or set(item) != {"id", "client_id"}:
            raise ApiError(422, "invalid_field", "Exact closed-session tuple required")
        sid = identifier(item["id"])
        cid = integer(item["client_id"], 0, 2**32 - 1, "client_id")
        OpenVpnSession.objects.filter(
            pk=sid, node=node, instance_id=instance, client_id=cid, disconnected_at__isnull=True
        ).update(disconnected_at=now, expires_at=now)
    for pending in DeviceSwitch.objects.filter(completed_at__isnull=True)[:1000]:
        complete_device_switch(pending.device_id, pending.generation)
    sessions, settlements = data.get("sessions", []), data.get("settlements", [])
    if (
        not isinstance(sessions, list)
        or not isinstance(settlements, list)
        or max(len(sessions), len(settlements)) > 1000
    ):
        raise ApiError(422, "invalid_field", "Bounded session and settlement lists required")
    expire_leases(now)
    for report in settlements:
        settle_lease(report, node, OpenVpnLease)
    if stopping:
        OpenVpnSession.objects.filter(node=node, instance_id=instance).update(expires_at=now)
        node.ready_at = None
        node.updated_at = now - timedelta(seconds=10)
        node.save(update_fields=["ready_at", "updated_at"])
        sessions = []
    if mode == "settlement":
        if sessions:
            raise ApiError(422, "invalid_field", "Settlement requests cannot renew sessions")
        sessions = []
    accepted = []
    for session_id in set(identifier(value) for value in sessions):
        session = live_sessions(now).filter(pk=session_id, node=node, instance_id=instance).first()
        if session is not None and vpn_session_allowed(session, now):
            account = AccountEntitlement.objects.get(user=session.certificate.device.user)
            session.expires_at = min(
                now + timedelta(seconds=15), session.certificate.expires_at, account.valid_until
            )
            session.save(update_fields=["expires_at"])
            accepted.append(session)
    result = {
        "server_time": now.timestamp(),
        "mode": mode,
        "device_auth_version": 1,
        "fingerprint": fingerprint,
        "grants": [],
        "sessions": [{"id": s.pk, "client_id": s.client_id} for s in accepted],
        "revocations": [],
        "switch_fences": [],
    }
    if mode == "policy":
        result["revocations"] = list(
            OpenVpnSession.objects.filter(
                node=node, instance_id=instance, disconnected_at__isnull=True
            )
            .exclude(pk__in=[s.pk for s in accepted])
            .values("id", "client_id")[:1000]
        )
        accepted_devices = {s.certificate.device_id for s in accepted}
        result["switch_fences"] = [
            dict(device_id=p.device_id, generation=p.generation, switch_id=p.pk)
            for p in DeviceSwitch.objects.filter(completed_at__isnull=True).exclude(
                device_id__in=accepted_devices
            )[:1000]
        ]
    for user_id in sorted({session.certificate.device.user_id for session in accepted}):
        user = User.objects.get(pk=user_id)
        account = AccountEntitlement.objects.select_for_update().get(user=user)
        state = entitlement_json(user, account)
        if state["status"] != "active" or account.valid_until <= now + timedelta(seconds=3):
            continue
        amount = min(state["remaining_bytes"], 1024 * 1024)
        if amount >= 4096:
            amount //= 2
        lease = OpenVpnLease.objects.create(
            node=node,
            user=user,
            epoch=account.epoch,
            amount=amount,
            expires_at=min(now + timedelta(seconds=VPN_LEASE_SECONDS), account.valid_until),
        )
        account.reserved_bytes += amount
        account.save(update_fields=["reserved_bytes", "updated_at"])
        peers = OpenVpnPeer.objects.filter(
            device_id__in=[
                session.certificate.device_id
                for session in accepted
                if session.certificate.device.user_id == user_id
            ]
        )
        result["grants"].append(
            {
                "id": lease.pk,
                "user_id": str(user_id),
                "bytes": amount,
                "rate_limit_kbps": max(1, account.rate_limit_kbps // 2),
                "deadline": lease.expires_at.timestamp(),
                "peers": [{"address": peer.address} for peer in peers],
            }
        )
    OpenVpnSyncReceipt.objects.create(
        id=request_id, instance_id=instance, payload_hash=payload_hash, result=result
    )
    return result
