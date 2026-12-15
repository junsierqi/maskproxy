"""Trusted-node policy. Debit before forwarding; denied bytes never leave the node."""

import ipaddress
import re
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .commerce import entitlement_json, integer
from .connection_service import admit_proxy
from .models import (
    AccountEntitlement,
    NodeReceipt,
    OpenVpnCertificate,
    OpenVpnNode,
    ProxyCredential,
    ProxyNode,
    UsageEvent,
    VpnNode,
    VpnPeer,
)
from .security import ApiError, digest


def credential_policy(credential_id, allow_exhausted=False):
    from .vpn_service import expire_leases

    expire_leases(timezone.now())
    credential = ProxyCredential.objects.select_related("user").filter(pk=credential_id).first()
    if credential is None or not credential.user.is_active:
        raise ApiError(403, "credential_revoked", "Credential is not active")
    account = AccountEntitlement.objects.select_for_update().filter(user=credential.user).first()
    state = entitlement_json(credential.user, account)
    # Existing already-debited bytes may finish at exact exhaustion.
    accepted = ("active", "allocated", "exhausted") if allow_exhausted else ("active",)
    if state["status"] not in accepted:
        raise ApiError(403, "service_unavailable", "Active allowance required")
    allowed = (
        ProxyCredential.objects.filter(user=credential.user)
        .order_by("created_at", "id")
        .values_list("id", flat=True)[: account.max_credentials]
    )
    if credential.pk not in allowed:
        raise ApiError(403, "credential_limit", "Credential exceeds current package limit")
    return credential, account, state


@transaction.atomic
def authenticate_proxy(username, password, source_ip=None):
    credential = ProxyCredential.objects.filter(username=username).first()
    actual = credential.secret_hash if credential else "0" * 64
    valid = secrets.compare_digest(actual, digest(password))
    if not valid or credential is None:
        raise ApiError(403, "invalid_credentials", "Invalid proxy credentials")
    credential, account, _ = credential_policy(credential.pk)
    result = {"credential_id": credential.pk}
    if source_ip is not None:
        result["session_id"] = admit_proxy(credential, account, source_ip).pk
    return result


@transaction.atomic
def check_proxy(credential_id, allow_exhausted=False):
    credential_policy(credential_id, allow_exhausted)
    return {"active": True}


@transaction.atomic
def debit_proxy(credential_id, event_id, direction, requested):
    integer(requested, 1, 16384, "bytes")
    if direction not in ("upload", "download"):
        raise ApiError(422, "invalid_field", "Invalid direction")
    if (
        not isinstance(event_id, str)
        or len(event_id) != 64
        or any(c not in "0123456789abcdef" for c in event_id)
    ):
        raise ApiError(422, "invalid_field", "Invalid event ID")
    existing = NodeReceipt.objects.filter(pk=event_id).first()
    if existing:
        if (existing.credential_id, existing.direction, existing.requested_bytes) != (
            credential_id,
            direction,
            requested,
        ):
            raise ApiError(409, "idempotency_conflict", "Receipt payload mismatch")
        return existing.result
    credential, account, state = credential_policy(credential_id)
    now = timezone.now()
    start = max(now, account.rate_ready_at or now)
    if start > now + timedelta(seconds=2):
        raise ApiError(429, "rate_queue_full", "Retry the same event after a short delay")
    accepted = min(requested, state["remaining_bytes"])
    rate = account.rate_limit_kbps
    if (
        VpnPeer.objects.filter(device__user=credential.user).exists()
        or OpenVpnCertificate.objects.filter(
            device__user=credential.user, revoked_at__isnull=True
        ).exists()
    ):
        rate = max(1, rate // 2)
    finish = start + timedelta(seconds=accepted * 8 / (rate * 1000))
    account.rate_ready_at = finish
    field = direction + "_bytes"
    setattr(account, field, getattr(account, field) + accepted)
    account.save(update_fields=[field, "rate_ready_at", "updated_at"])
    UsageEvent.objects.create(
        user=credential.user,
        event_id="proxy:" + event_id,
        epoch=account.epoch,
        protocol="proxy",
        upload_bytes=accepted if direction == "upload" else 0,
        download_bytes=accepted if direction == "download" else 0,
    )
    result = {
        "accepted_bytes": accepted,
        "wait_ms": max(0, int((finish - now).total_seconds() * 1000)),
        "exhausted": accepted == state["remaining_bytes"],
    }
    NodeReceipt.objects.create(
        event_id=event_id,
        credential_id=credential_id,
        direction=direction,
        requested_bytes=requested,
        result=result,
    )
    return result


def heartbeat_proxy(data):
    endpoint, transport = data.get("endpoint"), data.get("transport")
    if not isinstance(endpoint, str) or not re.fullmatch(r"[a-zA-Z0-9.-]+:[0-9]{1,5}", endpoint):
        raise ApiError(422, "invalid_field", "Invalid proxy endpoint")
    host, port = endpoint.rsplit(":", 1)
    if not 1 <= int(port) <= 65535 or transport not in ("loopback", "tls_tunnel"):
        raise ApiError(422, "invalid_field", "Invalid proxy transport/port")
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host == "localhost"
    if transport == "loopback" and not local:
        raise ApiError(422, "invalid_field", "Remote ingress requires a TLS tunnel")
    ProxyNode.objects.update_or_create(
        pk="primary",
        defaults={
            "endpoint": endpoint,
            "transport": transport,
            "updated_at": timezone.now(),
        },
    )
    return {"active": True}


def runtime_status():
    now = timezone.now()
    recent = now - timedelta(seconds=8)
    proxy = ProxyNode.objects.filter(pk="primary").first()
    openvpn = OpenVpnNode.objects.filter(pk="primary").first()
    vpn = openvpn or VpnNode.objects.filter(pk="primary").first()
    proxy_online = proxy is not None and recent < proxy.updated_at <= now
    vpn_online = (
        vpn is not None
        and vpn.ready_at is not None
        and recent < vpn.ready_at <= now
        and recent < vpn.updated_at <= now
    )
    return {
        "proxy": {
            "online": proxy_online,
            "endpoint": proxy.endpoint if proxy_online else None,
            "transport": proxy.transport if proxy_online else None,
            "protocols": ["http_connect", "socks5_tcp"],
            "last_seen": int(proxy.updated_at.timestamp()) if proxy else None,
        },
        "vpn": {
            "protocol": "openvpn" if openvpn or vpn is None else "wireguard",
            "online": vpn_online,
            "endpoint": vpn.endpoint if vpn_online else None,
            "last_seen": int(vpn.ready_at.timestamp()) if vpn and vpn.ready_at else None,
        },
    }
