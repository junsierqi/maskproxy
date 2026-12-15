"""Single-node WireGuard provisioning and bounded shared-budget escrow."""

import base64
import binascii
import ipaddress
import json
import re
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from .commerce import entitlement_json, integer
from .models import (
    AccountEntitlement,
    AuditEvent,
    Device,
    UsageEvent,
    User,
    VpnLease,
    VpnNode,
    VpnPeer,
    VpnSyncReceipt,
)
from .security import ApiError, digest


def public_key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) != 32 or int.from_bytes(decoded, "little") <= 1:
            raise ValueError
        if base64.b64encode(decoded).decode() != value:
            raise ValueError
    except (ValueError, TypeError, binascii.Error) as error:
        raise ApiError(
            422, "invalid_public_key", "Expected a canonical WireGuard public key"
        ) from error
    return value


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
        raise ApiError(422, "invalid_field", "Expected 32-character hex identifier")
    return value


def config_json(peer, node):
    return {
        "device_id": peer.device_id,
        "public_key": peer.public_key,
        "address": peer.address + "/32",
        "server_public_key": node.public_key,
        "endpoint": node.endpoint,
        "dns": node.dns,
        "allowed_ips": "0.0.0.0/0, ::/0",
        "mtu": 1280,
    }


@transaction.atomic
def provision_peer(user, device_id, key):
    public_key(key)
    if not User.objects.select_for_update().filter(pk=user.pk, is_active=True).exists():
        raise ApiError(403, "account_disabled", "Account is disabled")
    device = Device.objects.filter(pk=device_id, user=user).first()
    if device is None:
        raise ApiError(404, "not_found", "Device not found")
    node = VpnNode.objects.select_for_update().filter(pk="primary").first()
    if node is None or node.updated_at < timezone.now() - timedelta(seconds=10):
        raise ApiError(503, "vpn_node_unavailable", "WireGuard node is not connected")
    state = entitlement_json(user)
    if state["status"] not in ("active", "allocated"):
        raise ApiError(403, "subscription_required", "Active package required")
    peer = VpnPeer.objects.filter(device=device).first()
    if peer is None:
        if VpnPeer.objects.filter(device__user=user).count() >= state["max_devices"]:
            raise ApiError(409, "resource_limit", "VPN device limit reached")
        network = ipaddress.IPv4Interface(node.server_address).network
        used = set(VpnPeer.objects.values_list("address", flat=True))
        used.add(str(ipaddress.IPv4Interface(node.server_address).ip))
        address = next((str(ip) for ip in network.hosts() if str(ip) not in used), None)
        if address is None:
            raise ApiError(409, "vpn_address_limit", "VPN address pool is full")
        peer = VpnPeer(device=device, address=address)
    peer.public_key = key
    try:
        with transaction.atomic():
            peer.save()
    except IntegrityError as error:
        raise ApiError(
            409, "public_key_in_use", "Public key already belongs to a device"
        ) from error
    AuditEvent.objects.create(
        actor=user,
        subject=user,
        action="vpn.provisioned",
        object_id=device.pk,
        details={"public_key": key, "address": peer.address},
    )
    return config_json(peer, node)


def expire_leases(now):
    from .models import OpenVpnLease

    _expire_model(now, VpnLease)
    _expire_model(now, OpenVpnLease)


def _expire_model(now, model):
    for lease in model.objects.select_for_update().filter(state="active", expires_at__lte=now):
        account = AccountEntitlement.objects.select_for_update().get(user=lease.user)
        if account.epoch == lease.epoch:
            account.reserved_bytes -= lease.amount
            account.unconfirmed_bytes += lease.amount
            account.save(update_fields=["reserved_bytes", "unconfirmed_bytes", "updated_at"])
        UsageEvent.objects.create(
            user=lease.user,
            event_id="vpn:" + lease.pk,
            epoch=lease.epoch,
            protocol="vpn",
            upload_bytes=0,
            download_bytes=0,
            unconfirmed_bytes=lease.amount,
        )
        lease.state = "forfeit"
        lease.save(update_fields=["state"])


def settle_lease(item, node, model=VpnLease):
    if not isinstance(item, dict):
        raise ApiError(422, "invalid_field", "Invalid lease report")
    lease = (
        model.objects.select_for_update().filter(pk=identifier(item.get("id")), node=node).first()
    )
    if lease is None:
        raise ApiError(404, "not_found", "Lease not found")
    upload = integer(item.get("upload_bytes"), 0, lease.amount, "upload_bytes")
    download = integer(item.get("download_bytes"), 0, lease.amount, "download_bytes")
    unconfirmed = integer(item.get("unconfirmed_bytes", 0), 0, lease.amount, "unconfirmed_bytes")
    if upload + download + unconfirmed > lease.amount:
        raise ApiError(422, "invalid_usage", "Lease report exceeds reserved budget")
    if lease.state == "settled":
        if (lease.upload_bytes, lease.download_bytes, lease.unconfirmed_bytes) != (
            upload,
            download,
            unconfirmed,
        ):
            raise ApiError(409, "idempotency_conflict", "Lease already settled differently")
        return
    if lease.state == "forfeit":
        return  # Expired uncertain permits are never refunded by late reports.
    account = AccountEntitlement.objects.select_for_update().get(user=lease.user)
    if account.epoch == lease.epoch:
        account.reserved_bytes -= lease.amount
        account.upload_bytes += upload
        account.download_bytes += download
        account.unconfirmed_bytes += unconfirmed
        account.save(
            update_fields=[
                "reserved_bytes",
                "upload_bytes",
                "download_bytes",
                "unconfirmed_bytes",
                "updated_at",
            ]
        )
    UsageEvent.objects.create(
        user=lease.user,
        event_id="vpn:" + lease.pk,
        epoch=lease.epoch,
        protocol="vpn",
        upload_bytes=upload,
        download_bytes=download,
        unconfirmed_bytes=unconfirmed,
    )
    lease.upload_bytes, lease.download_bytes, lease.state = upload, download, "settled"
    lease.unconfirmed_bytes = unconfirmed
    lease.save(update_fields=["upload_bytes", "download_bytes", "unconfirmed_bytes", "state"])


@transaction.atomic
def sync_node(data):
    from .models import OpenVpnNode

    if OpenVpnNode.objects.filter(updated_at__gt=timezone.now() - timedelta(seconds=10)).exists():
        raise ApiError(409, "openvpn_active", "OpenVPN is the active VPN adapter")
    request_id = identifier(data.get("request_id"))
    payload_hash = digest(json.dumps(data, sort_keys=True, separators=(",", ":")))
    existing = VpnSyncReceipt.objects.filter(pk=request_id).first()
    if existing:
        if existing.payload_hash != payload_hash:
            raise ApiError(409, "idempotency_conflict", "Sync request payload changed")
        return existing.result
    instance = identifier(data.get("instance_id"))
    key = public_key(data.get("public_key"))
    endpoint = data.get("endpoint", "")
    if not isinstance(endpoint, str) or not re.fullmatch(
        r"(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):[0-9]{1,5}", endpoint
    ):
        raise ApiError(422, "invalid_field", "Invalid WireGuard endpoint")
    if not 1 <= int(endpoint.rsplit(":", 1)[1]) <= 65535:
        raise ApiError(422, "invalid_field", "Invalid endpoint port")
    try:
        interface = ipaddress.IPv4Interface(data.get("server_address"))
        dns = str(ipaddress.IPv4Address(data.get("dns")))
        if not 16 <= interface.network.prefixlen <= 24 or interface.ip in (
            interface.network.network_address,
            interface.network.broadcast_address,
        ):
            raise ValueError
    except (ValueError, TypeError) as error:
        raise ApiError(422, "invalid_field", "Invalid IPv4 interface or DNS") from error
    now = timezone.now()
    node = VpnNode.objects.select_for_update().filter(pk="primary").first()
    if node is None:
        node = VpnNode(id="primary")
    elif node.instance_id != instance and node.updated_at > now - timedelta(seconds=10):
        raise ApiError(409, "vpn_node_busy", "Another VPN agent is active")
    if (
        node.pk
        and node.server_address
        and node.server_address != str(interface)
        and VpnPeer.objects.exists()
    ):
        raise ApiError(409, "vpn_network_in_use", "Cannot change subnet while peers exist")
    if node.public_key != key or node.instance_id != instance:
        node.ready_at = None
        node.applied_request_id = ""
    node.instance_id, node.public_key, node.endpoint = instance, key, endpoint
    acknowledgement = data.get("applied_request_id", "")
    if not isinstance(acknowledgement, str):
        raise ApiError(422, "invalid_field", "Expected applied request ID string")
    if acknowledgement:
        identifier(acknowledgement)
        receipt = VpnSyncReceipt.objects.filter(
            pk=acknowledgement,
            instance_id=instance,
            created_at__gte=now - timedelta(seconds=5),
        ).first()
        if (
            receipt
            and receipt.result.get("public_key") == key
            and node.applied_request_id != acknowledgement
        ):
            node.ready_at = now
            node.applied_request_id = acknowledgement
    node.server_address, node.dns, node.updated_at = str(interface), dns, now
    node.save()
    reports = data.get("settlements", [])
    if not isinstance(reports, list) or len(reports) > 1000:
        raise ApiError(422, "invalid_field", "Invalid settlement list")
    expire_leases(now)
    for report in reports:
        settle_lease(report, node)
    result = {
        "server_time": now.timestamp(),
        "public_key": key,
        "grants": [],
        # Keep registered keys stable so WireGuard clients retain transport sessions.
        # Only grants authorize data; revoked device keys disappear from this list.
        "peers": [
            {"public_key": peer.public_key, "address": peer.address}
            for peer in VpnPeer.objects.all().order_by("device_id")
        ],
    }
    users = User.objects.filter(is_active=True, devices__vpnpeer__isnull=False).distinct()
    for user in users:
        account = AccountEntitlement.objects.select_for_update().filter(user=user).first()
        state = entitlement_json(user, account)
        if state["status"] != "active" or account.valid_until <= now + timedelta(seconds=3):
            continue
        # A single node lease covers all devices and both directions for this account.
        peers = list(
            VpnPeer.objects.filter(device__user=user).order_by("device__created_at", "device_id")[
                : account.max_devices
            ]
        )
        if not peers:
            continue
        amount = min(state["remaining_bytes"], 1024 * 1024)
        # Leave half of free allowance to Proxy, except small trailing budgets.
        if amount >= 4096:
            amount //= 2
        lease = VpnLease.objects.create(
            node=node,
            user=user,
            epoch=account.epoch,
            amount=amount,
            expires_at=min(now + timedelta(seconds=30), account.valid_until),
        )
        account.reserved_bytes += amount
        account.save(update_fields=["reserved_bytes", "updated_at"])
        result["grants"].append(
            {
                "id": lease.pk,
                "user_id": str(user.pk),
                "bytes": amount,
                "rate_limit_kbps": max(1, account.rate_limit_kbps // 2),
                "deadline": lease.expires_at.timestamp(),
                "peers": [
                    {"public_key": peer.public_key, "address": peer.address} for peer in peers
                ],
            }
        )
    VpnSyncReceipt.objects.create(
        id=request_id, instance_id=instance, payload_hash=payload_hash, result=result
    )
    return result
