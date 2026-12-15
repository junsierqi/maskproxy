"""Concurrent source-IP admission; an IP address is not physical device identity."""

import ipaddress
import re
from datetime import timedelta

from django.db import transaction
from django.db.models import Min
from django.utils import timezone

from .models import OpenVpnSession, ProxyConnection, User
from .security import ApiError

PROXY_SESSION_SECONDS = 15


def normalized_ip(value):
    try:
        if not isinstance(value, str) or "%" in value:
            raise ValueError
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.is_unspecified or address.is_multicast:
            raise ValueError
        return str(address)
    except ValueError as error:
        raise ApiError(
            422, "invalid_source_ip", "Expected a unicast socket source address"
        ) from error


def live_proxy(user, now=None):
    return ProxyConnection.objects.filter(
        credential__user=user, expires_at__gt=now or timezone.now()
    )


def allowed_ips(user, limit, now):
    return list(
        live_proxy(user, now)
        .values("source_ip")
        .annotate(first_seen=Min("created_at"))
        .order_by("first_seen", "source_ip")
        .values_list("source_ip", flat=True)[:limit]
    )


@transaction.atomic
def admit_proxy(credential, account, source_ip):
    address = normalized_ip(source_ip)
    User.objects.select_for_update().get(pk=credential.user_id)
    now = timezone.now()
    active = allowed_ips(credential.user, account.max_proxy_ips, now)
    if address not in active and len(active) >= account.max_proxy_ips:
        raise ApiError(409, "proxy_ip_limit", "Concurrent Proxy source-IP limit reached")
    # Count every live IP, including those waiting for lower-limit eviction.
    if not live_proxy(credential.user, now).filter(source_ip=address).exists():
        if (
            live_proxy(credential.user, now).values("source_ip").distinct().count()
            >= account.max_proxy_ips
        ):
            raise ApiError(409, "proxy_ip_limit", "Concurrent Proxy source-IP limit reached")
    ProxyConnection.objects.filter(expires_at__lte=now).delete()
    return ProxyConnection.objects.create(
        credential=credential,
        source_ip=address,
        expires_at=min(now + timedelta(seconds=PROXY_SESSION_SECONDS), account.valid_until),
    )


@transaction.atomic
def check_proxy_session(credential, account, session_id):
    if not isinstance(session_id, str) or not re.fullmatch(r"[a-f0-9]{32}", session_id):
        raise ApiError(422, "invalid_session", "Proxy session token required")
    User.objects.select_for_update().get(pk=credential.user_id)
    now = timezone.now()
    session = live_proxy(credential.user, now).filter(pk=session_id, credential=credential).first()
    if session is None:
        raise ApiError(403, "session_expired", "Proxy session is no longer active")
    if session.source_ip not in allowed_ips(credential.user, account.max_proxy_ips, now):
        raise ApiError(403, "proxy_ip_limit", "Source exceeds the current package limit")
    session.expires_at = min(now + timedelta(seconds=PROXY_SESSION_SECONDS), account.valid_until)
    session.save(update_fields=["expires_at"])
    return session


def close_proxy_session(credential_id, session_id):
    if not isinstance(session_id, str) or not re.fullmatch(r"[a-f0-9]{32}", session_id):
        raise ApiError(422, "invalid_session", "Proxy session token required")
    ProxyConnection.objects.filter(pk=session_id, credential_id=credential_id).delete()


def connection_counts(user):
    active = live_proxy(user)
    return {
        "vpn_sessions": OpenVpnSession.objects.filter(
            certificate__device__user=user,
            certificate__revoked_at__isnull=True,
            certificate__expires_at__gt=timezone.now(),
            certificate__device__deleted_at__isnull=True,
            expires_at__gt=timezone.now(),
        ).count(),
        "proxy_source_ips": active.values("source_ip").distinct().count(),
        "proxy_connections": active.count(),
    }
