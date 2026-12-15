"""Authoritative package, order and byte-budget business rules. No payment simulation."""

import re
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import AccountEntitlement, AuditEvent, Order, Plan, UsageEvent, User, resource_id
from .security import ApiError

MAX_ACCOUNT_QUOTA = 2**53 - 1  # JSON byte totals remain exact in browser Number values.
PLAN_INTEGER_RANGES = {
    "price_minor": (0, 2**31 - 1),
    "quota_bytes": (1024, 2**50),
    "duration_days": (1, 3650),
    "max_devices": (1, 100),
    "max_credentials": (1, 100),
    "max_proxy_ips": (1, 100),
    "rate_limit_kbps": (64, 10000000),
}


def integer(value, minimum, maximum, name):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ApiError(422, "invalid_field", f"Invalid integer: {name}")
    return value


def active_user(user, admin=False):
    current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
    if current is None:
        raise ApiError(401, "unauthorized", "Account is not active")
    if admin and not current.is_staff:
        raise ApiError(403, "forbidden", "Administrator access required")
    return current


def plan_json(plan):
    return {
        "id": plan.pk,
        "name": plan.name,
        "description": plan.description,
        "price_minor": plan.price_minor,
        "currency": plan.currency,
        "quota_bytes": plan.quota_bytes,
        "duration_days": plan.duration_days,
        "max_devices": plan.max_devices,
        "max_credentials": plan.max_credentials,
        "max_proxy_ips": plan.max_proxy_ips,
        "rate_limit_kbps": plan.rate_limit_kbps,
        "enabled": plan.enabled,
    }


def order_json(order, admin=False):
    value = {
        "id": order.pk,
        "plan": order.snapshot,
        "status": order.status,
        "payment_status": order.payment_status,
        "created_at": int(order.created_at.timestamp()),
        "activated_at": int(order.activated_at.timestamp()) if order.activated_at else None,
    }
    if admin:
        value["user"] = {"id": str(order.user_id), "email": order.user.email}
    return value


def entitlement_json(user, account=None):
    account = account or AccountEntitlement.objects.filter(user=user).first()
    if account is None:
        return {
            "status": "no_subscription",
            "plan_name": "",
            "quota_bytes": 0,
            "upload_bytes": 0,
            "download_bytes": 0,
            "used_bytes": 0,
            "remaining_bytes": 0,
            "reserved_bytes": 0,
            "unconfirmed_bytes": 0,
            "valid_until": None,
            "max_devices": 20,
            "max_credentials": 20,
            "max_proxy_ips": 0,
            "rate_limit_kbps": 0,
            "epoch": "",
        }
    used = account.upload_bytes + account.download_bytes + account.unconfirmed_bytes
    remaining = max(0, account.quota_bytes - used - account.reserved_bytes)
    if not user.is_active:
        status = "disabled"
    elif account.valid_until <= timezone.now():
        status = "expired"
    elif used >= account.quota_bytes:
        status = "exhausted"
    elif remaining == 0:
        status = "allocated"
    else:
        status = "active"
    return {
        "status": status,
        "plan_name": account.plan_name,
        "quota_bytes": account.quota_bytes,
        "upload_bytes": account.upload_bytes,
        "download_bytes": account.download_bytes,
        "used_bytes": used,
        "remaining_bytes": remaining,
        "reserved_bytes": account.reserved_bytes,
        "unconfirmed_bytes": account.unconfirmed_bytes,
        "valid_until": int(account.valid_until.timestamp()),
        "max_devices": account.max_devices,
        "max_credentials": account.max_credentials,
        "max_proxy_ips": account.max_proxy_ips,
        "rate_limit_kbps": account.rate_limit_kbps,
        "epoch": account.epoch,
    }


def require_entitlement(user, account=None):
    value = entitlement_json(user, account)
    status = value["status"]
    errors = {
        "disabled": (403, "account_disabled", "Account is disabled"),
        "no_subscription": (403, "subscription_required", "An active package is required"),
        "expired": (403, "subscription_expired", "Package has expired"),
        "exhausted": (403, "quota_exhausted", "Traffic allowance is exhausted"),
        "allocated": (403, "quota_reserved", "Available allowance is reserved by a VPN node"),
    }
    if status in errors:
        raise ApiError(*errors[status])
    return value


@transaction.atomic
def save_plan(actor, values, plan_id=None):
    actor = active_user(actor, admin=True)
    plan = Plan.objects.select_for_update().filter(pk=plan_id).first() if plan_id else Plan()
    if plan is None:
        raise ApiError(404, "not_found", "Plan not found")
    allowed = {*PLAN_INTEGER_RANGES, "name", "description", "currency", "enabled"}
    if set(values) - allowed:
        raise ApiError(422, "invalid_field", "Unknown plan field")
    name = values.get("name", plan.name)
    description = values.get("description", plan.description)
    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        raise ApiError(422, "invalid_field", "Plan name must contain 1 to 100 characters")
    if not isinstance(description, str) or len(description) > 1000:
        raise ApiError(422, "invalid_field", "Plan description is too long")
    currency = values.get("currency", plan.currency)
    enabled = values.get("enabled", plan.enabled)
    if currency != "CNY" or type(enabled) is not bool:
        raise ApiError(422, "invalid_field", "Use CNY and a boolean enabled value")
    for field, (minimum, maximum) in PLAN_INTEGER_RANGES.items():
        setattr(
            plan, field, integer(values.get(field, getattr(plan, field)), minimum, maximum, field)
        )
    plan.name, plan.description, plan.currency, plan.enabled = (
        name.strip(),
        description,
        currency,
        enabled,
    )
    created = plan_id is None
    plan.save()
    AuditEvent.objects.create(
        actor=actor,
        action="plan.created" if created else "plan.updated",
        object_id=plan.pk,
        details=plan_json(plan),
    )
    return plan


@transaction.atomic
def create_order(user, plan_id, request_id):
    user = active_user(user)
    try:
        request_id = str(uuid.UUID(request_id))
    except (ValueError, TypeError, AttributeError) as error:
        raise ApiError(422, "invalid_field", "request_id must be a UUID") from error
    existing = Order.objects.filter(user=user, request_id=request_id).first()
    if existing:
        if existing.plan_id != plan_id:
            raise ApiError(409, "idempotency_conflict", "Request ID was used for a different plan")
        return existing, False
    plan = Plan.objects.select_for_update().filter(pk=plan_id, enabled=True).first()
    if plan is None:
        raise ApiError(404, "plan_unavailable", "Plan is not available")
    if Order.objects.filter(user=user, status="pending_activation").count() >= 20:
        raise ApiError(409, "pending_order_limit", "Maximum 20 pending orders per account")
    order = Order.objects.create(
        user=user, plan=plan, request_id=request_id, snapshot=plan_json(plan)
    )
    AuditEvent.objects.create(
        actor=user,
        subject=user,
        action="order.created",
        object_id=order.pk,
        details={"plan_id": plan.pk},
    )
    return order, True


@transaction.atomic
def cancel_order(user, order_id):
    user = active_user(user)
    order = Order.objects.select_for_update().filter(pk=order_id, user=user).first()
    if order is None:
        raise ApiError(404, "not_found", "Order not found")
    if order.status == "activated":
        raise ApiError(409, "order_already_active", "Activated orders cannot be cancelled")
    if order.status != "cancelled":
        order.status = "cancelled"
        order.save(update_fields=["status"])
        AuditEvent.objects.create(
            actor=user, subject=user, action="order.cancelled", object_id=order.pk
        )
    return order


@transaction.atomic
def activate_order(actor, order_id):
    actor = active_user(actor, admin=True)
    order = Order.objects.select_for_update().filter(pk=order_id).first()
    if order is None:
        raise ApiError(404, "not_found", "Order not found")
    user = User.objects.select_for_update().get(pk=order.user_id)
    if not user.is_active:
        raise ApiError(409, "account_disabled", "Cannot activate a disabled account")
    if order.status == "activated":
        return order, AccountEntitlement.objects.get(user=user)
    if order.status != "pending_activation":
        raise ApiError(409, "order_cancelled", "Cancelled order cannot be activated")
    snapshot = order.snapshot
    now = timezone.now()
    account = AccountEntitlement.objects.select_for_update().filter(user=user).first()
    before = entitlement_json(user, account)
    if account is None:
        account = AccountEntitlement(user=user)
    if account.pk and account.valid_until and account.valid_until > now:
        quota = account.quota_bytes + snapshot["quota_bytes"]
        try:
            valid_until = account.valid_until + timedelta(days=snapshot["duration_days"])
        except OverflowError as error:
            raise ApiError(409, "validity_limit", "Validity exceeds the supported range") from error
    else:
        quota = snapshot["quota_bytes"]
        valid_until = now + timedelta(days=snapshot["duration_days"])
        account.upload_bytes = account.download_bytes = account.reserved_bytes = 0
        account.unconfirmed_bytes = 0
        account.epoch = resource_id()
    if quota > MAX_ACCOUNT_QUOTA:
        raise ApiError(409, "quota_limit", "Account allowance exceeds supported maximum")
    account.plan_name = snapshot["name"]
    account.quota_bytes = quota
    account.valid_until = valid_until
    for field in ("max_devices", "max_credentials", "rate_limit_kbps"):
        setattr(account, field, snapshot[field])
    # Orders placed before this field existed keep an explicit upgrade default.
    account.max_proxy_ips = snapshot.get("max_proxy_ips", 3)
    account.save()
    order.status, order.activated_at, order.activated_by = "activated", now, actor
    order.save(update_fields=["status", "activated_at", "activated_by"])
    AuditEvent.objects.create(
        actor=actor,
        subject=user,
        action="order.admin_activated",
        object_id=order.pk,
        details={
            "method": "administrator_authorization",
            "payment_status": "not_integrated",
            "before": before,
            "after": entitlement_json(user, account),
        },
    )
    return order, account


@transaction.atomic
def consume_traffic(user, event_id, protocol, upload_bytes, download_bytes):
    """Debit trusted observed traffic once. This helper has no public customer HTTP endpoint."""
    user = active_user(user)
    if (
        protocol not in ("vpn", "proxy")
        or not isinstance(event_id, str)
        or not re.fullmatch(r"[A-Za-z0-9:_-]{8,80}", event_id)
    ):
        raise ApiError(422, "invalid_field", "Invalid protocol or usage event ID")
    integer(upload_bytes, 0, 64 * 1024 * 1024, "upload_bytes")
    integer(download_bytes, 0, 64 * 1024 * 1024, "download_bytes")
    if upload_bytes + download_bytes == 0:
        raise ApiError(422, "invalid_field", "Usage must contain a positive byte count")
    account = AccountEntitlement.objects.select_for_update().filter(user=user).first()
    existing = UsageEvent.objects.filter(user=user, event_id=event_id).first()
    if existing:
        if (
            account is None
            or existing.epoch != account.epoch
            or (existing.protocol, existing.upload_bytes, existing.download_bytes)
            != (protocol, upload_bytes, download_bytes)
        ):
            raise ApiError(409, "idempotency_conflict", "Usage event does not match original")
        if account.valid_until <= timezone.now():
            raise ApiError(403, "subscription_expired", "Package has expired")
        return entitlement_json(user, account)
    value = require_entitlement(user, account)
    if upload_bytes + download_bytes > value["remaining_bytes"]:
        raise ApiError(403, "quota_exhausted", "Traffic allowance is insufficient")
    account.upload_bytes += upload_bytes
    account.download_bytes += download_bytes
    account.save(update_fields=["upload_bytes", "download_bytes", "updated_at"])
    UsageEvent.objects.create(
        user=user,
        event_id=event_id,
        epoch=account.epoch,
        protocol=protocol,
        upload_bytes=upload_bytes,
        download_bytes=download_bytes,
    )
    return entitlement_json(user, account)
