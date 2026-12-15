"""Customer and operator HTTP boundary for package activation, never payment confirmation."""

from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone

from .commerce import (
    activate_order,
    cancel_order,
    create_order,
    entitlement_json,
    order_json,
    plan_json,
    save_plan,
)
from .models import AuditEvent, Order, Plan
from .security import ApiError, api_view, body, text_field
from .vpn_service import expire_leases


def page_offset(request):
    value = request.GET.get("offset", "0")
    if not value.isascii() or not value.isdecimal() or len(value) > 9:
        raise ApiError(422, "invalid_offset", "Offset must be a nonnegative integer")
    return int(value)


@api_view("GET", "user")
def catalog(_request, _user):
    return JsonResponse({"items": [plan_json(plan) for plan in Plan.objects.filter(enabled=True)]})


@api_view("GET", "user")
def quota(_request, user):
    with transaction.atomic():
        expire_leases(timezone.now())
    return JsonResponse({"entitlement": entitlement_json(user)})


@api_view(("GET", "POST"), "user")
def orders(request, user):
    if request.method == "POST":
        value = body(request)
        order, created = create_order(
            user, text_field(value, "plan_id"), text_field(value, "request_id")
        )
        return JsonResponse({"order": order_json(order)}, status=201 if created else 200)
    offset = page_offset(request)
    queryset = Order.objects.filter(user=user)
    return JsonResponse(
        {
            "items": [order_json(order) for order in queryset[offset : offset + 50]],
            "total": queryset.count(),
            "offset": offset,
            "limit": 50,
        }
    )


@api_view("POST", "user")
def cancel(request, user, order_id):
    return JsonResponse({"order": order_json(cancel_order(user, order_id))})


@api_view(("GET", "POST"), "admin")
def admin_plans(request, user):
    if request.method == "POST":
        return JsonResponse({"plan": plan_json(save_plan(user, body(request)))}, status=201)
    return JsonResponse({"items": [plan_json(plan) for plan in Plan.objects.all()]})


@api_view("PATCH", "admin")
def admin_plan(request, user, plan_id):
    return JsonResponse({"plan": plan_json(save_plan(user, body(request), plan_id))})


@api_view("GET", "admin")
def admin_orders(request, _user):
    offset = page_offset(request)
    queryset = Order.objects.select_related("user")
    status = request.GET.get("status")
    if status:
        if status not in ("pending_activation", "activated", "cancelled"):
            raise ApiError(422, "invalid_field", "Invalid order status")
        queryset = queryset.filter(status=status)
    return JsonResponse(
        {
            "items": [order_json(order, admin=True) for order in queryset[offset : offset + 50]],
            "total": queryset.count(),
            "offset": offset,
            "limit": 50,
        }
    )


@api_view("POST", "admin")
def admin_activate(_request, user, order_id):
    order, account = activate_order(user, order_id)
    return JsonResponse(
        {
            "order": order_json(order, admin=True),
            "entitlement": entitlement_json(order.user, account),
        }
    )


@api_view("GET", "admin")
def audit(request, _user):
    offset = page_offset(request)
    queryset = AuditEvent.objects.select_related("actor", "subject")
    items = [
        {
            "id": item.pk,
            "actor_id": str(item.actor_id) if item.actor_id else None,
            "subject_id": str(item.subject_id) if item.subject_id else None,
            "action": item.action,
            "object_id": item.object_id,
            "details": item.details,
            "created_at": int(item.created_at.timestamp()),
        }
        for item in queryset[offset : offset + 50]
    ]
    return JsonResponse({"items": items, "total": queryset.count(), "offset": offset, "limit": 50})
