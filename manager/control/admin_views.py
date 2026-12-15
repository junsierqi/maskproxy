"""Read-only operator overview from actual business and recent node state."""

from django.http import JsonResponse
from django.utils import timezone

from .commerce import order_json
from .models import AccountEntitlement, OpenVpnSession, Order, Plan, ProxyConnection, User
from .node_service import runtime_status
from .security import api_view


@api_view("GET", "admin")
def overview(_request, _user):
    now = timezone.now()
    proxy = ProxyConnection.objects.filter(expires_at__gt=now)
    vpn = OpenVpnSession.objects.filter(
        expires_at__gt=now,
        certificate__revoked_at__isnull=True,
        certificate__expires_at__gt=now,
        certificate__device__deleted_at__isnull=True,
    )
    pending = Order.objects.filter(status="pending_activation")
    return JsonResponse(
        {
            "users": User.objects.count(),
            "active_subscriptions": AccountEntitlement.objects.filter(
                user__is_active=True, valid_until__gt=now
            ).count(),
            "pending_orders": pending.count(),
            "enabled_plans": Plan.objects.filter(enabled=True).count(),
            "connections": {
                "vpn_sessions": vpn.count(),
                "proxy_connections": proxy.count(),
                "proxy_source_ips": proxy.values("credential__user_id", "source_ip")
                .distinct()
                .count(),
            },
            "nodes": runtime_status(),
            "recent_orders": [
                order_json(order, admin=True)
                for order in pending.select_related("user").order_by("created_at", "id")[:5]
            ],
            "updated_at": int(now.timestamp()),
        }
    )
