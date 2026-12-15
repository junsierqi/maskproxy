"""Compatible portal HTTP boundary. Business mutations remain transactional."""

import mimetypes
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.utils import timezone

from .commerce import entitlement_json
from .connection_service import connection_counts
from .models import (
    Device,
    OpenVpnCertificate,
    OpenVpnSession,
    PortalSession,
    ProxyConnection,
    ProxyCredential,
    User,
    VpnPeer,
)
from .node_service import runtime_status
from .security import (
    ApiError,
    account_fields,
    api_view,
    body,
    digest,
    error_response,
    limit_auth,
    new_token,
    security_headers,
    set_session_cookie,
    validate_name,
)

_DUMMY_PASSWORD = make_password("non-user-timing-control")


def user_json(user):
    return {
        "id": str(user.pk),
        "email": user.email,
        "role": "admin" if user.is_staff else "user",
        "enabled": user.is_active,
        "created_at": int(user.created_at.timestamp()),
        "entitlement": entitlement_json(user),
        "device_count": user.devices.filter(deleted_at__isnull=True).count(),
        "bound_device_count": len(
            set(VpnPeer.objects.filter(device__user=user).values_list("device_id", flat=True))
            | set(
                OpenVpnCertificate.objects.filter(
                    device__user=user, revoked_at__isnull=True, device__deleted_at__isnull=True
                ).values_list("device_id", flat=True)
            )
        ),
        "connections": connection_counts(user),
    }


def resource_json(item):
    value = {
        "id": item.pk,
        "name": item.name,
        "created_at": int(item.created_at.timestamp()),
        "status": "pending_engine",
    }
    if isinstance(item, ProxyCredential):
        value["username"] = item.username
        value["status"] = "configured"
        value["online_connections"] = ProxyConnection.objects.filter(
            credential=item, expires_at__gt=timezone.now()
        ).count()
    elif (
        VpnPeer.objects.filter(device=item).exists()
        or OpenVpnCertificate.objects.filter(
            device=item, revoked_at__isnull=True, expires_at__gt=timezone.now()
        ).exists()
    ):
        value["status"] = "configured"
    if isinstance(item, Device):
        certificate = item.certificates.filter(revoked_at__isnull=True).first()
        value["vpn"] = (
            None
            if certificate is None
            else {
                "serial": certificate.pk,
                "expires_at": int(certificate.expires_at.timestamp()),
                "expired": certificate.expires_at <= timezone.now(),
                "online": OpenVpnSession.objects.filter(
                    certificate=certificate,
                    expires_at__gt=timezone.now(),
                    node__updated_at__gte=timezone.now() - timedelta(seconds=8),
                ).exists(),
            }
        )
    return value


@api_view("GET")
def health(_request, _user):
    nodes = runtime_status()
    return JsonResponse(
        {
            "status": "ok",
            "version": "0.2.0",
            "capabilities": {
                "registration": settings.REGISTRATION_OPEN,
                "vpn": nodes["vpn"]["online"],
                "proxy": nodes["proxy"]["online"],
                "billing": True,
            },
        }
    )


@api_view("POST")
def register(request, _user):
    if not settings.REGISTRATION_OPEN:
        raise ApiError(403, "registration_closed", "Registration is disabled on this instance")
    limit_auth(request)
    email, password = account_fields(body(request))
    try:
        with transaction.atomic():
            user = User.objects.create_user(email, password)
    except IntegrityError as error:
        raise ApiError(409, "conflict", "An account with this email already exists") from error
    return JsonResponse({"user": user_json(user)}, status=201)


@api_view("POST")
def login(request, _user):
    limit_auth(request)
    email, password = account_fields(body(request))
    user = User.objects.filter(email=email, is_active=True).first()
    if user is None:
        check_password(password, _DUMMY_PASSWORD)
        raise ApiError(401, "invalid_credentials", "Email or password is incorrect")
    if not user.check_password(password):
        raise ApiError(401, "invalid_credentials", "Email or password is incorrect")
    token = new_token()
    with transaction.atomic():
        user = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
        if user is None:
            raise ApiError(401, "invalid_credentials", "Email or password is incorrect")
        PortalSession.objects.filter(expires_at__lte=timezone.now()).delete()
        retained = list(
            user.portal_sessions.order_by("-created_at").values_list("pk", flat=True)[:9]
        )
        user.portal_sessions.exclude(pk__in=retained).delete()
        PortalSession.objects.create(
            token_hash=digest(token),
            user=user,
            expires_at=timezone.now() + timedelta(days=1),
        )
    response = JsonResponse({"user": user_json(user)})
    set_session_cookie(response, token)
    return response


@api_view("POST")
def logout(request, _user):
    PortalSession.objects.filter(token_hash=digest(request.COOKIES.get("mp_session", ""))).delete()
    response = HttpResponse(status=204)
    response.set_cookie(
        "mp_session",
        "",
        max_age=0,
        httponly=True,
        secure=settings.PORTAL_COOKIE_SECURE,
        samesite="Strict",
        path="/",
    )
    return response


@api_view("GET", "user")
def me(_request, user):
    return JsonResponse({"user": user_json(user)})


@api_view(("GET", "POST"), "user")
def resources(request, user, kind):
    model = Device if kind == "devices" else ProxyCredential
    records = model.objects.filter(user=user)
    if model is Device:
        records = records.filter(deleted_at__isnull=True)
    if request.method in ("GET", "HEAD"):
        return JsonResponse({"items": [resource_json(item) for item in records]})
    name = validate_name(body(request))
    secret = new_token() if model is ProxyCredential else None
    with transaction.atomic():
        if not User.objects.select_for_update().filter(pk=user.pk, is_active=True).exists():
            raise ApiError(401, "unauthorized", "Account is not active")
        entitlement = entitlement_json(user)
        limit = entitlement["max_devices" if model is Device else "max_credentials"]
        if records.count() >= limit:
            raise ApiError(
                409, "resource_limit", f"Maximum {limit} records for the current package"
            )
        fields = {"user": user, "name": name}
        if secret:
            fields.update(username="mp_" + secrets.token_hex(8), secret_hash=digest(secret))
        item = model.objects.create(**fields)
    result = resource_json(item)
    if secret:
        result["secret"] = secret
    return JsonResponse(result, status=201)


@api_view("DELETE", "user")
def delete_resource(_request, user, kind, resource_id):
    model = Device if kind == "devices" else ProxyCredential
    if model is Device:
        with transaction.atomic():
            device = (
                Device.objects.select_for_update()
                .filter(pk=resource_id, user=user, deleted_at__isnull=True)
                .first()
            )
            if device is None:
                raise ApiError(404, "not_found", "Device not found")
            if device.certificates.exists():
                from .device_registration import invalidate_profile_authorization

                invalidate_profile_authorization(device, "profile_deleted")
                now = timezone.now()
                device.certificates.filter(revoked_at__isnull=True).update(revoked_at=now)
                OpenVpnSession.objects.filter(certificate__device=device).update(expires_at=now)
                VpnPeer.objects.filter(device=device).delete()
                device.deleted_at = now
                device.save(update_fields=["deleted_at"])
                return HttpResponse(status=204)
            # Keep the certificate check and physical deletion serialized with
            # profile issuance, which may add protected certificate/peer rows.
            model.objects.filter(pk=resource_id, user=user).delete()
            return HttpResponse(status=204)
    count, _ = model.objects.filter(pk=resource_id, user=user).delete()
    if count == 0:
        raise ApiError(404, "not_found", "Record not found")
    return HttpResponse(status=204)


@api_view("GET", "admin")
def users(request, _user):
    value = request.GET.get("offset", "0")
    if not value.isascii() or not value.isdecimal() or len(value) > 9:
        raise ApiError(422, "invalid_offset", "Offset must be a nonnegative integer")
    offset = int(value)
    accounts = User.objects.all()
    query = request.GET.get("q", "").strip()
    if len(query) > 254:
        raise ApiError(422, "invalid_search", "Search text is too long")
    if query:
        matching = Q(email__icontains=query)
        if query.isascii() and query.isdecimal() and len(query) <= 18:
            matching |= Q(pk=int(query))
        accounts = accounts.filter(matching)
    return JsonResponse(
        {
            "items": [user_json(user) for user in accounts[offset : offset + 50]],
            "total": accounts.count(),
            "offset": offset,
            "limit": 50,
        }
    )


@api_view("PATCH", "admin")
def set_user_enabled(request, user, user_id):
    value = body(request)
    if not isinstance(value.get("enabled"), bool):
        raise ApiError(422, "invalid_field", "Expected boolean: enabled")
    with transaction.atomic():
        if (
            not User.objects.select_for_update()
            .filter(pk=user.pk, is_active=True, is_staff=True)
            .exists()
        ):
            raise ApiError(403, "forbidden", "Administrator access required")
        target = User.objects.select_for_update().filter(pk=user_id).first()
        if target is None:
            raise ApiError(404, "not_found", "User not found")
        if target.is_staff or target.pk == user.pk:
            raise ApiError(409, "protected_account", "Administrator accounts are protected")
        target.is_active = value["enabled"]
        target.save(update_fields=["is_active"])
        if not target.is_active:
            target.portal_sessions.all().delete()
    return JsonResponse({"user": user_json(target)})


def website(request, path=""):
    request.get_host()
    if request.method not in ("GET", "HEAD"):
        return security_headers(error_response(405, "method_not_allowed", "Method not allowed"))
    if settings.API_ONLY or path.startswith("api/"):
        return security_headers(error_response(404, "not_found", "Page not found"))
    root = settings.WEB_ROOT.resolve()
    target = (root / path).resolve()
    if not target.is_relative_to(root):
        return security_headers(error_response(404, "not_found", "Page not found"))
    if not target.is_file():
        if path in ("", "login", "register", "console", "admin") or path.startswith(
            ("console/", "admin/")
        ):
            target = root / "index.html"
        else:
            return security_headers(error_response(404, "not_found", "Page not found"))
    if not target.is_file():
        return security_headers(
            error_response(503, "frontend_unavailable", "Build the website before starting")
        )
    response = FileResponse(
        target.open("rb"),
        content_type=mimetypes.guess_type(target.name)[0] or "application/octet-stream",
    )
    return security_headers(response)


def http_error(request, exception=None):
    if isinstance(exception, Http404):
        status = 404
    elif isinstance(exception, PermissionDenied):
        status = 403
    else:
        status = 400 if exception is not None else 500
    return security_headers(error_response(status, "http_error", "Request rejected"))
