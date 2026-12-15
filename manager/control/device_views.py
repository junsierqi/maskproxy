"""Device-key proof API; shared profile possession alone never enrolls a key."""

import time

from django.core.cache import cache
from django.http import JsonResponse

from . import device_registration as registration
from .models import Device
from .security import ApiError, api_view, body, digest
from .vpn_service import identifier


def _proof_request(request):
    # Do not trust a caller-controlled Forwarded/X-Forwarded-For header.
    source = request.META.get("REMOTE_ADDR", "")
    key = f"device-api:{digest(source)}:{int(time.time()) // 60}"
    cache.add(key, 0, timeout=61)
    try:
        count = cache.incr(key)
    except ValueError:
        cache.add(key, 1, timeout=61)
        count = 1
    if count > 300:
        raise ApiError(429, "rate_limited", "Too many device requests; retry later")
    return body(request), source


@api_view("POST")
def challenge(request, _user):
    data, source = _proof_request(request)
    return JsonResponse(registration.registration_challenge(data, source=source))


@api_view("POST")
def enroll(request, _user):
    data, _source = _proof_request(request)
    return JsonResponse(registration.enroll_device(data))


@api_view("POST")
def ticket(request, _user):
    data, _source = _proof_request(request)
    return JsonResponse(registration.issue_device_ticket(data))


@api_view("GET", "user")
def binding_state(request, user, device_id):
    device = Device.objects.filter(
        pk=identifier(device_id), user=user, deleted_at__isnull=True
    ).first()
    if device is None:
        raise ApiError(404, "not_found", "Device not found")
    return JsonResponse(registration.device_binding_state(device))


@api_view("POST", "user")
def approve_rebind(request, user, device_id):
    return JsonResponse(registration.approve_device_rebind(user, device_id, body(request)))


@api_view("POST", "user")
def unbind(request, user, device_id):
    data = body(request)
    if set(data) != {"binding_id"}:
        raise ApiError(422, "invalid_field", "Send only binding_id")
    return JsonResponse(registration.unbind_device(user, device_id, data["binding_id"]))


@api_view("POST", "user")
def revoke_certificate(request, user, device_id):
    data = body(request)
    if set(data) != {"serial"}:
        raise ApiError(422, "invalid_field", "Send only serial")
    return JsonResponse(registration.revoke_profile_certificate(user, device_id, data["serial"]))
