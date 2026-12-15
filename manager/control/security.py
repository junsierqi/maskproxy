"""Portal credentials and request validation; no browser token is stored in plaintext."""

import hashlib
import json
import logging
import math
import secrets
import time
from functools import wraps

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import RequestDataTooBig, ValidationError
from django.core.validators import validate_email
from django.http import JsonResponse
from django.utils import timezone

from .models import PortalSession

logger = logging.getLogger(__name__)


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_token():
    return secrets.token_hex(32)


def error_response(status, code, message):
    return JsonResponse({"error": {"code": code, "message": message}}, status=status)


def security_headers(response):
    response["Cache-Control"] = "no-store"
    response["X-Frame-Options"] = "DENY"
    response["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    )
    return response


def _reject_json_constant(_value):
    raise ValueError("Non-finite JSON number")


def json_object(raw):
    """Callers bound bytes before decoding; validate strings before any domain write."""
    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(value, dict):
            raise ValueError("JSON object required")
        pending = [(value, 0)]
        while pending:
            item, depth = pending.pop()
            if isinstance(item, str):
                item.encode("utf-8")  # Reject unpaired surrogate escapes, including nested values.
            elif isinstance(item, float) and not math.isfinite(item):
                raise ValueError("Non-finite JSON number")
            elif isinstance(item, (dict, list)):
                if depth >= 32:
                    raise ValueError("JSON nesting exceeds limit")
                if isinstance(item, dict):
                    for key in item:
                        key.encode("utf-8")
                    children = item.values()
                else:
                    children = item
                pending.extend((child, depth + 1) for child in children)
    except (ValueError, RecursionError) as error:
        raise ApiError(
            400, "invalid_json", "Expected a bounded UTF-8 JSON object with finite numbers"
        ) from error
    return value


def body(request):
    if request.content_type != "application/json":
        raise ApiError(415, "unsupported_media_type", "Use application/json")
    if len(request.body) > 8192:
        raise ApiError(413, "payload_too_large", "Request body is too large")
    return json_object(request.body)


def text_field(value, key):
    if not isinstance(value.get(key), str):
        raise ApiError(422, "invalid_field", f"Expected string: {key}")
    return value[key]


def account_fields(value):
    email = text_field(value, "email").lower()
    password = text_field(value, "password")
    try:
        if not email.isascii() or len(email) > 254:
            raise ValidationError("Invalid ASCII email")
        validate_email(email)
    except ValidationError as error:
        raise ApiError(422, "invalid_email", "Enter a valid ASCII email address") from error
    validate_password(password)
    return email, password


def validate_password(password):
    if not isinstance(password, str) or not 12 <= len(password.encode("utf-8")) <= 128:
        raise ApiError(422, "invalid_password", "Password must contain 12 to 128 bytes")


def validate_name(value):
    name = text_field(value, "name")
    if not name.strip() or len(name.encode("utf-8")) > 80 or any(ord(c) < 32 for c in name):
        raise ApiError(422, "invalid_name", "Name must contain 1 to 80 bytes without controls")
    return name


def authenticate(request):
    token = request.COOKIES.get("mp_session", "")
    if len(token) != 64:
        return None
    session = (
        PortalSession.objects.select_related("user")
        .filter(token_hash=digest(token), expires_at__gt=timezone.now(), user__is_active=True)
        .first()
    )
    return session.user if session else None


def limit_auth(request):
    key = f"auth:{request.META.get('REMOTE_ADDR', '')}:{int(time.time()) // 60}"
    cache.add(key, 0, timeout=61)
    try:
        count = cache.incr(key)
    except ValueError:
        cache.add(key, 1, timeout=61)
        count = 1
    if count > 20:
        raise ApiError(429, "rate_limited", "Too many requests; try again in one minute")


def set_session_cookie(response, token):
    response.set_cookie(
        "mp_session",
        token,
        max_age=86400,
        httponly=True,
        secure=settings.PORTAL_COOKIE_SECURE,
        samesite="Strict",
        path="/",
    )


def api_view(method, role="public"):
    methods = (method,) if isinstance(method, str) else method

    def decorate(action):
        @wraps(action)
        def dispatch(request, *args, **kwargs):
            request.get_host()  # Enforce ALLOWED_HOSTS before handling API requests.
            try:
                if request.method not in methods and not (
                    "GET" in methods and request.method == "HEAD"
                ):
                    raise ApiError(405, "method_not_allowed", "Method not allowed")
                if (
                    request.method not in ("GET", "HEAD")
                    and request.headers.get("X-Maskproxy-Request") != "1"
                ):
                    raise ApiError(403, "request_intent_required", "Missing request intent header")
                user = authenticate(request) if role != "public" else None
                if role != "public" and user is None:
                    raise ApiError(401, "unauthorized", "Please sign in")
                if role == "admin" and not user.is_staff:
                    raise ApiError(403, "forbidden", "Administrator access required")
                return security_headers(action(request, user, *args, **kwargs))
            except ApiError as error:
                return security_headers(error_response(error.status, error.code, str(error)))
            except RequestDataTooBig:
                return security_headers(
                    error_response(413, "payload_too_large", "Request body too large")
                )
            except Exception:
                logger.exception("Management API failed at %s", request.path)
                return security_headers(error_response(500, "internal_error", "Request failed"))

        return dispatch

    return decorate
