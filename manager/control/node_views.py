"""Private node API, deliberately distinct from user sessions and public usage writes."""

import secrets

from django.conf import settings
from django.db import transaction
from django.http import JsonResponse

from .connection_service import check_proxy_session, close_proxy_session, connection_counts
from .node_service import (
    authenticate_proxy,
    check_proxy,
    credential_policy,
    debit_proxy,
    heartbeat_proxy,
    runtime_status,
)
from .security import ApiError, api_view, body, text_field


def authorize_node(request):
    expected = settings.NODE_TOKEN
    actual = request.headers.get("Authorization", "")
    if len(expected) < 32 or not secrets.compare_digest(
        actual.encode(), ("Bearer " + expected).encode()
    ):
        raise ApiError(403, "node_forbidden", "Node authorization required")


@api_view("POST")
def proxy_auth(request, _user):
    authorize_node(request)
    data = body(request)
    username = text_field(data, "username")
    password = text_field(data, "password")
    if len(username) > 64 or len(password) > 128:
        raise ApiError(422, "invalid_field", "Credential too long")
    return JsonResponse(authenticate_proxy(username, password, text_field(data, "source_ip")))


@api_view("POST")
def proxy_check(request, _user):
    authorize_node(request)
    data = body(request)
    finishing = data.get("finishing", False)
    if type(finishing) is not bool:
        raise ApiError(422, "invalid_field", "Expected boolean finishing")
    with transaction.atomic():
        credential_id = text_field(data, "credential_id")
        credential, account, _ = credential_policy(credential_id, finishing)
        check_proxy_session(credential, account, text_field(data, "session_id"))
        return JsonResponse(check_proxy(credential_id, finishing))


@api_view("POST")
def proxy_debit(request, _user):
    authorize_node(request)
    data = body(request)
    with transaction.atomic():
        credential, account, _ = credential_policy(text_field(data, "credential_id"), True)
        check_proxy_session(credential, account, text_field(data, "session_id"))
        return JsonResponse(
            debit_proxy(
                text_field(data, "credential_id"),
                text_field(data, "event_id"),
                text_field(data, "direction"),
                data.get("bytes"),
            )
        )


@api_view("POST")
def proxy_close(request, _user):
    authorize_node(request)
    data = body(request)
    close_proxy_session(text_field(data, "credential_id"), text_field(data, "session_id"))
    return JsonResponse({"closed": True})


@api_view("GET", "user")
def connections(_request, user):
    return JsonResponse({"connections": connection_counts(user)})


@api_view("POST")
def proxy_heartbeat(request, _user):
    authorize_node(request)
    return JsonResponse(heartbeat_proxy(body(request)))


@api_view("GET", "user")
def nodes(_request, _user):
    return JsonResponse({"nodes": runtime_status()})
