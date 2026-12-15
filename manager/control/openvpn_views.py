from django.http import JsonResponse

from .node_views import authorize_node
from .openvpn_service import admit_vpn, close_vpn, profile, sync_openvpn
from .security import ApiError, api_view, body, json_object


@api_view(("GET", "PUT"), "user")
def device_profile(request, user, device_id):
    if request.method == "PUT":
        data = body(request)
        if set(data) != {"csr"}:
            raise ApiError(422, "invalid_field", "Send only csr; keep the private key local")
        return JsonResponse(profile(user, device_id, data["csr"]))
    return JsonResponse(profile(user, device_id))


@api_view("POST")
def admit(request, _user):
    authorize_node(request)
    return JsonResponse(admit_vpn(body(request)))


@api_view("POST")
def close(request, _user):
    authorize_node(request)
    return JsonResponse(close_vpn(body(request)))


@api_view("POST")
def sync(request, _user):
    authorize_node(request)
    if request.content_type != "application/json":
        raise ApiError(415, "unsupported_media_type", "Use application/json")
    raw = request.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ApiError(413, "payload_too_large", "OpenVPN node report too large")
    return JsonResponse(sync_openvpn(json_object(raw)))
