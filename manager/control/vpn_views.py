from django.http import JsonResponse

from .models import Device, VpnNode, VpnPeer
from .node_views import authorize_node
from .security import ApiError, api_view, body, json_object, text_field
from .vpn_service import config_json, provision_peer, sync_node


@api_view(("GET", "PUT"), "user")
def device_config(request, user, device_id):
    if request.method == "PUT":
        data = body(request)
        if set(data) != {"public_key"}:
            raise ApiError(422, "invalid_field", "Send only public_key; keep private keys local")
        return JsonResponse(provision_peer(user, device_id, text_field(data, "public_key")))
    device = Device.objects.filter(pk=device_id, user=user).first()
    if device is None:
        raise ApiError(404, "not_found", "Device not found")
    peer = VpnPeer.objects.filter(device=device).first()
    node = VpnNode.objects.filter(pk="primary").first()
    if peer is None or node is None:
        raise ApiError(404, "vpn_not_configured", "VPN public key is not configured")
    return JsonResponse(config_json(peer, node))


@api_view("POST")
def sync(request, _user):
    authorize_node(request)
    if request.content_type != "application/json":
        raise ApiError(415, "unsupported_media_type", "Use application/json")
    # Node reports are larger than ordinary portal mutations. Bound the stream before parsing.
    raw = request.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ApiError(413, "payload_too_large", "Node report is too large")
    return JsonResponse(sync_node(json_object(raw)))
