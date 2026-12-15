import json

from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings

from control.models import Device, OpenVpnSyncReceipt, ProxyCredential, User, VpnSyncReceipt
from control.security import ApiError, json_object


class JsonDecoderTests(SimpleTestCase):
    def test_valid_unicode_pairs_and_finite_values_preserve_meaning(self):
        value = {"name": "设备 " + chr(0x1F512), "values": [True, None, 1.5, {"n": 3}]}
        for encoding in (True, False):
            self.assertEqual(
                json_object(json.dumps(value, ensure_ascii=encoding).encode("utf-8")), value
            )

    def test_invalid_object_encoding_constants_and_nesting_are_bounded_errors(self):
        inputs = [
            b"",
            b"[]",
            b"null",
            b"{",
            b'{"value":NaN}',
            b'{"value":Infinity}',
            b'{"value":-Infinity}',
            b'{"value":1e999}',
            b'{"name":"\xff"}',
            '{"value":1}'.encode("utf-16"),
            json.dumps({chr(0xD800): "bad key"}).encode(),
            json.dumps({"nested": [{"value": chr(0xDFFF)}]}).encode(),
            ('{"nested":' + "[" * 100 + "0" + "]" * 100 + "}").encode(),
        ]
        for raw in inputs:
            with self.subTest(length=len(raw)), self.assertRaises(ApiError) as raised:
                json_object(raw)
            self.assertEqual(
                (raised.exception.status, raised.exception.code), (400, "invalid_json")
            )


@override_settings(NODE_TOKEN="isolated-json-node-token-" + "x" * 40)
class JsonHttpTests(TestCase):
    def setUp(self):
        cache.clear()
        self.intent = {"HTTP_X_MASKPROXY_REQUEST": "1"}
        self.node = {
            **self.intent,
            "HTTP_AUTHORIZATION": "Bearer " + "isolated-json-node-token-" + "x" * 40,
        }

    def post(self, path, raw, *, node=False):
        return self.client.post(
            "/api/v1" + path,
            raw,
            content_type="application/json",
            **(self.node if node else self.intent),
        )

    def test_invalid_unicode_registration_returns400_without_creating_account(self):
        values = [
            {"email": "bad@example.com", "password": "long enough password" + chr(0xD800)},
            {
                "email": "bad@example.com",
                "password": "long enough password",
                "extra": {chr(0xDFFF): 1},
            },
        ]
        for value in values:
            response = self.post("/auth/register", json.dumps(value))
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json()["error"]["code"], "invalid_json")
        self.assertEqual(User.objects.count(), 0)

    def test_nonfinite_and_deep_payload_never_reaches_registration(self):
        prefix = '{"email":"bad@example.com","password":"long enough password","extra":'
        for invalid in ("NaN", "Infinity", "1e999", "[" * 100 + "0" + "]" * 100):
            response = self.post("/auth/register", prefix + invalid + "}")
            self.assertEqual(response.status_code, 400)
        self.assertEqual(User.objects.count(), 0)

    def test_valid_unicode_password_and_device_name_work_but_invalid_resource_does_not(self):
        identity = {
            "email": "unicode@example.com",
            "password": "有效的密码 " + chr(0x1F512) + " test password",
        }
        self.assertEqual(self.post("/auth/register", json.dumps(identity)).status_code, 201)
        self.assertEqual(self.post("/auth/login", json.dumps(identity)).status_code, 200)
        response = self.post("/devices", json.dumps({"name": "我的设备 " + chr(0x1F512)}))
        self.assertEqual(response.status_code, 201)
        before = Device.objects.count()
        for path in ("/devices", "/credentials"):
            response = self.post(path, json.dumps({"name": "bad " + chr(0xD800)}))
            self.assertEqual(response.status_code, 400)
        self.assertEqual(Device.objects.count(), before)
        self.assertEqual(ProxyCredential.objects.count(), 0)

    def test_both_node_streams_and_proxy_body_use_strict_decoder_after_auth(self):
        raw = json.dumps({"extra": [chr(0xD800)]})
        for path in ("/internal/openvpn/sync", "/internal/vpn/sync", "/internal/proxy/auth"):
            self.assertEqual(self.post(path, raw).status_code, 403)
            response = self.post(path, raw, node=True)
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json()["error"]["code"], "invalid_json")
        self.assertEqual(OpenVpnSyncReceipt.objects.count(), 0)
        self.assertEqual(VpnSyncReceipt.objects.count(), 0)

    def test_existing_portal_and_node_byte_limits_are_not_relaxed(self):
        self.assertEqual(self.post("/auth/register", b" " * 8193).status_code, 413)
        for path in ("/internal/openvpn/sync", "/internal/vpn/sync"):
            self.assertEqual(self.post(path, b" " * (256 * 1024 + 1), node=True).status_code, 413)
