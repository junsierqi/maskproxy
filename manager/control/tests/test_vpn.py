import base64
import secrets
from datetime import timedelta

from django.test import Client, TestCase, override_settings
from django.utils import timezone

from control.commerce import activate_order, create_order, entitlement_json, save_plan
from control.models import (
    AccountEntitlement,
    Device,
    ProxyCredential,
    UsageEvent,
    User,
    VpnLease,
    VpnPeer,
)
from control.node_service import debit_proxy
from control.security import ApiError, digest
from control.vpn_service import provision_peer, sync_node


def key():
    return base64.b64encode(secrets.token_bytes(32)).decode()


class VpnTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_superuser("admin@example.com", "test admin password")
        cls.user = User.objects.create_user("vpn@example.com", "test customer password")
        cls.other = User.objects.create_user("other@example.com", "test other password")
        plan = save_plan(
            cls.admin,
            dict(
                name="VPN",
                price_minor=0,
                quota_bytes=8192,
                duration_days=1,
                max_devices=3,
                max_credentials=3,
                rate_limit_kbps=128,
            ),
        )
        order, _ = create_order(cls.user, plan.pk, secrets.token_hex(16))
        activate_order(cls.admin, order.pk)
        cls.plan = plan
        cls.device = Device.objects.create(user=cls.user, name="Laptop")
        cls.instance = secrets.token_hex(16)
        cls.node_key = key()

    def sync(self, settlements=None, request_id=None, **changes):
        data = dict(
            request_id=request_id or secrets.token_hex(16),
            instance_id=self.instance,
            public_key=self.node_key,
            endpoint="vpn.example.com:51820",
            server_address="10.77.0.1/24",
            dns="1.1.1.1",
            settlements=settlements or [],
        )
        data.update(changes)
        return sync_node(data)

    def setup_peer(self):
        self.sync()
        return provision_peer(self.user, self.device.pk, key())

    def test_key_validation_ownership_unique_address_and_private_key_absence(self):
        with self.assertRaises(ApiError):
            provision_peer(self.user, self.device.pk, key())
        self.sync()
        for invalid in ("", base64.b64encode(bytes(32)).decode(), "not base64", "a\n"):
            with self.assertRaises(ApiError):
                provision_peer(self.user, self.device.pk, invalid)
        public = key()
        config = provision_peer(self.user, self.device.pk, public)
        self.assertEqual(config["address"], "10.77.0.2/32")
        self.assertNotIn("private_key", config)
        with self.assertRaises(ApiError):
            provision_peer(self.other, self.device.pk, key())
        second = Device.objects.create(user=self.user, name="Phone")
        with self.assertRaises(ApiError):
            provision_peer(self.user, second.pk, public)
        self.assertEqual(provision_peer(self.user, second.pk, key())["address"], "10.77.0.3/32")

    def test_reservation_prevents_proxy_double_spending(self):
        self.setup_peer()
        grant = self.sync()["grants"][0]
        self.assertEqual(grant["bytes"], 4096)
        self.assertEqual(grant["rate_limit_kbps"], 64)
        credential = ProxyCredential.objects.create(
            user=self.user, name="Proxy", username="mp_test", secret_hash=digest("test")
        )
        result = debit_proxy(credential.pk, secrets.token_hex(32), "upload", 8192)
        self.assertEqual(result["accepted_bytes"], 4096)
        self.assertGreaterEqual(result["wait_ms"], 500)  # Proxy also receives half the shared rate.
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual((account.upload_bytes, account.reserved_bytes), (4096, 4096))
        self.assertEqual(entitlement_json(self.user)["status"], "allocated")
        with self.assertRaises(ApiError):
            debit_proxy(credential.pk, secrets.token_hex(32), "upload", 1)

    def test_settlement_releases_unused_budget_and_records_only_measured_bytes(self):
        self.setup_peer()
        grant = self.sync()["grants"][0]
        self.device.delete()  # No new reservation when settling.
        report = dict(id=grant["id"], upload_bytes=100, download_bytes=200)
        self.sync([report])
        self.sync([report])
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual(
            (account.upload_bytes, account.download_bytes, account.reserved_bytes), (100, 200, 0)
        )
        self.assertEqual(UsageEvent.objects.count(), 1)
        with self.assertRaises(ApiError):
            self.sync([dict(report, download_bytes=201)])

    def test_lost_expired_budget_is_explicit_unconfirmed_not_fabricated_download(self):
        self.setup_peer()
        grant = self.sync()["grants"][0]
        VpnLease.objects.filter(pk=grant["id"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        self.device.delete()
        self.sync()
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual((account.upload_bytes, account.download_bytes), (0, 0))
        self.assertEqual((account.unconfirmed_bytes, account.reserved_bytes), (4096, 0))
        self.sync([dict(id=grant["id"], upload_bytes=0, download_bytes=0)])
        self.assertEqual(AccountEntitlement.objects.get(user=self.user).unconfirmed_bytes, 4096)

    def test_sync_retry_is_identical_and_payload_changes_conflict(self):
        self.setup_peer()
        request_id = secrets.token_hex(16)
        first = self.sync(request_id=request_id)
        self.assertEqual(first, self.sync(request_id=request_id))
        self.assertEqual(VpnLease.objects.count(), 1)
        with self.assertRaises(ApiError):
            self.sync(request_id=request_id, dns="8.8.8.8")

    def test_expired_lease_history_does_not_charge_the_new_cycle(self):
        self.setup_peer()
        grant = self.sync()["grants"][0]
        account = AccountEntitlement.objects.get(user=self.user)
        previous_epoch = account.epoch
        account.valid_until = timezone.now() - timedelta(seconds=1)
        account.save()
        VpnLease.objects.filter(pk=grant["id"]).update(expires_at=account.valid_until)
        order, _ = create_order(self.user, self.plan.pk, secrets.token_hex(16))
        activate_order(self.admin, order.pk)
        self.sync()
        account.refresh_from_db()
        self.assertNotEqual(account.epoch, previous_epoch)
        self.assertEqual(account.unconfirmed_bytes, 0)
        event = UsageEvent.objects.get(event_id="vpn:" + grant["id"])
        self.assertEqual((event.epoch, event.unconfirmed_bytes), (previous_epoch, 4096))

    def test_invalid_usage_and_competing_node_roll_back(self):
        self.setup_peer()
        grant = self.sync()["grants"][0]
        with self.assertRaises(ApiError):
            self.sync([dict(id=grant["id"], upload_bytes=4096, download_bytes=1)])
        self.assertEqual(VpnLease.objects.get().state, "active")
        with self.assertRaises(ApiError):
            self.sync(instance_id=secrets.token_hex(16))

    def test_disabled_expired_and_deleted_peers_receive_no_grants(self):
        self.setup_peer()
        self.user.is_active = False
        self.user.save()
        self.assertFalse(self.sync()["grants"])
        self.user.is_active = True
        self.user.save()
        account = AccountEntitlement.objects.get(user=self.user)
        account.valid_until = timezone.now() - timedelta(seconds=1)
        account.save()
        self.assertFalse(self.sync()["grants"])
        self.assertEqual(VpnPeer.objects.count(), 1)

    def test_binding_cap_and_lower_plan_limit_preserve_records(self):
        self.setup_peer()
        devices = [Device.objects.create(user=self.user, name=f"Device {i}") for i in range(3)]
        for device in devices[:2]:
            provision_peer(self.user, device.pk, key())
        with self.assertRaises(ApiError) as error:
            provision_peer(self.user, devices[2].pk, key())
        self.assertEqual(error.exception.code, "resource_limit")
        devices[0].delete()
        provision_peer(self.user, devices[2].pk, key())
        self.assertEqual(VpnPeer.objects.filter(device__user=self.user).count(), 3)
        AccountEntitlement.objects.filter(user=self.user).update(max_devices=1)
        grants = self.sync()["grants"]
        self.assertEqual(len(grants[0]["peers"]), 1)
        self.assertEqual(grants[0]["peers"][0]["address"], "10.77.0.2")
        self.assertEqual(VpnPeer.objects.filter(device__user=self.user).count(), 3)
        self.assertEqual(len(self.sync()["peers"]), 3)  # Keys alone never grant packet access.

    def test_device_http_api_rejects_private_key_fields_and_foreign_ownership(self):
        import json

        self.sync()
        client = Client()
        headers = dict(HTTP_X_MASKPROXY_REQUEST="1")
        login = client.post(
            "/api/v1/auth/login",
            json.dumps(dict(email=self.user.email, password="test customer password")),
            content_type="application/json",
            **headers,
        )
        self.assertEqual(login.status_code, 200)
        path = f"/api/v1/devices/{self.device.pk}/vpn"
        data = dict(public_key=key(), private_key="must-remain-local")
        self.assertEqual(
            client.put(
                path, json.dumps(data), content_type="application/json", **headers
            ).status_code,
            422,
        )
        self.assertFalse(VpnPeer.objects.exists())
        data.pop("private_key")
        response = client.put(path, json.dumps(data), content_type="application/json", **headers)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("private_key", response.json())
        foreign = Device.objects.create(user=self.other, name="Foreign")
        foreign_path = f"/api/v1/devices/{foreign.pk}/vpn"
        self.assertEqual(client.get(foreign_path).status_code, 404)
        self.assertEqual(
            client.put(
                foreign_path,
                json.dumps(dict(public_key=key())),
                content_type="application/json",
                **headers,
            ).status_code,
            404,
        )

    @override_settings(NODE_TOKEN="isolated-node-token-at-least-32-characters")
    def test_node_reports_over_portal_limit_are_bounded_and_portal_stays_small(self):
        import json

        self.setup_peer()
        grant = self.sync()["grants"][0]
        self.device.delete()
        data = dict(
            request_id=secrets.token_hex(16),
            instance_id=self.instance,
            public_key=self.node_key,
            endpoint="vpn.example.com:51820",
            server_address="10.77.0.1/24",
            dns="1.1.1.1",
            settlements=[dict(id=grant["id"], upload_bytes=0, download_bytes=0)] * 150,
        )
        encoded = json.dumps(data)
        self.assertGreater(len(encoded), 8192)
        client = Client()
        headers = dict(
            HTTP_X_MASKPROXY_REQUEST="1",
            HTTP_AUTHORIZATION="Bearer isolated-node-token-at-least-32-characters",
        )
        self.assertEqual(
            client.post(
                "/api/v1/internal/vpn/sync", encoded, content_type="application/json", **headers
            ).status_code,
            200,
        )
        self.assertEqual(
            client.post(
                "/api/v1/auth/login", encoded, content_type="application/json", **headers
            ).status_code,
            413,
        )
        self.assertEqual(
            client.post(
                "/api/v1/internal/vpn/sync",
                " " * (256 * 1024 + 1),
                content_type="application/json",
                **headers,
            ).status_code,
            413,
        )
