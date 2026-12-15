import json
import secrets
from datetime import timedelta

from django.test import Client, TestCase, override_settings
from django.utils import timezone

from control.commerce import activate_order, create_order, save_plan
from control.models import AccountEntitlement, NodeReceipt, ProxyCredential, UsageEvent, User
from control.node_service import authenticate_proxy, check_proxy, debit_proxy
from control.security import ApiError, digest


class NodeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_superuser("admin@example.com", "long admin password")
        cls.user = User.objects.create_user("node@example.com", "long customer password")
        cls.plan = save_plan(
            cls.admin,
            dict(
                name="Node",
                price_minor=0,
                quota_bytes=1024,
                duration_days=1,
                max_devices=2,
                max_credentials=2,
                rate_limit_kbps=64,
            ),
        )
        order, _ = create_order(cls.user, cls.plan.pk, "00000000-0000-0000-0000-000000000001")
        activate_order(cls.admin, order.pk)
        cls.credential = ProxyCredential.objects.create(
            user=cls.user, name="test", username="mp_test", secret_hash=digest("test-secret")
        )

    def debit(self, count=100, direction="upload", event=None):
        return debit_proxy(self.credential.pk, event or secrets.token_hex(32), direction, count)

    def test_authentication_requires_valid_secret_and_entitlement(self):
        self.assertEqual(
            authenticate_proxy("mp_test", "test-secret")["credential_id"], self.credential.pk
        )
        with self.assertRaises(ApiError):
            authenticate_proxy("mp_test", "wrong")
        with self.assertRaises(ApiError):
            authenticate_proxy("unknown", "test-secret")
        self.user.is_active = False
        self.user.save()
        with self.assertRaises(ApiError):
            authenticate_proxy("mp_test", "test-secret")

    def test_exact_combined_budget_partial_final_grant_and_finishing_check(self):
        self.debit(800)
        result = self.debit(500, "download")
        self.assertEqual(result["accepted_bytes"], 224)
        self.assertTrue(result["exhausted"])
        account = AccountEntitlement.objects.get()
        self.assertEqual((account.upload_bytes, account.download_bytes), (800, 224))
        with self.assertRaises(ApiError):
            self.debit(1)
        with self.assertRaises(ApiError):
            check_proxy(self.credential.pk)
        self.assertTrue(check_proxy(self.credential.pk, allow_exhausted=True)["active"])

    def test_receipts_idempotent_and_conflicts_do_not_change_totals(self):
        event = secrets.token_hex(32)
        first = self.debit(event=event)
        self.assertEqual(first, self.debit(event=event))
        with self.assertRaises(ApiError):
            self.debit(101, event=event)
        self.assertEqual(AccountEntitlement.objects.get().upload_bytes, 100)
        self.assertEqual(NodeReceipt.objects.count(), 1)
        self.assertEqual(UsageEvent.objects.count(), 1)

    def test_revocation_expiry_and_disable_reject_new_debits(self):
        account = AccountEntitlement.objects.get()
        account.valid_until = timezone.now() - timedelta(seconds=1)
        account.save()
        with self.assertRaises(ApiError):
            self.debit()
        account.valid_until = timezone.now() + timedelta(days=1)
        account.save()
        self.credential.delete()
        with self.assertRaises(ApiError):
            self.debit()
        self.assertFalse(NodeReceipt.objects.exists())

    def test_rate_queue_full_does_not_consume_budget(self):
        account = AccountEntitlement.objects.get()
        account.rate_ready_at = timezone.now() + timedelta(seconds=3)
        account.save()
        with self.assertRaises(ApiError) as error:
            self.debit()
        self.assertEqual(error.exception.status, 429)
        self.assertEqual(AccountEntitlement.objects.get().upload_bytes, 0)

    @override_settings(NODE_TOKEN="trusted-node-secret-at-least-32-characters")
    def test_private_api_rejects_user_cookie_and_requires_node_token(self):
        client = Client()
        path = "/api/v1/internal/proxy/auth"
        data = json.dumps(dict(username="mp_test", password="test-secret", source_ip="127.0.0.1"))
        intent = dict(HTTP_X_MASKPROXY_REQUEST="1")
        self.assertEqual(
            client.post(path, data, content_type="application/json", **intent).status_code, 403
        )
        intent["HTTP_AUTHORIZATION"] = "Bearer trusted-node-secret-at-least-32-characters"
        self.assertEqual(
            client.post(path, data, content_type="application/json", **intent).status_code, 200
        )
        intent["HTTP_AUTHORIZATION"] = "Bearer incorrect"
        self.assertEqual(
            client.post(path, data, content_type="application/json", **intent).status_code, 403
        )

    @override_settings(NODE_TOKEN="")
    def test_missing_node_secret_disables_internal_api(self):
        response = Client().post(
            "/api/v1/internal/proxy/auth",
            "{}",
            content_type="application/json",
            HTTP_X_MASKPROXY_REQUEST="1",
            HTTP_AUTHORIZATION="Bearer ",
        )
        self.assertEqual(response.status_code, 403)

    def test_lower_package_credential_cap_denies_excess_existing_credential(self):
        second = ProxyCredential.objects.create(
            user=self.user, name="Second", username="mp_second", secret_hash=digest("secret")
        )
        AccountEntitlement.objects.filter(user=self.user).update(max_credentials=1)
        self.assertTrue(check_proxy(self.credential.pk)["active"])
        with self.assertRaises(ApiError) as error:
            check_proxy(second.pk)
        self.assertEqual(error.exception.code, "credential_limit")
        self.assertEqual(ProxyCredential.objects.count(), 2)
