from datetime import timedelta

from django.test import Client, TestCase
from django.utils import timezone

from control.commerce import create_order
from control.models import ProxyConnection
from control.tests import test_node


class AdminDashboardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        test_node.NodeTests.setUpTestData.__func__(cls)

    def login(self, email, password):
        client = Client()
        result = client.post(
            "/api/v1/auth/login",
            dict(email=email, password=password),
            content_type="application/json",
            HTTP_X_MASKPROXY_REQUEST="1",
        )
        self.assertEqual(result.status_code, 200)
        return client

    def test_admin_summary_is_real_and_counts_source_per_account_not_per_stream(self):
        create_order(self.user, self.plan.pk, "00000000-0000-0000-0000-000000000002")
        now = timezone.now()
        for _ in range(3):
            ProxyConnection.objects.create(
                credential=self.credential,
                source_ip="192.0.2.1",
                expires_at=now + timedelta(seconds=15),
            )
        ProxyConnection.objects.create(
            credential=self.credential, source_ip="192.0.2.2", expires_at=now - timedelta(seconds=1)
        )
        client = self.login(self.admin.email, "long admin password")
        summary = client.get("/api/v1/admin/overview").json()
        self.assertEqual(summary["users"], 2)
        self.assertEqual(summary["active_subscriptions"], 1)
        self.assertEqual(summary["pending_orders"], 1)
        self.assertEqual(
            summary["connections"], dict(vpn_sessions=0, proxy_source_ips=1, proxy_connections=3)
        )
        self.assertFalse(summary["nodes"]["vpn"]["online"])
        self.assertEqual(summary["recent_orders"][0]["user"]["email"], self.user.email)

    def test_summary_requires_admin_and_search_uses_actual_filtered_pagination(self):
        self.assertEqual(Client().get("/api/v1/admin/overview").status_code, 401)
        user = self.login(self.user.email, "long customer password")
        self.assertEqual(user.get("/api/v1/admin/overview").status_code, 403)
        admin = self.login(self.admin.email, "long admin password")
        page = admin.get("/api/v1/admin/users", {"q": "node@example"}).json()
        self.assertEqual(page["total"], 1)
        self.assertEqual(page["items"][0]["id"], str(self.user.pk))
        self.assertEqual(
            admin.get("/api/v1/admin/users", {"q": str(self.admin.pk)}).json()["total"], 1
        )
        self.assertEqual(
            admin.get("/api/v1/admin/users", {"q": "absent@example.com"}).json()["total"], 0
        )
        self.assertEqual(admin.get("/api/v1/admin/users", {"q": "x" * 255}).status_code, 422)
