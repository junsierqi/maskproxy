import json
import uuid
from datetime import timedelta

from django.test import Client, TestCase
from django.utils import timezone

from control.commerce import (
    activate_order,
    cancel_order,
    consume_traffic,
    create_order,
    entitlement_json,
    require_entitlement,
    save_plan,
)
from control.models import AccountEntitlement, AuditEvent, Order, UsageEvent, User
from control.security import ApiError


class CommerceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.password = "commerce long test password"
        cls.admin = User.objects.create_superuser("admin@example.com", cls.password)
        cls.user = User.objects.create_user("customer@example.com", cls.password)
        cls.other = User.objects.create_user("other@example.com", cls.password)
        cls.plan = save_plan(
            cls.admin,
            {
                "name": "Starter",
                "description": "Shared traffic",
                "price_minor": 990,
                "quota_bytes": 4096,
                "duration_days": 30,
                "max_devices": 2,
                "max_credentials": 3,
                "rate_limit_kbps": 1024,
            },
        )

    def order(self):
        return create_order(self.user, self.plan.pk, str(uuid.uuid4()))[0]

    def activate(self):
        return activate_order(self.admin, self.order().pk)[1]

    def assert_api_error(self, code, action):
        with self.assertRaises(ApiError) as result:
            action()
        self.assertEqual(result.exception.code, code)

    def login_client(self, user):
        client = Client()
        response = client.post(
            "/api/v1/auth/login",
            json.dumps({"email": user.email, "password": self.password}),
            content_type="application/json",
            HTTP_X_MASKPROXY_REQUEST="1",
        )
        self.assertEqual(response.status_code, 200)
        return client

    def test_plan_validation_and_admin_authority(self):
        self.assert_api_error(
            "forbidden", lambda: save_plan(self.user, {"enabled": False}, self.plan.pk)
        )
        for values in [
            {"quota_bytes": True},
            {"price_minor": -1},
            {"duration_days": 0},
            {"rate_limit_kbps": 1},
            {"currency": "USD"},
            {"enabled": "true"},
            {"unknown": 1},
        ]:
            self.assert_api_error(
                "invalid_field", lambda data=values: save_plan(self.admin, data, self.plan.pk)
            )

    def test_order_snapshot_survives_plan_changes(self):
        order = self.order()
        save_plan(
            self.admin,
            {"name": "Changed", "quota_bytes": 8192, "price_minor": 1990, "enabled": False},
            self.plan.pk,
        )
        order.refresh_from_db()
        self.assertEqual(order.snapshot["quota_bytes"], 4096)
        self.assertEqual(order.snapshot["price_minor"], 990)
        _, account = activate_order(self.admin, order.pk)
        self.assertEqual(account.quota_bytes, 4096)
        self.assertEqual(account.plan_name, "Starter")
        self.assertEqual(order.payment_status, "not_integrated")

    def test_create_order_idempotency_and_conflicting_request(self):
        request_id = str(uuid.uuid4())
        first, created = create_order(self.user, self.plan.pk, request_id)
        second, repeated = create_order(self.user, self.plan.pk, request_id)
        self.assertTrue(created)
        self.assertFalse(repeated)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(Order.objects.count(), 1)
        self.assert_api_error(
            "idempotency_conflict", lambda: create_order(self.user, "x" * 32, request_id)
        )

    def test_activation_is_audited_and_never_double_credits(self):
        order = self.order()
        _, first = activate_order(self.admin, order.pk)
        valid_until = first.valid_until
        _, second = activate_order(self.admin, order.pk)
        self.assertEqual(second.quota_bytes, 4096)
        self.assertEqual(second.valid_until, valid_until)
        self.assertEqual(AuditEvent.objects.filter(action="order.admin_activated").count(), 1)
        order.refresh_from_db()
        self.assertEqual(order.status, "activated")
        self.assertEqual(order.payment_status, "not_integrated")
        self.assertEqual(order.activated_by_id, self.admin.pk)

    def test_pending_cancellation_is_idempotent_and_owned(self):
        order = self.order()
        self.assert_api_error("not_found", lambda: cancel_order(self.other, order.pk))
        cancel_order(self.user, order.pk)
        cancel_order(self.user, order.pk)
        self.assertEqual(AuditEvent.objects.filter(action="order.cancelled").count(), 1)
        self.assert_api_error("order_cancelled", lambda: activate_order(self.admin, order.pk))
        self.assertFalse(AccountEntitlement.objects.exists())

    def test_activated_order_cannot_be_cancelled(self):
        order = self.order()
        activate_order(self.admin, order.pk)
        self.assert_api_error("order_already_active", lambda: cancel_order(self.user, order.pk))

    def test_active_renewal_adds_quota_and_duration_preserving_usage(self):
        account = self.activate()
        original_epoch, original_expiry = account.epoch, account.valid_until
        consume_traffic(self.user, "traffic-event-1", "proxy", 1000, 500)
        _, renewed = activate_order(self.admin, self.order().pk)
        self.assertEqual(renewed.quota_bytes, 8192)
        self.assertEqual(renewed.upload_bytes + renewed.download_bytes, 1500)
        self.assertEqual(renewed.valid_until, original_expiry + timedelta(days=30))
        self.assertEqual(renewed.epoch, original_epoch)

    def test_expired_renewal_starts_a_new_epoch_and_resets_current_usage(self):
        account = self.activate()
        consume_traffic(self.user, "traffic-event-1", "vpn", 1000, 0)
        account.valid_until = timezone.now() - timedelta(seconds=1)
        account.save(update_fields=["valid_until"])
        self.assert_api_error("subscription_expired", lambda: require_entitlement(self.user))
        _, renewed = activate_order(self.admin, self.order().pk)
        self.assertEqual(renewed.quota_bytes, 4096)
        self.assertEqual(renewed.upload_bytes + renewed.download_bytes, 0)
        self.assertNotEqual(renewed.epoch, account.epoch)
        self.assertEqual(UsageEvent.objects.count(), 1)

    def test_upload_download_and_protocols_share_one_budget(self):
        self.activate()
        consume_traffic(self.user, "traffic-event-1", "proxy", 1000, 1000)
        result = consume_traffic(self.user, "traffic-event-2", "vpn", 1096, 1000)
        self.assertEqual(result["used_bytes"], 4096)
        self.assertEqual(result["remaining_bytes"], 0)
        self.assertEqual(result["status"], "exhausted")
        self.assert_api_error(
            "quota_exhausted", lambda: consume_traffic(self.user, "traffic-event-3", "proxy", 1, 0)
        )
        self.assert_api_error("quota_exhausted", lambda: require_entitlement(self.user))

    def test_usage_retries_are_idempotent_and_mismatches_rejected(self):
        self.activate()
        consume_traffic(self.user, "traffic-event-1", "proxy", 100, 200)
        result = consume_traffic(self.user, "traffic-event-1", "proxy", 100, 200)
        self.assertEqual(result["used_bytes"], 300)
        self.assertEqual(UsageEvent.objects.count(), 1)
        self.assert_api_error(
            "idempotency_conflict",
            lambda: consume_traffic(self.user, "traffic-event-1", "proxy", 101, 200),
        )

    def test_over_budget_debit_rolls_back(self):
        self.activate()
        self.assert_api_error(
            "quota_exhausted",
            lambda: consume_traffic(self.user, "traffic-event-1", "proxy", 4097, 0),
        )
        self.assertEqual(AccountEntitlement.objects.get().upload_bytes, 0)
        self.assertFalse(UsageEvent.objects.exists())

    def test_missing_disabled_and_expired_service_authorization(self):
        self.assert_api_error("subscription_required", lambda: require_entitlement(self.user))
        self.activate()
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        self.assert_api_error("account_disabled", lambda: require_entitlement(self.user))
        self.assert_api_error(
            "unauthorized", lambda: consume_traffic(self.user, "traffic-event-1", "proxy", 1, 0)
        )

    def test_disabled_plan_cannot_receive_new_orders(self):
        save_plan(self.admin, {"enabled": False}, self.plan.pk)
        self.assert_api_error("plan_unavailable", self.order)

    def test_pending_order_limit_preserves_retry_and_releases_after_cancel(self):
        orders = [self.order() for _ in range(20)]
        self.assert_api_error("pending_order_limit", self.order)
        existing, created = create_order(self.user, self.plan.pk, orders[0].request_id)
        self.assertFalse(created)
        self.assertEqual(existing.pk, orders[0].pk)
        cancel_order(self.user, orders[0].pk)
        self.order()
        self.assertEqual(Order.objects.filter(status="pending_activation").count(), 20)

    def test_disabled_customer_cannot_be_activated(self):
        order = self.order()
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        self.assert_api_error("account_disabled", lambda: activate_order(self.admin, order.pk))
        self.assertFalse(AccountEntitlement.objects.exists())

    def test_customer_and_admin_http_permissions_and_record_limits(self):
        customer = self.login_client(self.user)
        admin = self.login_client(self.admin)
        self.assertEqual(customer.get("/api/v1/admin/plans").status_code, 403)
        self.assertEqual(customer.get("/api/v1/admin/orders").status_code, 403)
        self.assertEqual(customer.get("/api/v1/plans").json()["items"][0]["name"], "Starter")
        response = customer.post(
            "/api/v1/orders",
            json.dumps({"plan_id": self.plan.pk, "request_id": str(uuid.uuid4())}),
            content_type="application/json",
            HTTP_X_MASKPROXY_REQUEST="1",
        )
        self.assertEqual(response.status_code, 201)
        order_id = response.json()["order"]["id"]
        path = f"/api/v1/admin/orders/{order_id}/activate"
        self.assertEqual(customer.post(path, HTTP_X_MASKPROXY_REQUEST="1").status_code, 403)
        self.assertEqual(admin.post(path, HTTP_X_MASKPROXY_REQUEST="1").status_code, 200)
        self.assertEqual(customer.get("/api/v1/quota").json()["entitlement"]["quota_bytes"], 4096)
        for name in ("one", "two"):
            self.assertEqual(
                customer.post(
                    "/api/v1/devices",
                    json.dumps({"name": name}),
                    content_type="application/json",
                    HTTP_X_MASKPROXY_REQUEST="1",
                ).status_code,
                201,
            )
        self.assertEqual(
            customer.post(
                "/api/v1/devices",
                json.dumps({"name": "excess"}),
                content_type="application/json",
                HTTP_X_MASKPROXY_REQUEST="1",
            ).status_code,
            409,
        )
        self.assertEqual(
            customer.post(
                "/api/v1/usage", "{}", content_type="application/json", HTTP_X_MASKPROXY_REQUEST="1"
            ).status_code,
            405,
        )
        self.assertEqual(admin.get("/api/v1/admin/audit").status_code, 200)
        self.assertEqual(entitlement_json(self.user)["used_bytes"], 0)
