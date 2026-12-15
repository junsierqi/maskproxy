import secrets
from datetime import timedelta

from django.test import Client, TestCase, override_settings
from django.utils import timezone

from control.commerce import activate_order, create_order
from control.connection_service import (
    check_proxy_session,
    close_proxy_session,
    connection_counts,
    normalized_ip,
)
from control.models import AccountEntitlement, ProxyConnection, ProxyCredential
from control.node_service import authenticate_proxy
from control.security import ApiError, digest
from control.tests import test_node


class ProxySessionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        test_node.NodeTests.setUpTestData.__func__(cls)

    def setUp(self):
        self.account = AccountEntitlement.objects.get(user=self.user)
        self.account.max_proxy_ips = 1
        self.account.save()

    def open(self, address="192.0.2.1"):
        return authenticate_proxy("mp_test", "test-secret", address)["session_id"]

    def test_many_streams_from_one_ip_share_a_slot_and_new_ip_denied(self):
        first, second = self.open(), self.open()
        self.assertNotEqual(first, second)
        self.assertEqual(
            connection_counts(self.user),
            {"proxy_source_ips": 1, "proxy_connections": 2, "vpn_sessions": 0},
        )
        with self.assertRaises(ApiError) as raised:
            self.open("192.0.2.2")
        self.assertEqual(raised.exception.code, "proxy_ip_limit")
        close_proxy_session(self.credential.pk, first)
        with self.assertRaises(ApiError):
            self.open("192.0.2.2")
        close_proxy_session(self.credential.pk, second)
        self.open("192.0.2.2")
        self.assertEqual(connection_counts(self.user)["proxy_source_ips"], 1)

    def test_all_account_credentials_share_the_same_ip_cap(self):
        self.open()
        ProxyCredential.objects.create(
            user=self.user, name="Second", username="second", secret_hash=digest("second-secret")
        )
        with self.assertRaises(ApiError):
            authenticate_proxy("second", "second-secret", "192.0.2.2")
        authenticate_proxy("second", "second-secret", "192.0.2.1")
        self.assertEqual(connection_counts(self.user)["proxy_connections"], 2)

    def test_expired_session_cannot_renew_or_occupy_slot(self):
        session = self.open()
        ProxyConnection.objects.filter(pk=session).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        with self.assertRaises(ApiError) as raised:
            check_proxy_session(self.credential, self.account, session)
        self.assertEqual(raised.exception.code, "session_expired")
        self.open("192.0.2.2")
        self.assertFalse(ProxyConnection.objects.filter(pk=session).exists())

    def test_lower_limit_retains_oldest_source_and_denies_newer(self):
        self.account.max_proxy_ips = 2
        self.account.save()
        first = self.open()
        second = self.open("192.0.2.2")
        self.account.max_proxy_ips = 1
        self.account.save()
        check_proxy_session(self.credential, self.account, first)
        with self.assertRaises(ApiError) as raised:
            check_proxy_session(self.credential, self.account, second)
        self.assertEqual(raised.exception.code, "proxy_ip_limit")

    def test_sessions_bound_to_credential_and_deletion_releases(self):
        session = self.open()
        other = ProxyCredential.objects.create(
            user=self.user, name="Other", username="other", secret_hash=digest("other-secret")
        )
        with self.assertRaises(ApiError):
            check_proxy_session(other, self.account, session)
        close_proxy_session(other.pk, session)
        self.assertTrue(ProxyConnection.objects.filter(pk=session).exists())
        self.credential.delete()
        self.assertFalse(ProxyConnection.objects.exists())

    def test_ipv4_mapped_normalized_and_invalid_sources_rejected(self):
        self.assertEqual(normalized_ip("::ffff:192.0.2.1"), "192.0.2.1")
        for source in ("0.0.0.0", "224.0.0.1", "::", "fe80::1%eth0", None, "not an IP"):
            with self.subTest(source=source), self.assertRaises(ApiError):
                normalized_ip(source)

    def test_proxy_ip_limit_uses_order_snapshot_and_explicit_legacy_default(self):
        self.plan.max_proxy_ips = 2
        self.plan.save()
        first, _ = create_order(self.user, self.plan.pk, secrets.token_hex(16))
        self.plan.max_proxy_ips = 5
        self.plan.save()
        _, account = activate_order(self.admin, first.pk)
        self.assertEqual(account.max_proxy_ips, 2)
        legacy, _ = create_order(self.user, self.plan.pk, secrets.token_hex(16))
        del legacy.snapshot["max_proxy_ips"]
        legacy.save(update_fields=["snapshot"])
        _, account = activate_order(self.admin, legacy.pk)
        self.assertEqual(account.max_proxy_ips, 3)
        legacy.refresh_from_db()
        self.assertNotIn("max_proxy_ips", legacy.snapshot)

    @override_settings(NODE_TOKEN="node-secret-at-least-32-characters")
    def test_http_admission_cannot_skip_source_or_session(self):
        client = Client()
        intent = dict(
            HTTP_AUTHORIZATION="Bearer node-secret-at-least-32-characters",
            HTTP_X_MASKPROXY_REQUEST="1",
        )
        response = client.post(
            "/api/v1/internal/proxy/auth",
            dict(username="mp_test", password="test-secret"),
            content_type="application/json",
            **intent,
        )
        self.assertEqual(response.status_code, 422)
        session = self.open()
        check = dict(credential_id=self.credential.pk)
        self.assertEqual(
            client.post(
                "/api/v1/internal/proxy/check", check, content_type="application/json", **intent
            ).status_code,
            422,
        )
        check["session_id"] = session
        self.assertEqual(
            client.post(
                "/api/v1/internal/proxy/check", check, content_type="application/json", **intent
            ).status_code,
            200,
        )
        debit = dict(
            credential_id=self.credential.pk,
            direction="upload",
            event_id=secrets.token_hex(32),
            bytes=1024,
            session_id=session,
        )
        first = client.post(
            "/api/v1/internal/proxy/debit", debit, content_type="application/json", **intent
        )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(
            client.post(
                "/api/v1/internal/proxy/debit", debit, content_type="application/json", **intent
            ).json(),
            first.json(),
        )
