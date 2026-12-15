import json
from datetime import timedelta
from io import StringIO

from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from control.models import Device, PortalSession, ProxyCredential, User
from control.security import digest


class AccountTests(TestCase):
    def setUp(self):
        cache.clear()
        self.password = "a sufficiently long test password"
        self.alice = User.objects.create_user("alice@example.com", self.password)
        self.bob = User.objects.create_user("bob@example.com", self.password)
        self.admin = User.objects.create_superuser("operator@example.com", self.password)

    def request(self, path, method="get", data=None, client=None, expected=200, intent=True):
        headers = {"HTTP_X_MASKPROXY_REQUEST": "1"} if intent else {}
        response = getattr(client or self.client, method)(
            "/api/v1" + path,
            data=json.dumps(data) if data is not None else None,
            content_type="application/json",
            **headers,
        )
        self.assertEqual(response.status_code, expected, response.content)
        return response

    def login(self, email="alice@example.com", client=None):
        return self.request(
            "/auth/login", "post", {"email": email, "password": self.password}, client
        )

    def test_registration_does_not_allow_privilege_assignment(self):
        result = self.request(
            "/auth/register",
            "post",
            {
                "email": "NEW@example.com",
                "password": self.password,
                "role": "admin",
                "is_staff": True,
            },
            expected=201,
        ).json()["user"]
        self.assertEqual(result["role"], "user")
        self.assertEqual(result["email"], "new@example.com")
        self.assertFalse(User.objects.get(pk=result["id"]).is_staff)
        self.request(
            "/auth/register",
            "post",
            {"email": "new@example.com", "password": self.password},
            expected=409,
        )

    def test_hashed_sessions_and_cookie_logout(self):
        response = self.login()
        cookie = response.cookies["mp_session"]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Strict")
        self.assertEqual(len(cookie.value), 64)
        session = PortalSession.objects.get(user=self.alice)
        self.assertEqual(session.token_hash, digest(cookie.value))
        self.assertNotEqual(session.token_hash, cookie.value)
        self.request("/me")
        self.request("/auth/logout", "post", expected=204)
        self.request("/me", expected=401)
        self.assertFalse(PortalSession.objects.filter(user=self.alice).exists())

    def test_resource_ownership_and_one_time_secret(self):
        self.login()
        device = self.request("/devices", "post", {"name": "Notebook"}, expected=201).json()
        credential = self.request("/credentials", "post", {"name": "Browser"}, expected=201).json()
        self.assertEqual(len(credential["secret"]), 64)
        self.assertEqual(
            ProxyCredential.objects.get(pk=credential["id"]).secret_hash,
            digest(credential["secret"]),
        )
        self.assertNotIn("secret", self.request("/credentials").json()["items"][0])
        bob = Client()
        self.login("bob@example.com", bob)
        self.assertEqual(self.request("/devices", client=bob).json()["items"], [])
        self.request(f"/devices/{device['id']}", "delete", client=bob, expected=404)
        self.request(f"/credentials/{credential['id']}", "delete", client=bob, expected=404)
        self.assertTrue(Device.objects.filter(pk=device["id"]).exists())
        self.request(f"/devices/{device['id']}", "delete", expected=204)

    def test_admin_disable_revokes_sessions_and_protects_administrators(self):
        self.login()
        self.request("/admin/users", expected=403)
        operator = Client()
        self.login("operator@example.com", operator)
        users = self.request("/admin/users", client=operator).json()
        self.assertEqual(users["total"], 3)
        self.request(f"/admin/users/{self.alice.pk}", "patch", {"enabled": False}, operator)
        self.request("/me", expected=401)
        self.assertFalse(PortalSession.objects.filter(user=self.alice).exists())
        self.request(
            "/auth/login",
            "post",
            {"email": self.alice.email, "password": self.password},
            expected=401,
        )
        self.request(f"/admin/users/{self.alice.pk}", "patch", {"enabled": True}, operator)
        self.login()
        self.request(
            f"/admin/users/{self.admin.pk}", "patch", {"enabled": False}, operator, expected=409
        )
        self.request(
            f"/admin/users/{self.alice.pk}", "patch", {"enabled": "false"}, operator, expected=422
        )

    def test_validation_and_resource_limit(self):
        self.request(
            "/auth/register",
            "post",
            {"email": "not email", "password": self.password},
            expected=422,
        )
        self.request(
            "/auth/register",
            "post",
            {"email": "short@example.com", "password": "short"},
            expected=422,
        )
        self.request("/auth/login", "post", [], expected=400)
        self.login()
        self.request("/devices", "post", {"name": "  "}, expected=422)
        self.request("/devices", "post", {"name": "设备" * 30}, expected=422)
        Device.objects.bulk_create([Device(user=self.alice, name=str(i)) for i in range(20)])
        self.request("/devices", "post", {"name": "Excess"}, expected=409)

    def test_mutation_intent_and_expiration(self):
        self.request(
            "/auth/login",
            "post",
            {"email": self.alice.email, "password": self.password},
            expected=403,
            intent=False,
        )
        self.login()
        PortalSession.objects.filter(user=self.alice).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        self.request("/me", expected=401)

    @override_settings(REGISTRATION_OPEN=False)
    def test_registration_can_be_closed(self):
        self.assertFalse(self.request("/health").json()["capabilities"]["registration"])
        self.request(
            "/auth/register",
            "post",
            {"email": "new@example.com", "password": self.password},
            expected=403,
        )

    def test_authentication_rate_limit(self):
        for _ in range(20):
            self.request("/auth/login", "post", [], expected=400)
        self.request("/auth/login", "post", [], expected=429)
        self.request("/health")

    def test_bootstrap_refuses_promotion_and_password_reset(self):
        with self.settings():
            import os
            from unittest.mock import patch

            with patch.dict(os.environ, {"MASKPROXY_ADMIN_PASSWORD": self.password}):
                with self.assertRaises(CommandError):
                    call_command(
                        "bootstrap_admin", email=self.alice.email, no_input=True, stdout=StringIO()
                    )
                password = self.admin.password
                call_command(
                    "bootstrap_admin", email=self.admin.email, no_input=True, stdout=StringIO()
                )
                self.admin.refresh_from_db()
                self.assertEqual(self.admin.password, password)
