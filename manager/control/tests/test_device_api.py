"""Actual HTTP/crypto boundaries; node readiness and shutdown evidence are fixtures."""

import hashlib
import json
import secrets
import time
from pathlib import Path

import yaml
from django.core.cache import cache
from django.test import Client, TestCase
from django.utils import timezone
from openapi_schema_validator import OAS30Validator

from control.models import AuditEvent, DeviceAuthTicket, DeviceBinding, PortalSession
from control.security import digest
from control.tests import test_device_registration as foundation


class DeviceApiTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        foundation.DeviceRegistrationTests.setUpTestData.__func__(cls)

    def setUp(self):
        foundation.DeviceRegistrationTests.setUp(self)

    def assert_schema(self, response, name):
        spec = yaml.safe_load(
            (Path(__file__).resolve().parents[3] / "api/openapi.yaml").read_text(encoding="utf-8")
        )

        def resolve(value):
            # Only local finite response schemas; never fetch remote references.
            if isinstance(value, dict):
                if "$ref" in value:
                    self.assertTrue(value["$ref"].startswith("#/components/schemas/"))
                    return resolve(spec["components"]["schemas"][value["$ref"].rsplit("/", 1)[1]])
                return {key: resolve(item) for key, item in value.items()}
            return [resolve(item) for item in value] if isinstance(value, list) else value

        OAS30Validator(resolve(spec["components"]["schemas"][name])).validate(response.json())

    def post(self, path, data, client=None, **headers):
        return (client or self.client).post(
            "/api/v1/" + path,
            json.dumps(data),
            content_type="application/json",
            HTTP_X_MASKPROXY_REQUEST="1",
            **headers,
        )

    def challenge(self, key=None, purpose="enroll", binding_id=None):
        data = dict(
            device_id=self.device.pk,
            serial=self.cert.pk,
            purpose=purpose,
            public_key=foundation.public_pem(key or self.a),
            label="Laptop",
            platform="windows",
            key_protection="software",
        )
        if binding_id:
            data["binding_id"] = binding_id
        response = self.post("device-auth/challenge", data)
        self.assertEqual(response.status_code, 200, response.content)
        self.assert_schema(response, "DeviceChallenge")
        return response.json()

    def enroll(self):
        proof = foundation.signed_proof(self.challenge(), self.profile_key, self.a)
        response = self.post("device-auth/enroll", proof)
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["binding"]

    def owner(self, user=None):
        token = secrets.token_hex(32)
        PortalSession.objects.create(
            user=user or self.user,
            token_hash=digest(token),
            expires_at=timezone.now() + timezone.timedelta(minutes=10),
        )
        client = Client()
        client.cookies["mp_session"] = token
        return client

    def test_real_http_two_signatures_enroll_ticket_and_replay_denial(self):
        proof = foundation.signed_proof(self.challenge(), self.profile_key, self.a)
        enrolled = self.post("device-auth/enroll", proof)
        self.assertEqual(enrolled.status_code, 200)
        self.assert_schema(enrolled, "DeviceEnrollment")
        self.assertEqual(enrolled["Cache-Control"], "no-store")
        self.assertEqual(enrolled["X-Frame-Options"], "DENY")
        binding = enrolled.json()["binding"]
        self.assertFalse(binding["hardware_attestation_verified"])
        self.assertEqual(self.post("device-auth/enroll", proof).status_code, 409)
        proof = foundation.signed_proof(
            self.challenge(purpose="ticket", binding_id=binding["id"]), self.profile_key, self.a
        )
        ticket = self.post("device-auth/ticket", proof)
        self.assertEqual(ticket.status_code, 200, ticket.content)
        self.assert_schema(ticket, "DeviceTicket")
        payload = ticket.json()
        self.assertEqual(payload["username"], "mpd_" + binding["id"])
        self.assertEqual(DeviceAuthTicket.objects.get().secret_hash, digest(payload["password"]))
        self.assertNotIn(
            payload["password"], json.dumps(list(AuditEvent.objects.values()), default=str)
        )
        self.assertEqual(self.post("device-auth/ticket", proof).status_code, 409)
        self.assertEqual(DeviceAuthTicket.objects.count(), 1)
        foundation.DeviceRegistrationTests.account_unchanged(self)

    def test_cookie_does_not_replace_device_signature_or_override_owner(self):
        proof = foundation.signed_proof(self.challenge(), self.profile_key, self.b)
        response = self.post("device-auth/enroll", proof, self.owner())
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "invalid_device_proof")
        proof["device_signature"] = "secret-must-not-appear"
        proof["user_id"] = self.user.pk
        response = self.post("device-auth/enroll", proof, self.owner())
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(b"secret-must-not-appear", response.content)
        self.assertFalse(DeviceBinding.objects.exists())

    def test_public_proof_endpoint_methods_intent_media_json_and_size(self):
        for action in ("challenge", "enroll", "ticket"):
            path = "/api/v1/device-auth/" + action
            with self.subTest(action=action):
                self.assertEqual(self.client.get(path).status_code, 405)
                self.assertEqual(
                    self.client.post(path, "{}", content_type="application/json").status_code, 403
                )
                self.assertEqual(
                    self.client.post(
                        path, "{}", content_type="text/plain", HTTP_X_MASKPROXY_REQUEST="1"
                    ).status_code,
                    415,
                )
                for raw, status in (
                    ("[]", 400),
                    ('{"x":NaN}', 400),
                    ('{"x":"' + "x" * 8192 + '"}', 413),
                ):
                    response = self.client.post(
                        path, raw, content_type="application/json", HTTP_X_MASKPROXY_REQUEST="1"
                    )
                    self.assertEqual(response.status_code, status)
                    self.assertEqual(response["Cache-Control"], "no-store")
        self.assertFalse(DeviceBinding.objects.exists())

    def test_source_budget_rejects_before_proof_even_with_forged_forwarding(self):
        # Fill both possible minute buckets so this cannot flake at a boundary.
        bucket = int(time.time()) // 60
        for minute in (bucket, bucket + 1):
            cache.set(f"device-api:{digest('127.0.0.1')}:{minute}", 300, timeout=120)
        for action in ("challenge", "enroll", "ticket"):
            response = self.post("device-auth/" + action, {}, HTTP_X_FORWARDED_FOR="203.0.113.7")
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.json()["error"]["code"], "rate_limited")
        self.assertFalse(DeviceBinding.objects.exists())

    def test_owner_only_state_and_unbind_preserve_certificate_and_usage(self):
        unbound = self.owner().get(f"/api/v1/devices/{self.device.pk}/binding")
        self.assert_schema(unbound, "DeviceBindingState")
        self.assertIsNone(unbound.json()["binding"])
        binding = self.enroll()
        path = f"devices/{self.device.pk}/binding"
        self.assertEqual(self.client.get("/api/v1/" + path).status_code, 401)
        foreign = self.owner(self.other)
        self.assertEqual(foreign.get("/api/v1/" + path).status_code, 404)
        self.assertEqual(
            self.post(path + "/unbind", {"binding_id": binding["id"]}, foreign).status_code, 404
        )
        owner = self.owner()
        response = owner.get("/api/v1/" + path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["state"], "bound")
        self.assert_schema(response, "DeviceBindingState")
        self.assertNotIn("public_key", response.json()["binding"])
        response = self.post(path + "/unbind", {"binding_id": binding["id"]}, owner)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["state"], "revoking")
        self.assert_schema(response, "DeviceBindingState")
        self.cert.refresh_from_db()
        self.assertIsNone(self.cert.revoked_at)
        foundation.DeviceRegistrationTests.account_unchanged(self)
        generation = response.json()["generation"]
        self.assertEqual(
            self.post(path + "/unbind", {"binding_id": binding["id"]}, owner).json()["generation"],
            generation,
        )

    def test_certificate_revoke_is_separate_owner_action_with_no_body_selected_actor(self):
        self.enroll()
        path = f"devices/{self.device.pk}/openvpn/revoke"
        self.assertEqual(
            self.post(path, {"serial": self.cert.pk}, self.owner(self.other)).status_code, 404
        )
        owner = self.owner()
        self.assertEqual(
            self.post(path, {"serial": self.cert.pk, "user_id": self.other.pk}, owner).status_code,
            422,
        )
        response = self.post(path, {"serial": self.cert.pk}, owner)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["revoked"])
        self.assert_schema(response, "DeviceCertificateRevocation")
        self.cert.refresh_from_db()
        self.assertIsNotNone(self.cert.revoked_at)
        response = self.post(
            "device-auth/challenge",
            dict(
                device_id=self.device.pk,
                serial=self.cert.pk,
                purpose="enroll",
                public_key=foundation.public_pem(self.b),
                label="B",
                platform="linux",
                key_protection="software",
            ),
        )
        self.assertEqual(response.status_code, 403)
        foundation.DeviceRegistrationTests.account_unchanged(self)

    def test_disabled_owner_deleted_profile_invalid_ids_and_owner_intent(self):
        owner = self.owner()
        base = f"/api/v1/devices/{self.device.pk}"
        self.assertEqual(
            owner.post(base + "/binding/unbind", "{}", content_type="application/json").status_code,
            403,
        )
        self.assertEqual(
            self.post(
                f"devices/{self.device.pk}/binding/unbind", {"binding_id": []}, owner
            ).status_code,
            422,
        )
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        self.assertEqual(owner.get(base + "/binding").status_code, 401)
        self.user.is_active = True
        self.user.save(update_fields=["is_active"])
        self.device.deleted_at = timezone.now()
        self.device.save(update_fields=["deleted_at"])
        self.assertEqual(owner.get(base + "/binding").status_code, 404)

    def test_offline_bound_key_still_rejects_other_imported_copy(self):
        # Obtain B's signed challenge before A wins, then exercise both stale
        # enrollment and an additional challenge request while A is offline.
        proof = foundation.signed_proof(self.challenge(self.b), self.profile_key, self.b)
        self.enroll()
        response = self.post("device-auth/enroll", proof)
        self.assertEqual(response.status_code, 409)
        response = self.post(
            "device-auth/challenge",
            dict(
                device_id=self.device.pk,
                serial=self.cert.pk,
                purpose="enroll",
                public_key=foundation.public_pem(self.b),
                label="B",
                platform="linux",
                key_protection="software",
            ),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(DeviceBinding.objects.filter(revoked_at__isnull=True).count(), 1)

    def test_cleanup_enrollment_pending_null_binding_matches_response_contract(self):
        foundation.DeviceRegistrationTests.server_session(self)
        proof = foundation.signed_proof(self.challenge(), self.profile_key, self.a)
        response = self.post("device-auth/enroll", proof)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["state"], "revoking")
        self.assertIsNone(response.json()["binding"])
        self.assert_schema(response, "DeviceEnrollment")

    def test_owner_target_confirmation_blocks_anonymous_old_and_new_reclaim(self):
        binding = self.enroll()
        path = f"devices/{self.device.pk}/binding"
        owner = self.owner()
        self.post(path + "/unbind", {"binding_id": binding["id"]}, owner)
        self.assertTrue(foundation.DeviceRegistrationTests.fixture_fence(self))
        state = owner.get("/api/v1/" + path).json()
        self.assertTrue(state["approval_required"])
        data = dict(
            serial=self.cert.pk,
            generation=state["generation"],
            approval_revision=0,
            public_key_hash=hashlib.sha256(
                self.b.public_key().public_bytes(
                    foundation.serialization.Encoding.DER,
                    foundation.serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).hexdigest(),
        )
        self.assertEqual(self.post(path + "/approve", data).status_code, 401)
        self.assertEqual(
            self.post(path + "/approve", data, self.owner(self.other)).status_code, 404
        )
        self.assertEqual(
            owner.post(
                "/api/v1/" + path + "/approve", json.dumps(data), content_type="application/json"
            ).status_code,
            403,
        )
        for key in (self.a, self.b):
            request = dict(
                device_id=self.device.pk,
                serial=self.cert.pk,
                purpose="enroll",
                public_key=foundation.public_pem(key),
                label="Target",
                platform="linux",
                key_protection="software",
            )
            denied = self.post("device-auth/challenge", request)
            self.assertEqual(denied.status_code, 403)
            self.assertEqual(denied.json()["error"]["code"], "device_owner_approval_required")
        approved = self.post(path + "/approve", data, owner)
        self.assertEqual(approved.status_code, 200, approved.content)
        self.assert_schema(approved, "DeviceBindingState")
        self.assertEqual(approved["Cache-Control"], "no-store")
        self.assertEqual(self.post(path + "/approve", data, owner).status_code, 409)
        invalid = self.post(path + "/approve", dict(data, user_id=self.user.pk), owner)
        self.assertEqual(invalid.status_code, 422)
        proof = foundation.signed_proof(self.challenge(self.b), self.profile_key, self.b)
        enrolled = self.post("device-auth/enroll", proof)
        self.assertEqual(enrolled.status_code, 200, enrolled.content)
        self.assertEqual(enrolled.json()["binding"]["public_key_hash"], data["public_key_hash"])
        state = owner.get("/api/v1/" + path)
        self.assert_schema(state, "DeviceBindingState")
        self.assertTrue(state.json()["rebind_approval"]["consumed"])
        self.assertEqual(self.post("device-auth/enroll", proof).status_code, 409)
        foundation.DeviceRegistrationTests.account_unchanged(self)
