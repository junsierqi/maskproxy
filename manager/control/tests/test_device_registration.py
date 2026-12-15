"""Real signatures/state services; node closure records below are explicit fixtures."""

import base64
import hashlib
import secrets
import subprocess
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from control import device_registration as registration
from control import pki
from control.models import (
    AccountEntitlement,
    AuditEvent,
    Device,
    DeviceAuthTicket,
    DeviceBinding,
    DeviceProofReceipt,
    DeviceRebindApproval,
    DeviceSwitch,
    OpenVpnCertificate,
    OpenVpnNode,
    OpenVpnPeer,
    OpenVpnSession,
    OpenVpnSyncReceipt,
)
from control.openvpn_service import issue_certificate
from control.security import ApiError, digest
from control.tests import test_vpn
from control.tests.test_openvpn import request_for


def public_pem(key):
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )


def signed_proof(challenge, profile_key, device_key):
    # Independent client-side encoding of the documented protocol.
    message = b"maskproxy-device-proof-v1\n" + challenge["challenge"].encode("ascii")
    return {
        "challenge": challenge["challenge"],
        "profile_signature": base64.b64encode(
            profile_key.sign(message, ec.ECDSA(hashes.SHA256()))
        ).decode(),
        "device_signature": base64.b64encode(
            device_key.sign(message, ec.ECDSA(hashes.SHA256()))
        ).decode(),
    }


class DeviceRegistrationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        test_vpn.VpnTests.setUpTestData.__func__(cls)

    def setUp(self):
        cache.clear()
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        directory = Path(self.folder.name) / "pki"
        pki.initialize(directory)
        configured = override_settings(OPENVPN_PKI_DIR=directory)
        configured.enable()
        self.addCleanup(configured.disable)
        self.profile_key, csr = request_for()
        self.cert = issue_certificate(self.user, self.device.pk, csr)
        self.a, self.b = (
            ec.generate_private_key(ec.SECP256R1()),
            ec.generate_private_key(ec.SECP256R1()),
        )
        now = timezone.now()
        self.node = OpenVpnNode.objects.create(
            id="primary",
            instance_id=secrets.token_hex(16),
            endpoint="vpn.example.com:1194",
            fingerprint=x509.load_pem_x509_certificate((directory / "server.crt").read_bytes())
            .fingerprint(hashes.SHA256())
            .hex(),
            protocol="udp",
            server_address="10.78.0.1/24",
            dns="1.1.1.1",
            updated_at=now,
            ready_at=now,
        )
        OpenVpnPeer.objects.create(device=self.device, address="10.78.0.2")
        self.account_before = AccountEntitlement.objects.filter(user=self.user).values().get()

    def challenge(self, key=None, purpose="enroll", binding_id=None, **changes):
        data = dict(
            device_id=self.device.pk,
            serial=self.cert.pk,
            purpose=purpose,
            public_key=public_pem(key or self.a),
            label="Laptop",
            platform="linux",
            key_protection="software",
        )
        if binding_id is not None:
            data["binding_id"] = binding_id
        data.update(changes)
        return registration.registration_challenge(data)

    def enroll(self, key=None):
        key = key or self.a
        return registration.enroll_device(signed_proof(self.challenge(key), self.profile_key, key))

    def ticket(self, binding, key=None):
        key = key or self.a
        challenge = self.challenge(key, "ticket", binding["id"])
        return registration.issue_device_ticket(signed_proof(challenge, self.profile_key, key))

    def approve(self, key=None, **changes):
        self.device.refresh_from_db()
        state = registration.device_binding_state(self.device)
        data = dict(
            serial=self.cert.pk,
            generation=self.device.auth_generation,
            public_key_hash=hashlib.sha256(
                (key or self.a)
                .public_key()
                .public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            ).hexdigest(),
            approval_revision=state["approval_revision"],
        )
        data.update(changes)
        return registration.approve_device_rebind(self.user, self.device.pk, data)

    def assert_code(self, code, action, *args, **kwargs):
        with self.assertRaises(ApiError) as raised:
            action(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def account_unchanged(self):
        self.assertEqual(
            AccountEntitlement.objects.filter(user=self.user).values().get(), self.account_before
        )

    def fixture_fence(self, *, close=True, address_still_allowed=False, include_session=None):
        """Model state only, never evidence that a real OpenVPN daemon disconnected."""
        self.device.refresh_from_db()
        pending = DeviceSwitch.objects.get(device=self.device, completed_at__isnull=True)
        if close:
            OpenVpnSession.objects.filter(certificate__device=self.device).update(
                disconnected_at=timezone.now()
            )
        result = dict(
            fingerprint=self.node.fingerprint,
            grants=[],
            sessions=[],
            switch_fences=[
                dict(device_id=self.device.pk, generation=pending.generation, switch_id=pending.pk)
            ],
        )
        if address_still_allowed:
            result["grants"] = [dict(peers=[dict(address="10.78.0.2")])]
        if include_session:
            result["sessions"] = [dict(id=include_session)]
        receipt = OpenVpnSyncReceipt.objects.create(
            id=secrets.token_hex(16),
            instance_id=self.node.instance_id,
            payload_hash="0" * 64,
            result=result,
        )
        self.node.applied_request_id = receipt.pk
        self.node.ready_at = self.node.updated_at = timezone.now()
        self.node.save()
        return registration.complete_device_switch(self.device.pk, pending.generation)

    def server_session(self, binding=None):
        return OpenVpnSession.objects.create(
            id=secrets.token_hex(16),
            node=self.node,
            instance_id=self.node.instance_id,
            client_id=17,
            certificate=self.cert,
            source_ip="192.0.2.1",
            expires_at=timezone.now() + timedelta(seconds=15),
            binding_id=binding["id"] if binding else None,
            auth_generation=binding["generation"] if binding else 0,
        )

    def test_two_independent_signatures_bind_one_key_without_exposing_private_material(self):
        result = self.enroll()
        self.assertEqual(result["state"], "bound")
        self.assertFalse(result["binding"]["hardware_attestation_verified"])
        self.assertEqual(result["binding"]["assurance"], "registered-key-possession")
        self.assertEqual(DeviceBinding.objects.filter(revoked_at__isnull=True).count(), 1)
        self.assertEqual(DeviceProofReceipt.objects.count(), 1)
        event = AuditEvent.objects.get(action="device.binding_enrolled")
        self.assertIsNone(event.actor)
        self.assertNotIn("signature", str(event.details))
        self.assertNotIn("PRIVATE KEY", str(result))
        self.account_unchanged()

    def test_copied_profile_cannot_replace_bound_key_even_without_live_session(self):
        self.enroll()
        self.assertFalse(OpenVpnSession.objects.exists())
        self.assert_code("device_already_bound", self.challenge, self.b)
        self.assertEqual(DeviceBinding.objects.count(), 1)

    def test_an_active_device_key_cannot_be_reused_as_another_profile_identity(self):
        self.enroll()
        other = Device.objects.create(user=self.user, name="Other profile")
        other_key, csr = request_for()
        cert = issue_certificate(self.user, other.pk, csr)
        OpenVpnPeer.objects.create(device=other, address="10.78.0.3")
        challenge = self.challenge(device_id=other.pk, serial=cert.pk)
        before = DeviceProofReceipt.objects.count()
        self.assert_code(
            "device_binding_conflict",
            registration.enroll_device,
            signed_proof(challenge, other_key, self.a),
        )
        self.assertEqual(DeviceProofReceipt.objects.count(), before)
        self.assertEqual(DeviceBinding.objects.count(), 1)

    def test_shared_profile_private_key_cannot_also_be_the_registered_device_key(self):
        self.assert_code("separate_device_key_required", self.challenge, self.profile_key)
        self.assertFalse(DeviceBinding.objects.exists())

    def test_a_signature_from_another_key_or_profile_does_not_consume_nonce(self):
        challenge = self.challenge()
        self.assert_code(
            "invalid_device_proof",
            registration.enroll_device,
            signed_proof(challenge, self.profile_key, self.b),
        )
        self.assert_code(
            "invalid_device_proof",
            registration.enroll_device,
            signed_proof(challenge, self.b, self.a),
        )
        self.assertFalse(DeviceProofReceipt.objects.exists())
        self.assertEqual(
            registration.enroll_device(signed_proof(challenge, self.profile_key, self.a))["state"],
            "bound",
        )

    def test_challenge_tampering_and_cross_purpose_proof_are_rejected(self):
        proof = signed_proof(self.challenge(), self.profile_key, self.a)
        self.assert_code("invalid_device_proof", registration.issue_device_ticket, proof)
        changed = dict(
            proof,
            challenge=proof["challenge"][:-1] + ("X" if proof["challenge"][-1] != "X" else "Y"),
        )
        self.assert_code("invalid_device_proof", registration.enroll_device, changed)
        self.assertFalse(DeviceProofReceipt.objects.exists())

    def test_nonce_is_once_only_but_fresh_enrollment_of_same_key_is_idempotent(self):
        proof = signed_proof(self.challenge(), self.profile_key, self.a)
        first = registration.enroll_device(proof)
        self.assert_code("device_proof_replayed", registration.enroll_device, proof)
        second = self.enroll()
        self.assertTrue(second["already_bound"])
        self.assertEqual(first["binding"]["id"], second["binding"]["id"])
        self.assertEqual(DeviceBinding.objects.count(), 1)

    def test_expired_and_future_clock_challenges_do_not_register_a_key(self):
        now = timezone.now()
        for seconds in (-61, 60):
            changed = now + timedelta(seconds=seconds)
            self.node.updated_at = self.node.ready_at = changed
            self.node.save()
            with (
                patch("control.device_registration.timezone.now", return_value=changed),
                patch(
                    "django.core.signing.time.time",
                    return_value=changed.timestamp(),
                ),
            ):
                proof = signed_proof(self.challenge(), self.profile_key, self.a)
            self.assert_code("invalid_device_proof", registration.enroll_device, proof)
        self.assertFalse(DeviceBinding.objects.exists())

    def test_changed_node_or_revoked_certificate_invalidates_pending_proof(self):
        proof = signed_proof(self.challenge(), self.profile_key, self.a)
        self.node.instance_id = secrets.token_hex(16)
        self.node.save(update_fields=["instance_id"])
        self.assert_code("vpn_node_unavailable", registration.enroll_device, proof)
        proof = signed_proof(self.challenge(), self.profile_key, self.a)
        self.cert.revoked_at = timezone.now()
        self.cert.save(update_fields=["revoked_at"])
        self.assert_code("certificate_revoked", registration.enroll_device, proof)

    def test_ticket_requires_explicit_binding_and_never_claims_a_free_slot(self):
        self.assert_code("device_unbound", self.challenge, self.a, "ticket", "a" * 32)
        self.assertFalse(DeviceBinding.objects.exists())
        bound = self.enroll()["binding"]
        self.assert_code("device_unbound", self.challenge, self.a, "ticket", "b" * 32)
        ticket = self.ticket(bound)
        row = DeviceAuthTicket.objects.get()
        self.assertEqual(row.secret_hash, digest(ticket["password"]))
        self.assertNotEqual(row.secret_hash, ticket["password"])
        self.assertLessEqual((row.expires_at - timezone.now()).total_seconds(), 45)
        self.assertEqual(ticket["username"], "mpd_" + bound["id"])
        self.assertNotIn(ticket["password"], str(AuditEvent.objects.values()))

    def test_one_ticket_is_scoped_to_one_session_cid_kid_and_exact_retry(self):
        bound = self.enroll()["binding"]
        ticket = self.ticket(bound)
        args = [
            ticket["username"],
            ticket["password"],
            self.cert.pk,
            self.node.instance_id,
            7,
            0,
            "c" * 32,
        ]
        self.assertEqual(registration.redeem_device_ticket(*args).pk, bound["id"])
        self.assertEqual(registration.redeem_device_ticket(*args).pk, bound["id"])
        for index, value in ((4, 8), (5, 1), (6, "d" * 32)):
            changed = list(args)
            changed[index] = value
            self.assert_code("device_ticket_replayed", registration.redeem_device_ticket, *changed)
        changed = list(args)
        changed[3] = "f" * 32
        self.assert_code("vpn_node_unavailable", registration.redeem_device_ticket, *changed)
        self.account_unchanged()

    def test_expired_ticket_and_unused_ticket_cap_fail_closed(self):
        bound = self.enroll()["binding"]
        ticket = self.ticket(bound)
        DeviceAuthTicket.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assert_code(
            "device_ticket_invalid",
            registration.redeem_device_ticket,
            ticket["username"],
            ticket["password"],
            self.cert.pk,
            self.node.instance_id,
            1,
            0,
            "c" * 32,
        )
        for _ in range(8):
            self.ticket(bound)
        self.assert_code("device_ticket_limit", self.ticket, bound)

    def test_owner_unbind_preserves_certificate_settings_and_entitlement(self):
        bound = self.enroll()["binding"]
        ticket = self.ticket(bound)
        live = self.server_session(bound)
        pem = self.cert.certificate_pem
        result = registration.unbind_device(self.user, self.device.pk, bound["id"])
        self.assertEqual(result["state"], "revoking")
        self.cert.refresh_from_db()
        live.refresh_from_db()
        self.assertEqual(self.cert.certificate_pem, pem)
        self.assertIsNone(self.cert.revoked_at)
        self.assertIsNone(live.disconnected_at)
        self.assertLessEqual(live.expires_at, timezone.now())
        self.assertIsNotNone(DeviceAuthTicket.objects.get().revoked_at)
        self.assert_code(
            "device_ticket_invalid",
            registration.redeem_device_ticket,
            ticket["username"],
            ticket["password"],
            self.cert.pk,
            self.node.instance_id,
            7,
            0,
            live.pk,
        )
        self.assertEqual(OpenVpnPeer.objects.get(device=self.device).address, "10.78.0.2")
        self.account_unchanged()

    def test_foreign_owner_cannot_unbind_or_revoke_and_stale_action_is_harmless(self):
        first = self.enroll()["binding"]
        self.assert_code(
            "not_found", registration.unbind_device, self.other, self.device.pk, first["id"]
        )
        self.assert_code(
            "not_found",
            registration.revoke_profile_certificate,
            self.other,
            self.device.pk,
            self.cert.pk,
        )
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        self.approve(self.b)
        second = self.enroll(self.b)["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertIsNone(DeviceBinding.objects.get(pk=second["id"]).revoked_at)
        self.assertEqual(DeviceSwitch.objects.count(), 1)

    def test_switch_needs_both_actual_closure_record_and_post_request_address_fence(self):
        bound = self.enroll()["binding"]
        live = self.server_session(bound)
        registration.unbind_device(self.user, self.device.pk, bound["id"])
        self.assertFalse(self.fixture_fence(close=False))
        self.assertFalse(self.fixture_fence(close=True, address_still_allowed=True))
        self.assertFalse(self.fixture_fence(close=True, include_session=live.pk))
        self.device.refresh_from_db()
        self.assertFalse(
            registration.complete_device_switch(self.device.pk, self.device.auth_generation + 1)
        )
        self.assertTrue(self.fixture_fence())
        self.assertFalse(DeviceSwitch.objects.filter(completed_at__isnull=True).exists())

    def test_a_to_b_to_a_reuses_same_certificate_and_allows_explicit_return(self):
        a = self.enroll()["binding"]
        old_proof = signed_proof(
            self.challenge(self.a, "ticket", a["id"]), self.profile_key, self.a
        )
        registration.unbind_device(self.user, self.device.pk, a["id"])
        self.assert_code("stale_device_generation", registration.issue_device_ticket, old_proof)
        self.assert_code("device_switch_pending", self.challenge, self.b)
        self.assertTrue(self.fixture_fence())
        self.approve(self.b)
        b = self.enroll(self.b)["binding"]
        self.assert_code("device_unbound", self.challenge, self.a, "ticket", a["id"])
        registration.unbind_device(self.user, self.device.pk, b["id"])
        self.assertTrue(self.fixture_fence())
        self.approve(self.a)
        returned = self.enroll(self.a)["binding"]
        self.assertNotEqual(returned["id"], a["id"])
        self.assertEqual(returned["public_key_hash"], a["public_key_hash"])
        self.cert.refresh_from_db()
        self.assertIsNone(self.cert.revoked_at)
        self.assertEqual(DeviceBinding.objects.count(), 3)
        self.account_unchanged()

    def test_certificate_revocation_is_separate_and_stale_revoke_does_not_touch_replacement(self):
        old_serial = self.cert.pk
        self.enroll()
        result = registration.revoke_profile_certificate(self.user, self.device.pk, old_serial)
        self.assertTrue(result["revoked"])
        self.cert.refresh_from_db()
        self.device.refresh_from_db()
        self.assertIsNotNone(self.cert.revoked_at)
        self.assertIsNone(self.device.deleted_at)
        self.assert_code("certificate_revoked", self.challenge)
        self.assertTrue(self.fixture_fence())
        self.profile_key, csr = request_for()
        self.cert = issue_certificate(self.user, self.device.pk, csr)
        self.approve(self.b)
        new = self.enroll(self.b)["binding"]
        generation = new["generation"]
        registration.revoke_profile_certificate(self.user, self.device.pk, old_serial)
        self.cert.refresh_from_db()
        self.device.refresh_from_db()
        self.assertIsNone(self.cert.revoked_at)
        self.assertIsNone(DeviceBinding.objects.get(pk=new["id"]).revoked_at)
        self.assertEqual(self.device.auth_generation, generation)
        self.account_unchanged()

    def test_revocation_during_pending_unbind_invalidates_older_fence_generation(self):
        bound = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, bound["id"])
        old = DeviceSwitch.objects.get()
        registration.revoke_profile_certificate(self.user, self.device.pk, self.cert.pk)
        current = DeviceSwitch.objects.get()
        self.assertEqual(current.pk, old.pk)
        self.assertEqual(current.binding_id, bound["id"])
        self.assertGreater(current.generation, old.generation)
        self.assertFalse(registration.complete_device_switch(self.device.pk, old.generation))

    def test_legacy_unknown_server_session_makes_first_enrollment_pending(self):
        self.server_session()
        result = self.enroll()
        self.assertEqual(result["state"], "revoking")
        self.assertFalse(DeviceBinding.objects.exists())
        self.assertTrue(self.fixture_fence())
        self.assertEqual(self.enroll()["state"], "bound")
        self.account_unchanged()

    def test_bad_fields_oversize_private_keys_signatures_and_challenge_rate_are_bounded(self):
        for changes in (
            {"platform": []},
            {"key_protection": {}},
            {"label": "x\n"},
            {"label": "x" * 81},
            {"public_key": "x" * 1025},
            {
                "public_key": self.profile_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ).decode()
            },
        ):
            with self.assertRaises(ApiError):
                self.challenge(**changes)
        proof = signed_proof(self.challenge(), self.profile_key, self.a)
        self.assert_code(
            "invalid_device_proof",
            registration.enroll_device,
            dict(proof, device_signature="x" * 129),
        )
        cache.clear()
        for _ in range(60):
            self.challenge()
        self.assert_code("rate_limited", self.challenge)
        self.assertFalse(DeviceProofReceipt.objects.exists())

    def test_disabled_expired_and_exhausted_account_cannot_acquire_device_auth(self):
        AccountEntitlement.objects.filter(user=self.user).update(
            valid_until=timezone.now() - timedelta(seconds=1)
        )
        self.assert_code("service_unavailable", self.challenge)
        AccountEntitlement.objects.filter(user=self.user).update(
            valid_until=timezone.now() + timedelta(days=1), upload_bytes=8192
        )
        self.assert_code("service_unavailable", self.challenge)
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        self.assert_code("account_disabled", self.challenge)

    def test_post_unbind_rejects_old_and_fresh_keys_until_owner_selects_target(self):
        first = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        for key in (self.a, self.b):
            self.assert_code("device_owner_approval_required", self.challenge, key)
        selected = self.approve(self.b)
        self.assertTrue(selected["approval_required"])
        self.assertEqual(selected["approval_revision"], 1)
        self.assert_code("device_owner_approval_required", self.challenge, self.a)
        second = self.enroll(self.b)["binding"]
        self.assertIsNotNone(DeviceRebindApproval.objects.get().consumed_at)
        self.assertEqual(self.enroll(self.b)["binding"]["id"], second["id"])
        self.ticket(second, self.b)
        self.cert.refresh_from_db()
        self.assertIsNone(self.cert.revoked_at)
        self.account_unchanged()

    def test_owner_approval_replacement_expiry_and_stale_writes_reject_old_proofs(self):
        first = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        selected = self.approve(self.b)
        b_proof = signed_proof(self.challenge(self.b), self.profile_key, self.b)
        expires = DeviceRebindApproval.objects.get().expires_at
        self.assertEqual(self.approve(self.b), selected)
        self.assertEqual(DeviceRebindApproval.objects.get().expires_at, expires)
        self.approve(self.a)
        self.assert_code("stale_device_approval", self.approve, self.b, approval_revision=1)
        self.assert_code("device_owner_approval_required", registration.enroll_device, b_proof)
        proof = signed_proof(self.challenge(), self.profile_key, self.a)
        DeviceRebindApproval.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assert_code("device_owner_approval_required", registration.enroll_device, proof)
        self.assertEqual(DeviceProofReceipt.objects.count(), 1)
        self.assertFalse(DeviceBinding.objects.filter(revoked_at__isnull=True).exists())
        self.approve(self.a)
        self.assertEqual(self.enroll()["state"], "bound")
        self.account_unchanged()

    def test_rebind_commit_failure_rolls_back_nonce_binding_and_approval_consumption(self):
        first = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        self.approve(self.b)
        proof = signed_proof(self.challenge(self.b), self.profile_key, self.b)
        with patch.object(AuditEvent.objects, "create", side_effect=RuntimeError("audit fixture")):
            with self.assertRaisesRegex(RuntimeError, "audit fixture"):
                registration.enroll_device(proof)
        self.assertIsNone(DeviceRebindApproval.objects.get().consumed_at)
        self.assertEqual(DeviceProofReceipt.objects.count(), 1)
        self.assertEqual(DeviceBinding.objects.count(), 1)
        self.assertEqual(registration.enroll_device(proof)["state"], "bound")
        self.account_unchanged()

    def test_replaced_or_renewed_approval_never_revives_an_old_target_challenge(self):
        first = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        self.approve(self.b)
        old = signed_proof(self.challenge(self.b), self.profile_key, self.b)
        self.approve(self.a)
        self.approve(self.b)
        self.assert_code("device_owner_approval_required", registration.enroll_device, old)
        renewed = signed_proof(self.challenge(self.b), self.profile_key, self.b)
        DeviceRebindApproval.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.approve(self.b)
        self.assert_code("device_owner_approval_required", registration.enroll_device, renewed)
        self.assertEqual(self.enroll(self.b)["state"], "bound")
        self.account_unchanged()

    def test_missing_or_wrong_certificate_approval_cannot_authorize_signed_enrollment(self):
        first = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        self.approve(self.b)
        proof = signed_proof(self.challenge(self.b), self.profile_key, self.b)
        DeviceRebindApproval.objects.filter(device=self.device).delete()
        self.assert_code("device_owner_approval_required", registration.enroll_device, proof)
        self.approve(self.b)
        old_serial = self.cert.pk
        self.profile_key, csr = request_for()
        self.cert = issue_certificate(self.user, self.device.pk, csr)
        # Certificate renewal changes the server generation, not binding history.
        self.assertTrue(self.fixture_fence())
        self.assertNotEqual(self.cert.pk, old_serial)
        self.assert_code("device_owner_approval_required", self.challenge, self.b)
        self.approve(self.b)
        self.assertEqual(self.enroll(self.b)["state"], "bound")
        self.account_unchanged()

    def test_approval_requires_closed_switch_current_generation_and_separate_key(self):
        self.assert_code("device_rebind_not_required", self.approve)
        first = self.enroll()["binding"]
        self.assert_code("device_rebind_not_required", self.approve)
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assert_code("device_switch_pending", self.approve)
        self.assertTrue(self.fixture_fence())
        self.assert_code("stale_device_generation", self.approve, generation=0)
        self.assert_code("separate_device_key_required", self.approve, self.profile_key)
        for changes in (
            {"generation": True},
            {"approval_revision": -1},
            {"public_key_hash": "x" * 64},
            {"public_key_hash": []},
        ):
            with self.assertRaises(ApiError):
                self.approve(**changes)
        self.assertFalse(DeviceRebindApproval.objects.exists())
        self.account_unchanged()

    def test_owner_approval_audit_failure_rolls_back_grant_and_revision(self):
        first = self.enroll()["binding"]
        registration.unbind_device(self.user, self.device.pk, first["id"])
        self.assertTrue(self.fixture_fence())
        with patch.object(AuditEvent.objects, "create", side_effect=RuntimeError("audit fixture")):
            with self.assertRaisesRegex(RuntimeError, "audit fixture"):
                self.approve(self.b)
        self.assertFalse(DeviceRebindApproval.objects.exists())
        self.approve(self.b)
        before = DeviceRebindApproval.objects.values().get()
        with patch.object(AuditEvent.objects, "create", side_effect=RuntimeError("audit fixture")):
            with self.assertRaisesRegex(RuntimeError, "audit fixture"):
                self.approve(self.a)
        self.assertEqual(DeviceRebindApproval.objects.values().get(), before)
        self.account_unchanged()


class DeviceApprovalMigrationTests(TransactionTestCase):
    def test_legacy_history_and_active_binding_survive_without_automatic_approval(self):
        old = [("control", "0009_device_binding")]
        latest = [("control", "0010_device_rebind_approval")]
        executor = MigrationExecutor(connection)
        executor.migrate(old)
        self.addCleanup(lambda: MigrationExecutor(connection).migrate(latest))
        apps = executor.loader.project_state(old).apps
        user = apps.get_model("control", "User").objects.create(
            email="migration@example.com", password="!"
        )
        now = timezone.now()
        rows = []
        for revoked in (True, False):
            device = apps.get_model("control", "Device").objects.create(
                user_id=user.pk, name="Historical fixture", auth_generation=3
            )
            cert = apps.get_model("control", "OpenVpnCertificate").objects.create(
                serial=secrets.token_hex(16),
                device_id=device.pk,
                certificate_pem="migration fixture; no TLS or signature use",
                public_key_hash=secrets.token_hex(32),
                expires_at=now + timedelta(days=1),
            )
            binding = apps.get_model("control", "DeviceBinding").objects.create(
                device_id=device.pk,
                certificate_id=cert.pk,
                generation=2 if revoked else 3,
                public_key_pem="migration fixture; no signature use",
                public_key_hash=secrets.token_hex(32),
                label="Legacy",
                platform="linux",
                key_protection="software",
                revoked_at=now if revoked else None,
            )
            rows.append((device.pk, cert.pk, binding.pk, revoked))
        before = {
            name: list(apps.get_model("control", name).objects.order_by("pk").values())
            for name in ("Device", "OpenVpnCertificate", "DeviceBinding")
        }
        MigrationExecutor(connection).migrate(latest)
        for name, values in before.items():
            self.assertEqual(
                list(apps.get_model("control", name).objects.order_by("pk").values()), values
            )
        self.assertFalse(DeviceRebindApproval.objects.exists())
        for device_id, serial, binding_id, revoked in rows:
            state = registration.device_binding_state(Device.objects.get(pk=device_id))
            self.assertEqual(state["state"], "unbound" if revoked else "bound")
            self.assertEqual(state["approval_required"], revoked)
            self.assertEqual(state["approval_revision"], 0)
            self.assertEqual(
                DeviceBinding.objects.get(pk=binding_id).revoked_at is not None, revoked
            )
            if revoked:
                with self.assertRaises(ApiError) as error:
                    registration._rebind_approval(
                        Device.objects.get(pk=device_id),
                        OpenVpnCertificate.objects.get(pk=serial),
                        DeviceBinding.objects.get(pk=binding_id).public_key_hash,
                    )
                self.assertEqual(error.exception.code, "device_owner_approval_required")


class DeviceRegistrationDiskRaceTests(SimpleTestCase):
    def test_file_database_device_claim_nonce_and_unbind_redemption_races(self):
        result = subprocess.run(
            [
                sys.executable,
                str(settings.ROOT_DIR / "tests/accounting_test.py"),
                "AccountingTests.test_device_key_first_claim_and_nonce_are_atomic",
                "AccountingTests.test_device_ticket_redemption_serializes_owner_unbind",
                "AccountingTests.test_owner_rebind_http_target_cas_and_single_nonce_consumption_are_atomic",
                "AccountingTests.test_owner_target_replacement_serializes_with_enrollment_on_file_database",
            ],
            cwd=settings.ROOT_DIR,
            capture_output=True,
            text=True,
            timeout=90,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
