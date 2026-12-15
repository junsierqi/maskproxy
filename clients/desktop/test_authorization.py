"""Proof codec fixtures plus actual Waitress/SQLite; --hardware is explicit."""

import base64
import json
import os
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import test_profiles as profile_fixture
from authorization_fixture import ManagerFixture, SoftwareSigner
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from maskproxy_device.authorization import AuthorizationSession
from maskproxy_device.errors import ClientError
from maskproxy_device.keys import PROOF_PREFIX, ProviderClient, fingerprint

HARDWARE = "--hardware" in sys.argv
if HARDWARE:
    sys.argv.remove("--hardware")


class ProtocolFixture:
    """Opaque HMAC suffix is fabricated; real HMAC is tested by the manager below."""

    def __init__(self, profile, signer):
        self.profile, self.signer = profile, signer
        self.calls = []
        self.payload_changes = {}
        self.response_changes = {}
        self.enrollment_changes = {}
        self.ticket_changes = {}
        self.fixed_nonce = None
        self.binding_id = secrets.token_hex(16)

    def post(self, operation, data):
        self.calls.append(operation)
        if operation == "challenge":
            now = int(time.time())
            payload = dict(
                v=1,
                purpose=data["purpose"],
                nonce=self.fixed_nonce or secrets.token_hex(16),
                device_id=data["device_id"],
                serial=data["serial"],
                generation=0,
                approval_revision=0,
                node_instance="cd" * 16,
                public_key=data["public_key"],
                public_key_hash=fingerprint(data["public_key"]),
                label=data["label"],
                platform=data["platform"],
                key_protection=data["key_protection"],
                binding_id=data.get("binding_id", ""),
                issued_at=now,
                expires_at=now + 60,
            )
            payload.update(self.payload_changes)
            challenge = (
                base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
                + ":1:"
                + "a" * 43
            )
            value = dict(
                challenge=challenge,
                expires_at=payload["expires_at"],
                purpose=data["purpose"],
                device_id=data["device_id"],
                public_key_hash=fingerprint(data["public_key"]),
            )
            value.update(self.response_changes)
            return value
        # Independently validate both posted signatures, never upload private key.
        self.profile.private_key.public_key().verify(
            base64.b64decode(data["profile_signature"]),
            PROOF_PREFIX + data["challenge"].encode(),
            ec.ECDSA(hashes.SHA256()),
        )
        self.signer.key.public_key().verify(
            base64.b64decode(data["device_signature"]),
            PROOF_PREFIX + data["challenge"].encode(),
            ec.ECDSA(hashes.SHA256()),
        )
        if operation == "enroll":
            value = dict(
                state="bound",
                already_bound=False,
                binding=dict(
                    id=self.binding_id,
                    device_id=self.profile.device_id,
                    generation=0,
                    label="Desktop",
                    platform="windows" if os.name == "nt" else "linux",
                    public_key_hash=fingerprint(self.signer.public_key_pem),
                    asserted_key_protection="software",
                    assurance="registered-key-possession",
                    hardware_attestation_verified=False,
                    revoked=False,
                ),
            )
            value["binding"].update(self.enrollment_changes)
            return value
        value = dict(
            username="mpd_" + self.binding_id,
            password=secrets.token_hex(32),
            expires_at=int(time.time()) + 45,
            binding_id=self.binding_id,
            generation=0,
        )
        value.update(self.ticket_changes)
        return value


class CodecTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        profile_fixture.ProfileTests.setUpClass()
        cls.profile = profile_fixture.parse_profile(profile_fixture.ProfileTests.data)

    def make(self):
        signer = SoftwareSigner()
        control = ProtocolFixture(self.profile, signer)
        return AuthorizationSession(self.profile, signer, control), signer, control

    def error(self, code, action):
        with self.assertRaises(ClientError) as result:
            action()
        self.assertEqual(result.exception.code, code)
        self.assertNotIn("PRIVATE KEY", str(result.exception))

    def test_dual_signatures_binding_and_fresh_secret_hidden_tickets(self):
        auth, signer, control = self.make()
        binding = auth.enroll()
        a, b = auth.ticket(), auth.ticket()
        self.assertEqual(a.username, b.username)
        self.assertEqual(a.binding_id, binding.id)
        self.assertNotEqual(a.password, b.password)
        self.assertNotIn(a.password, repr(a))
        self.assertEqual(
            control.calls,
            ["challenge", "enroll", "challenge", "ticket", "challenge", "ticket"],
        )
        self.assertEqual(signer.calls, 3)

    def test_foreign_or_stale_challenge_never_reaches_signer_or_submit(self):
        for change in (
            {"v": True},
            {"purpose": "ticket"},
            {"device_id": "ef" * 16},
            {"serial": "1"},
            {"public_key": "bad"},
            {"public_key_hash": "00" * 32},
            {"label": "other"},
            {"platform": "ios"},
            {"key_protection": "windows-tpm"},
            {"binding_id": "ef" * 16},
            {"nonce": "bad"},
            {"node_instance": "bad"},
            {"generation": True},
            {"approval_revision": True},
            {"approval_revision": -1},
            {"approval_revision": 2**63},
            {"issued_at": int(time.time()) + 10, "expires_at": int(time.time()) + 70},
            {"issued_at": int(time.time()) - 70, "expires_at": int(time.time()) - 10},
            {"extra": True},
        ):
            auth, signer, control = self.make()
            control.payload_changes = change
            self.error("invalid_authorization_response", auth.enroll)
            self.assertEqual(signer.calls, 0)
            self.assertEqual(control.calls, ["challenge"])
            self.assertTrue(auth.ended)

    def test_response_context_and_compressed_challenge_rejected(self):
        for change in (
            {"public_key_hash": "00" * 32},
            {"expires_at": True},
            {"device_id": "00" * 16},
            {"challenge": ".compressed:1:" + "a" * 43},
        ):
            auth, signer, control = self.make()
            control.response_changes = change
            self.error("invalid_authorization_response", auth.enroll)
            self.assertEqual(signer.calls, 0)

    def test_ticket_without_binding_never_enrolls_or_calls_network(self):
        auth, signer, control = self.make()
        self.error("explicit_enrollment_required", auth.ticket)
        self.assertEqual(control.calls, [])
        self.assertEqual(signer.calls, 0)
        self.error("authorization_ended", auth.enroll)

    def test_ticket_generation_change_is_rejected_before_second_signature(self):
        auth, signer, control = self.make()
        auth.enroll()
        control.payload_changes = {"generation": 1}
        self.error("invalid_authorization_response", auth.ticket)
        self.assertEqual(signer.calls, 1)
        self.assertEqual(control.calls, ["challenge", "enroll", "challenge"])

    def test_recent_nonce_cache_is_bounded(self):
        auth, _signer, _control = self.make()
        auth.enroll()
        for _ in range(40):
            auth.ticket()
        self.assertEqual(len(auth.nonces), 32)

    def test_ticket_challenge_cannot_carry_an_enrollment_approval(self):
        auth, signer, control = self.make()
        auth.enroll()
        control.payload_changes = {"approval_revision": 1}
        self.error("invalid_authorization_response", auth.ticket)
        self.assertEqual(signer.calls, 1)
        self.assertEqual(control.calls, ["challenge", "enroll", "challenge"])

    def test_restored_binding_must_match_current_profile_and_device_key(self):
        from dataclasses import replace

        auth, signer, control = self.make()
        binding = auth.enroll()
        for changed in (
            replace(binding, device_id="ef" * 16),
            replace(binding, serial="1"),
            replace(binding, public_key_hash="00" * 32),
            replace(binding, generation=True),
        ):
            self.error(
                "invalid_device_state",
                lambda changed=changed: AuthorizationSession(
                    self.profile, signer, control, binding=changed
                ),
            )

    def test_invalid_device_signature_is_not_uploaded(self):
        auth, signer, control = self.make()
        with patch.object(signer, "sign", return_value=b"bad-signature"):
            self.error("invalid_device_signature", auth.enroll)
        self.assertEqual(control.calls, ["challenge"])

    def test_nonce_replay_and_ended_session_cannot_reclaim(self):
        auth, signer, control = self.make()
        control.fixed_nonce = "ab" * 16
        auth.enroll()
        self.error("invalid_authorization_response", auth.ticket)
        self.assertEqual(signer.calls, 1)
        before = list(control.calls)
        self.error("authorization_ended", auth.enroll)
        self.error("authorization_ended", auth.ticket)
        self.assertEqual(control.calls, before)

    def test_binding_response_substitution_or_false_attestation_rejected(self):
        for change in (
            {"device_id": "ab" * 16},
            {"public_key_hash": "00" * 32},
            {"generation": True},
            {"revoked": True},
            {"hardware_attestation_verified": True},
            {"assurance": "hardware-attested"},
        ):
            auth, _signer, control = self.make()
            control.enrollment_changes = change
            self.error("invalid_authorization_response", auth.enroll)

    def test_ticket_response_scope_password_and_expiry_rejected(self):
        for change in (
            {"username": "mpd_" + "00" * 16},
            {"binding_id": "00" * 16},
            {"generation": True},
            {"password": "secret-must-not-appear"},
            {"expires_at": int(time.time()) - 1},
            {"expires_at": int(time.time()) + 300},
        ):
            auth, _signer, control = self.make()
            auth.enroll()
            control.ticket_changes = change
            self.error("invalid_authorization_response", auth.ticket)
            self.assertTrue(auth.ended)

    def test_cancellation_propagates_and_releases_authorization_lock(self):
        auth, signer, control = self.make()
        interrupted = KeyboardInterrupt()
        with patch.object(signer, "sign", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt) as result:
                auth.enroll()
        self.assertIs(result.exception, interrupted)
        self.assertTrue(auth.ended)
        self.assertFalse(auth.lock.locked())
        self.assertEqual(control.calls, ["challenge"])


class ManagerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ManagerFixture.start()

    @classmethod
    def tearDownClass(cls):
        ManagerFixture.stop()

    def setUp(self):
        self.fixture = ManagerFixture()

    def auth(self, signer):
        return AuthorizationSession(self.fixture.profile, signer, self.fixture.control())

    def test_actual_manager_dual_proof_fresh_tickets_and_unchanged_allowance(self):
        a = self.auth(SoftwareSigner())
        binding = a.enroll()
        one, two = a.ticket(), a.ticket()
        self.assertEqual(one.username, two.username)
        self.assertNotEqual(one.password, two.password)
        self.assertEqual(binding.public_key_hash, fingerprint(a.signer.public_key_pem))
        self.assertEqual(self.fixture.ticket_rows().count(), 2)
        self.assertEqual(self.fixture.account(), self.fixture.before)

    def test_owner_switch_same_profile_a_b_a_and_no_background_reclaim(self):
        signer_a, signer_b = SoftwareSigner(), SoftwareSigner()
        a, b = self.auth(signer_a), self.auth(signer_b)
        binding_a = a.enroll()
        with self.assertRaises(ClientError) as result:
            b.enroll()
        self.assertEqual(result.exception.code, "device_already_bound")
        self.assertEqual(signer_b.calls, 0)
        self.fixture.unbind(binding_a)
        with self.assertRaises(ClientError):
            a.ticket()
        self.fixture.apply_fence_fixture()
        # Even a fresh explicit session using the old key must be refused by
        # the actual manager, independently of the ended local session.
        with self.assertRaises(ClientError) as result:
            self.auth(signer_a).enroll()
        self.assertEqual(result.exception.code, "device_owner_approval_required")
        self.fixture.approve(fingerprint(signer_b.public_key_pem))
        b = self.auth(signer_b)
        binding_b = b.enroll()
        b.ticket()
        with self.assertRaises(ClientError) as result:
            a.enroll()
        self.assertEqual(result.exception.code, "authorization_ended")
        self.fixture.unbind(binding_b)
        self.fixture.apply_fence_fixture()
        self.fixture.approve(fingerprint(signer_a.public_key_pem))
        returned = self.auth(signer_a)
        returned.enroll()
        returned.ticket()
        self.assertEqual(self.fixture.account(), self.fixture.before)
        self.assertEqual(
            profile_fixture.parse_profile(self.fixture.configuration),
            self.fixture.profile,
        )

    def test_explicit_revoke_refuses_old_profile_and_existing_binding(self):
        signer = SoftwareSigner()
        a = self.auth(signer)
        a.enroll()
        self.fixture.revoke()
        for auth, action in ((a, "ticket"), (self.auth(signer), "enroll")):
            with self.assertRaises(ClientError) as result:
                getattr(auth, action)()
            self.assertEqual(result.exception.code, "certificate_revoked")
        self.assertEqual(self.fixture.account(), self.fixture.before)

    def test_actual_unused_ticket_limit_is_terminal_without_reenrollment(self):
        auth = self.auth(SoftwareSigner())
        auth.enroll()
        for _ in range(8):
            auth.ticket()
        with self.assertRaises(ClientError) as result:
            auth.ticket()
        self.assertEqual(result.exception.code, "device_ticket_limit")
        self.assertTrue(auth.ended)
        with self.assertRaises(ClientError) as result:
            auth.enroll()
        self.assertEqual(result.exception.code, "authorization_ended")
        self.assertEqual(self.fixture.ticket_rows().count(), 8)
        self.assertEqual(self.fixture.account(), self.fixture.before)

    @unittest.skipUnless(
        HARDWARE, "Pass --hardware for actual platform provider through manager API"
    )
    def test_actual_protected_signer_with_real_manager_protocol(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            if os.name != "nt":
                directory.chmod(0o700)
            client = ProviderClient(None if os.name == "nt" else directory)
            alias = self.fixture.new_alias()
            key = None
            try:
                key = client.create(alias)
                auth = self.auth(key)
                binding = auth.enroll()
                ticket = auth.ticket()
                self.assertEqual(binding.key_protection, key.key_protection)
                self.assertEqual(ticket.binding_id, binding.id)
                self.assertEqual(self.fixture.account(), self.fixture.before)
            finally:
                client = ProviderClient(None if os.name == "nt" else directory)
                try:
                    cleanup = client.open(alias)
                except ClientError as error:
                    if error.code != "device_key_missing":
                        raise
                else:
                    if key is not None:
                        self.assertEqual(cleanup.fingerprint, key.fingerprint)
                    cleanup.delete()


if __name__ == "__main__":
    unittest.main()
