import base64
import secrets
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from control import pki
from control.connection_service import connection_counts
from control.models import (
    AccountEntitlement,
    AuditEvent,
    Device,
    OpenVpnCertificate,
    OpenVpnLease,
    OpenVpnNode,
    OpenVpnPeer,
    OpenVpnSession,
    ProxyCredential,
)
from control.node_service import authenticate_proxy, debit_proxy, runtime_status
from control.openvpn_service import admit_vpn, issue_certificate, profile, sync_openvpn
from control.security import ApiError, digest
from control.tests import test_vpn


def request_for(key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(pki.name("untrusted-client-subject"))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


class OpenVpnIdentityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        test_vpn.VpnTests.setUpTestData.__func__(cls)

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.directory = Path(self.folder.name) / "pki"
        self.ca = pki.initialize(self.directory)
        self.settings = override_settings(OPENVPN_PKI_DIR=self.directory)
        self.settings.enable()
        self.addCleanup(self.settings.disable)

    def test_real_certificate_chain_subject_and_usage_are_server_assigned(self):
        key, request = request_for()
        item = issue_certificate(self.user, self.device.pk, request)
        cert = x509.load_pem_x509_certificate(item.certificate_pem.encode())
        self.ca.public_key().verify(
            cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm)
        )
        self.assertEqual(
            cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, self.device.pk
        )
        self.assertFalse(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertIn(
            ExtendedKeyUsageOID.CLIENT_AUTH,
            cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value,
        )
        self.assertEqual(cert.public_key().public_numbers(), key.public_key().public_numbers())
        self.assertNotIn("PRIVATE KEY", item.certificate_pem)
        server = x509.load_pem_x509_certificate((self.directory / "server.crt").read_bytes())
        self.assertIn(
            ExtendedKeyUsageOID.SERVER_AUTH,
            server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value,
        )

    def test_same_csr_idempotent_and_rotation_revokes_previous_with_signed_crl(self):
        _, request = request_for()
        first = issue_certificate(self.user, self.device.pk, request)
        self.assertEqual(issue_certificate(self.user, self.device.pk, request).pk, first.pk)
        second = issue_certificate(self.user, self.device.pk, request_for()[1])
        first.refresh_from_db()
        self.assertIsNotNone(first.revoked_at)
        self.assertNotEqual(first.pk, second.pk)
        self.assertEqual(OpenVpnCertificate.objects.filter(revoked_at__isnull=True).count(), 1)
        self.assertEqual(AuditEvent.objects.filter(action="openvpn.certificate_issued").count(), 2)
        crl = x509.load_pem_x509_crl(pki.revocation_list([first]))
        self.assertTrue(crl.is_signature_valid(self.ca.public_key()))
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(int(first.serial, 16)))

    def test_same_key_cannot_bind_two_devices(self):
        _, request = request_for()
        issue_certificate(self.user, self.device.pk, request)
        other_device = Device.objects.create(user=self.user, name="Second")
        with self.assertRaises(ApiError) as raised:
            issue_certificate(self.user, other_device.pk, request)
        self.assertEqual(raised.exception.code, "certificate_key_in_use")
        self.assertEqual(OpenVpnCertificate.objects.count(), 1)

    def test_foreign_device_disabled_user_and_missing_package_are_denied(self):
        _, request = request_for()
        with self.assertRaises(ApiError) as raised:
            issue_certificate(self.other, self.device.pk, request)
        self.assertEqual(raised.exception.status, 404)
        self.user.is_active = False
        self.user.save()
        with self.assertRaises(ApiError) as raised:
            issue_certificate(self.user, self.device.pk, request)
        self.assertEqual(raised.exception.code, "account_disabled")
        foreign = Device.objects.create(user=self.other, name="No package")
        with self.assertRaises(ApiError) as raised:
            issue_certificate(self.other, foreign.pk, request)
        self.assertEqual(raised.exception.code, "subscription_required")

    def test_invalid_csr_appended_private_key_and_wrong_curve_are_rejected(self):
        key, request = request_for()
        invalid = [
            "not a CSR",
            request + pki.key_pem(key).decode(),
            request_for(ec.generate_private_key(ec.SECP384R1()))[1],
            "x" * 4097,
        ]
        for value in invalid:
            with self.subTest(value=value[:30]), self.assertRaises(ApiError) as raised:
                issue_certificate(self.user, self.device.pk, value)
            self.assertEqual(raised.exception.code, "invalid_csr")
        self.assertFalse(OpenVpnCertificate.objects.exists())

    def test_unavailable_ca_leaves_old_certificate_active(self):
        previous = issue_certificate(self.user, self.device.pk, request_for()[1])
        (self.directory / "ca.key").unlink()
        with self.assertRaises(ApiError) as raised:
            issue_certificate(self.user, self.device.pk, request_for()[1])
        self.assertEqual(raised.exception.code, "pki_unavailable")
        previous.refresh_from_db()
        self.assertIsNone(previous.revoked_at)

    def test_tampered_csr_signature_and_mismatched_ca_key_fail_closed(self):
        _, request = request_for()
        raw = bytearray(base64.b64decode("".join(request.splitlines()[1:-1])))
        raw[-1] ^= 1
        damaged = base64.b64encode(raw).decode()
        damaged = "\n".join(damaged[i : i + 64] for i in range(0, len(damaged), 64))
        with self.assertRaises(ApiError) as raised:
            issue_certificate(
                self.user,
                self.device.pk,
                "-----BEGIN CERTIFICATE REQUEST-----\n"
                + damaged
                + "\n-----END CERTIFICATE REQUEST-----\n",
            )
        self.assertEqual(raised.exception.code, "invalid_csr")
        (self.directory / "ca.key").write_bytes(
            pki.key_pem(ec.generate_private_key(ec.SECP256R1()))
        )
        with self.assertRaises(ApiError) as raised:
            issue_certificate(self.user, self.device.pk, request)
        self.assertEqual(raised.exception.code, "pki_unavailable")
        self.assertFalse(OpenVpnCertificate.objects.exists())

    def test_private_initialization_refuses_existing_directory_and_keeps_keys(self):
        previous = (self.directory / "ca.key").read_bytes()
        with self.assertRaises(CommandError):
            call_command("init_openvpn_pki", directory=self.directory)
        self.assertEqual((self.directory / "ca.key").read_bytes(), previous)
        self.assertGreater(self.ca.not_valid_after_utc, timezone.now())
        if pki.os.name != "nt":
            self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
            for path in self.directory.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            (self.directory / "ca.key").chmod(0o644)
            with self.assertRaises(ValueError):
                pki.load_authority()


class OpenVpnRuntimeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        OpenVpnIdentityTests.setUpTestData.__func__(cls)

    def setUp(self):
        OpenVpnIdentityTests.setUp(self)
        self.profile_keys = {}
        self.binding_keys = {}
        self.instance = secrets.token_hex(16)
        self.fingerprint = (
            x509.load_pem_x509_certificate((self.directory / "server.crt").read_bytes())
            .fingerprint(hashes.SHA256())
            .hex()
        )
        first = self.sync()
        self.sync(applied_request_id=first[0])

    def sync(self, **changes):
        data = dict(
            request_id=secrets.token_hex(16),
            instance_id=self.instance,
            fingerprint=self.fingerprint,
            endpoint="vpn.example.com:1194",
            protocol="udp",
            server_address="10.78.0.1/24",
            dns="1.1.1.1",
            sessions=[],
            settlements=[],
        )
        data.update(changes)
        return data["request_id"], sync_openvpn(data)

    def provision(self, device=None):
        key, csr = request_for()
        configuration = profile(self.user, (device or self.device).pk, csr)
        self.profile_keys[configuration["serial"]] = key
        return configuration

    def device_auth(self, configuration):
        from control import device_registration as registration
        from control.models import DeviceBinding
        from control.tests.test_device_registration import public_pem, signed_proof

        serial, device_id = configuration["serial"], configuration["device_id"]
        key = self.binding_keys.setdefault(serial, ec.generate_private_key(ec.SECP256R1()))

        def proof(purpose, binding_id=None):
            data = dict(
                device_id=device_id,
                serial=serial,
                purpose=purpose,
                public_key=public_pem(key),
                label="Runtime fixture",
                platform="linux",
                key_protection="software",
            )
            if binding_id:
                data["binding_id"] = binding_id
            return signed_proof(
                registration.registration_challenge(data), self.profile_keys[serial], key
            )

        binding = DeviceBinding.objects.filter(device_id=device_id, revoked_at__isnull=True).first()
        if binding is None:
            registered = registration.enroll_device(proof("enroll"))
            binding_id = registered["binding"]["id"]
        else:
            binding_id = binding.pk
        return registration.issue_device_ticket(proof("ticket", binding_id))

    def admit(self, configuration=None, **changes):
        configuration = configuration or self.provision()
        data = dict(
            instance_id=self.instance,
            session_id=secrets.token_hex(16),
            client_id=1,
            device_id=configuration["device_id"],
            serial=configuration["serial"],
            source_ip="192.0.2.1",
            key_id=0,
            **{
                key: value
                for key, value in self.device_auth(configuration).items()
                if key in ("username", "password")
            },
        )
        data.update(changes)
        return admit_vpn(data)

    def test_standard_profile_only_contains_public_identity_and_owned_device(self):
        config = self.provision()
        self.assertIn("BEGIN CERTIFICATE", config["certificate_pem"])
        self.assertIn("BEGIN CERTIFICATE", config["ca_certificate_pem"])
        self.assertNotIn("PRIVATE KEY", str(config))
        self.assertEqual(profile(self.user, self.device.pk)["serial"], config["serial"])
        with self.assertRaises(ApiError) as raised:
            profile(self.other, self.device.pk, request_for()[1])
        self.assertEqual(raised.exception.status, 404)
        self.assertTrue(runtime_status()["vpn"]["online"])
        self.assertEqual(runtime_status()["vpn"]["protocol"], "openvpn")

    def fill_archived_pool(self, *, age=timedelta(minutes=1), start=2):
        devices = Device.objects.bulk_create(
            [
                Device(user=self.user, name="Retired", deleted_at=timezone.now() - age)
                for _ in range(start, 255)
            ]
        )
        OpenVpnPeer.objects.bulk_create(
            [
                OpenVpnPeer(device=device, address=f"10.78.0.{address}")
                for address, device in enumerate(devices, start)
            ]
        )
        return devices

    def test_full_pool_reclaims_archived_addresses_without_changing_active_identity(self):
        original = self.provision()
        assigned = OpenVpnPeer.objects.get(device=self.device).address
        self.fill_archived_pool(start=3)
        replacement = Device.objects.create(user=self.user, name="Replacement")
        issued = self.provision(replacement)
        self.assertEqual(OpenVpnPeer.objects.get(device=replacement).address, "10.78.0.3")
        self.assertEqual(OpenVpnPeer.objects.get(device=self.device).address, assigned)
        self.assertEqual(profile(self.user, self.device.pk)["serial"], original["serial"])
        self.assertTrue(OpenVpnCertificate.objects.filter(pk=issued["serial"]).exists())
        self.assertEqual(Device.objects.filter(deleted_at__isnull=False).count(), 252)

    def test_full_recently_retired_pool_refuses_then_reuses_at_quarantine_boundary(self):
        fixed = timezone.now()
        archived = self.fill_archived_pool(age=timedelta(seconds=34))
        before = OpenVpnCertificate.objects.count()
        with self.assertRaises(ApiError) as raised:
            self.provision()
        self.assertEqual(raised.exception.code, "vpn_address_limit")
        self.assertEqual(OpenVpnCertificate.objects.count(), before)
        self.assertEqual(OpenVpnPeer.objects.count(), 253)
        Device.objects.filter(pk__in=[item.pk for item in archived]).update(
            deleted_at=fixed - timedelta(seconds=35)
        )
        with patch("control.openvpn_service.timezone.now", return_value=fixed):
            self.provision()
        self.assertEqual(OpenVpnPeer.objects.get(device=self.device).address, "10.78.0.2")

    def test_retired_peer_with_valid_certificate_or_live_session_is_not_reused(self):
        config = self.provision()
        session = self.admit(config)
        # A deliberately inconsistent archived row must fail safely, too.
        Device.objects.filter(pk=self.device.pk).update(
            deleted_at=timezone.now() - timedelta(minutes=1)
        )
        self.fill_archived_pool(start=3)
        replacement = Device.objects.create(user=self.user, name="Replacement")
        self.provision(replacement)
        self.assertEqual(OpenVpnPeer.objects.get(device=replacement).address, "10.78.0.3")
        self.assertEqual(OpenVpnPeer.objects.get(device=self.device).address, "10.78.0.2")
        OpenVpnCertificate.objects.filter(pk=config["serial"]).update(revoked_at=timezone.now())
        # Refill remaining slots: a still-live session independently protects .2.
        occupied = {self.device.pk, replacement.pk}
        Device.objects.filter(deleted_at__isnull=False).exclude(pk__in=occupied).delete()
        self.fill_archived_pool(start=4)
        newcomer = Device.objects.create(user=self.user, name="Third")
        self.provision(newcomer)
        self.assertEqual(OpenVpnPeer.objects.get(device=newcomer).address, "10.78.0.4")
        self.assertTrue(OpenVpnSession.objects.filter(pk=session["session_id"]).exists())
        self.assertTrue(OpenVpnCertificate.objects.filter(pk=config["serial"]).exists())

    def test_stale_node_cannot_trigger_address_reclamation(self):
        self.fill_archived_pool()
        OpenVpnNode.objects.update(ready_at=timezone.now() - timedelta(seconds=9))
        with self.assertRaises(ApiError) as raised:
            self.provision()
        self.assertEqual(raised.exception.code, "vpn_node_unavailable")
        self.assertEqual(OpenVpnPeer.objects.count(), 253)

    def test_certificate_single_session_and_separate_proxy_ip_cap(self):
        config = self.provision()
        session = self.admit(config)
        with self.assertRaises(ApiError) as raised:
            self.admit(config, client_id=2)
        self.assertEqual(raised.exception.code, "vpn_device_online")
        ProxyCredential.objects.create(
            user=self.user, username="independent", name="Proxy", secret_hash=digest("secret")
        )
        for _ in range(2):
            authenticate_proxy("independent", "secret", "192.0.2.1")
        self.assertEqual(
            connection_counts(self.user),
            dict(vpn_sessions=1, proxy_source_ips=1, proxy_connections=2),
        )
        self.assertEqual(
            self.sync(sessions=[session["session_id"]])[1]["sessions"][0]["id"],
            session["session_id"],
        )

    def test_vpn_limit_applies_across_independent_device_certificates(self):
        first = self.provision()
        other = Device.objects.create(user=self.user, name="Second")
        second = self.provision(other)
        AccountEntitlement.objects.filter(user=self.user).update(max_devices=1)
        self.admit(first)
        with self.assertRaises(ApiError) as raised:
            self.admit(second, client_id=2)
        self.assertEqual(raised.exception.code, "vpn_session_limit")

    def test_openvpn_budget_reservation_shares_exact_proxy_total_and_sync_is_idempotent(self):
        session = self.admit()
        grant = self.sync(sessions=[session["session_id"]])[1]["grants"][0]
        credential = ProxyCredential.objects.create(
            user=self.user, username="budget", name="Proxy", secret_hash=digest("secret")
        )
        remaining = AccountEntitlement.objects.get(user=self.user).quota_bytes - grant["bytes"]
        self.assertEqual(
            debit_proxy(credential.pk, secrets.token_hex(32), "upload", remaining)[
                "accepted_bytes"
            ],
            remaining,
        )
        request = dict(
            request_id=secrets.token_hex(16),
            sessions=[session["session_id"]],
            settlements=[dict(id=grant["id"], upload_bytes=grant["bytes"], download_bytes=0)],
        )
        result = self.sync(**request)[1]
        self.assertEqual(self.sync(**request)[1], result)
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual(
            account.upload_bytes + account.download_bytes + account.reserved_bytes,
            account.quota_bytes,
        )
        self.assertEqual(result["grants"], [])
        self.assertEqual(OpenVpnLease.objects.get(pk=grant["id"]).state, "settled")

    def test_replayed_applied_ack_does_not_keep_node_ready(self):
        node = OpenVpnNode.objects.get()
        old_ack = node.applied_request_id
        node.ready_at = timezone.now() - timedelta(seconds=20)
        node.save()
        self.sync(applied_request_id=old_ack)
        self.assertFalse(runtime_status()["vpn"]["online"])
        with self.assertRaises(ApiError) as raised:
            self.provision()
        self.assertEqual(raised.exception.code, "vpn_node_unavailable")

    def test_expired_openvpn_budget_is_conservative_and_late_report_cannot_refund(self):
        session = self.admit()
        grant = self.sync(sessions=[session["session_id"]])[1]["grants"][0]
        OpenVpnLease.objects.filter(pk=grant["id"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        self.sync()
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual(account.reserved_bytes, 0)
        self.assertEqual(account.unconfirmed_bytes, grant["bytes"])
        self.sync(settlements=[dict(id=grant["id"], upload_bytes=0, download_bytes=0)])
        account.refresh_from_db()
        self.assertEqual(account.unconfirmed_bytes, grant["bytes"])
        self.assertEqual(OpenVpnLease.objects.get(pk=grant["id"]).state, "forfeit")

    def test_wrong_server_and_competing_instance_are_rejected(self):
        for changes, error in (
            (dict(fingerprint="0" * 64), "server_identity_mismatch"),
            (dict(instance_id=secrets.token_hex(16)), "vpn_node_busy"),
        ):
            with self.subTest(changes=changes), self.assertRaises(ApiError) as raised:
                self.sync(**changes)
            self.assertEqual(raised.exception.code, error)

    def test_expired_session_cannot_renew_and_old_identity_stops_on_rotation(self):
        config = self.provision()
        session = self.admit(config)
        OpenVpnSession.objects.filter(pk=session["session_id"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        self.assertEqual(self.sync(sessions=[session["session_id"]])[1]["sessions"], [])
        # Authorization expiry is not physical server-side destruction. The
        # trusted fixture must acknowledge the old CID really disappeared.
        OpenVpnSession.objects.filter(pk=session["session_id"]).update(
            disconnected_at=timezone.now()
        )
        renewed = self.admit(config, client_id=2)
        self.provision()
        self.assertEqual(self.sync(sessions=[renewed["session_id"]])[1]["sessions"], [])

    def test_delete_archives_device_and_revokes_without_destroying_certificate_history(self):
        config = self.provision()
        session = self.admit(config)
        client = Client()
        intent = dict(HTTP_X_MASKPROXY_REQUEST="1")
        self.assertEqual(
            client.post(
                "/api/v1/auth/login",
                dict(email=self.user.email, password="test customer password"),
                content_type="application/json",
                **intent,
            ).status_code,
            200,
        )
        self.assertEqual(
            client.put(
                f"/api/v1/devices/{self.device.pk}/openvpn",
                dict(csr=request_for()[1], private_key="not-accepted"),
                content_type="application/json",
                **intent,
            ).status_code,
            422,
        )
        self.assertEqual(
            client.delete(f"/api/v1/devices/{self.device.pk}", **intent).status_code, 204
        )
        self.device.refresh_from_db()
        self.assertIsNotNone(self.device.deleted_at)
        self.assertIsNotNone(OpenVpnCertificate.objects.get(pk=config["serial"]).revoked_at)
        self.assertEqual(self.sync(sessions=[session["session_id"]])[1]["sessions"], [])
        self.assertEqual(client.get("/api/v1/devices").json()["items"], [])
