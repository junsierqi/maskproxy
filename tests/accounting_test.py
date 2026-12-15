"""Persistent real-HTTP concurrency acceptance; all data and PKI are disposable."""

import base64
import concurrent.futures
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TEMP = tempfile.TemporaryDirectory(prefix="maskproxy-accounting-")
WORK = Path(TEMP.name)
os.environ.update(
    DJANGO_SETTINGS_MODULE="maskproxy_manager.settings",
    MASKPROXY_DATABASE=str(WORK / "control.sqlite3"),
    MASKPROXY_DATA_DIR=str(WORK),
    MASKPROXY_OPENVPN_PKI_DIR=str(WORK / "pki"),
    MASKPROXY_SECRET_KEY=secrets.token_hex(32),
    MASKPROXY_NODE_TOKEN=secrets.token_hex(32),
    MASKPROXY_COOKIE_SECURE="0",
)
# Do not inherit operator bootstrap inputs into a disposable test service.
os.environ.pop("MASKPROXY_ADMIN_EMAIL", None)
os.environ.pop("MASKPROXY_ADMIN_PASSWORD", None)
sys.path.insert(0, str(ROOT / "manager"))
import django  # noqa: E402

django.setup()
from control import device_registration  # noqa: E402
from control.models import (  # noqa: E402
    AccountEntitlement,
    AuditEvent,
    Device,
    DeviceAuthTicket,
    DeviceBinding,
    DeviceProofReceipt,
    DeviceRebindApproval,
    DeviceSwitch,
    OpenVpnCertificate,
    OpenVpnLease,
    OpenVpnSession,
    Order,
    PortalSession,
    ProxyConnection,
    UsageEvent,
    User,
)
from control.security import ApiError, digest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.db import connection, connections, transaction  # noqa: E402
from django.db.models import Sum  # noqa: E402
from django.db.models.query import QuerySet  # noqa: E402
from django.test import Client as DjangoClient  # noqa: E402
from django.utils import timezone  # noqa: E402


def request(port, path, data=None, *, token=None, node=False, method=None):
    headers = {"X-Maskproxy-Request": "1", "Content-Type": "application/json"}
    if token:
        headers["Cookie"] = "mp_session=" + token
    if node:
        headers["Authorization"] = "Bearer " + os.environ["MASKPROXY_NODE_TOKEN"]
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/v1/" + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers=headers,
        method=method,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(req, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        return response.status, json.loads(raw) if raw else None


def session(user):
    token = secrets.token_hex(32)
    PortalSession.objects.create(
        user=user,
        token_hash=digest(token),
        expires_at=timezone.now() + timedelta(hours=1),
    )
    return token


def certificate_request():
    key = ec.generate_private_key(ec.SECP256R1())
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted-client-name")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


class AccountingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        call_command("migrate", verbosity=0)
        call_command("init_openvpn_pki", verbosity=0)
        # Seed identities, then drive all business mutations through actual HTTP.
        cls.admin = User.objects.create_superuser("acceptance@example.com")
        cls.admin_token = session(cls.admin)
        cls.instance = secrets.token_hex(16)
        cls.client_id = 0
        cls.fingerprint = (
            x509.load_pem_x509_certificate((WORK / "pki/server.crt").read_bytes())
            .fingerprint(hashes.SHA256())
            .hex()
        )
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            cls.port = sock.getsockname()[1]
        cls.log = (WORK / "manager.log").open("w", encoding="utf-8")
        cls.process = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "manager/manage.py"),
                "serve",
                "--api-only",
                "--port",
                str(cls.port),
            ],
            stdout=cls.log,
            stderr=subprocess.STDOUT,
            env=os.environ.copy(),
        )
        try:
            for _ in range(100):
                if cls.process.poll() is not None:
                    raise RuntimeError("Isolated accounting service exited")
                try:
                    if request(cls.port, "health")[0] == 200:
                        return
                except OSError:
                    time.sleep(0.1)
            raise RuntimeError("Isolated accounting service did not become ready")
        except BaseException:
            cls.stop()
            raise

    @classmethod
    def stop(cls):
        if cls.process.poll() is None:
            cls.process.terminate()
        try:
            cls.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait(timeout=5)
        cls.log.close()

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        log = (WORK / "manager.log").read_text(encoding="utf-8")
        connections.close_all()
        if "Management API failed" in log:
            raise AssertionError("Unexpected server500 in isolated accounting log")
        TEMP.cleanup()

    def setUp(self):
        self.vpn_profiles = {}
        self.user = User.objects.create_user(f"{uuid.uuid4()}@example.com")
        self.token = session(self.user)
        self.plan = self.ok(
            "admin/plans",
            dict(
                name="Acceptance",
                price_minor=990,
                quota_bytes=4096,
                duration_days=1,
                max_devices=2,
                max_credentials=2,
                max_proxy_ips=1,
                rate_limit_kbps=100000,
            ),
            admin=True,
            status=201,
        )["plan"]
        self.renew()
        credential = self.ok("credentials", {"name": "Acceptance"}, status=201)
        self.credential, self.password = credential["id"], credential["secret"]
        self.username = credential["username"]

    def api(self, path, data=None, *, admin=False, **kwargs):
        return request(
            self.port,
            path,
            data,
            token=self.admin_token if admin else self.token,
            **kwargs,
        )

    def ok(self, path, data=None, *, status=200, **kwargs):
        actual, result = self.api(path, data, **kwargs)
        self.assertEqual(actual, status, (path, actual, result))
        return result

    def node(self, action, data):
        return self.api("internal/" + action, data, node=True)

    def order(self):
        return self.ok(
            "orders",
            dict(plan_id=self.plan["id"], request_id=str(uuid.uuid4())),
            status=201,
        )["order"]

    def renew(self):
        return self.ok("admin/orders/" + self.order()["id"] + "/activate", {}, admin=True)[
            "entitlement"
        ]

    def parallel(self, function, count=8):
        barrier = threading.Barrier(count)

        def worker(index):
            barrier.wait(timeout=10)
            return function(index)

        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            return list(pool.map(worker, range(count)))

    def proxy(self, source="192.0.2.1"):
        status, result = self.node(
            "proxy/auth",
            dict(username=self.username, password=self.password, source_ip=source),
        )
        self.assertEqual(status, 200, result)
        return result["session_id"]

    def debit_data(self, session_id, count=700, event=None, direction="upload"):
        return dict(
            credential_id=self.credential,
            session_id=session_id,
            bytes=count,
            direction=direction,
            event_id=event or secrets.token_hex(32),
        )

    def sync_data(self, **changes):
        value = dict(
            request_id=secrets.token_hex(16),
            instance_id=self.instance,
            fingerprint=self.fingerprint,
            endpoint="vpn.example.test:1194",
            protocol="udp",
            server_address="10.98.0.1/24",
            dns="1.1.1.1",
            sessions=[],
            settlements=[],
        )
        value.update(changes)
        return value

    def sync(self, **changes):
        status, result = self.node("openvpn/sync", self.sync_data(**changes))
        self.assertEqual(status, 200, result)
        return result

    def vpn(self):
        first = self.sync_data()
        self.assertEqual(self.node("openvpn/sync", first)[0], 200)
        self.sync(applied_request_id=first["request_id"])
        device = self.ok("devices", {"name": "VPN"}, status=201)
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted-client-name")])
            )
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode()
        )
        profile = self.ok(f"devices/{device['id']}/openvpn", {"csr": csr}, method="PUT")
        device_key = ec.generate_private_key(ec.SECP256R1())
        proof = self.device_proof(
            self.http_device_challenge(device, profile, device_key), key, device_key
        )
        status, registered = request(self.port, "device-auth/enroll", proof)
        self.assertEqual(status, 200, registered)
        binding = registered["binding"]
        self.vpn_profiles[profile["serial"]] = (
            device,
            profile,
            key,
            device_key,
            binding,
        )
        auth = self.http_vpn_ticket(profile["serial"])
        type(self).client_id += 1
        session_id = secrets.token_hex(16)
        status, result = self.node(
            "openvpn/admit",
            dict(
                instance_id=self.instance,
                session_id=session_id,
                client_id=self.client_id,
                device_id=device["id"],
                serial=profile["serial"],
                source_ip="192.0.2.20",
                key_id=0,
                username=auth["username"],
                password=auth["password"],
            ),
        )
        self.assertEqual(status, 200, result)
        grant = self.sync(sessions=[session_id])["grants"][0]
        return session_id, grant

    def http_vpn_ticket(self, serial):
        device, profile, key, device_key, binding = self.vpn_profiles[serial]
        proof = self.device_proof(
            self.http_device_challenge(device, profile, device_key, binding["id"]),
            key,
            device_key,
        )
        status, ticket = request(self.port, "device-auth/ticket", proof)
        self.assertEqual(status, 200, ticket)
        return ticket

    def assert_ledger(self):
        account = AccountEntitlement.objects.get(user=self.user)
        events = UsageEvent.objects.filter(user=self.user, epoch=account.epoch)
        sums = events.aggregate(
            up=Sum("upload_bytes"),
            down=Sum("download_bytes"),
            uncertain=Sum("unconfirmed_bytes"),
        )
        self.assertEqual(
            (account.upload_bytes, account.download_bytes, account.unconfirmed_bytes),
            tuple(sums[key] or 0 for key in ("up", "down", "uncertain")),
        )
        reserved = (
            OpenVpnLease.objects.filter(
                user=self.user, epoch=account.epoch, state="active"
            ).aggregate(total=Sum("amount"))["total"]
            or 0
        )
        self.assertEqual(account.reserved_bytes, reserved)
        total = sum(sums[key] or 0 for key in sums) + reserved
        self.assertLessEqual(total, account.quota_bytes)
        self.assertGreaterEqual(reserved, 0)
        actual = self.ok("quota")["entitlement"]
        self.assertEqual(actual["remaining_bytes"], account.quota_bytes - total)
        return account

    def registration_fixture(self):
        """Public profile setup uses real HTTP; new core operations are service calls."""
        first = self.sync_data()
        self.assertEqual(self.node("openvpn/sync", first)[0], 200)
        self.sync(applied_request_id=first["request_id"])
        device = self.ok("devices", {"name": "Key binding race"}, status=201)
        profile_key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted")]))
            .sign(profile_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode()
        )
        profile = self.ok(f"devices/{device['id']}/openvpn", {"csr": csr}, method="PUT")
        return device, profile, profile_key

    @staticmethod
    def device_challenge(device, profile, key, binding_id=None):
        data = dict(
            device_id=device["id"],
            serial=profile["serial"],
            purpose="ticket" if binding_id else "enroll",
            public_key=key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode(),
            label="Race fixture",
            platform="linux",
            key_protection="software",
        )
        if binding_id:
            data["binding_id"] = binding_id
        return device_registration.registration_challenge(data)

    @staticmethod
    def device_proof(challenge, profile_key, key):
        message = b"maskproxy-device-proof-v1\n" + challenge["challenge"].encode("ascii")
        return dict(
            challenge=challenge["challenge"],
            profile_signature=base64.b64encode(
                profile_key.sign(message, ec.ECDSA(hashes.SHA256()))
            ).decode(),
            device_signature=base64.b64encode(
                key.sign(message, ec.ECDSA(hashes.SHA256()))
            ).decode(),
        )

    def test_device_key_first_claim_and_nonce_are_atomic(self):
        device, profile, profile_key = self.registration_fixture()
        before = AccountEntitlement.objects.filter(user=self.user).values().get()
        keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(8)]
        proofs = [
            self.device_proof(self.device_challenge(device, profile, key), profile_key, key)
            for key in keys
        ]

        def claim(index, payloads):
            connections.close_all()
            try:
                result = device_registration.enroll_device(payloads[index])
                return "ok", result["binding"]["id"]
            except ApiError as error:
                return "error", error.code
            finally:
                connections.close_all()

        results = self.parallel(lambda index: claim(index, proofs))
        winners = [index for index, value in enumerate(results) if value[0] == "ok"]
        self.assertEqual(len(winners), 1, results)
        self.assertTrue(
            all(value[0] == "ok" or value == ("error", "device_already_bound") for value in results)
        )
        self.assertEqual(
            DeviceBinding.objects.filter(device_id=device["id"], revoked_at__isnull=True).count(),
            1,
        )
        self.assertEqual(DeviceProofReceipt.objects.filter(device_id=device["id"]).count(), 1)
        key = keys[winners[0]]
        proof = self.device_proof(self.device_challenge(device, profile, key), profile_key, key)
        replay = self.parallel(lambda index: claim(index, [proof] * 8))
        self.assertEqual(sum(value[0] == "ok" for value in replay), 1, replay)
        self.assertTrue(
            all(value[0] == "ok" or value == ("error", "device_proof_replayed") for value in replay)
        )
        self.assertEqual(DeviceProofReceipt.objects.filter(device_id=device["id"]).count(), 2)
        self.assertEqual(AccountEntitlement.objects.filter(user=self.user).values().get(), before)
        self.assert_ledger()

    def http_device_challenge(self, device, profile, key, binding_id=None):
        data = dict(
            device_id=device["id"],
            serial=profile["serial"],
            purpose="ticket" if binding_id else "enroll",
            public_key=key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode(),
            label="HTTP acceptance",
            platform="linux",
            key_protection="software",
        )
        if binding_id:
            data["binding_id"] = binding_id
        status, result = request(self.port, "device-auth/challenge", data)
        self.assertEqual(status, 200, result)
        return result

    def test_device_http_nonce_replay_has_one_winner_under_parallel_requests(self):
        device, profile, profile_key = self.registration_fixture()
        key = ec.generate_private_key(ec.SECP256R1())
        proof = self.device_proof(
            self.http_device_challenge(device, profile, key), profile_key, key
        )
        results = self.parallel(lambda _index: request(self.port, "device-auth/enroll", proof))
        self.assertEqual(sum(status == 200 for status, _result in results), 1, results)
        self.assertTrue(all(status in (200, 409) for status, _result in results), results)
        self.assertEqual(DeviceProofReceipt.objects.filter(device_id=device["id"]).count(), 1)
        self.assertEqual(DeviceBinding.objects.filter(device_id=device["id"]).count(), 1)
        self.assert_ledger()

    def test_device_http_owner_unbind_keeps_profile_and_explicit_revoke_invalidates_it(
        self,
    ):
        device, profile, profile_key = self.registration_fixture()
        key = ec.generate_private_key(ec.SECP256R1())
        before = AccountEntitlement.objects.filter(user=self.user).values().get()
        proof = self.device_proof(
            self.http_device_challenge(device, profile, key), profile_key, key
        )
        status, enrolled = request(self.port, "device-auth/enroll", proof)
        self.assertEqual(status, 200, enrolled)
        bound = enrolled["binding"]
        proof = self.device_proof(
            self.http_device_challenge(device, profile, key, bound["id"]),
            profile_key,
            key,
        )
        status, ticket = request(self.port, "device-auth/ticket", proof)
        self.assertEqual(status, 200, ticket)
        path = f"devices/{device['id']}/binding"
        self.assertEqual(request(self.port, path)[0], 401)
        self.assertEqual(request(self.port, path, token=self.admin_token)[0], 404)
        self.assertEqual(self.ok(path)["state"], "bound")
        state = self.ok(path + "/unbind", {"binding_id": bound["id"]})
        self.assertEqual(state["state"], "revoking")
        self.assertIsNone(OpenVpnCertificate.objects.get(pk=profile["serial"]).revoked_at)
        self.assertIsNotNone(
            DeviceAuthTicket.objects.get(secret_hash=digest(ticket["password"])).revoked_at
        )
        revoked = self.ok(f"devices/{device['id']}/openvpn/revoke", {"serial": profile["serial"]})
        self.assertTrue(revoked["revoked"])
        self.assertIsNotNone(OpenVpnCertificate.objects.get(pk=profile["serial"]).revoked_at)
        self.assertEqual(AccountEntitlement.objects.filter(user=self.user).values().get(), before)
        self.assert_ledger()

    def rebind_fixture(self):
        device, profile, profile_key = self.registration_fixture()
        key = ec.generate_private_key(ec.SECP256R1())
        proof = self.device_proof(
            self.http_device_challenge(device, profile, key), profile_key, key
        )
        status, first = request(self.port, "device-auth/enroll", proof)
        self.assertEqual(status, 200, first)
        path = f"devices/{device['id']}/binding"
        self.ok(path + "/unbind", {"binding_id": first["binding"]["id"]})
        # Real sync APIs/DB, but synthetic trusted node evidence; no VPN daemon.
        fence = self.sync_data()
        self.assertEqual(self.node("openvpn/sync", fence)[0], 200)
        self.sync(applied_request_id=fence["request_id"])
        self.assertFalse(
            DeviceSwitch.objects.filter(device_id=device["id"], completed_at__isnull=True).exists()
        )
        return device, profile, profile_key, key, path

    @staticmethod
    def rebind_data(profile, state, key):
        return dict(
            serial=profile["serial"],
            generation=state["generation"],
            approval_revision=state["approval_revision"],
            public_key_hash=hashlib.sha256(
                key.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).hexdigest(),
        )

    def test_owner_rebind_http_target_cas_and_single_nonce_consumption_are_atomic(self):
        device, profile, profile_key, old_key, path = self.rebind_fixture()
        before = AccountEntitlement.objects.filter(user=self.user).values().get()
        keys = [old_key, ec.generate_private_key(ec.SECP256R1())]
        state = self.ok(path)
        payloads = [self.rebind_data(profile, state, key) for key in keys]
        results = self.parallel(lambda i: self.api(path + "/approve", payloads[i]), count=2)
        self.assertEqual(sorted(status for status, _ in results), [200, 409], results)
        winner = next(i for i, (status, _) in enumerate(results) if status == 200)
        selected = self.ok(path)
        self.assertEqual(
            selected["rebind_approval"]["public_key_hash"],
            payloads[winner]["public_key_hash"],
        )
        self.assertEqual(selected["approval_revision"], 1)
        with self.assertRaises(ApiError) as error:
            self.device_challenge(device, profile, keys[1 - winner])
        self.assertEqual(error.exception.code, "device_owner_approval_required")
        proof = self.device_proof(
            self.http_device_challenge(device, profile, keys[winner]),
            profile_key,
            keys[winner],
        )
        enrolled = self.parallel(lambda _: request(self.port, "device-auth/enroll", proof))
        self.assertEqual(sum(status == 200 for status, _ in enrolled), 1, enrolled)
        self.assertTrue(all(status in (200, 409) for status, _ in enrolled), enrolled)
        self.assertEqual(
            DeviceBinding.objects.filter(device_id=device["id"], revoked_at__isnull=True).count(),
            1,
        )
        self.assertIsNotNone(DeviceRebindApproval.objects.get(device_id=device["id"]).consumed_at)
        self.assertEqual(AccountEntitlement.objects.filter(user=self.user).values().get(), before)
        self.assert_ledger()

    def test_owner_target_replacement_serializes_with_enrollment_on_file_database(self):
        device, profile, profile_key, old_key, path = self.rebind_fixture()
        key_b = ec.generate_private_key(ec.SECP256R1())
        state = self.ok(path)
        self.ok(path + "/approve", self.rebind_data(profile, state, key_b))
        proof = self.device_proof(
            self.http_device_challenge(device, profile, key_b), profile_key, key_b
        )
        state = self.ok(path)
        replacement = self.rebind_data(profile, state, old_key)
        results = self.parallel(
            lambda i: (
                request(self.port, "device-auth/enroll", proof)
                if i == 0
                else self.api(path + "/approve", replacement)
            ),
            count=2,
        )
        state = self.ok(path)
        if results[0][0] == 200:
            self.assertEqual(results[1][0], 409, results)
            self.assertEqual(state["state"], "bound")
            self.assertEqual(
                state["binding"]["public_key_hash"],
                self.rebind_data(profile, state, key_b)["public_key_hash"],
            )
            self.assertTrue(state["rebind_approval"]["consumed"])
        else:
            self.assertEqual((results[0][0], results[1][0]), (403, 200), results)
            self.assertEqual(state["state"], "unbound")
            self.assertEqual(
                state["rebind_approval"]["public_key_hash"],
                replacement["public_key_hash"],
            )
            proof = self.device_proof(
                self.http_device_challenge(device, profile, old_key),
                profile_key,
                old_key,
            )
            self.assertEqual(request(self.port, "device-auth/enroll", proof)[0], 200)
        self.assert_ledger()

    def test_device_ticket_redemption_serializes_owner_unbind(self):
        device, profile, profile_key = self.registration_fixture()
        key = ec.generate_private_key(ec.SECP256R1())
        bound = device_registration.enroll_device(
            self.device_proof(self.device_challenge(device, profile, key), profile_key, key),
        )["binding"]
        ticket = device_registration.issue_device_ticket(
            self.device_proof(
                self.device_challenge(device, profile, key, bound["id"]),
                profile_key,
                key,
            ),
        )
        before = AccountEntitlement.objects.filter(user=self.user).values().get()
        session_id = secrets.token_hex(16)
        type(self).client_id += 1
        cid = self.client_id

        def race(index):
            connections.close_all()
            try:
                if index:
                    return "unbound", device_registration.unbind_device(
                        self.user, device["id"], bound["id"]
                    )["state"]
                try:
                    # Admission must hold its outer transaction through session creation.
                    with transaction.atomic():
                        binding = device_registration.redeem_device_ticket(
                            ticket["username"],
                            ticket["password"],
                            profile["serial"],
                            self.instance,
                            cid,
                            0,
                            session_id,
                        )
                        OpenVpnSession.objects.create(
                            id=session_id,
                            node_id="primary",
                            instance_id=self.instance,
                            client_id=cid,
                            certificate_id=profile["serial"],
                            binding=binding,
                            auth_generation=binding.generation,
                            source_ip="192.0.2.1",
                            expires_at=timezone.now() + timedelta(seconds=15),
                        )
                    return "admitted", session_id
                except ApiError as error:
                    return "denied", error.code
            finally:
                connections.close_all()

        results = self.parallel(race, count=2)
        self.assertIn(results[0][0], ("admitted", "denied"))
        self.assertEqual(results[1], ("unbound", "revoking"))
        self.assertIsNotNone(DeviceBinding.objects.get(pk=bound["id"]).revoked_at)
        self.assertIsNotNone(DeviceAuthTicket.objects.get(binding_id=bound["id"]).revoked_at)
        self.assertEqual(
            DeviceSwitch.objects.filter(device_id=device["id"], completed_at__isnull=True).count(),
            1,
        )
        self.assertFalse(
            OpenVpnSession.objects.filter(
                certificate_id=profile["serial"], expires_at__gt=timezone.now()
            ).exists()
        )
        self.assertIsNone(OpenVpnCertificate.objects.get(pk=profile["serial"]).revoked_at)
        self.assertEqual(AccountEntitlement.objects.filter(user=self.user).values().get(), before)
        self.assert_ledger()

    def test_delete_first_racing_profile_cannot_escape_atomic_deletion(self):
        first = self.sync_data()
        self.assertEqual(self.node("openvpn/sync", first)[0], 200)
        self.sync(applied_request_id=first["request_id"])
        device = self.ok("devices", {"name": "Delete race"}, status=201)
        csr = certificate_request()
        at_delete, begin_profile, release_delete = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )
        results = {}
        original_delete = QuerySet.delete

        def scheduled_delete(queryset):
            if queryset.model is Device and threading.current_thread().name == "mp-delete-race":
                results["atomic"] = connection.in_atomic_block
                at_delete.set()
                if not release_delete.wait(10):
                    raise TimeoutError("Delete scheduling did not release")
            return original_delete(queryset)

        def perform(delete):
            try:
                client = DjangoClient(HTTP_HOST="127.0.0.1")
                client.cookies["mp_session"] = self.token
                if delete:
                    results["delete"] = client.delete(
                        "/api/v1/devices/" + device["id"],
                        HTTP_X_MASKPROXY_REQUEST="1",
                    ).status_code
                else:

                    def observe_begin(execute, sql, params, many, context):
                        if sql.upper().startswith("BEGIN IMMEDIATE"):
                            begin_profile.set()
                        return execute(sql, params, many, context)

                    with connection.execute_wrapper(observe_begin):
                        results["profile"] = client.put(
                            f"/api/v1/devices/{device['id']}/openvpn",
                            json.dumps({"csr": csr}),
                            content_type="application/json",
                            HTTP_X_MASKPROXY_REQUEST="1",
                        ).status_code
            except BaseException as error:
                results["failure"] = type(error).__name__
            finally:
                connections.close_all()

        deleting = threading.Thread(target=perform, args=(True,), name="mp-delete-race")
        signing = threading.Thread(target=perform, args=(False,), name="mp-sign-race")
        with patch.object(QuerySet, "delete", scheduled_delete):
            deleting.start()
            try:
                self.assertTrue(at_delete.wait(10), "Physical deletion was not reached")
                signing.start()
                self.assertTrue(
                    begin_profile.wait(10),
                    "Competing signing transaction was not reached",
                )
            finally:
                release_delete.set()
                deleting.join(15)
                if signing.ident is not None:
                    signing.join(15)
        self.assertFalse(deleting.is_alive() or signing.is_alive())
        self.assertNotIn("failure", results)
        self.assertTrue(
            results["atomic"],
            "Certificate check and physical delete must share one transaction",
        )
        self.assertEqual((results["delete"], results["profile"]), (204, 404))
        self.assertFalse(Device.objects.filter(pk=device["id"]).exists())
        self.assertFalse(OpenVpnCertificate.objects.filter(device_id=device["id"]).exists())

    def test_certificate_first_delete_archives_and_revokes_identity(self):
        session_id, _ = self.vpn()
        cert = OpenVpnSession.objects.get(pk=session_id).certificate
        self.ok(f"devices/{cert.device_id}", method="DELETE", status=204)
        cert.refresh_from_db()
        self.assertIsNotNone(cert.revoked_at)
        self.assertIsNotNone(Device.objects.get(pk=cert.device_id).deleted_at)
        self.assertEqual(self.api(f"devices/{cert.device_id}/openvpn")[0], 404)
        self.assertEqual(self.api(f"devices/{cert.device_id}", method="DELETE")[0], 404)
        self.assert_ledger()

    def test_actual_http_delete_and_certificate_issuance_race_has_no_active_orphan(
        self,
    ):
        first = self.sync_data()
        self.assertEqual(self.node("openvpn/sync", first)[0], 200)
        self.sync(applied_request_id=first["request_id"])
        device = self.ok("devices", {"name": "Actual HTTP race"}, status=201)
        csr = certificate_request()
        results = self.parallel(
            lambda i: self.api(
                f"devices/{device['id']}" if i == 0 else f"devices/{device['id']}/openvpn",
                None if i == 0 else {"csr": csr},
                method="DELETE" if i == 0 else "PUT",
            ),
            count=2,
        )
        self.assertEqual(results[0][0], 204, results)
        self.assertIn(results[1][0], (200, 404), results)
        self.assertFalse(Device.objects.filter(pk=device["id"], deleted_at__isnull=True).exists())
        self.assertFalse(
            OpenVpnCertificate.objects.filter(
                device_id=device["id"], revoked_at__isnull=True
            ).exists()
        )

    def test_concurrent_order_creation_uses_one_snapshot_and_request_id(self):
        payload = dict(plan_id=self.plan["id"], request_id=str(uuid.uuid4()))
        results = self.parallel(lambda _: self.api("orders", payload))
        self.assertEqual(sorted(status for status, _ in results), [200] * 7 + [201])
        self.assertEqual(len({data["order"]["id"] for _, data in results}), 1)
        order = Order.objects.get(user=self.user, request_id=payload["request_id"])
        self.assertEqual(
            AuditEvent.objects.filter(object_id=order.pk, action="order.created").count(),
            1,
        )

    def test_concurrent_activation_credits_and_audits_exactly_once(self):
        order = self.order()
        before = AccountEntitlement.objects.get(user=self.user)
        results = self.parallel(
            lambda _: self.api(f"admin/orders/{order['id']}/activate", {}, admin=True)
        )
        self.assertEqual([status for status, _ in results], [200] * 8)
        after = self.assert_ledger()
        self.assertEqual(after.quota_bytes, 8192)
        self.assertEqual(after.valid_until, before.valid_until + timedelta(days=1))
        self.assertEqual(after.epoch, before.epoch)
        self.assertEqual(
            AuditEvent.objects.filter(
                object_id=order["id"], action="order.admin_activated"
            ).count(),
            1,
        )

    def test_activation_and_cancellation_race_has_one_atomic_outcome(self):
        order = self.order()
        results = self.parallel(
            lambda i: self.api(
                f"admin/orders/{order['id']}/activate" if i % 2 else f"orders/{order['id']}/cancel",
                {},
                admin=bool(i % 2),
            )
        )
        self.assertTrue(all(status in (200, 409) for status, _ in results), results)
        record = Order.objects.get(pk=order["id"])
        self.assertIn(record.status, ("activated", "cancelled"))
        self.assertEqual(
            self.assert_ledger().quota_bytes,
            8192 if record.status == "activated" else 4096,
        )
        actions = AuditEvent.objects.filter(object_id=record.pk)
        self.assertEqual(
            actions.filter(action="order.admin_activated").count(),
            int(record.status == "activated"),
        )
        self.assertEqual(
            actions.filter(action="order.cancelled").count(),
            int(record.status == "cancelled"),
        )

    def test_concurrent_device_creation_cannot_exceed_account_cap(self):
        results = self.parallel(lambda i: self.api("devices", {"name": f"Device {i}"}))
        self.assertEqual(sorted(status for status, _ in results), [201] * 2 + [409] * 6)
        self.assertEqual(Device.objects.filter(user=self.user, deleted_at__isnull=True).count(), 2)

    def test_concurrent_source_ips_share_one_account_slot(self):
        second = self.ok("credentials", {"name": "Second"}, status=201)
        results = self.parallel(
            lambda i: self.node(
                "proxy/auth",
                dict(
                    username=self.username if i % 2 else second["username"],
                    password=self.password if i % 2 else second["secret"],
                    source_ip=f"192.0.2.{i + 1}",
                ),
            )
        )
        self.assertEqual(sorted(status for status, _ in results), [200] + [409] * 7)
        active = ProxyConnection.objects.filter(
            credential__user=self.user, expires_at__gt=timezone.now()
        )
        self.assertEqual(active.values("source_ip").distinct().count(), 1)

    def test_concurrent_copied_certificate_admission_keeps_one_live_session(self):
        first, _ = self.vpn()
        certificate = OpenVpnSession.objects.get(pk=first).certificate
        self.assertEqual(
            self.node(
                "openvpn/close",
                dict(
                    instance_id=self.instance,
                    session_id=first,
                    disconnected=True,
                    client_id=OpenVpnSession.objects.get(pk=first).client_id,
                ),
            )[0],
            200,
        )
        base = type(self).client_id
        type(self).client_id += 8
        tickets = [self.http_vpn_ticket(certificate.pk) for _ in range(8)]
        results = self.parallel(
            lambda i: self.node(
                "openvpn/admit",
                dict(
                    instance_id=self.instance,
                    session_id=secrets.token_hex(16),
                    client_id=base + i + 1,
                    device_id=certificate.device_id,
                    serial=certificate.pk,
                    source_ip=f"192.0.2.{i + 1}",
                    key_id=0,
                    username=tickets[i]["username"],
                    password=tickets[i]["password"],
                ),
            )
        )
        self.assertEqual(sorted(status for status, _ in results), [200] + [409] * 7)
        self.assertEqual(
            OpenVpnSession.objects.filter(
                certificate=certificate, expires_at__gt=timezone.now()
            ).count(),
            1,
        )
        self.assert_ledger()

    def test_concurrent_identical_debit_retries_only_charge_once(self):
        data = self.debit_data(self.proxy(), count=1024)
        results = self.parallel(lambda _: self.node("proxy/debit", data))
        self.assertEqual([status for status, _ in results], [200] * 8)
        self.assertTrue(all(result == results[0] for result in results))
        self.assertEqual(self.assert_ledger().upload_bytes, 1024)
        self.assertEqual(UsageEvent.objects.filter(user=self.user).count(), 1)

    def test_parallel_distinct_upload_download_debits_consume_exact_partial_tail(self):
        session_id = self.proxy()
        results = self.parallel(
            lambda i: self.node(
                "proxy/debit",
                self.debit_data(session_id, direction="upload" if i % 2 else "download"),
            )
        )
        self.assertTrue(all(status in (200, 403) for status, _ in results), results)
        accepted = [result["accepted_bytes"] for status, result in results if status == 200]
        self.assertEqual(sum(accepted), 4096)
        self.assertIn(596, accepted)
        account = self.assert_ledger()
        self.assertEqual(account.upload_bytes + account.download_bytes, 4096)

    def test_vpn_reservation_and_parallel_proxy_debits_never_double_spend(self):
        session_id = self.proxy()
        _, grant = self.vpn()
        self.assertEqual(grant["bytes"], 2048)
        results = self.parallel(lambda _: self.node("proxy/debit", self.debit_data(session_id)))
        self.assertTrue(all(status in (200, 403) for status, _ in results), results)
        self.assertEqual(
            sum(data["accepted_bytes"] for status, data in results if status == 200),
            2048,
        )
        account = self.assert_ledger()
        self.assertEqual((account.upload_bytes, account.reserved_bytes), (2048, 2048))

    def test_new_vpn_reservation_races_proxy_debits_under_one_shared_budget(self):
        proxy_session = self.proxy()
        vpn_session, initial = self.vpn()
        # Return the initial unused reservation, leaving a live identity but no
        # escrow. The next wave races a new VPN grant against fresh Proxy debits.
        self.sync(settlements=[dict(id=initial["id"], upload_bytes=0, download_bytes=0)])
        self.assertEqual(self.assert_ledger().reserved_bytes, 0)
        results = self.parallel(
            lambda i: (
                self.node("openvpn/sync", self.sync_data(sessions=[vpn_session]))
                if i == 0
                else self.node("proxy/debit", self.debit_data(proxy_session))
            )
        )
        self.assertEqual(results[0][0], 200, results[0])
        self.assertTrue(all(status in (200, 403) for status, _ in results[1:]), results)
        granted = sum(grant["bytes"] for grant in results[0][1]["grants"])
        debited = sum(data["accepted_bytes"] for status, data in results[1:] if status == 200)
        self.assertEqual(granted + debited, 4096)
        account = self.assert_ledger()
        self.assertEqual((account.upload_bytes, account.reserved_bytes), (debited, granted))

    def test_concurrent_sync_retry_settles_and_reserves_once(self):
        session_id, grant = self.vpn()
        payload = self.sync_data(
            sessions=[session_id],
            settlements=[
                dict(
                    id=grant["id"],
                    upload_bytes=300,
                    download_bytes=500,
                    unconfirmed_bytes=40,
                )
            ],
        )
        results = self.parallel(lambda _: self.node("openvpn/sync", payload))
        self.assertEqual([status for status, _ in results], [200] * 8)
        self.assertTrue(all(result == results[0] for result in results))
        account = self.assert_ledger()
        self.assertEqual(
            (account.upload_bytes, account.download_bytes, account.unconfirmed_bytes),
            (300, 500, 40),
        )
        self.assertEqual(UsageEvent.objects.filter(user=self.user).count(), 1)

    def test_invalid_second_settlement_rolls_back_first_and_reservations(self):
        session_id, first = self.vpn()
        second = self.sync(sessions=[session_id])["grants"][0]
        before = self.assert_ledger()
        status, _ = self.node(
            "openvpn/sync",
            self.sync_data(
                settlements=[
                    dict(id=first["id"], upload_bytes=100, download_bytes=0),
                    dict(
                        id=second["id"],
                        upload_bytes=second["bytes"] + 1,
                        download_bytes=0,
                    ),
                ]
            ),
        )
        self.assertEqual(status, 422)
        after = self.assert_ledger()
        self.assertEqual(after.reserved_bytes, before.reserved_bytes)
        self.assertEqual(UsageEvent.objects.filter(user=self.user).count(), 0)
        self.assertEqual(OpenVpnLease.objects.get(pk=first["id"]).state, "active")

    def test_expired_lease_late_report_is_uncertain_once_without_refund(self):
        _, grant = self.vpn()
        OpenVpnLease.objects.filter(pk=grant["id"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        report = dict(id=grant["id"], upload_bytes=100, download_bytes=50)
        self.sync(settlements=[report])
        self.sync(settlements=[report])
        account = self.assert_ledger()
        self.assertEqual(
            (
                account.upload_bytes,
                account.download_bytes,
                account.unconfirmed_bytes,
                account.reserved_bytes,
            ),
            (0, 0, grant["bytes"], 0),
        )
        self.assertEqual(UsageEvent.objects.filter(user=self.user).count(), 1)
        self.assertEqual(OpenVpnLease.objects.get(pk=grant["id"]).state, "forfeit")

    def test_old_cycle_settlement_does_not_debit_new_cycle_or_erase_history(self):
        _, grant = self.vpn()
        old = AccountEntitlement.objects.get(user=self.user)
        AccountEntitlement.objects.filter(user=self.user).update(
            valid_until=timezone.now() - timedelta(seconds=1)
        )
        self.renew()
        self.sync(settlements=[dict(id=grant["id"], upload_bytes=100, download_bytes=50)])
        account = self.assert_ledger()
        self.assertNotEqual(account.epoch, old.epoch)
        self.assertEqual(
            (account.upload_bytes, account.download_bytes, account.reserved_bytes),
            (0, 0, 0),
        )
        event = UsageEvent.objects.get(user=self.user, event_id="vpn:" + grant["id"])
        self.assertEqual(
            (event.epoch, event.upload_bytes, event.download_bytes),
            (old.epoch, 100, 50),
        )

    def test_invalid_debits_and_conflicting_retry_never_mutate_usage(self):
        session_id = self.proxy()
        for invalid in (True, -1, 0, 1.5, 16385):
            status, _ = self.node("proxy/debit", self.debit_data(session_id, count=invalid))
            self.assertEqual(status, 422)
        data = self.debit_data(session_id, count=100)
        self.assertEqual(self.node("proxy/debit", data)[0], 200)
        self.assertEqual(self.node("proxy/debit", data | {"bytes": 101})[0], 409)
        self.assertEqual(self.assert_ledger().upload_bytes, 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
