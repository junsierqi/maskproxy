"""Real manager/SQLite harness; node readiness and policy application are fixtures."""

import secrets
import sys
import threading
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

# Reuse the established isolated server, private database/PKI and owner API
# helpers. Import the module, not its TestCase into the caller's test namespace.
import accounting_test as backend  # noqa: E402
import test_profiles as profile_fixture  # noqa: E402
from control.models import OpenVpnNode  # noqa: E402
from django.utils import timezone  # noqa: E402
from maskproxy_device.profiles import parse_profile  # noqa: E402
from maskproxy_device.transport import ControlClient  # noqa: E402


class SoftwareSigner:
    """Explicit software fixture. Never advertise it as a protected test key."""

    key_protection = "software"

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public_key_pem = (
            self.key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode()
        )
        self.calls = 0

    def sign(self, message):
        self.calls += 1
        return self.key.sign(message, ec.ECDSA(hashes.SHA256()))


class ManagerFixture:
    @staticmethod
    def start():
        backend.AccountingTests.setUpClass()

    @staticmethod
    def stop():
        backend.AccountingTests.tearDownClass()

    def __init__(self):
        case = backend.AccountingTests(methodName="runTest")
        case.user = backend.User.objects.create_user(f"proof-{uuid.uuid4()}@example.com")
        case.token = backend.session(case.user)
        case.plan = case.ok(
            "admin/plans",
            dict(
                name="Proof fixture",
                price_minor=0,
                quota_bytes=8192,
                duration_days=1,
                max_devices=2,
                max_credentials=2,
                max_proxy_ips=1,
                rate_limit_kbps=128,
            ),
            admin=True,
            status=201,
        )["plan"]
        case.renew()
        first = case.sync_data()
        status, _ = case.node("openvpn/sync", first)
        if status != 200:
            raise AssertionError("Node policy fixture failed")
        case.sync(applied_request_id=first["request_id"])
        device = case.ok("devices", {"name": "Proof fixture"}, status=201)
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "client fixture")]))
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode()
        )
        value = case.ok(f"devices/{device['id']}/openvpn", {"csr": csr}, method="PUT")
        ca = x509.load_pem_x509_certificate(value["ca_certificate_pem"].encode())
        cert = x509.load_pem_x509_certificate(value["certificate_pem"].encode())
        host, port = value["endpoint"].rsplit(":", 1)
        self.configuration = profile_fixture.browser_export(
            ca, cert, key, host=host, port=int(port)
        )
        self.profile = parse_profile(self.configuration)
        self.case, self.device = case, device
        self.before = self.account()
        self.ready_lock = threading.Lock()

    def account(self):
        return backend.AccountEntitlement.objects.filter(user=self.case.user).values().get()

    def ready(self):
        # No daemon or firewall exists in this fixture. Only keep the already
        # acknowledged synthetic node fresh while testing actual proof APIs.
        with self.ready_lock:
            now = timezone.now()
            OpenVpnNode.objects.filter(pk="primary").update(updated_at=now, ready_at=now)

    def control(self):
        fixture = self

        class ReadyControl(ControlClient):
            def post(self, operation, payload):
                fixture.ready()
                return super().post(operation, payload)

        return ReadyControl(f"http://127.0.0.1:{self.case.port}")

    def unbind(self, binding):
        return self.case.ok(
            f"devices/{self.profile.device_id}/binding/unbind",
            {"binding_id": binding.id},
        )

    def apply_fence_fixture(self):
        first = self.case.sync_data()
        status, _ = self.case.node("openvpn/sync", first)
        if status != 200:
            raise AssertionError("Policy fixture failed")
        self.case.sync(applied_request_id=first["request_id"])

    def approve(self, key_hash):
        path = f"devices/{self.profile.device_id}/binding"
        state = self.case.ok(path)
        return self.case.ok(
            path + "/approve",
            dict(
                serial=self.profile.serial,
                generation=state["generation"],
                approval_revision=state["approval_revision"],
                public_key_hash=key_hash,
            ),
        )

    def revoke(self):
        return self.case.ok(
            f"devices/{self.profile.device_id}/openvpn/revoke",
            {"serial": self.profile.serial},
        )

    def ticket_rows(self):
        return backend.DeviceAuthTicket.objects.filter(certificate_id=self.profile.serial)

    def new_alias(self):
        return "maskproxy-device-v1-" + secrets.token_hex(32)
