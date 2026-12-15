"""Native OpenVPN + Proxy acceptance in disposable Linux network namespaces."""

import base64
import concurrent.futures
import json
import os
import re
import secrets
import select
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from datetime import timedelta
from pathlib import Path


def child():
    mode = sys.argv[1]
    if mode == "--echo":

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                payload, connection = self.request
                connection.sendto(payload, self.client_address)

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                try:
                    while data := self.request.recv(65536):
                        self.request.sendall(data)
                except OSError:
                    pass

        class TCPServer(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        port = int(sys.argv[2])
        udp = socketserver.UDPServer(("0.0.0.0", port), UDP)
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        with TCPServer(("0.0.0.0", port), TCP) as tcp:
            tcp.serve_forever()
    elif mode in ("--probe", "--probe6"):
        host, port, count, length = sys.argv[2:6]
        successful = 0
        with socket.socket(
            socket.AF_INET6 if mode == "--probe6" else socket.AF_INET, socket.SOCK_DGRAM
        ) as connection:
            if len(sys.argv) > 6:
                connection.bind((sys.argv[6], 0))
            connection.settimeout(0.15)
            for _ in range(int(count)):
                payload = b"v" * int(length)
                try:
                    connection.sendto(payload, (host, int(port)))
                    successful += connection.recv(65536) == payload
                except OSError:
                    pass
                time.sleep(0.02)
        print(successful)
    elif mode == "--sequence":
        from traffic_probe import udp_probe

        result = udp_probe(
            sys.argv[2], int(sys.argv[3]), duration=float(sys.argv[4]), interval=float(sys.argv[5])
        )
        print(
            json.dumps(
                {key: result[key] for key in ("sent", "received", "duplicates", "invalid", "late")}
            )
        )
    elif mode == "--echo6":

        class UDP6(socketserver.UDPServer):
            address_family = socket.AF_INET6

            def server_bind(self):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                super().server_bind()

        class Echo6(socketserver.BaseRequestHandler):
            def handle(self):
                payload, connection = self.request
                connection.sendto(payload, self.client_address)

        with UDP6(("::", int(sys.argv[2])), Echo6) as udp:
            udp.serve_forever()
    elif mode == "--proxy":
        data = json.load(sys.stdin)
        with socket.create_connection(("127.0.0.1", 1080), timeout=4) as connection:
            auth = base64.b64encode(
                (data["username"] + ":" + data["password"]).encode()
            )
            connection.sendall(
                b"CONNECT 198.18.0.2:17000 HTTP/1.1\r\nProxy-Authorization: Basic "
                + auth
                + b"\r\n\r\n"
            )
            header = b""
            while not header.endswith(b"\r\n\r\n"):
                part = connection.recv(1)
                if not part:
                    raise RuntimeError("Proxy refused")
                header += part
            if not header.startswith(b"HTTP/1.1 200"):
                raise RuntimeError("Proxy refused")
            connection.sendall(b"shared-budget")
            if connection.recv(13) != b"shared-budget":
                raise RuntimeError("Proxy echo failed")
            print("ok")
    elif mode in ("--delete-device", "--owner-device-action"):
        import http.cookiejar
        import urllib.request

        data = json.load(sys.stdin)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )
        headers = {"Content-Type": "application/json", "X-Maskproxy-Request": "1"}
        login = urllib.request.Request(
            "http://127.0.0.1:18081/api/v1/auth/login",
            data=json.dumps(
                dict(email=data["email"], password=data["password"])
            ).encode(),
            headers=headers,
        )
        with opener.open(login, timeout=5) as response:
            assert response.status == 200
        if mode == "--delete-device":
            delete = urllib.request.Request(
                "http://127.0.0.1:18081/api/v1/devices/" + data["device_id"],
                headers=headers, method="DELETE",
            )
            with opener.open(delete, timeout=5) as response:
                assert response.status == 204
            print("deleted")
        else:
            assert data["action"] in ("binding/unbind", "binding/approve")
            payload = ({"binding_id": data["binding_id"]} if data["action"] == "binding/unbind"
                       else data["approval"])
            request = urllib.request.Request(
                "http://127.0.0.1:18081/api/v1/devices/" + data["device_id"] + "/" + data["action"],
                data=json.dumps(payload).encode(), headers=headers,
            )
            with opener.open(request, timeout=5) as response:
                assert response.status == 200
                print(response.read().decode())
    else:
        return False
    return True


if len(sys.argv) > 1 and sys.argv[1].startswith("--") and child():
    sys.exit(0)

ROOT = Path(__file__).resolve().parents[1]
TEMP = tempfile.TemporaryDirectory(prefix="maskproxy-openvpn-")
WORK = Path(TEMP.name)
os.environ.update(
    DJANGO_SETTINGS_MODULE="maskproxy_manager.settings",
    MASKPROXY_DATABASE=str(WORK / "control.sqlite3"),
    MASKPROXY_DATA_DIR=str(WORK / "data"),
    MASKPROXY_NODE_TOKEN=secrets.token_hex(32),
    MASKPROXY_SECRET_KEY=secrets.token_hex(32),
    NO_PROXY="127.0.0.1,localhost",
    no_proxy="127.0.0.1,localhost",
)
sys.path.insert(0, str(ROOT / "manager"))
import django  # noqa: E402

django.setup()
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.db import connections, transaction  # noqa: E402
from django.db.models import Sum  # noqa: E402
from django.utils import timezone  # noqa: E402
from control import device_registration, pki  # noqa: E402
from control.commerce import (
    activate_order,
    create_order,
    save_plan,
    entitlement_json,
)  # noqa: E402
from control.models import (
    AccountEntitlement,
    Device,
    DeviceAuthTicket,
    DeviceSwitch,
    User,
    ProxyCredential,
    OpenVpnNode,
    OpenVpnPeer,
    OpenVpnCertificate,
    OpenVpnSession,
    OpenVpnLease,
    UsageEvent,
)  # noqa: E402
from control.openvpn_service import profile, sync_openvpn  # noqa: E402
from control.security import digest  # noqa: E402


def command(args, *, text=None):
    result = subprocess.run(
        args, input=text, text=True, capture_output=True, timeout=40
    )
    if result.returncode:
        raise RuntimeError(str(args[:4]) + ": " + result.stderr[-2000:])
    return result.stdout


class OpenVpnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("Requires native Linux root/CAP_NET_ADMIN")
        cls.processes, cls.logs, cls.namespaces = [], [], []
        cls.addClassCleanup(cls.cleanup)
        call_command("migrate", verbosity=0)
        pki.initialize(pki.pki_directory())
        cls.admin = User.objects.create_superuser(
            "admin@example.com", "isolated admin password"
        )
        cls.plan = save_plan(
            cls.admin,
            dict(
                name="OpenVPN",
                price_minor=0,
                quota_bytes=65536,
                duration_days=30,
                max_devices=3,
                max_credentials=3,
                rate_limit_kbps=10000,
            ),
        )
        suffix = secrets.token_hex(3)
        cls.server, cls.client, cls.second, cls.router = [
            "mop" + label + suffix for label in "scdr"
        ]
        for namespace in (cls.server, cls.client, cls.second, cls.router):
            command(["ip", "netns", "add", namespace])
            cls.namespaces.append(namespace)
            cls.run_in(namespace, ["ip", "link", "set", "lo", "up"])
        cls.veth(cls.server, "in0", "192.0.2.1/24", cls.client, "eth0", "192.0.2.2/24")
        cls.veth(cls.server, "in1", "192.0.3.1/24", cls.second, "eth0", "192.0.3.2/24")
        cls.veth(
            cls.server, "out0", "198.18.0.1/24", cls.router, "eth0", "198.18.0.2/24"
        )
        cls.run_in(
            cls.second, ["ip", "route", "add", "192.0.2.0/24", "via", "192.0.3.1"]
        )
        cls.run_in(cls.server, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        cls.run_in(cls.server, ["sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1"])
        for ns, interface, address in (
            (cls.server, "in0", "2001:db8:1::1/64"),
            (cls.client, "eth0", "2001:db8:1::2/64"),
            (cls.server, "out0", "2001:db8:2::1/64"),
            (cls.router, "eth0", "2001:db8:2::2/64"),
        ):
            cls.run_in(
                ns, ["ip", "-6", "address", "add", address, "dev", interface, "nodad"]
            )
        cls.run_in(
            cls.client, ["ip", "-6", "route", "add", "default", "via", "2001:db8:1::1"]
        )
        cls.run_in(
            cls.router, ["ip", "-6", "route", "add", "default", "via", "2001:db8:2::1"]
        )
        cls.control = cls.spawn(
            cls.server,
            [
                sys.executable,
                str(ROOT / "manager/manage.py"),
                "serve",
                "--api-only",
                "--port",
                "18081",
            ],
            "manager",
        )
        cls.spawn(
            cls.router,
            [sys.executable, str(Path(__file__).resolve()), "--echo", "17000"],
            "echo",
        )
        cls.spawn(
            cls.router,
            [sys.executable, str(Path(__file__).resolve()), "--echo6", "17000"],
            "echo6",
        )
        cls.spawn(
            cls.server,
            [sys.executable, str(Path(__file__).resolve()), "--echo", "17001"],
            "host",
        )
        cls.spawn(
            cls.second,
            [sys.executable, str(Path(__file__).resolve()), "--echo", "17002"],
            "peer",
        )
        cls.config = WORK / "openvpn.json"
        config = dict(
            interface="mpov0",
            egress_interface="out0",
            server_address="10.78.0.1/24",
            endpoint="192.0.2.1:1194",
            listen_host="192.0.2.1",
            listen_port=1194,
            ca_file=str(pki.pki_directory() / "ca.crt"),
            certificate_file=str(pki.pki_directory() / "server.crt"),
            private_key_file=str(pki.pki_directory() / "server.key"),
            control_url="http://127.0.0.1:18081",
            node_token=os.environ["MASKPROXY_NODE_TOKEN"],
            allow_private=True,
            nat=True,
        )
        cls.config.write_text(json.dumps(config))
        cls.config.chmod(0o600)
        cls.agent = cls.start_agent()
        cls.wait_node()
        proxy = WORK / "proxy.json"
        proxy.write_text(
            json.dumps(
                dict(
                    port=1080,
                    control_url=config["control_url"],
                    node_token=config["node_token"],
                    allow_private=True,
                )
            )
        )
        proxy.chmod(0o600)
        cls.spawn(
            cls.server,
            [str(ROOT / "build/linux/backend/maskproxy-node"), str(proxy)],
            "proxy",
        )
        time.sleep(0.5)

    @classmethod
    def run_in(cls, namespace, args, text=None):
        return command(["ip", "netns", "exec", namespace, *args], text=text)

    @classmethod
    def veth(cls, left, left_name, left_ip, right, right_name, right_ip):
        a, b = "ma" + secrets.token_hex(3), "mb" + secrets.token_hex(3)
        command(["ip", "link", "add", a, "type", "veth", "peer", "name", b])
        command(["ip", "link", "set", a, "netns", left])
        command(["ip", "link", "set", b, "netns", right])
        for ns, old, new, address in (
            (left, a, left_name, left_ip),
            (right, b, right_name, right_ip),
        ):
            cls.run_in(ns, ["ip", "link", "set", old, "name", new])
            cls.run_in(ns, ["ip", "address", "add", address, "dev", new])
            cls.run_in(ns, ["ip", "link", "set", new, "up"])

    @classmethod
    def spawn(cls, namespace, args, label, private_input=None):
        log_path = WORK / (label + "-" + secrets.token_hex(3) + ".log")
        output = log_path.open("w")
        cls.logs.append(output)
        process = subprocess.Popen(
            ["ip", "netns", "exec", namespace, *args],
            stdout=output,
            stderr=subprocess.STDOUT,
            env=os.environ.copy(),
            stdin=subprocess.PIPE if private_input is not None else None,
        )
        if private_input is not None:
            process.stdin.write(json.dumps(private_input).encode())
            process.stdin.close()
        process.log_path = log_path
        cls.processes.append(process)
        return process

    @classmethod
    def start_agent(cls):
        return cls.spawn(
            cls.server,
            [sys.executable, str(ROOT / "nodes/openvpn/agent.py"), str(cls.config)],
            "agent",
        )

    @classmethod
    def wait_node(cls):
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if cls.agent.poll() is not None:
                raise RuntimeError(
                    "Agent exited: " + cls.agent.log_path.read_text()[-5000:]
                )
            if OpenVpnNode.objects.filter(
                ready_at__gte=timezone.now() - timedelta(seconds=3)
            ).exists():
                return
            time.sleep(0.1)
        raise RuntimeError(
            "OpenVPN node not ready: " + cls.agent.log_path.read_text()[-5000:]
        )

    @classmethod
    def stop_process(cls, process):
        if process.poll() is None:
            os.kill(process.pid, signal.SIGCONT)
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    @classmethod
    def cleanup(cls):
        for process in reversed(cls.processes):
            cls.stop_process(process)
        for namespace in reversed(cls.namespaces):
            subprocess.run(["ip", "netns", "delete", namespace], capture_output=True)
        for output in cls.logs:
            output.close()
        connections.close_all()

    def setUp(self):
        self.clients = []
        self.identities = {}
        self.user = User.objects.create_user(
            str(uuid.uuid4()) + "@example.com", "isolated user password"
        )
        self.renew()
        self.device = Device.objects.create(user=self.user, name="Linux")
        self.client_config, self.serial = self.configuration(self.device)

    def tearDown(self):
        for process in self.clients:
            self.stop_process(process)
            log = process.log_path.read_text()
            self.assertFalse("BEGIN PRIVATE KEY" in log, "Client fixture exposed a private key")
            possible = set(re.findall(r"\b[a-f0-9]{64}\b", log))
            self.assertFalse(
                DeviceAuthTicket.objects.filter(secret_hash__in=[digest(value) for value in possible]).exists(),
                "Client fixture exposed a plaintext device ticket",
            )
        time.sleep(0.3)

    def renew(self):
        order, _ = create_order(self.user, self.plan.pk, str(uuid.uuid4()))
        activate_order(self.admin, order.pk)

    def configuration(self, device):
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(pki.name(device.pk))
            .sign(key, hashes.SHA256())
        )
        public = profile(
            self.user, device.pk, csr.public_bytes(serialization.Encoding.PEM).decode()
        )
        path = WORK / (device.pk + ".ovpn")
        path.write_text(
            "client\ndev tun0\nproto udp\nremote 192.0.2.1 1194\nnobind\n"
            "remote-cert-tls server\nverify-x509-name maskproxy-server name\ntls-version-min 1.2\n"
            "allow-compression no\ntun-mtu 1280\nconnect-retry 1 2\nauth-retry nointeract\n"
            "route-noexec\npull-filter ignore dhcp-option\nverb 3\n<ca>\n"
            + public["ca_certificate_pem"]
            + "</ca>\n<cert>\n"
            + public["certificate_pem"]
            + "</cert>\n<key>\n"
            + pki.key_pem(key).decode()
            + "</key>\n"
        )
        path.chmod(0o600)
        device_key = ec.generate_private_key(ec.SECP256R1())
        self.register_key(path, device, key, device_key, public["serial"])
        return path, public["serial"]

    def register_key(self, path, device, key, device_key, serial):
        data = dict(
            device_id=device.pk, serial=serial, purpose="enroll",
            public_key=device_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode(),
            label="Native test fixture", platform="linux", key_protection="software",
        )
        challenge = device_registration.registration_challenge(data)
        message = b"maskproxy-device-proof-v1\n" + challenge["challenge"].encode("ascii")
        binding = device_registration.enroll_device(dict(
            challenge=challenge["challenge"],
            profile_signature=base64.b64encode(key.sign(message, ec.ECDSA(hashes.SHA256()))).decode(),
            device_signature=base64.b64encode(device_key.sign(message, ec.ECDSA(hashes.SHA256()))).decode(),
        ))["binding"]
        self.identities[serial] = dict(
            control_url="http://127.0.0.1:18081/api/v1", device_id=device.pk,
            serial=serial, device_key=pki.key_pem(device_key).decode(), binding_id=binding["id"],
        )
        return self.identities[serial]

    def start_client(self, namespace=None, config=None, wait=True, registered=True):
        namespace = namespace or self.client
        configuration = config or self.client_config
        if registered:
            pem = re.search(r"<cert>\s*(.*?)\s*</cert>", configuration.read_text(), re.S).group(1)
            serial = format(x509.load_pem_x509_certificate(pem.encode()).serial_number, "x")
            process = self.spawn(
                self.server,
                [sys.executable, str(ROOT / "tests/openvpn_client_fixture.py")],
                "client", private_input=self.identities[serial] | dict(config=str(configuration), namespace=namespace),
            )
        else:
            process = self.spawn(
                namespace, ["openvpn", "--config", str(configuration), "--disable-dco"], "client",
            )
        self.clients.append(process)
        if wait:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if "Initialization Sequence Completed" in process.log_path.read_text():
                    self.run_in(
                        namespace,
                        ["ip", "route", "replace", "198.18.0.0/24", "dev", "tun0"],
                    )
                    time.sleep(1.2)
                    return process
                if process.poll() is not None:
                    break
                time.sleep(0.1)
            raise RuntimeError(
                "Client not connected: " + process.log_path.read_text()[-5000:]
            )
        return process

    def probe(self, namespace=None, count=3, length=128, host="198.18.0.2", port=17000):
        return int(
            self.run_in(
                namespace or self.client,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--probe",
                    host,
                    str(port),
                    str(count),
                    str(length),
                ],
            ).strip()
        )

    def test_a_real_encrypted_tunnel_and_proxy_share_account_budget(self):
        self.start_client()
        self.assertGreater(self.probe(), 0)
        password = secrets.token_hex(32)
        credential = ProxyCredential.objects.create(
            user=self.user,
            name="Proxy",
            username="mp_" + secrets.token_hex(8),
            secret_hash=digest(password),
        )
        result = self.run_in(
            self.server,
            [sys.executable, str(Path(__file__).resolve()), "--proxy"],
            text=json.dumps(dict(username=credential.username, password=password)),
        )
        self.assertEqual(result.strip(), "ok")
        time.sleep(1.2)
        state = entitlement_json(self.user)
        self.assertGreater(state["upload_bytes"], 13)
        self.assertGreater(state["download_bytes"], 13)
        self.assertLessEqual(
            state["used_bytes"] + state["reserved_bytes"], state["quota_bytes"]
        )
        for protocol in ("vpn", "proxy"):
            self.assertTrue(
                UsageEvent.objects.filter(
                    user=self.user, protocol=protocol, upload_bytes__gt=0
                ).exists()
            )

    def test_b_copied_certificate_cannot_open_second_vpn_session(self):
        self.start_client()
        duplicate = self.start_client(namespace=self.second, wait=False)
        deadline = time.monotonic() + 8
        while (
            time.monotonic() < deadline
            and "AUTH_FAILED" not in duplicate.log_path.read_text()
        ):
            time.sleep(0.1)
        self.assertIn("AUTH_FAILED", duplicate.log_path.read_text())
        self.assertNotIn(
            "Initialization Sequence Completed", duplicate.log_path.read_text()
        )
        self.assertEqual(
            OpenVpnSession.objects.filter(
                certificate_id=self.serial, expires_at__gt=timezone.now()
            ).count(),
            1,
        )
        self.assertGreater(self.probe(), 0)

    def owner_unbind(self, binding_id):
        result = self.run_in(
            self.server,
            [sys.executable, str(Path(__file__).resolve()), "--owner-device-action"],
            text=json.dumps(dict(
                email=self.user.email, password="isolated user password", device_id=self.device.pk,
                action="binding/unbind", binding_id=binding_id,
            )),
        )
        state = json.loads(result)
        self.assertEqual(state["state"], "revoking")
        return state

    def wait_switch(self):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            if not DeviceSwitch.objects.filter(device=self.device, completed_at__isnull=True).exists():
                return
            time.sleep(0.1)
        self.fail("Actual server closure/address fence not completed")

    def owner_approve(self, key):
        self.device.refresh_from_db()
        state = device_registration.device_binding_state(self.device)
        fingerprint = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        digest = hashes.Hash(hashes.SHA256())
        digest.update(fingerprint)
        result = self.run_in(
            self.server,
            [sys.executable, str(Path(__file__).resolve()), "--owner-device-action"],
            text=json.dumps(dict(
                email=self.user.email, password="isolated user password", device_id=self.device.pk,
                action="binding/approve", approval=dict(
                    serial=self.serial, generation=state["generation"],
                    approval_revision=state["approval_revision"],
                    public_key_hash=digest.finalize().hex(),
                ),
            )),
        )
        return json.loads(result)

    def profile_private_key(self):
        pem = re.search(r"<key>\s*(.*?)\s*</key>", self.client_config.read_text(), re.S).group(1)
        return serialization.load_pem_private_key(pem.encode(), password=None)

    def test_p_bare_copied_profile_is_denied_even_when_registered_device_is_offline(self):
        log_start = len(self.agent.log_path.read_text())
        copied = self.start_client(namespace=self.second, wait=False, registered=False)
        end = time.monotonic() + 8
        denial = "Auth Username/Password was not provided by peer"
        while time.monotonic() < end and denial not in self.agent.log_path.read_text()[log_start:]:
            time.sleep(0.1)
        # Standard2.6.19 rejects a missing user/pass before management admission;
        # it does not send the later management-deny AUTH_FAILED message.
        self.assertIn(denial, self.agent.log_path.read_text()[log_start:])
        self.assertIn("VERIFY OK: depth=0", copied.log_path.read_text())
        self.assertNotIn("Initialization Sequence Completed", copied.log_path.read_text())
        self.assertFalse(OpenVpnSession.objects.filter(certificate_id=self.serial).exists())
        self.start_client()
        self.assertGreater(self.probe(), 0)

    def test_q_owner_switch_a_b_a_preserves_same_profile_and_old_device_cannot_forward(self):
        original = self.identities[self.serial].copy()
        before = entitlement_json(self.user)
        address = OpenVpnPeer.objects.get(device=self.device).address
        first_client = self.start_client()
        self.assertGreater(self.probe(), 0)
        self.owner_unbind(original["binding_id"])
        key_b = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(Exception) as raised:
            self.register_key(self.client_config, self.device, self.profile_private_key(), key_b, self.serial)
        self.assertEqual(getattr(raised.exception, "code", None), "device_switch_pending")
        self.wait_switch()
        self.assertFalse(OpenVpnSession.objects.filter(certificate_id=self.serial, disconnected_at__isnull=True).exists())
        with self.assertRaises(Exception) as raised:
            self.register_key(self.client_config, self.device, self.profile_private_key(), key_b, self.serial)
        self.assertEqual(getattr(raised.exception, "code", None), "device_owner_approval_required")
        self.owner_approve(key_b)
        second = self.register_key(self.client_config, self.device, self.profile_private_key(), key_b, self.serial)
        self.start_client(namespace=self.second)
        self.assertGreater(self.probe(namespace=self.second), 0)
        self.assertEqual(self.probe(), 0)
        self.assertIsNone(OpenVpnCertificate.objects.get(pk=self.serial).revoked_at)
        self.assertEqual(OpenVpnPeer.objects.get(device=self.device).address, address)
        self.owner_unbind(second["binding_id"])
        self.wait_switch()
        self.stop_process(first_client)
        key_a = serialization.load_pem_private_key(original["device_key"].encode(), password=None)
        self.owner_approve(key_a)
        self.register_key(self.client_config, self.device, self.profile_private_key(), key_a, self.serial)
        self.start_client()
        self.assertGreater(self.probe(), 0)
        self.assertEqual(self.probe(namespace=self.second), 0)
        after = entitlement_json(self.user)
        self.assertEqual((after["quota_bytes"], after["valid_until"]), (before["quota_bytes"], before["valid_until"]))
        self.assertGreaterEqual(after["used_bytes"], before["used_bytes"])

    def test_r_stopped_old_daemon_remains_pending_and_agent_death_kills_it_before_rebind(self):
        self.start_client()
        self.assertGreater(self.probe(), 0)
        state_path = self.config.with_suffix(self.config.suffix + ".state")
        identity = json.loads(state_path.read_text())["daemon"]
        descriptor = os.pidfd_open(identity["pid"], 0)
        try:
            self.assertIn(str(self.config.with_suffix(self.config.suffix + ".sock")), identity["argv"])
            signal.pidfd_send_signal(descriptor, signal.SIGSTOP, None, 0)
            self.owner_unbind(self.identities[self.serial]["binding_id"])
            time.sleep(0.7)
            self.assertTrue(DeviceSwitch.objects.filter(device=self.device, completed_at__isnull=True).exists())
            type(self).agent.kill()
            type(self).agent.wait(timeout=3)
            import select

            poller = select.poll()
            poller.register(descriptor, select.POLLIN)
            self.assertTrue(poller.poll(3000), "Stopped old OpenVPN survived Agent death")
        finally:
            os.close(descriptor)
        type(self).agent = self.start_agent()
        self.wait_node()
        self.wait_switch()
        replacement_key = ec.generate_private_key(ec.SECP256R1())
        self.owner_approve(replacement_key)
        self.register_key(self.client_config, self.device, self.profile_private_key(), replacement_key, self.serial)
        self.start_client(namespace=self.second)
        self.assertGreater(self.probe(namespace=self.second), 0)
        self.assertEqual(self.probe(), 0)

    def test_s_real_renegotiation_gets_new_ticket_with_stable_username(self):
        self.stop_process(self.agent)
        config = json.loads(self.config.read_text())
        config["reneg_seconds"] = 10
        self.config.write_text(json.dumps(config))
        try:
            type(self).agent = self.start_agent()
            self.wait_node()
            self.renew()
            self.start_client()
            self.assertGreater(self.probe(), 0)
            end = time.monotonic() + 25
            while time.monotonic() < end:
                time.sleep(0.3)
                self.probe(count=1)
            self.assertGreater(self.probe(), 0)
            keys = set(DeviceAuthTicket.objects.filter(certificate_id=self.serial, used_key_id__isnull=False).values_list("used_key_id", flat=True))
            self.assertGreaterEqual(len(keys), 2)
        finally:
            for process in self.clients:
                self.stop_process(process)
            self.stop_process(type(self).agent)
            config.pop("reneg_seconds")
            self.config.write_text(json.dumps(config))
            type(self).agent = self.start_agent()
            self.wait_node()

    def test_t_control_failure_closure_cap_stops_daemon_and_verified_restart_recovers(self):
        self.stop_process(self.agent)
        flag = WORK / "closure-sync-failure"
        wrapper = WORK / "closure-agent-fixture.py"
        wrapper.write_text(
            "import signal,sys\nfrom pathlib import Path\n"
            + f"sys.path.insert(0,{str(ROOT / 'nodes/openvpn')!r})\n"
            + "import agent\noriginal=agent.Manager.call\n"
            + "def fail_sync(self,action,data):\n"
            + f" if action=='sync' and Path({str(flag)!r}).exists():raise TimeoutError('control failure fixture')\n"
            + " return original(self,action,data)\n"
            + "agent.Manager.call=fail_sync\n"
            + "class Limited(agent.Agent):closure_limit=4\n"
            + "signal.signal(signal.SIGTERM,agent.stop)\nsignal.signal(signal.SIGINT,agent.stop)\n"
            + "Limited(sys.argv[1]).run()\n"
        )
        wrapper.chmod(0o600)
        type(self).agent = self.spawn(self.server, [sys.executable, str(wrapper), str(self.config)], "closure-agent")
        descriptor = None
        try:
            self.wait_node()
            self.start_client()
            delivered = self.probe()
            self.assertGreater(delivered, 0)
            old = OpenVpnNode.objects.get().instance_id
            identity = json.loads(self.config.with_suffix(self.config.suffix + ".state").read_text())["daemon"]
            descriptor = os.pidfd_open(identity["pid"], 0)
            flag.touch(mode=0o600)
            password_file = WORK / "invalid-auth.fixture"
            password_file.write_text("invalid-device-fixture\ninvalid-password-fixture\n")
            password_file.chmod(0o600)
            for _ in range(6):
                child = self.spawn(self.second, [
                    "openvpn", "--config", str(self.client_config), "--disable-dco",
                    "--auth-user-pass", str(password_file), "--auth-nocache",
                ], "rejected-client")
                self.clients.append(child)
            end = time.monotonic() + 20
            while time.monotonic() < end and type(self).agent.poll() is None:
                time.sleep(0.1)
            self.assertIsNotNone(type(self).agent.poll(), "Full closure queue did not stop admission")
            self.assertNotEqual(type(self).agent.returncode, 0)
            self.assertIn("Closure backlog full", type(self).agent.log_path.read_text())
            saved = self.config.with_suffix(self.config.suffix + ".state")
            state = json.loads(saved.read_text())
            self.assertEqual(len(state["closed_sessions"]), 4)
            self.assertLess(saved.stat().st_size, 256 * 1024)
            self.assertEqual(state["daemon"], identity)
            poller = select.poll()
            poller.register(descriptor, select.POLLIN)
            self.assertTrue(poller.poll(1000), "Owned daemon death was not confirmed")
            self.assertEqual(self.probe(), 0)
            flag.unlink()
            type(self).agent = self.start_agent()
            self.wait_node()
            self.assertFalse(OpenVpnSession.objects.filter(instance_id=old, disconnected_at__isnull=True).exists())
            self.recover_traffic()
            # Actual delivered inner IPv4/UDP bytes survive the fault and the
            # independent event/active-lease aggregates conserve the account.
            with transaction.atomic():
                account = AccountEntitlement.objects.get(user=self.user)
                sums = UsageEvent.objects.filter(user=self.user, epoch=account.epoch).aggregate(
                    upload=Sum("upload_bytes"), download=Sum("download_bytes"),
                    uncertain=Sum("unconfirmed_bytes"),
                )
                self.assertEqual(
                    (account.upload_bytes, account.download_bytes, account.unconfirmed_bytes),
                    tuple(sums[key] or 0 for key in ("upload", "download", "uncertain")),
                )
                reserved = OpenVpnLease.objects.filter(user=self.user, epoch=account.epoch, state="active").aggregate(total=Sum("amount"))["total"] or 0
                self.assertEqual(account.reserved_bytes, reserved)
                charged = account.upload_bytes + account.download_bytes + account.unconfirmed_bytes
                self.assertGreaterEqual(charged, delivered * (128 + 28) * 2)
                self.assertLessEqual(charged + reserved, account.quota_bytes)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            flag.unlink(missing_ok=True)
            self.stop_process(type(self).agent)
            type(self).agent = self.start_agent()
            self.wait_node()

    def test_c_quota_exhaustion_stops_packets_and_renewal_restores_same_configuration(
        self,
    ):
        self.start_client()
        self.assertGreater(self.probe(count=100, length=1024), 0)
        time.sleep(1.3)
        self.assertEqual(self.probe(), 0)
        state = entitlement_json(self.user)
        self.assertEqual(state["status"], "exhausted")
        self.assertEqual(state["used_bytes"], state["quota_bytes"])
        before = state["used_bytes"]
        self.renew()
        time.sleep(1.3)
        self.assertGreater(self.probe(), 0)
        self.assertGreaterEqual(entitlement_json(self.user)["used_bytes"], before)

    def test_d_independent_devices_share_kernel_quota_and_vpn_session_limit(self):
        self.start_client()
        second = Device.objects.create(user=self.user, name="Second")
        config, serial = self.configuration(second)
        self.start_client(namespace=self.second, config=config)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(
                pool.map(
                    lambda ns: self.probe(namespace=ns, count=70, length=1024),
                    [self.client, self.second],
                )
            )
        self.assertGreater(sum(results), 0)
        state = entitlement_json(self.user)
        self.assertLessEqual(
            state["used_bytes"] + state["reserved_bytes"], state["quota_bytes"]
        )
        # Every successful echo required both complete inner IPv4/UDP packets.
        self.assertLessEqual(sum(results) * (1024 + 28) * 2, state["quota_bytes"])
        self.assertEqual(self.probe(), 0)
        self.assertEqual(self.probe(namespace=self.second), 0)

    def test_e_host_isolation_and_vpn_device_limit(self):
        self.start_client()
        second = Device.objects.create(user=self.user, name="Second")
        config, _ = self.configuration(second)
        AccountEntitlement.objects.filter(user=self.user).update(max_devices=1)
        denied = self.start_client(namespace=self.second, config=config, wait=False)
        deadline = time.monotonic() + 8
        while (
            time.monotonic() < deadline
            and "AUTH_FAILED" not in denied.log_path.read_text()
        ):
            time.sleep(0.1)
        self.assertIn("AUTH_FAILED", denied.log_path.read_text())
        self.assertGreater(self.probe(), 0)
        self.assertEqual(self.probe(host="10.78.0.1", port=17001), 0)

    def recover_traffic(self, timeout=35):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.run_in(
                    self.client,
                    ["ip", "route", "replace", "198.18.0.0/24", "dev", "tun0"],
                )
                if self.probe(count=1):
                    return
            except RuntimeError:
                pass
            time.sleep(0.3)
        self.fail(
            "Existing client configuration did not recover: "
            + self.clients[0].log_path.read_text()[-3000:]
        )

    def test_f_disable_expiry_and_certificate_revocation_block_real_traffic(self):
        self.start_client()
        self.assertGreater(self.probe(), 0)
        self.user.is_active = False
        self.user.save()
        time.sleep(3.5)
        self.assertEqual(self.probe(), 0)
        self.user.is_active = True
        self.user.save()
        self.recover_traffic()
        AccountEntitlement.objects.filter(user=self.user).update(
            valid_until=timezone.now() - timedelta(seconds=1)
        )
        time.sleep(3.5)
        self.assertEqual(self.probe(), 0)
        self.renew()
        self.recover_traffic()
        OpenVpnCertificate.objects.filter(pk=self.serial).update(
            revoked_at=timezone.now()
        )
        time.sleep(3.5)
        self.assertEqual(self.probe(), 0)

    def test_g_graceful_agent_restart_restores_existing_client_configuration(self):
        self.start_client()
        self.assertGreater(self.probe(), 0)
        self.stop_process(self.agent)
        self.assertEqual(self.probe(), 0)
        type(self).agent = self.start_agent()
        self.wait_node()
        self.recover_traffic()

    def test_h_full_tunnel_blocks_preexisting_ipv6_egress(self):
        args = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--probe6",
            "2001:db8:2::2",
            "17000",
            "3",
            "128",
        ]
        baseline = int(self.run_in(self.client, args))
        diagnostics = "\n".join(
            ns
            + ": "
            + self.run_in(ns, ["ip", "-6", "route", "show"])
            + self.run_in(ns, ["ip", "-6", "address", "show"])
            for ns in (self.client, self.server, self.router)
        )
        self.assertGreater(baseline, 0, diagnostics)
        complete = WORK / (self.device.pk + "-full.ovpn")
        complete.write_text(
            self.client_config.read_text().replace("route-noexec\n", "")
        )
        complete.chmod(0o600)
        self.start_client(config=complete)
        self.assertGreater(self.probe(), 0)
        self.assertEqual(int(self.run_in(self.client, args)), 0)

    def test_i_peer_isolation_spoof_rejection_and_lowered_session_limit(self):
        self.start_client()
        second = Device.objects.create(user=self.user, name="Second")
        config, _ = self.configuration(second)
        self.start_client(namespace=self.second, config=config)
        peer = OpenVpnPeer.objects.get(device=second).address
        self.assertGreater(self.probe(), 0)
        self.assertGreater(self.probe(namespace=self.second), 0)
        self.assertEqual(self.probe(host=peer, port=17002), 0)
        self.run_in(
            self.router,
            ["nft", "-f", "-"],
            text=(
                "add table inet mptest\n"
                "add counter inet mptest spoof\n"
                "add chain inet mptest input { type filter hook input priority 0; policy accept; }\n"
                "add rule inet mptest input udp dport 17000 counter name spoof\n"
            ),
        )
        self.run_in(self.client, ["ip", "address", "add", peer + "/32", "dev", "tun0"])
        try:
            result = self.run_in(
                self.client,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--probe",
                    "198.18.0.2",
                    "17000",
                    "3",
                    "128",
                    peer,
                ],
            )
            self.assertEqual(int(result), 0)
        finally:
            self.run_in(
                self.client, ["ip", "address", "delete", peer + "/32", "dev", "tun0"]
            )

        def received():
            state = json.loads(
                self.run_in(
                    self.router,
                    ["nft", "-j", "list", "counter", "inet", "mptest", "spoof"],
                )
            )
            return next(
                item["counter"]["packets"]
                for item in state["nftables"]
                if "counter" in item
            )

        self.assertEqual(received(), 0, "Spoofed source reached the real exit")
        self.assertGreater(self.probe(), 0)
        self.assertGreater(received(), 0, "Exit counter positive control failed")
        self.run_in(self.router, ["nft", "delete", "table", "inet", "mptest"])
        AccountEntitlement.objects.filter(user=self.user).update(max_devices=1)
        time.sleep(3.5)
        self.assertGreater(self.probe(), 0)
        self.assertEqual(self.probe(namespace=self.second), 0)

    def test_j_tcp_transport_uses_real_standard_client(self):
        self.stop_process(self.agent)
        settings = json.loads(self.config.read_text())
        settings["protocol"] = "tcp"
        self.config.write_text(json.dumps(settings))
        try:
            type(self).agent = self.start_agent()
            self.wait_node()
            configuration = WORK / (self.device.pk + "-tcp.ovpn")
            configuration.write_text(
                self.client_config.read_text().replace(
                    "proto udp\n", "proto tcp-client\n"
                )
            )
            configuration.chmod(0o600)
            self.start_client(config=configuration)
            self.assertGreater(self.probe(), 0)
            self.assertEqual(OpenVpnNode.objects.get().protocol, "tcp")
        finally:
            for process in self.clients:
                self.stop_process(process)
            self.stop_process(type(self).agent)
            settings["protocol"] = "udp"
            self.config.write_text(json.dumps(settings))
            type(self).agent = self.start_agent()
            self.wait_node()

    def test_k_second_agent_cannot_take_live_lock_or_follow_lock_symlink(self):
        self.start_client()
        refused = subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                self.server,
                sys.executable,
                str(ROOT / "nodes/openvpn/agent.py"),
                str(self.config),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("BlockingIOError", refused.stderr)
        self.assertGreater(self.probe(), 0)
        other = WORK / "symlink.json"
        other.write_bytes(self.config.read_bytes())
        other.chmod(0o600)
        unrelated = WORK / "unrelated"
        unrelated.write_text("keep")
        unrelated.chmod(0o644)
        other.with_suffix(".json.lock").symlink_to(unrelated)
        refused = subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                self.server,
                sys.executable,
                str(ROOT / "nodes/openvpn/agent.py"),
                str(other),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(unrelated.read_text(), "keep")
        self.assertEqual(unrelated.stat().st_mode & 0o777, 0o644)

    def test_l_unowned_firewall_is_not_changed_even_during_failed_startup_cleanup(self):
        self.start_client()
        other = WORK / "foreign.json"
        settings = json.loads(self.config.read_text())
        settings.update(interface="mpov99", server_address="10.79.0.1/24")
        other.write_text(json.dumps(settings))
        other.chmod(0o600)
        self.run_in(
            self.server,
            ["nft", "-f", "-"],
            text=(
                "add table inet maskproxy_mpov99\n"
                "add set inet maskproxy_mpov99 active { type ipv4_addr; }\n"
                "add element inet maskproxy_mpov99 active { 192.0.2.9 }\n"
            ),
        )
        before = self.run_in(
            self.server, ["nft", "-j", "list", "table", "inet", "maskproxy_mpov99"]
        )
        try:
            refused = subprocess.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.server,
                    sys.executable,
                    str(ROOT / "nodes/openvpn/agent.py"),
                    str(other),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("unowned", refused.stderr)
            self.assertEqual(
                self.run_in(
                    self.server,
                    ["nft", "-j", "list", "table", "inet", "maskproxy_mpov99"],
                ),
                before,
            )
            self.assertFalse(other.with_suffix(".json.state").exists())
        finally:
            self.run_in(
                self.server, ["nft", "delete", "table", "inet", "maskproxy_mpov99"]
            )
        self.assertGreater(self.probe(), 0)

    def test_m_reclaimed_address_allows_new_owner_and_keeps_old_certificate_denied(
        self,
    ):
        original_client = self.start_client()
        self.assertGreater(self.probe(), 0)
        old_address = OpenVpnPeer.objects.get(device=self.device).address
        result = self.run_in(
            self.server,
            [sys.executable, str(Path(__file__).resolve()), "--delete-device"],
            text=json.dumps(
                dict(
                    email=self.user.email,
                    password="isolated user password",
                    device_id=self.device.pk,
                )
            ),
        )
        self.assertEqual(result.strip(), "deleted")
        self.device.refresh_from_db()
        self.assertIsNotNone(self.device.deleted_at)
        self.assertIsNotNone(OpenVpnCertificate.objects.get(pk=self.serial).revoked_at)
        time.sleep(3.5)
        self.assertEqual(self.probe(), 0)
        # Populate the other slots as retired history; real former owner must
        # remain quarantined for the full interval, not merely a mocked clock.
        occupied = set(OpenVpnPeer.objects.values_list("address", flat=True))
        free_addresses = [
            f"10.78.0.{address}"
            for address in range(2, 255)
            if f"10.78.0.{address}" not in occupied
        ]
        retired = Device.objects.bulk_create(
            [
                Device(
                    user=self.user,
                    name="Retired pressure fixture",
                    deleted_at=timezone.now() - timedelta(minutes=1),
                )
                for _ in free_addresses
            ]
        )
        OpenVpnPeer.objects.bulk_create(
            [
                OpenVpnPeer(device=device, address=address)
                for address, device in zip(free_addresses, retired)
            ]
        )
        remaining = 36 - (timezone.now() - self.device.deleted_at).total_seconds()
        deadline = time.monotonic() + max(0, remaining)
        while time.monotonic() < deadline:
            self.assertEqual(self.probe(count=1), 0)
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        replacement = Device.objects.create(user=self.user, name="Replacement")
        replacement_config, _ = self.configuration(replacement)
        self.assertEqual(
            OpenVpnPeer.objects.get(device=replacement).address, old_address
        )
        self.start_client(namespace=self.second, config=replacement_config)
        self.assertGreater(self.probe(namespace=self.second), 0)
        # A fresh handshake with the copied retired configuration stays denied
        # even after its old IP has valid budget for a different certificate.
        self.stop_process(original_client)
        denied = self.start_client(config=self.client_config, wait=False)
        deadline = time.monotonic() + 8
        while (
            time.monotonic() < deadline
            and "authorization rejected: certificate_revoked" not in denied.log_path.read_text()
        ):
            time.sleep(0.1)
        # The registered client cannot obtain a fresh ticket for the revoked
        # shared profile; require that exact reason, not an arbitrary exit.
        self.assertIn("authorization rejected: certificate_revoked", denied.log_path.read_text())
        self.assertNotIn("Initialization Sequence Completed", denied.log_path.read_text())
        self.assertEqual(self.probe(), 0)
        self.assertGreater(self.probe(namespace=self.second), 0)
        self.assertTrue(OpenVpnCertificate.objects.filter(pk=self.serial).exists())
        self.assertTrue(Device.objects.filter(pk=self.device.pk).exists())

    def test_n_healthy_sync_preserves_unique_udp_packets(self):
        for _ in range(3):
            self.renew()  # Keep this continuity test away from the intentional quota tail.
        self.start_client()
        result = json.loads(
            self.run_in(
                self.client,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--sequence",
                    "198.18.0.2",
                    "17000",
                    "6",
                    ".02",
                ],
            )
        )
        self.assertEqual(result, dict(sent=300, received=300, duplicates=0, invalid=0, late=0))

    def test_o_restart_registers_fresh_instance_before_releasing_hold(self):
        self.stop_process(self.agent)
        old = OpenVpnNode.objects.get(pk="primary")
        pending = dict(
            request_id=secrets.token_hex(16),
            instance_id=old.instance_id,
            fingerprint=old.fingerprint,
            endpoint=old.endpoint,
            protocol=old.protocol,
            server_address=old.server_address,
            dns=old.dns,
            settlements=[],
            sessions=[],
            applied_request_id="",
            stopping=False,
        )
        sync_openvpn(pending)  # Actual cached receipt younger than two seconds.
        created = time.monotonic()
        path = self.config.with_suffix(self.config.suffix + ".state")
        state = json.loads(path.read_text())
        state["pending"] = pending
        path.write_text(json.dumps(state))
        type(self).agent = self.start_agent()
        resolved = None
        end = created + 3
        while time.monotonic() < end:
            current = OpenVpnNode.objects.get(pk="primary")
            text = self.agent.log_path.read_text()
            if current.instance_id == old.instance_id:
                self.assertNotIn(
                    "hold release",
                    text,
                    "Previous-instance receipt released the new server before registration",
                )
            saved = json.loads(path.read_text())
            if (
                saved.get("pending", {}).get("request_id") != pending["request_id"]
                and resolved is None
            ):
                resolved = time.monotonic()
            time.sleep(0.02)
        self.assertIsNotNone(resolved)
        self.assertLess(resolved - created, 2, "Fixture did not exercise a fresh cached receipt")
        self.wait_node()
        self.assertNotEqual(OpenVpnNode.objects.get(pk="primary").instance_id, old.instance_id)
        self.start_client()
        self.assertGreater(self.probe(), 0)

    def test_z_stalled_agent_and_control_outage_expire_kernel_permits(self):
        self.start_client()
        self.assertGreater(self.probe(), 0)
        os.kill(self.agent.pid, signal.SIGSTOP)
        self.stop_process(self.control)
        time.sleep(3.5)
        self.assertEqual(self.probe(), 0)


if __name__ == "__main__":
    try:
        result = unittest.main(verbosity=2, exit=False).result
    finally:
        TEMP.cleanup()
    sys.exit(0 if result.wasSuccessful() else 1)
