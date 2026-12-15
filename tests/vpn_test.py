"""Root-only real WireGuard/Proxy acceptance in disposable Linux network namespaces."""

import base64
import contextlib
from datetime import timedelta
import json
import os
from pathlib import Path
import secrets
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


def child_mode():
    mode = sys.argv[1]
    if mode == "--echo":

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(data, self.client_address)

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                try:
                    while data := self.request.recv(16384):
                        self.request.sendall(data)
                except OSError:
                    pass

        class TCPServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        port = int(sys.argv[2])
        udp = socketserver.UDPServer(("0.0.0.0", port), UDP)
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        with TCPServer(("0.0.0.0", port), TCP) as tcp:
            tcp.serve_forever()
    elif mode == "--udp":
        host, port, count, size = sys.argv[2:]
        successful = 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.2)
            for _ in range(int(count)):
                data = b"w" * int(size)
                try:
                    sock.sendto(data, (host, int(port)))
                    if sock.recv(65535) == data:
                        successful += 1
                except (OSError, TimeoutError):
                    pass
                time.sleep(0.03)
        print(successful)
    elif mode == "--proxy":
        data = json.load(sys.stdin)
        with socket.create_connection(("127.0.0.1", 1080), timeout=4) as sock:
            sock.settimeout(4)
            auth = base64.b64encode(
                (data["username"] + ":" + data["password"]).encode()
            )
            sock.sendall(
                b"CONNECT 198.18.0.2:17000 HTTP/1.1\r\nProxy-Authorization: Basic "
                + auth
                + b"\r\n\r\n"
            )
            header = b""
            while not header.endswith(b"\r\n\r\n"):
                value = sock.recv(1)
                if not value:
                    raise RuntimeError("Proxy refused")
                header += value
            if not header.startswith(b"HTTP/1.1 200 "):
                raise RuntimeError("Proxy refused")
            sock.sendall(b"proxy" * 20)
            result = b""
            while len(result) < 100:
                value = sock.recv(100 - len(result))
                if not value:
                    break
                result += value
            if result != b"proxy" * 20:
                raise RuntimeError("Proxy payload mismatch")
            print("100")
    else:
        return False
    return True


if len(sys.argv) > 1 and sys.argv[1].startswith("--") and child_mode():
    sys.exit(0)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "nodes/wireguard"))
from firewall import command  # noqa: E402

WORKSPACE = tempfile.TemporaryDirectory(prefix="maskproxy-vpn-test-")
WORK = Path(WORKSPACE.name)
os.environ.update(
    DJANGO_SETTINGS_MODULE="maskproxy_manager.settings",
    MASKPROXY_DATABASE=str(WORK / "control.sqlite3"),
    MASKPROXY_NODE_TOKEN=secrets.token_hex(32),
    MASKPROXY_SECRET_KEY=secrets.token_hex(32),
    NO_PROXY="127.0.0.1,localhost",
    no_proxy="127.0.0.1,localhost",
)
sys.path.insert(0, str(ROOT / "manager"))
import django  # noqa: E402

django.setup()
from django.core.management import call_command  # noqa: E402
from django.db import connections  # noqa: E402
from django.utils import timezone  # noqa: E402
from control.commerce import activate_order, create_order, save_plan  # noqa: E402
from control.models import (
    AccountEntitlement,
    Device,
    ProxyCredential,
    User,
    VpnNode,
)  # noqa: E402
from control.security import ApiError, digest  # noqa: E402
from control.node_service import runtime_status  # noqa: E402
from control.vpn_service import provision_peer  # noqa: E402


class VpnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("This acceptance requires native Linux CAP_NET_ADMIN")
        cls.processes, cls.logs, cls.namespaces = [], [], []
        cls.addClassCleanup(cls.cleanup)
        call_command("migrate", verbosity=0)
        cls.admin = User.objects.create_superuser(
            "admin@example.com", "isolated admin password"
        )
        cls.plan = save_plan(
            cls.admin,
            dict(
                name="Real VPN",
                price_minor=0,
                quota_bytes=8192,
                duration_days=30,
                max_devices=3,
                max_credentials=3,
                rate_limit_kbps=10000,
            ),
        )
        suffix = secrets.token_hex(3)
        cls.server, cls.client, cls.router, cls.second = [
            f"mp{label}-{suffix}" for label in "scrd"
        ]
        for namespace in (cls.server, cls.client, cls.router, cls.second):
            command(["ip", "netns", "add", namespace])
            cls.namespaces.append(namespace)
            cls.run_in(namespace, ["ip", "link", "set", "lo", "up"])
        cls.veth(cls.server, "in0", "192.0.2.1/24", cls.client, "eth0", "192.0.2.2/24")
        cls.veth(cls.server, "in1", "192.0.3.1/24", cls.second, "eth0", "192.0.3.2/24")
        cls.veth(
            cls.server, "out0", "198.18.0.1/24", cls.router, "eth0", "198.18.0.2/24"
        )
        cls.run_in(cls.server, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        cls.server_key_file = cls.keyfile("server.key")
        cls.server_public = command(
            ["wg", "pubkey"], text=cls.server_key_file.read_text()
        ).strip()
        cls.config = WORK / "wireguard.json"
        cls.config.write_text(
            json.dumps(
                dict(
                    interface="mpwg0",
                    egress_interface="out0",
                    server_address="10.77.0.1/24",
                    private_key_file=str(cls.server_key_file),
                    endpoint="192.0.2.1:51820",
                    listen_port=51820,
                    control_url="http://127.0.0.1:18081",
                    node_token=os.environ["MASKPROXY_NODE_TOKEN"],
                    allow_private=True,
                    nat=True,
                )
            )
        )
        cls.config.chmod(0o600)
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
            "exit-echo",
        )
        cls.spawn(
            cls.server,
            [sys.executable, str(Path(__file__).resolve()), "--echo", "17001"],
            "host-echo",
        )
        cls.spawn(
            cls.second,
            [sys.executable, str(Path(__file__).resolve()), "--echo", "17002"],
            "peer-echo",
        )
        cls.agent = cls.start_agent()
        for _ in range(200):
            if VpnNode.objects.filter(ready_at__isnull=False).exists():
                break
            if cls.agent.poll() is not None:
                raise RuntimeError("Agent exited")
            time.sleep(0.1)
        else:
            raise RuntimeError("Agent did not register")
        proxy = WORK / "proxy.json"
        proxy.write_text(
            json.dumps(
                dict(
                    port=1080,
                    control_url="http://127.0.0.1:18081",
                    node_token=os.environ["MASKPROXY_NODE_TOKEN"],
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
        for namespace in (cls.client, cls.second):
            cls.run_in(namespace, ["ip", "link", "add", "client0", "type", "wireguard"])
            cls.run_in(namespace, ["ip", "link", "set", "client0", "mtu", "1280", "up"])
            for network in ("198.18.0.0/24", "10.77.0.0/24"):
                cls.run_in(namespace, ["ip", "route", "add", network, "dev", "client0"])

    @classmethod
    def keyfile(cls, name):
        path = WORK / name
        path.write_text(command(["wg", "genkey"]))
        path.chmod(0o600)
        return path

    @classmethod
    def run_in(cls, namespace, args, text=None):
        return command(["ip", "netns", "exec", namespace, *args], text=text)

    @classmethod
    def spawn(cls, namespace, args, name):
        log = (WORK / (name + "-" + str(len(cls.logs)) + ".log")).open("w")
        cls.logs.append(log)
        process = subprocess.Popen(
            ["ip", "netns", "exec", namespace, *args],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=os.environ.copy(),
        )
        cls.processes.append(process)
        return process

    @classmethod
    def start_agent(cls):
        return cls.spawn(
            cls.server,
            [sys.executable, str(ROOT / "nodes/wireguard/agent.py"), str(cls.config)],
            "agent",
        )

    @classmethod
    def veth(cls, left_ns, left, left_ip, right_ns, right, right_ip):
        # Create both ends in an owned namespace; never modify host interfaces/routes.
        cls.run_in(
            left_ns,
            ["ip", "link", "add", left, "type", "veth", "peer", "name", "temp0"],
        )
        cls.run_in(left_ns, ["ip", "link", "set", "temp0", "netns", right_ns])
        cls.run_in(right_ns, ["ip", "link", "set", "temp0", "name", right])
        for namespace, interface, address in (
            (left_ns, left, left_ip),
            (right_ns, right, right_ip),
        ):
            cls.run_in(namespace, ["ip", "address", "add", address, "dev", interface])
            cls.run_in(namespace, ["ip", "link", "set", interface, "up"])

    @classmethod
    def cleanup(cls):
        for process in reversed(cls.processes):
            if process.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(process.pid, signal.SIGCONT)
                process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for log in cls.logs:
            log.close()
        # Preserve non-secret diagnostics on failure without keys/config/database.
        for log in WORK.glob("*.log"):
            if "Traceback" in log.read_text() or "Error" in log.read_text():
                print(log.name, log.read_text()[-4000:], file=sys.stderr)
        for namespace in reversed(cls.namespaces):
            command(["ip", "netns", "del", namespace])
        connections.close_all()

    def setUp(self):
        self.user = User.objects.create_user(
            f"{uuid.uuid4()}@example.com", "test VPN password"
        )
        self.renew()
        self.device = Device.objects.create(user=self.user, name="Laptop")
        self.configure(self.client, self.device, "192.0.2.1")
        time.sleep(1.1)

    def tearDown(self):
        self.user.devices.all().delete()
        time.sleep(1)

    def renew(self):
        order, _ = create_order(self.user, self.plan.pk, str(uuid.uuid4()))
        activate_order(self.admin, order.pk)

    def configure(self, namespace, device, endpoint):
        private = self.keyfile(device.pk + ".key")
        public = command(["wg", "pubkey"], text=private.read_text()).strip()
        config = provision_peer(self.user, device.pk, public)
        self.run_in(namespace, ["ip", "address", "flush", "dev", "client0"])
        self.run_in(
            namespace, ["ip", "address", "add", config["address"], "dev", "client0"]
        )
        # Removing the last IPv4 address also removes interface routes on Linux.
        for network in ("198.18.0.0/24", "10.77.0.0/24"):
            self.run_in(namespace, ["ip", "route", "replace", network, "dev", "client0"])
        self.run_in(
            namespace,
            [
                "wg",
                "set",
                "client0",
                "private-key",
                str(private),
                "peer",
                self.server_public,
                "endpoint",
                endpoint + ":51820",
                "allowed-ips",
                "198.18.0.0/24,10.77.0.0/24",
            ],
        )
        return config

    def udp(self, count=3, size=100, target="198.18.0.2", port=17000, namespace=None):
        return int(
            self.run_in(
                namespace or self.client,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--udp",
                    target,
                    str(port),
                    str(count),
                    str(size),
                ],
            ).strip()
        )

    def test_actual_encrypted_tunnel_and_proxy_share_account_counters(self):
        self.assertTrue(runtime_status()["vpn"]["online"])
        self.assertGreater(self.udp(), 0)
        credential = ProxyCredential.objects.create(
            user=self.user,
            name="Proxy",
            username="mp_" + secrets.token_hex(8),
            secret_hash=digest("isolated-test-password"),
        )
        result = self.run_in(
            self.server,
            [sys.executable, str(Path(__file__).resolve()), "--proxy"],
            text=json.dumps(
                dict(username=credential.username, password="isolated-test-password")
            ),
        )
        self.assertEqual(result.strip(), "100")
        time.sleep(1.2)
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertGreater(account.upload_bytes, 100)
        self.assertGreater(account.download_bytes, 100)
        handshake = self.run_in(
            self.server, ["wg", "show", "mpwg0", "latest-handshakes"]
        )
        self.assertTrue(
            any(int(line.split()[1]) > 0 for line in handshake.splitlines())
        )
        self.assertLessEqual(
            account.upload_bytes
            + account.download_bytes
            + account.unconfirmed_bytes
            + account.reserved_bytes,
            account.quota_bytes,
        )

    def test_budget_exhaustion_and_renewal_restore_real_packets(self):
        self.assertGreater(self.udp(count=40, size=200), 0)
        time.sleep(1.2)
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual(
            account.upload_bytes + account.download_bytes + account.unconfirmed_bytes,
            8192,
        )
        self.assertEqual(self.udp(), 0)
        self.renew()
        time.sleep(1.2)
        self.assertGreater(self.udp(), 0)

    def test_existing_device_disable_expiry_and_revoke(self):
        self.assertGreater(self.udp(), 0)
        self.user.is_active = False
        self.user.save()
        time.sleep(3.2)
        self.assertEqual(self.udp(), 0)
        self.user.is_active = True
        self.user.save()
        time.sleep(1.2)
        self.assertGreater(self.udp(), 0)
        account = AccountEntitlement.objects.get(user=self.user)
        account.valid_until = timezone.now() - timedelta(seconds=1)
        account.save()
        time.sleep(3.2)
        self.assertEqual(self.udp(), 0)
        self.renew()
        time.sleep(1.2)
        self.assertGreater(self.udp(), 0)
        self.device.delete()
        time.sleep(3.2)
        self.assertEqual(self.udp(), 0)

    def test_host_and_peer_isolation_with_real_reachable_echo_services(self):
        self.assertGreater(self.udp(), 0)
        self.assertEqual(self.udp(target="10.77.0.1", port=17001), 0)
        second = Device.objects.create(user=self.user, name="Second")
        config = self.configure(self.second, second, "192.0.3.1")
        time.sleep(1.2)
        self.assertGreater(self.udp(namespace=self.second), 0)
        self.assertEqual(
            self.udp(target=config["address"].split("/")[0], port=17002), 0
        )

    def test_restart_recovers_owned_interface_and_budget_without_resetting_account(
        self,
    ):
        self.assertGreater(self.udp(), 0)
        self.agent.terminate()
        self.agent.wait(timeout=12)
        self.__class__.agent = self.start_agent()
        time.sleep(2)
        self.assertGreater(self.udp(), 0)
        self.assertEqual(
            AccountEntitlement.objects.get(user=self.user).quota_bytes, 8192
        )

    def test_package_device_cap_disconnects_excess_peer_and_frees_deleted_slot(self):
        second = Device.objects.create(user=self.user, name="Second")
        self.configure(self.second, second, "192.0.3.1")
        third = Device.objects.create(user=self.user, name="Third")
        public = command(["wg", "pubkey"], text=self.keyfile("third.key").read_text()).strip()
        provision_peer(self.user, third.pk, public)
        fourth = Device.objects.create(user=self.user, name="Fourth")
        with self.assertRaises(ApiError) as error:
            provision_peer(self.user, fourth.pk, public)
        self.assertEqual(error.exception.code, "resource_limit")
        time.sleep(1.2)
        self.assertGreater(self.udp(namespace=self.second), 0)
        AccountEntitlement.objects.filter(user=self.user).update(max_devices=1)
        time.sleep(3.2)
        self.assertGreater(self.udp(), 0)
        self.assertEqual(self.udp(namespace=self.second), 0)
        self.device.delete()
        time.sleep(1.2)
        self.assertGreater(self.udp(namespace=self.second), 0)

    def test_z_kernel_permit_expires_if_agent_stalls_and_control_disappears(self):
        self.assertGreater(self.udp(), 0)
        os.kill(self.agent.pid, signal.SIGSTOP)
        try:
            self.control.terminate()
            self.control.wait(timeout=12)
            time.sleep(3.5)
            self.assertEqual(self.udp(), 0)
        finally:
            os.kill(self.agent.pid, signal.SIGCONT)


if __name__ == "__main__":
    try:
        result = unittest.main(verbosity=2, exit=False).result
    finally:
        WORKSPACE.cleanup()
    sys.exit(0 if result.wasSuccessful() else 1)
