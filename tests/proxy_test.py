"""Linux real-socket acceptance. Run with the manager venv and maskproxy-node path."""

import base64
import concurrent.futures
import http.server
import json
import os
import secrets
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = Path(sys.argv.pop(1)).resolve()
TEMP = tempfile.TemporaryDirectory(prefix="maskproxy-proxy-test-")
WORK = Path(TEMP.name)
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
from datetime import timedelta  # noqa: E402

from control.commerce import activate_order, create_order, save_plan  # noqa: E402
from control.connection_service import connection_counts  # noqa: E402
from control.models import AccountEntitlement, ProxyCredential, User  # noqa: E402
from control.node_service import runtime_status  # noqa: E402
from control.security import digest  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.db import connections  # noqa: E402
from django.utils import timezone  # noqa: E402


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("Test service exited; inspect " + str(WORK))
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Service did not start")


def exact(sock, length):
    result = b""
    while len(result) < length:
        part = sock.recv(length - len(result))
        if not part:
            raise EOFError("Proxy closed")
        result += part
    return result


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while data := self.request.recv(16384):
                with self.server.counter_lock:
                    self.server.received += len(data)
                self.request.sendall(data)
        except OSError:
            pass


class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        call_command("migrate", verbosity=0)
        cls.admin = User.objects.create_superuser("admin@example.com", "test admin password")
        cls.plan = save_plan(
            cls.admin,
            dict(
                name="Socket test",
                price_minor=0,
                quota_bytes=1024,
                duration_days=30,
                max_devices=3,
                max_credentials=3,
                rate_limit_kbps=10000,
            ),
        )
        cls.control_port = free_port()
        cls.control_log = (WORK / "manager.log").open("w")
        cls.control = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "manager/manage.py"),
                "serve",
                "--api-only",
                "--port",
                str(cls.control_port),
            ],
            stdout=cls.control_log,
            stderr=subprocess.STDOUT,
            env=os.environ.copy(),
        )
        wait_port(cls.control_port, cls.control)
        cls.echo = EchoServer(("127.0.0.1", 0), Echo)
        cls.echo.counter_lock = threading.Lock()
        cls.echo.received = 0
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        cls.target_port = cls.echo.server_address[1]
        cls.dns_fixture = WORK / "dns-fixture.so"
        subprocess.run(
            [
                "cc",
                "-shared",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                str(ROOT / "tests/proxy_dns_fixture.c"),
                "-ldl",
                "-o",
                str(cls.dns_fixture),
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        cls.proxy_port, cls.node, cls.node_log = cls.start_node(True)

    @classmethod
    def start_node(cls, allow_private, process_env=None, **extra):
        port = free_port()
        config = WORK / f"node-{port}.json"
        values = dict(
            port=port,
            control_url=f"http://127.0.0.1:{cls.control_port}",
            node_token=os.environ["MASKPROXY_NODE_TOKEN"],
            allow_private=allow_private,
        )
        values.update(extra)
        config.write_text(json.dumps(values))
        config.chmod(0o600)
        log = (WORK / f"node-{port}.log").open("w")
        process = subprocess.Popen(
            [str(NODE), str(config)],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=os.environ.copy() | (process_env or {}),
        )
        wait_port(port, process)
        return port, process, log

    @classmethod
    def tearDownClass(cls):
        for process in (cls.node, cls.control):
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=15)
        cls.echo.shutdown()
        cls.echo.server_close()
        cls.node_log.close()
        cls.control_log.close()
        connections.close_all()

    def setUp(self):
        self.user = User.objects.create_user(f"{uuid.uuid4()}@example.com", "test user password")
        self.renew()
        self.password = secrets.token_hex(32)
        self.credential = ProxyCredential.objects.create(
            user=self.user,
            name="Socket",
            username="mp_" + secrets.token_hex(8),
            secret_hash=digest(self.password),
        )

    def renew(self):
        order, _ = create_order(self.user, self.plan.pk, str(uuid.uuid4()))
        activate_order(self.admin, order.pk)

    def connect(
        self,
        protocol="http",
        password=None,
        port=None,
        host="127.0.0.1",
        source="127.0.0.1",
        proxy_header=None,
    ):
        sock = socket.create_connection(
            ("127.0.0.1", port or self.proxy_port),
            timeout=5,
            source_address=(source, 0),
        )
        sock.settimeout(5)
        username = self.credential.username.encode()
        password = (password or self.password).encode()
        try:
            if proxy_header is not None:
                sock.sendall(proxy_header)
            if protocol == "http":
                auth = base64.b64encode(username + b":" + password)
                sock.sendall(
                    f"CONNECT {host}:{self.target_port} HTTP/1.1\r\n".encode()
                    + b"Proxy-Authorization: Basic "
                    + auth
                    + b"\r\n\r\n"
                )
                response = b""
                while not response.endswith(b"\r\n\r\n"):
                    response += exact(sock, 1)
                if not response.startswith(b"HTTP/1.1 200 "):
                    raise PermissionError(response.decode())
            else:
                sock.sendall(b"\x05\x01\x02")
                self.assertEqual(exact(sock, 2), b"\x05\x02")
                sock.sendall(
                    b"\x01" + bytes([len(username)]) + username + bytes([len(password)]) + password
                )
                if exact(sock, 2) != b"\x01\x00":
                    raise PermissionError("SOCKS rejected")
                address = (
                    (b"\x03" + bytes([len(host)]) + host.encode())
                    if protocol == "socks-domain"
                    else b"\x01\x7f\x00\x00\x01"
                )
                sock.sendall(b"\x05\x01\x00" + address + self.target_port.to_bytes(2, "big"))
                self.assertEqual(exact(sock, 10)[1], 0)
            return sock
        except Exception:
            sock.close()
            raise

    def assert_closed(self, sock):
        started = time.monotonic()
        try:
            self.assertEqual(sock.recv(1), b"")
        except ConnectionResetError:
            pass
        self.assertLess(time.monotonic() - started, 5)

    def dns_node(self, delay=4000, numeric_control=False, **extra):
        trace = WORK / ("dns-" + uuid.uuid4().hex + ".log")
        port, process, log = self.start_node(
            True,
            process_env={
                "LD_PRELOAD": str(self.dns_fixture),
                "MASKPROXY_TEST_DNS_LOG": str(trace),
                "MASKPROXY_TEST_DNS_DELAY_MS": str(delay),
            }
            | ({"MASKPROXY_TEST_NUMERIC_CONTROL": "1"} if numeric_control else {}),
            **extra,
        )
        return port, process, log, trace

    def wait_dns_events(self, trace, event, count, timeout=3):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            lines = trace.read_text().splitlines() if trace.exists() else []
            if lines.count(event) >= count:
                return lines
            time.sleep(0.02)
        self.fail(f"Resolver fixture did not produce {count} {event} events")

    def stop_dns_node(self, process, log):
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=3)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)
            log.close()

    def test_resolver_slow_deadline_discards_late_result_and_recovers(self):
        port, process, log, trace = self.dns_node(delay=4000)
        try:
            before = self.echo.received
            started = time.monotonic()
            with self.assertRaises((EOFError, ConnectionError)):
                self.connect(port=port, host="slow.maskproxy.test")
            elapsed = time.monotonic() - started
            self.assertGreater(elapsed, 2.7)
            self.assertLess(elapsed, 3.8)
            print("DNS_RECOVERY_METRICS", json.dumps(dict(request_seconds=elapsed)))
            self.wait_dns_events(trace, "end", 1)
            self.assertEqual(self.echo.received, before)
            entitlement = AccountEntitlement.objects.get(user=self.user)
            self.assertEqual((entitlement.upload_bytes, entitlement.download_bytes), (0, 0))
            with self.connect(port=port, host="fast.maskproxy.test") as sock:
                sock.sendall(b"recovered")
                self.assertEqual(exact(sock, 9), b"recovered")
        finally:
            self.stop_dns_node(process, log)

    def test_resolver_saturation_is_bounded_and_numeric_target_still_works(self):
        port, process, log, trace = self.dns_node(delay=20000)
        pid = Path(f"/proc/{process.pid}")

        def resources():
            status = (pid / "status").read_text()
            threads = int(
                next(x for x in status.splitlines() if x.startswith("Threads:")).split()[1]
            )
            return threads, len(list((pid / "fd").iterdir()))

        def blocked():
            began = time.monotonic()
            try:
                sock = self.connect(port=port, host="slow.maskproxy.test")
            except (EOFError, ConnectionError):
                return time.monotonic() - began
            sock.close()
            raise AssertionError("Delayed resolver unexpectedly forwarded")

        try:
            _, baseline_fd = resources()
            with concurrent.futures.ThreadPoolExecutor(max_workers=40) as executor:
                attempts = [executor.submit(blocked) for _ in range(40)]
                self.wait_dns_events(trace, "begin", 4)
                threads, descriptors = resources()
                self.assertLessEqual(threads, 70)
                self.assertLessEqual(descriptors, baseline_fd + 130)
                with self.connect(port=port) as sock:
                    sock.sendall(b"numeric")
                    self.assertEqual(exact(sock, 7), b"numeric")
                samples = 1
                sample_deadline = time.monotonic() + 6
                while not all(future.done() for future in attempts):
                    current_threads, current_fd = resources()
                    threads = max(threads, current_threads)
                    descriptors = max(descriptors, current_fd)
                    samples += 1
                    self.assertLessEqual(threads, 70)
                    self.assertLessEqual(descriptors, baseline_fd + 130)
                    self.assertLess(time.monotonic(), sample_deadline)
                    time.sleep(0.02)
                times = [future.result(timeout=1) for future in attempts]
            self.assertTrue(all(value < 4.8 for value in times))
            self.assertGreaterEqual(sum(value < 2.5 for value in times), 4)
            self.assertEqual(trace.read_text().splitlines().count("begin"), 4)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and resources()[0] > 6:
                time.sleep(0.02)
            self.assertLessEqual(resources()[0], 6)
            self.assertLessEqual(resources()[1], baseline_fd + 4)
            began = time.monotonic()
            process.terminate()
            process.wait(timeout=3)
            self.assertEqual(process.returncode, 0)
            self.assertLess(time.monotonic() - began, 2.5)
            print(
                "DNS_RESOURCE_METRICS",
                json.dumps(
                    dict(
                        sampled_threads_max=threads,
                        sampled_fd_max=descriptors,
                        samples=samples,
                        lookup_starts=4,
                        quick_rejections=sum(value < 2.5 for value in times),
                        request_seconds_max=max(times),
                        normal_stop_seconds=time.monotonic() - began,
                    )
                ),
            )
        finally:
            self.stop_dns_node(process, log)

    def test_resolver_shutdown_does_not_wait_for_running_system_lookup(self):
        port, process, log, trace = self.dns_node(delay=20000)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                attempt = executor.submit(self.connect, port=port, host="slow.maskproxy.test")
                self.wait_dns_events(trace, "begin", 1)
                began = time.monotonic()
                process.terminate()
                process.wait(timeout=3)
                self.assertEqual(process.returncode, 0)
                self.assertLess(time.monotonic() - began, 2.5)
                with self.assertRaises((EOFError, ConnectionError)):
                    attempt.result(timeout=3)
        finally:
            self.stop_dns_node(process, log)

    def test_resolver_control_loopback_uses_numeric_flags(self):
        port, process, log, trace = self.dns_node(
            numeric_control=True, control_url=f"http://localhost:{self.control_port}/"
        )
        try:
            with self.connect(port=port) as sock:
                sock.sendall(b"mapped")
                self.assertEqual(exact(sock, 6), b"mapped")
            self.assertFalse(trace.exists() and "unbounded-control" in trace.read_text())
        finally:
            self.stop_dns_node(process, log)

    def test_resolver_candidate_cap_and_connection_fallback(self):
        port, process, log, _ = self.dns_node()
        try:
            with self.assertRaises((EOFError, ConnectionError)):
                self.connect(port=port, host="capped.maskproxy.test")
            with self.connect(port=port, host="fallback.maskproxy.test") as sock:
                sock.sendall(b"fallback")
                self.assertEqual(exact(sock, 8), b"fallback")
        finally:
            self.stop_dns_node(process, log)

    def test_resolver_dns_and_all_connect_attempts_share_one_deadline(self):
        port, process, log, _ = self.dns_node()
        original_target = self.target_port
        fills = []
        try:
            with socket.socket() as blocked:
                blocked.bind(("0.0.0.0", 0))
                blocked.listen(1)
                target = blocked.getsockname()[1]
                fills = [
                    socket.create_connection(("127.0.0.1", target), timeout=0.5) for _ in range(2)
                ]
                with self.assertRaises(TimeoutError):
                    socket.create_connection(("127.0.0.1", target), timeout=0.2)
                self.target_port = target
                started = time.monotonic()
                with self.assertRaises((EOFError, ConnectionError)):
                    self.connect(port=port, host="delayed-many.maskproxy.test")
                elapsed = time.monotonic() - started
                self.assertGreater(elapsed, 2.7)
                self.assertLess(elapsed, 3.8)
                print(
                    "DNS_DEADLINE_METRICS",
                    json.dumps(dict(total_seconds=elapsed, dns_delay_seconds=1.5)),
                )
        finally:
            self.target_port = original_target
            for sock in fills:
                sock.close()
            self.stop_dns_node(process, log)

    def test_control_localhost_origin_forwards_real_traffic(self):
        port, process, log = self.start_node(
            True, control_url=f"http://localhost:{self.control_port}/"
        )
        try:
            with self.connect(port=port) as sock:
                sock.sendall(b"localhost control")
                self.assertEqual(exact(sock, 17), b"localhost control")
        finally:
            process.terminate()
            process.wait(timeout=10)
            log.close()

    def test_invalid_control_origin_or_header_token_refused_before_listening(self):
        for extra in (
            {"control_url": "http://127.0.0.1:8080@remote.invalid:8080"},
            {"control_url": "http://localhost.evil:8080"},
            {"control_url": "http://10.0.0.1:8080"},
            {"control_url": "http://localhost:0"},
            {"control_url": "http://localhost:8080/path"},
            {"control_url": "http://localhost:8080?x=1"},
            {"node_token": "x" * 32 + "\r\nInjected: yes"},
        ):
            with self.subTest(fields=list(extra)):
                config = WORK / "invalid-origin.json"
                config.write_text(
                    json.dumps(
                        dict(
                            control_url=f"http://127.0.0.1:{self.control_port}",
                            node_token=os.environ["MASKPROXY_NODE_TOKEN"],
                        )
                        | extra
                    )
                )
                config.chmod(0o600)
                result = subprocess.run([str(NODE), str(config)], capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(os.environ["MASKPROXY_NODE_TOKEN"].encode(), result.stderr)

    def test_control_redirect_size_and_slow_response_fail_closed(self):
        class ControlHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.server.received += 1
                self.send_response(200)
                self.end_headers()

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self.server.received += 1
                mode = self.server.mode
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", self.server.redirect)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                # Valid auth fields make a removed size cap observable: without
                # it CONNECT would succeed instead of failing JSON/schema checks.
                body = json.dumps(
                    dict(
                        credential_id="a" * 32,
                        session_id="b" * 32,
                        active=True,
                        padding="x" * (0 if mode == "slow" else 70000),
                    )
                ).encode()
                self.send_response(200)
                if mode == "announced":
                    self.send_header("Content-Length", "1000000000000")
                elif mode == "slow":
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    if mode == "slow":
                        for value in body:
                            self.wfile.write(bytes([value]))
                            self.wfile.flush()
                            time.sleep(0.1)
                    else:
                        self.wfile.write(body)
                except OSError:
                    pass

        servers = []
        for _ in range(2):
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ControlHandler)
            server.daemon_threads = True
            server.received = 0
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        target, source = servers
        source.redirect = f"http://127.0.0.1:{target.server_port}/leak"
        for mode in ("redirect", "announced", "unannounced", "slow"):
            with self.subTest(mode=mode):
                source.mode = mode
                port, process, log = self.start_node(
                    True, control_url=f"http://127.0.0.1:{source.server_port}"
                )
                try:
                    started = time.monotonic()
                    with self.assertRaises((EOFError, OSError, PermissionError)):
                        self.connect(port=port)
                    self.assertLess(time.monotonic() - started, 4)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                    log.close()
        self.assertGreater(source.received, 0)
        self.assertEqual(target.received, 0)

    def test_both_protocols_real_echo_and_persistent_combined_counters(self):
        for protocol in ("http", "socks", "socks-domain"):
            with self.connect(protocol) as sock:
                sock.sendall(b"real proxy payload" * 5)
                self.assertEqual(exact(sock, 90), b"real proxy payload" * 5)
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual((account.upload_bytes, account.download_bytes), (270, 270))

    def test_bad_password_and_anonymous_socks_refused(self):
        for protocol in ("http", "socks"):
            with self.assertRaises(PermissionError):
                self.connect(protocol, "incorrect")
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as sock:
            sock.sendall(b"\x05\x01\x00")
            self.assertEqual(exact(sock, 2), b"\x05\xff")

    def test_exhaustion_refuses_and_renewal_restores_real_traffic(self):
        with self.connect() as sock:
            sock.sendall(b"x" * 512)
            self.assertEqual(exact(sock, 512), b"x" * 512)
            self.assert_closed(sock)
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual(account.upload_bytes + account.download_bytes, 1024)
        with self.assertRaises(PermissionError):
            self.connect()
        self.renew()
        with self.connect("socks") as sock:
            sock.sendall(b"restored")
            self.assertEqual(exact(sock, 8), b"restored")

    def test_revoked_disabled_and_expired_close_existing_connections(self):
        with self.connect() as sock:
            self.user.is_active = False
            self.user.save()
            self.assert_closed(sock)
        self.user.is_active = True
        self.user.save()
        with self.connect() as sock:
            account = AccountEntitlement.objects.get(user=self.user)
            account.valid_until = timezone.now() - timedelta(seconds=1)
            account.save()
            self.assert_closed(sock)
        self.renew()
        with self.connect("socks") as sock:
            self.credential.delete()
            self.assert_closed(sock)

    def test_private_destination_blocked_by_default(self):
        port, process, log = self.start_node(False)
        try:
            with self.assertRaises(EOFError):
                self.connect(port=port)
            with self.assertRaises(EOFError):
                self.connect(port=port, host="localhost")
        finally:
            process.terminate()
            process.wait(timeout=15)
            log.close()

    def test_real_listener_reports_a_fresh_runtime_endpoint(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = runtime_status()["proxy"]
            if state["online"] and state["endpoint"] == f"127.0.0.1:{self.proxy_port}":
                break
            time.sleep(0.1)
        self.assertTrue(state["online"])
        self.assertEqual(state["endpoint"], f"127.0.0.1:{self.proxy_port}")
        self.assertEqual(state["transport"], "loopback")

    def test_simultaneous_connections_never_forward_over_account_budget(self):
        sockets = [self.connect("http" if i % 2 else "socks") for i in range(8)]
        before = self.echo.received

        def transfer(sock):
            with sock:
                try:
                    sock.sendall(b"x" * 1024)
                    while sock.recv(16384):
                        pass
                except (ConnectionError, TimeoutError):
                    pass

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(transfer, sockets))
        account = AccountEntitlement.objects.get(user=self.user)
        self.assertEqual(account.upload_bytes + account.download_bytes, 1024)
        self.assertLessEqual(self.echo.received - before, 1024)

    def test_rate_limit_delays_real_duplex_bytes(self):
        account = AccountEntitlement.objects.get(user=self.user)
        account.rate_limit_kbps = 64
        account.quota_bytes = 65536
        account.save()
        with self.connect() as sock:
            started = time.monotonic()
            sock.sendall(b"r" * 4096)
            self.assertEqual(exact(sock, 4096), b"r" * 4096)
            self.assertGreaterEqual(time.monotonic() - started, 0.95)

    def test_source_ip_limit_counts_streams_once_and_releases_on_close(self):
        AccountEntitlement.objects.filter(user=self.user).update(max_proxy_ips=1)
        sockets = [self.connect(source="127.0.0.2") for _ in range(3)]
        try:
            self.assertEqual(
                connection_counts(self.user),
                dict(proxy_source_ips=1, proxy_connections=3, vpn_sessions=0),
            )
            with self.assertRaises((PermissionError, EOFError, ConnectionError)):
                self.connect(source="127.0.0.3")
            sockets.pop().close()
            time.sleep(0.3)
            with self.assertRaises((PermissionError, EOFError, ConnectionError)):
                self.connect(source="127.0.0.3")
        finally:
            for sock in sockets:
                sock.close()
        deadline = time.monotonic() + 5
        while connection_counts(self.user)["proxy_connections"] and time.monotonic() < deadline:
            time.sleep(0.05)
        with self.connect(source="127.0.0.3") as sock:
            sock.sendall(b"new-source")
            self.assertEqual(exact(sock, 10), b"new-source")

    def test_trusted_tls_proxy_header_preserves_source_and_refuses_malformed_header(
        self,
    ):
        AccountEntitlement.objects.filter(user=self.user).update(max_proxy_ips=1)
        port, node, log = self.start_node(True, tls_terminated=True, proxy_protocol=True)
        try:
            prefix = b"PROXY TCP4 192.0.2.1 127.0.0.1 12345 1080\r\n"
            with self.connect(port=port, proxy_header=prefix) as sock:
                self.assertEqual(connection_counts(self.user)["proxy_source_ips"], 1)
                with self.assertRaises((PermissionError, EOFError, ConnectionError)):
                    self.connect(
                        port=port,
                        proxy_header=prefix.replace(b"192.0.2.1", b"192.0.2.2"),
                    )
                sock.sendall(b"tls-source")
                self.assertEqual(exact(sock, 10), b"tls-source")
            with self.assertRaises((PermissionError, EOFError, ConnectionError)):
                self.connect(port=port, proxy_header=b"PROXY UNKNOWN\r\n")
            # A direct browser cannot inject source identity into an ordinary listener.
            with self.assertRaises((PermissionError, EOFError, ConnectionError)):
                self.connect(proxy_header=prefix)
        finally:
            node.terminate()
            node.wait(timeout=15)
            log.close()

    def test_z_control_outage_closes_existing_connection(self):
        with self.connect() as sock:
            self.control.terminate()
            self.control.wait(timeout=10)
            self.assert_closed(sock)
        with self.assertRaises((PermissionError, EOFError)):
            self.connect()


if __name__ == "__main__":
    try:
        result = unittest.main(verbosity=2, exit=False).result
    finally:
        TEMP.cleanup()
    sys.exit(0 if result.wasSuccessful() else 1)
