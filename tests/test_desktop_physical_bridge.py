"""Explicit fixture tests; real sockets/TLS, no native namespace or VPN claim."""

import concurrent.futures
import contextlib
import ipaddress
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

import desktop_physical_bridge as module
import desktop_physical_server as server_fixture
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(module.ROOT / "clients/desktop"))
import test_state as state_fixture  # noqa: E402
from maskproxy_device.private_storage import private_directory  # noqa: E402


def context():
    base = Path(tempfile.gettempdir()).resolve()
    return dict(
        listen_host="10.20.0.1",
        peers=["10.20.0.2"],
        namespace="mopsabcdef",
        namespace_identity=[4, 5],
        certificate_file=str(base / "certificate"),
        private_key_file=str(base / "key"),
        ready_file=str(base / "ready"),
        duration=30,
    )


class BoundsTests(unittest.TestCase):
    def test_only_os_identified_ipv6_ra_and_dynamic_prefix_lifetimes_may_refresh(self):
        router = dict(dst="default", dev="existing", protocol="ra", gateway="fe80::1", expires=596)
        prefix = dict(dst="2001:db8::/64", dev="existing", protocol="kernel", expires=596)
        interfaces = [
            dict(
                ifname="existing",
                addr_info=[
                    dict(
                        family="inet6",
                        local="2001:db8::2",
                        prefixlen=64,
                        dynamic=True,
                        valid_life_time=599,
                    )
                ],
            )
        ]
        rows = [router, prefix]
        marked = server_fixture.refreshable_routes(rows, interfaces)
        self.assertEqual(marked, {server_fixture.route_key(row) for row in rows})
        before = dict(routes=rows, dns="hash", observed=10, refreshable=marked)
        after = dict(
            routes=[{**row, "expires": 598} for row in rows],
            dns="hash",
            observed=24,
            refreshable=marked,
        )
        self.assertTrue(server_fixture.host_preserved(before, after))
        static_interfaces = [
            dict(
                ifname="existing",
                addr_info=[
                    {
                        **interfaces[0]["addr_info"][0],
                        "dynamic": False,
                    }
                ],
            )
        ]
        unmarked = server_fixture.refreshable_routes(rows, static_interfaces)
        self.assertEqual(unmarked, {server_fixture.route_key(router)})
        self.assertFalse(server_fixture.host_preserved(before, {**after, "refreshable": unmarked}))
        replacement = {
            **after,
            "routes": [{**after["routes"][0], "gateway": "fe80::2"}, after["routes"][1]],
        }
        self.assertFalse(server_fixture.host_preserved(before, replacement))
        self.assertEqual(
            server_fixture.refreshable_routes(
                [
                    dict(
                        dst="default", dev="existing", protocol="ra", gateway="10.0.0.1", expires=20
                    ),
                    dict(dst="10.0.0.0/24", dev="existing", protocol="kernel", expires=20),
                ],
                interfaces,
            ),
            set(),
        )

    def test_host_snapshot_checks_all_route_fields_and_only_bounded_expiry_decay(self):
        row = dict(dst="2001:db8::/64", dev="existing", gateway="fe80::1", expires=596)
        before = dict(
            routes=[row, dict(dst="10.0.0.0/24", dev="existing")], dns="hash", observed=10.0
        )
        after = dict(
            routes=[before["routes"][1], {**row, "expires": 594}], dns="hash", observed=12.1
        )
        self.assertTrue(server_fixture.host_preserved(before, after))
        for changes in (
            {"expires": 597},
            {"expires": 590},
            {"expires": True},
            {"gateway": "fe80::2", "expires": 594},
            {"metric": 1, "expires": 594},
            {"dev": "replacement", "expires": 594},
        ):
            changed = {**after, "routes": [after["routes"][0], {**row, **changes}]}
            with self.subTest(changes=changes):
                if changes.get("expires") is True:
                    with self.assertRaises(ValueError):
                        server_fixture.host_preserved(before, changed)
                else:
                    self.assertFalse(server_fixture.host_preserved(before, changed))
        for changed in (
            {**after, "routes": after["routes"][:1]},
            {**after, "routes": [*after["routes"], after["routes"][0]]},
            {**after, "dns": "changed"},
            {**after, "observed": 9.0},
            {
                **after,
                "routes": [
                    after["routes"][0],
                    {key: value for key, value in row.items() if key != "expires"},
                ],
            },
        ):
            self.assertFalse(server_fixture.host_preserved(before, changed))

    def test_split_server_push_requires_exact_known_policy_before_replacement(self):
        base = ["approved-server", "--dev", "owned"]
        for item in (
            "redirect-gateway def1",
            "dhcp-option DNS 1.1.1.1",
            "redirect-gateway ipv6",
            "block-ipv6",
        ):
            base.extend(("--push", item))
        self.assertEqual(
            server_fixture.split_arguments(base),
            ["approved-server", "--dev", "owned", "--push", "route 198.18.0.2 255.255.255.255"],
        )
        for args in (base[:-1], [*base, "--push", "foreign"], [*base[:-1], "foreign"]):
            with self.assertRaises(ValueError):
                server_fixture.split_arguments(args)

    def test_context_has_no_general_upstream_and_rejects_extra_fields(self):
        value = context()
        self.assertIs(module.validate(value), value)
        with self.assertRaises(ValueError):
            module.validate({**value, "upstream": "foreign.example"})

    def test_invalid_address_namespace_peer_and_lifetime_never_reach_io(self):
        for change in (
            {"listen_host": "0.0.0.0"},
            {"listen_host": "127.0.0.1"},
            {"listen_host": "::1"},
            {"listen_host": "8.8.8.8"},
            {"peers": []},
            {"peers": ["10.20.0.2"] * 2},
            {"peers": [{}]},
            {"namespace": "../foreign"},
            {"namespace": "mopcabcdef"},
            {"namespace_identity": [4, True]},
            {"duration": float("nan")},
            {"duration": 901},
            {"certificate_file": "relative"},
        ):
            with self.subTest(change=change), patch.object(module.socket, "socket") as factory:
                with self.assertRaises((ValueError, TypeError)):
                    module.Bridge({**context(), **change})
                factory.assert_not_called()

    def test_concurrent_byte_budget_cannot_overdraw(self):
        budget = module.Budget(8)

        def take(_index):
            try:
                budget.consume(4)
                return True
            except module.LimitReached:
                return False

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(take, range(20))), 2)
        self.assertEqual(budget.remaining, 0)
        for value in (0, -1, True, 1):
            with self.assertRaises(module.LimitReached):
                budget.consume(value)

    def test_unknown_tls_peer_is_closed_before_thread_or_handshake(self):
        bridge = module.Bridge(context())
        raw = Mock()
        bridge.listener = Mock()
        bridge.listener.accept.return_value = raw, ("10.20.0.99", 1234)
        with patch.object(module.threading, "Thread") as thread:
            bridge.accept_tls()
        raw.close.assert_called_once()
        thread.assert_not_called()
        self.assertEqual(bridge.accepted, 0)

    def test_tls_connection_cap_refuses_without_acquiring_a_slot(self):
        bridge = module.Bridge(context())
        bridge.accepted = module.MAX_CONNECTIONS
        raw = Mock()
        bridge.listener = Mock()
        bridge.listener.accept.return_value = raw, ("10.20.0.2", 1234)
        bridge.slots = Mock()
        bridge.accept_tls()
        bridge.slots.acquire.assert_not_called()
        raw.close.assert_called_once()

    def test_wrong_peer_or_oversized_udp_cannot_open_an_upstream(self):
        bridge = module.Bridge(context())
        bridge.udp = Mock()
        for data, peer in (
            (b"packet", ("10.20.0.99", 1234)),
            (b"x" * 2049, ("10.20.0.2", 1234)),
            (b"", ("10.20.0.2", 1234)),
        ):
            bridge.udp.recvfrom.return_value = data, peer
            with patch.object(module.socket, "socket") as factory:
                bridge.receive_udp()
            factory.assert_not_called()
        self.assertEqual(bridge.udp_peers, {})
        self.assertEqual(bridge.budget.remaining, module.MAX_BYTES)

    def test_udp_peer_cap_refuses_new_connection(self):
        bridge = module.Bridge(context())
        bridge.udp = Mock()
        bridge.udp.recvfrom.return_value = b"packet", ("10.20.0.2", 9999)
        bridge.udp_peers = {("10.20.0.2", index): Mock() for index in range(module.MAX_PEERS)}
        with patch.object(module.socket, "socket") as factory:
            bridge.receive_udp()
        factory.assert_not_called()

    def test_existing_udp_peer_transfers_real_datagram_and_counts_exact_bytes(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(2)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.connect(receiver.getsockname())
                bridge = module.Bridge(context())
                bridge.udp = Mock()
                bridge.udp.recvfrom.return_value = b"unique-datagram", ("10.20.0.2", 1234)
                bridge.udp_peers[("10.20.0.2", 1234)] = sender
                bridge.receive_udp()
                self.assertEqual(receiver.recv(2048), b"unique-datagram")
                self.assertEqual(bridge.budget.remaining, module.MAX_BYTES - 15)

    def test_real_stream_exchange_has_a_deadline_and_preserves_byte_cap(self):
        with contextlib.ExitStack() as stack:
            client, peer = socket.socketpair()
            upstream, target = socket.socketpair()
            for connection in (client, peer, upstream, target):
                stack.enter_context(connection)
            budget = module.Budget(4)
            peer.sendall(b"12345")
            with self.assertRaises(module.LimitReached):
                module.exchange(client, upstream, time.monotonic() + 1, budget)
            self.assertEqual(budget.remaining, 4)
            with self.assertRaises(TimeoutError):
                module.exchange(client, upstream, time.monotonic() + 0.01, budget)
            target.settimeout(0.05)
            with self.assertRaises(TimeoutError):
                target.recv(1)


def tls_files(root, host="127.0.0.1"):
    now = datetime.now(UTC)
    ca_key, leaf_key = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "isolated test TLS")])
    base = x509.CertificateBuilder().subject_name(name).issuer_name(name)
    ca = (
        base.public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, None, None), critical=True
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "isolated test endpoint")])
        )
        .issuer_name(name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, None, None), critical=True
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    values = {
        "ca": ca.public_bytes(serialization.Encoding.PEM),
        "certificate": leaf.public_bytes(serialization.Encoding.PEM),
        "key": leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    }
    for name, data in values.items():
        descriptor = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
    return root / "ca", root / "certificate", root / "key"


class TlsTests(unittest.TestCase):
    def setUp(self):
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            self.skipTest("Unsafe fixture ancestors; no host permission repair")
        self.temp = tempfile.TemporaryDirectory(prefix="mp-physical-tls-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name).resolve() / "private", create=True)
        self.ca, self.certificate, self.key = tls_files(self.root)

    def test_changed_namespace_inode_refuses_setns_and_closes_every_listener(self):
        value = {
            **context(),
            "certificate_file": str(self.certificate),
            "private_key_file": str(self.key),
            "ready_file": str(self.root / "ready"),
        }
        bridge = module.Bridge(value)
        listeners = [Mock(), Mock()]
        with (
            self.ca.open("rb") as handle,
            patch.object(module.socket, "socket", side_effect=listeners),
            patch.object(Path, "open", return_value=handle),
            patch.object(os, "setns", create=True) as enter,
            self.assertRaisesRegex(ValueError, "namespace identity changed"),
        ):
            bridge.run()
        enter.assert_not_called()
        for listener in listeners:
            listener.close.assert_called_once()
        self.assertFalse((self.root / "ready").exists())

    def test_real_private_ca_tls_forwards_only_the_fixed_http_upstream(self):
        bridge = module.Bridge(context())
        bridge.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        bridge.tls.load_cert_chain(self.certificate, self.key)
        bridge.slots.acquire()
        with socket.socket() as listener, socket.socket() as echo:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)
            echo.bind(("127.0.0.1", 0))
            echo.listen(1)
            echo.settimeout(4)
            errors = []

            def server():
                try:
                    raw, _peer = listener.accept()
                    with bridge.lock:
                        bridge.active.add(raw)
                    bridge.serve_tls(raw)
                except BaseException as error:
                    errors.append(error)

            def response():
                try:
                    with echo.accept()[0] as channel:
                        channel.settimeout(2)
                        if channel.recv(4096) != b"GET /fixture HTTP/1.0\r\n\r\n":
                            errors.append(AssertionError("Fixture HTTP bytes differ"))
                        channel.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
                except BaseException as error:
                    errors.append(error)

            original = socket.create_connection

            def connect(address, **options):
                self.assertEqual(address, ("127.0.0.1", 18081))
                return original(echo.getsockname(), **options)

            workers = [threading.Thread(target=server), threading.Thread(target=response)]
            client_context = ssl.create_default_context(cafile=str(self.ca))
            with patch.object(module.socket, "create_connection", side_effect=connect):
                for worker in workers:
                    worker.start()
                try:
                    with socket.socket() as raw:
                        raw.settimeout(3)
                        raw.connect(listener.getsockname())
                        with client_context.wrap_socket(raw, server_hostname="127.0.0.1") as client:
                            client.sendall(b"GET /fixture HTTP/1.0\r\n\r\n")
                            self.assertTrue(client.recv(4096).endswith(b"\r\n\r\nok"))
                finally:
                    for worker in workers:
                        worker.join(5)
            self.assertFalse(any(worker.is_alive() for worker in workers))
            self.assertEqual(errors, [])
            self.assertEqual(bridge.active, set())
            self.assertLess(bridge.budget.remaining, module.MAX_BYTES)

    def test_real_tls_rejects_untrusted_private_ca_before_http_upstream(self):
        bridge = module.Bridge(context())
        bridge.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        bridge.tls.load_cert_chain(self.certificate, self.key)
        bridge.slots.acquire()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)
            worker = threading.Thread(target=lambda: bridge.serve_tls(listener.accept()[0]))
            worker.start()
            try:
                with patch.object(module.socket, "create_connection") as upstream:
                    with socket.socket() as raw:
                        raw.settimeout(3)
                        raw.connect(listener.getsockname())
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            ssl.create_default_context().wrap_socket(
                                raw, server_hostname="127.0.0.1"
                            )
                    worker.join(4)
                    upstream.assert_not_called()
                self.assertFalse(worker.is_alive())
                self.assertEqual(bridge.active, set())
            finally:
                listener.close()
                worker.join(4)


if __name__ == "__main__":
    unittest.main()
