"""Safe fixture models and real bounded streams; no physical VPN acceptance."""

import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import desktop_physical_client_isolation as module
import desktop_physical_server as physical


def context():
    return dict(
        directory="/root/owned-test",
        namespace="mopcabcdef",
        namespace_identity=[4, 5],
        parent=dict(mnt=[1, 2], net=[2, 3]),
        token="a" * 32,
        host="10.20.11.99",
        duration=90,
    )


def ready():
    return dict(
        token="a" * 32,
        namespaces=dict(mnt=[6, 7], net=[4, 5]),
        identity=dict(
            pid=12345,
            boot="b" * 32,
            start="123",
            owner="0",
            executable=str(Path(sys.executable).resolve()),
        ),
    )


def reverse():
    return module.Reverse(dict(directory="/root/owned-test", tls_port=12345, udp_port=12346))


class IsolationTests(unittest.TestCase):
    def test_unknown_same_host_namespace_or_unbounded_context_is_refused(self):
        self.assertEqual(module.validate(context()), context())
        for key, value in (
            ("unexpected", True),
            ("duration", True),
            ("duration", 901),
            ("namespace", "foreign"),
            ("host", "example.org"),
            ("namespace_identity", [2, 3]),
            ("directory", "/root/../etc"),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                module.validate({**context(), key: value})
        for ports in ((True, 2), (65536, 2), (2, 2)):
            with self.assertRaises(ValueError):
                module.relay_context(
                    dict(directory="/root/owned-test", tls_port=ports[0], udp_port=ports[1])
                )

    def test_ready_requires_exact_root_birth_token_and_both_namespace_changes(self):
        module.ready_check(context(), ready())
        for field, value in (
            ("token", "c" * 32),
            ("namespaces", context()["parent"]),
            ("identity", {**ready()["identity"], "owner": "1000"}),
            ("namespaces", {**ready()["namespaces"], "net": [7, 8]}),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                module.ready_check(context(), {**ready(), field: value})

    def test_enter_checks_original_scope_then_exact_birth_before_any_join(self):
        with (
            patch.object(module, "private_directory", return_value=Path("/root/owned-test")),
            patch.object(module, "read", side_effect=[context(), ready()]),
            patch.object(module.sandbox, "identities", return_value=ready()["namespaces"]),
            patch.object(module.routed, "pin_namespaces") as pin,
            patch.object(module.routed, "setns") as join,
        ):
            with self.assertRaises(ValueError):
                module.enter("/root/owned-test")
            pin.assert_not_called()
            join.assert_not_called()

    def test_partial_join_failure_closes_both_pins_once_preserves_first_error(self):
        error = RuntimeError("second join failed")
        with (
            patch.object(module, "private_directory", return_value=Path("/root/owned-test")),
            patch.object(module, "read", side_effect=[context(), ready()]),
            patch.object(module.sandbox, "identities", return_value=context()["parent"]),
            patch.object(module.routed, "pin_namespaces", return_value=[21, 22]) as pin,
            patch.object(module.routed, "setns", side_effect=[None, error]),
            patch.object(module.os, "close") as close,
        ):
            with self.assertRaises(RuntimeError) as raised:
                module.enter("/root/owned-test")
            self.assertIs(raised.exception, error)
            args = pin.call_args.args
            self.assertEqual(args[0].record, ready()["identity"])
            self.assertEqual(args[1], ready()["namespaces"])
            self.assertEqual([call.args for call in close.call_args_list], [(22,), (21,)])

    def test_all_host_sockets_are_created_before_join_and_retired_on_join_failure(self):
        connections = []
        error = RuntimeError("stale keeper")

        def create(*_args):
            connection = Mock()
            connections.append(connection)
            return connection

        def enter(_directory):
            self.assertEqual(len(connections), 136)
            raise error

        with (
            patch.object(module, "read", return_value=context()),
            patch.object(module.sandbox, "identities", return_value=context()["parent"]),
            patch.object(module.socket, "socket", side_effect=create),
            patch.object(module, "enter", side_effect=enter),
        ):
            with self.assertRaises(RuntimeError) as raised:
                reverse().run()
            self.assertIs(raised.exception, error)
        for connection in connections:
            connection.close.assert_called_once()
            connection.connect.assert_not_called()

    def test_cleanup_uncertainty_preserves_original_failure_and_owner(self):
        relay = reverse()
        broken, other = Mock(), Mock()
        broken.close.side_effect = OSError("uncertain close")
        relay.bank = [broken, other]
        error = ValueError("initial failure")
        with patch.object(relay, "prepare", side_effect=error):
            with self.assertRaises(ValueError) as raised:
                relay.run()
        self.assertIs(raised.exception, error)
        self.assertIs(error.reverse_owner, relay)
        other.close.assert_called_once()

    def test_fixed_udp_peer_cap_and_packet_bound_do_not_create_extra_sockets(self):
        relay = reverse()
        relay.host = context()["host"]
        relay.udp = Mock()
        relay.udp.recvfrom.return_value = (b"payload", (relay.host, 33333))
        relay.peers = {(relay.host, port): Mock() for port in range(8)}
        relay.udp_upstreams = {index: Mock() for index in range(8)}
        original_budget = relay.budget.remaining
        relay.datagram()
        self.assertEqual(relay.budget.remaining, original_budget)
        self.assertEqual(len(relay.peers), 8)
        for connection in relay.udp_upstreams.values():
            connection.connect.assert_not_called()
        relay.datagrams = 2048
        with self.assertRaises(module.bridge.LimitReached):
            relay.datagram()

    def test_wrong_tcp_source_or_exhausted_bank_cannot_create_worker(self):
        for peer, accepted in (("10.20.11.1", 0), (context()["host"], 128)):
            relay = reverse()
            relay.host, relay.accepted = context()["host"], accepted
            client = Mock()
            relay.tcp = Mock()
            relay.tcp.accept.return_value = (client, (peer, 12345))
            with patch.object(module.threading, "Thread") as worker:
                relay.accept()
                worker.assert_not_called()
            client.close.assert_called_once()
            self.assertEqual(relay.accepted, accepted)

    def test_actual_opaque_stream_reaches_only_fixed_endpoint_and_retires_workers(self):
        relay = reverse()
        relay.host = "127.0.0.1"
        with socket.socket() as listener:
            listener.bind((relay.host, 0))
            listener.listen(1)
            listener.settimeout(5)
            relay.value["tls_port"] = listener.getsockname()[1]
            payload = b"opaque TLS-like bytes\x00\xff"
            errors = []

            def echo():
                try:
                    with listener.accept()[0] as connection:
                        connection.settimeout(5)
                        connection.sendall(connection.recv(4096))
                except BaseException as error:
                    errors.append(error)

            worker = threading.Thread(target=echo)
            worker.start()
            client, caller = socket.socketpair()
            upstream = socket.socket()
            relay.slots.acquire()
            relay.active.update((client, upstream))
            transfer = threading.Thread(target=relay.serve, args=(client, upstream))
            transfer.start()
            try:
                caller.settimeout(5)
                caller.sendall(payload)
                received = bytearray()
                while len(received) < len(payload):
                    chunk = caller.recv(4096)
                    self.assertTrue(chunk, "Fixed upstream closed before the complete payload")
                    received.extend(chunk)
                self.assertEqual(bytes(received), payload)
            finally:
                caller.close()
                transfer.join(12)
                worker.join(6)
                client.close()
                upstream.close()
            self.assertFalse(transfer.is_alive())
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(relay.active, set())
            self.assertEqual(relay.budget.remaining, module.bridge.MAX_BYTES - 2 * len(payload))
            self.assertTrue(relay.slots.acquire(False))

    def test_owner_protocol_bounds_partial_input_and_checks_keeper_liveness(self):
        child = Mock()
        child.poll.return_value = None
        for chunks in ((b'{"action":', b""), (b"x" * 8193,), (b'{"action":"shutdown"}\nextra',)):
            with (
                patch.object(module.select, "select", return_value=([0], [], [])),
                patch.object(module.os, "read", side_effect=chunks),
            ):
                with self.assertRaises(ValueError):
                    module.shutdown_request(child, 1)
        child.poll.return_value = 1
        with patch.object(module.os, "read") as read:
            with self.assertRaises(RuntimeError):
                module.shutdown_request(child, 1)
            read.assert_not_called()
        child.poll.return_value = None
        with (
            patch.object(module.select, "select", return_value=([0], [], [])),
            patch.object(module.os, "read", side_effect=[b'{"action":', b'"shutdown"}\n']),
        ):
            self.assertEqual(module.shutdown_request(child, 1), {"action": "shutdown"})


class CcdPolicyTests(unittest.TestCase):
    """Real owned file writes; storage trust is separately tested production code."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.state = dict(
            live_sessions=0, reserved=0, uncertain=0, active_binding=[], certificate_revoked=False
        )
        for name in ("private_directory", "private_file"):
            guard = patch("maskproxy_device.private_storage." + name, side_effect=Path)
            guard.start()
            self.addCleanup(guard.stop)
        guard = patch.object(physical, "sync_ccd_directory")
        self.sync = guard.start()
        self.addCleanup(guard.stop)

    def test_live_unknown_binding_or_escrow_refuses_before_any_filesystem_access(self):
        changes = [
            dict(live_sessions=1),
            dict(reserved=8),
            dict(uncertain=1),
            dict(reserved=False),
            dict(certificate_revoked=True),
            dict(active_binding=[dict(id="existing")]),
        ]
        for change in changes:
            with (
                self.subTest(change=change),
                patch("maskproxy_device.private_storage.private_directory") as storage,
            ):
                with self.assertRaises(ValueError):
                    physical.set_client_dns(self.directory, True, {**self.state, **change})
                storage.assert_not_called()
        for state, enabled in (({}, True), (self.state, 1), (self.state, None)):
            with self.assertRaises(ValueError):
                physical.dns_policy(enabled, state)

    def test_fixed_owned_policy_can_be_enabled_idempotently_then_removed(self):
        self.assertEqual(
            physical.set_client_dns(self.directory, False, self.state),
            dict(enabled=False, sha256=None),
        )
        first = physical.set_client_dns(self.directory, True, self.state)
        self.assertEqual((self.directory / "DEFAULT").read_bytes(), physical.CLIENT_DNS)
        self.assertEqual(physical.set_client_dns(self.directory, True, self.state), first)
        self.assertEqual(
            physical.set_client_dns(self.directory, False, self.state),
            dict(enabled=False, sha256=None),
        )
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(self.sync.call_count, 2)

    def test_drift_and_partial_write_are_retained_without_a_policy_acknowledgment(self):
        path = self.directory / "DEFAULT"
        path.write_bytes(b"foreign setting\n")
        with self.assertRaises(ValueError):
            physical.set_client_dns(self.directory, False, self.state)
        self.assertEqual(path.read_bytes(), b"foreign setting\n")
        path.unlink()  # Only this test's known file, never a fixture reset.
        with patch.object(physical.os, "fsync", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                physical.set_client_dns(self.directory, True, self.state)
        self.assertFalse(path.exists())
        self.assertTrue((self.directory / "DEFAULT.pending").exists())
        with self.assertRaises(ValueError):
            physical.set_client_dns(self.directory, False, self.state)
        self.sync.assert_not_called()


class FullPolicyTests(unittest.TestCase):
    def test_host_route_observation_preserves_both_families_and_rejects_invalid_views(self):
        ipv4 = [dict(dst="192.0.2.0/24", dev="eth0", scope="link")]
        ipv6 = [dict(dst="2001:db8::/64", dev="eth0", protocol="ra", expires=900)]
        command = Mock(side_effect=[json.dumps(ipv4), json.dumps(ipv6)])
        self.assertEqual(physical.capture_host_routes(command), ipv4 + ipv6)
        self.assertEqual([call.args[0][2] for call in command.call_args_list], ["-4", "-6"])
        for raw in ("{}", '["partial"]', "", "x" * (1024 * 1024 + 1)):
            with self.assertRaises(ValueError):
                physical.capture_host_routes(Mock(return_value=raw))

    def test_dns_fixed_positive_uses_existing_parser_and_other_questions_get_refused(self):
        expected = "routed-0123456789abcdef.maskproxy.test"
        for name, kind, positive in (
            (expected, 1, True),
            ("private-host.example", 1, False),
            (expected, 28, False),
        ):
            labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
            packet = (
                struct.pack("!6H", 17, 0x100, 1, 0, 0, 0)
                + labels
                + b"\0"
                + struct.pack("!HH", kind, 1)
            )
            response, matched = physical.windows_dns_answer(packet, expected)
            self.assertIs(matched, positive)
            identifier, flags, qd, an, ns, ar = struct.unpack("!6H", response[:12])
            self.assertEqual((identifier, qd, ns, ar), (17, 1, 0, 0))
            self.assertEqual((flags & 15, an), (0, 1) if positive else (5, 0))
            self.assertEqual(response[12 : len(packet)], packet[12:])
            if positive:
                self.assertEqual(response[-4:], socket.inet_aton("203.0.113.77"))
            else:
                self.assertEqual(len(response), len(packet))

    def test_malformed_dns_cannot_become_a_positive_or_refused_success(self):
        expected = "routed-0123456789abcdef.maskproxy.test"
        for packet in (
            b"",
            b"x" * 513,
            struct.pack("!6H", 1, 0x8000, 1, 0, 0, 0) + b"\0\0\x01\0\x01",
            struct.pack("!6H", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c\0\x01\0\x01",
        ):
            with self.assertRaises(ValueError):
                physical.windows_dns_answer(packet, expected)

    def test_dns_diagnosis_reports_shape_and_match_without_names_or_payload(self):
        expected = "routed-0123456789abcdef.maskproxy.test"
        for name, kind, additional in ((expected, 1, 1), ("private-host.example", 28, 0)):
            labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
            packet = (
                struct.pack("!6H", 9, 0x100, 1, 0, 0, additional)
                + labels
                + b"\0"
                + struct.pack("!HH", kind, 1)
            )
            result = physical.dns_packet_metadata(packet, expected)
            self.assertEqual(result["expected_name"], name == expected)
            self.assertEqual(result["question_type"], kind)
            self.assertEqual(result["extra"], additional)
            self.assertNotIn(name, str(result))
            self.assertNotIn("payload", result)

    def test_dns_diagnosis_bounds_and_malformed_labels_never_assume_a_valid_question(self):
        for packet in (b"", b"x" * 513, None):
            self.assertEqual(
                physical.dns_packet_metadata(packet, "expected"), dict(valid_header=False)
            )
        for tail in (b"\xc0\x0c", b"\x3fshort", b"\0\0"):
            packet = struct.pack("!6H", 1, 0, 1, 0, 0, 0) + tail
            self.assertIs(physical.dns_packet_metadata(packet, "expected")["valid_question"], False)

    def arguments(self):
        return [
            "openvpn",
            "--push",
            "redirect-gateway def1",
            "--push",
            "dhcp-option DNS 1.1.1.1",
            "--push",
            "redirect-gateway ipv6",
            "--push",
            "block-ipv6",
            "--auth-user-pass-verify",
            "owned-auth",
        ]

    def test_default_split_and_explicit_full_preserve_auth_and_exact_known_pushes(self):
        args = self.arguments()
        original = list(args)
        split = physical.split_arguments(args)
        self.assertEqual(split[-2:], ["--push", "route 198.18.0.2 255.255.255.255"])
        self.assertEqual(split[:3], ["openvpn", "--auth-user-pass-verify", "owned-auth"])
        full = physical.network_arguments(args, "windows-full")
        self.assertEqual(full.count("--push"), 4)
        for push in (
            "redirect-gateway def1",
            "redirect-gateway ipv6",
            "block-ipv6",
            "dhcp-option DNS 198.18.0.2",
        ):
            self.assertIn(push, full)
        self.assertEqual(args, original)
        self.assertIn("owned-auth", full)

    def test_drift_missing_extra_push_and_unknown_mode_refuse(self):
        for policy in (None, True, "full", "", []):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                physical.network_arguments(self.arguments(), policy)
        for args in (
            self.arguments() + ["--push"],
            self.arguments() + ["--push", "other"],
            ["openvpn"],
            self.arguments()[2:],
        ):
            with self.assertRaises(ValueError):
                physical.network_arguments(args, "windows-full")

    def test_dns_bytes_are_separate_from_echo_and_unknown_counters_never_mean_zero(self):
        self.assertEqual(physical.expected_usage(38), (5928, 5928))
        self.assertEqual(
            physical.expected_usage(38, dict(upload=90, download=106, queries=1)), (6018, 6034)
        )
        for dns in (
            {},
            dict(upload=0, download=0, queries=0),
            dict(upload=90, download=106, queries=True),
            dict(upload=90, download=106, queries=9),
            dict(upload=90, download=-1, queries=1),
        ):
            with self.subTest(dns=dns), self.assertRaises(ValueError):
                physical.expected_usage(38, dns)
        for echoes in (True, 0, 201):
            with self.assertRaises(ValueError):
                physical.expected_usage(echoes)

    def test_more_small_dns_queries_keep_the_stricter_aggregate_byte_budget(self):
        self.assertEqual(
            physical.expected_usage(38, dict(upload=4096, download=4096, queries=64)),
            (5928 + 4096, 5928 + 4096),
        )
        for dns in (
            dict(upload=4097, download=4096, queries=64),
            dict(upload=3000, download=3000, queries=65),
        ):
            with self.assertRaises(ValueError):
                physical.expected_usage(38, dns)


if __name__ == "__main__":
    unittest.main()
