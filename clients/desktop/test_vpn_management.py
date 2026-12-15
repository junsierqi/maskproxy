"""Real OS peer sockets plus explicit raw protocol/table fixtures and held smoke."""

import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import test_profiles as profile_fixture
from maskproxy_device.authorization import Binding, Ticket
from maskproxy_device.errors import ClientError
from maskproxy_device.profiles import parse_profile
from maskproxy_device.vpn_management import Event, ManagementListener, _ManagementStream
from maskproxy_device.vpn_peer_windows import table_owns_peer
from maskproxy_device.vpn_process import GuardedProcess

OPENVPN = None
if "--openvpn" in sys.argv:
    index = sys.argv.index("--openvpn")
    OPENVPN = sys.argv[index + 1]
    del sys.argv[index : index + 2]


def binding():
    return Binding(
        "ab" * 16,
        "bc" * 16,
        "cd" * 16,
        3,
        "ef" * 32,
        "Fixture",
        "windows" if os.name == "nt" else "linux",
        "software",
    )


def ticket():
    return Ticket("mpd_" + binding().id, "ed" * 32, int(time.time()) + 45, binding().id, 3)


def wait_file(path):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            return path.read_text()
        except FileNotFoundError:
            time.sleep(0.01)
    raise AssertionError("Fixture did not become ready")


def events_until(stream, kind):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        events = stream.receive()
        if any(event.kind == kind for event in events):
            return events
    raise AssertionError("Expected control event unavailable")


class ProtocolTests(unittest.TestCase):
    """Internal socketpairs bypass peer verification explicitly for protocol cases."""

    def pair(self, *, expected=True):
        left, right = socket.socketpair()
        stream = _ManagementStream(left, binding=binding() if expected else None)
        self.addCleanup(stream.close)
        self.addCleanup(right.close)
        right.settimeout(0.2)
        return stream, right

    def assert_rejected(self, stream, action):
        with self.assertRaises(ClientError) as result:
            action()
        self.assertEqual(result.exception.code, "vpn_management_failed")
        self.assertTrue(stream.failed)
        with self.assertRaises(ClientError):
            stream.hold_release()

    def dns_pair(self, *, authorize=True):
        stream, peer = self.pair()
        stream.enable_state()
        stream.enable_dns_results()
        self.assertEqual(peer.recv(1024), b"state on\nlog on\n")
        if authorize:
            peer.sendall(b">PASSWORD:Need 'Auth' username/password\n")
            self.assertEqual(stream.receive(), [Event("auth")])
            stream.credentials(ticket())
            peer.recv(1024)
        return stream, peer

    def test_dns_subscription_requires_binding_state_and_cannot_repeat(self):
        for bound, state in ((False, True), (True, False)):
            stream, peer = self.pair(expected=bound)
            if state:
                stream.enable_state()
                self.assertEqual(peer.recv(1024), b"state on\n")
            self.assert_rejected(stream, stream.enable_dns_results)
        stream, _peer = self.dns_pair()
        self.assert_rejected(stream, stream.enable_dns_results)

    def test_current_authorized_dns_result_gates_connected_and_discards_log_payloads(self):
        stream, peer = self.dns_pair()
        canary = "private-log-canary-not-retained"
        peer.sendall((">LOG:1,I," + canary + ",unused\n>LOG:2,I,dns up command ").encode())
        self.assertEqual(stream.receive(), [])
        self.assertNotIn(canary, repr(stream.__dict__))
        peer.sendall(b"exited with status 0\n>STATE:3,CONNECTED,SUCCESS,10.0.0.2\n")
        self.assertEqual(stream.receive(), [Event("connected")])
        self.assertTrue(stream.dns_applied)
        self.assertNotIn(canary, repr(stream.__dict__))

    def test_dns_missing_or_nonzero_is_terminal_with_fixed_dns_error(self):
        for frame in (
            b">STATE:3,CONNECTED,SUCCESS,10.0.0.2\n",
            b">LOG:2,I,dns up command exited with status -1\n",
            b">LOG:2,I,dns up command exited with status 1\n",
            b">LOG:2,I,dns down command exited with status 255\n",
        ):
            with self.subTest(frame=frame):
                stream, peer = self.dns_pair()
                peer.sendall(frame)
                with self.assertRaises(ClientError) as result:
                    stream.receive()
                self.assertEqual(result.exception.code, "vpn_dns_failed")
                self.assertTrue(stream.failed)
                self.assertFalse(stream.dns_applied)
                self.assertFalse(stream.authorization_sent)

    def test_dns_unauthorized_duplicate_and_malformed_results_refuse(self):
        stream, peer = self.dns_pair(authorize=False)
        peer.sendall(b">LOG:1,I,dns up command exited with status 0\n")
        self.assert_rejected(stream, stream.receive)
        stream, peer = self.dns_pair()
        peer.sendall(b">LOG:1,I,dns up command exited with status 0\n" * 2)
        self.assert_rejected(stream, stream.receive)
        stream, peer = self.dns_pair()
        peer.sendall(
            b">LOG:2,I,dns up command exited with status 0\n"
            b">PASSWORD:Need 'Auth' username/password\n"
            b">LOG:3,I,dns down command exited with status 0\n"
            b">LOG:4,I,dns up command exited with status 0\n"
        )
        self.assert_rejected(stream, stream.receive)
        for line in (
            b">LOG:bad,I,ignored\n",
            b">LOG:1,bad,ignored\n",
            b">LOG:1,I,dns up command exited with status 256\n",
            b">LOG:1,I,dns up command exited with status 00\n",
            b">LOG:1,I,dns up command exited with status 0 extra\n",
        ):
            with self.subTest(line=line):
                stream, peer = self.dns_pair()
                peer.sendall(line)
                self.assert_rejected(stream, stream.receive)

    def test_reauth_preserves_dns_but_reconnect_hold_and_down_clear_readiness(self):
        for reset in (
            b">STATE:4,RECONNECTING,reset\n",
            b">HOLD:Waiting for hold release:0\n",
            b">LOG:4,I,dns down command exited with status 0\n",
        ):
            with self.subTest(reset=reset):
                stream, peer = self.dns_pair()
                peer.sendall(b">LOG:2,I,dns up command exited with status 0\n")
                self.assertEqual(stream.receive(), [])
                peer.sendall(b">PASSWORD:Need 'Auth' username/password\n")
                self.assertEqual(stream.receive(), [Event("auth")])
                stream.credentials(ticket())
                peer.recv(1024)
                peer.sendall(b">STATE:3,CONNECTED,SUCCESS,10.0.0.2\n")
                self.assertEqual(stream.receive(), [Event("connected")])
                peer.sendall(reset)
                stream.receive()
                self.assertFalse(stream.dns_applied)
                peer.sendall(b">STATE:5,CONNECTED,SUCCESS,10.0.0.2\n")
                with self.assertRaises(ClientError) as result:
                    stream.receive()
                self.assertEqual(result.exception.code, "vpn_dns_failed")

    def test_reconnect_requires_new_authorization_and_new_dns_receipt(self):
        stream, peer = self.dns_pair()
        peer.sendall(
            b">LOG:2,I,dns up command exited with status 0\n"
            b">STATE:3,CONNECTED,SUCCESS,10.0.0.2\n>STATE:4,RECONNECTING,reset\n"
            b">HOLD:Waiting for hold release:0\n>PASSWORD:Need 'Auth' username/password\n"
        )
        self.assertEqual(
            stream.receive(),
            [Event("connected"), Event("reconnecting"), Event("hold"), Event("auth")],
        )
        stream.hold_release()
        stream.credentials(ticket())
        peer.recv(1024)
        peer.sendall(b">LOG:5,I,dns up command exited with status 0\n>STATE:6,CONNECTED,SUCCESS\n")
        self.assertEqual(stream.receive(), [Event("connected")])

    def test_dns_log_subscription_cancellation_and_stop_are_terminal(self):
        original = KeyboardInterrupt()
        connection = Mock()
        connection.sendall.side_effect = original
        stream = _ManagementStream(connection, binding=binding())
        stream.state_enabled = True  # Explicit protocol fault fixture.
        with self.assertRaises(KeyboardInterrupt) as result:
            stream.enable_dns_results()
        self.assertIs(result.exception, original)
        self.assertTrue(stream.failed)
        self.assertFalse(stream.authorization_sent)
        stream, peer = self.dns_pair()
        peer.sendall(b">LOG:2,I,dns up command exited with status 0\n")
        stream.receive()
        stream.request_stop()
        self.assertEqual(peer.recv(1024), b"signal SIGTERM\n")
        self.assertFalse(stream.dns_applied)
        with self.assertRaises(ClientError):
            stream.enable_dns_results()

    def test_realtime_log_flood_keeps_original_bounded_line_limit(self):
        stream, peer = self.dns_pair()
        peer.sendall(b">LOG:1,I,ignored\n" * 65)
        self.assert_rejected(stream, stream.receive)

    def test_fragmented_auth_and_strict_ticket_output_without_secret_cache(self):
        stream, peer = self.pair()
        peer.sendall(b">PASSWORD:Need 'Auth' ")
        self.assertEqual(stream.receive(), [])
        peer.sendall(b"username/password\r\n")
        self.assertEqual(stream.receive(), [Event("auth")])
        current = ticket()
        stream.credentials(current)
        expected = (
            'username "Auth" ' + current.username + '\npassword "Auth" ' + current.password + "\n"
        ).encode()
        self.assertEqual(peer.recv(4096), expected)
        self.assertNotIn(current.password, repr(stream.__dict__))
        self.assert_rejected(stream, lambda: stream.credentials(current))

    def test_hold_release_once_and_fixed_state_events(self):
        stream, peer = self.pair()
        peer.sendall(b">INFO:hello\r\n>HOLD:Waiting for hold release:2\n")
        self.assertEqual(stream.receive(), [Event("hold", 2)])
        stream.hold_release()
        self.assertEqual(peer.recv(1024), b"hold release\n")
        peer.sendall(b">STATE:1,CONNECTED,SUCCESS,10.0.0.2\n>STATE:2,RECONNECTING,reset\n")
        self.assertEqual(stream.receive(), [Event("connected"), Event("reconnecting")])
        self.assert_rejected(stream, stream.hold_release)

    def test_fixed_stop_clears_prompts_and_never_sends_more_authorization(self):
        for action in ("credentials", "hold_release", "enable_state", "request_stop", "receive"):
            with self.subTest(action=action):
                stream, peer = self.pair()
                peer.sendall(
                    b">HOLD:Waiting for hold release:0\n"
                    b">PASSWORD:Need 'Auth' username/password\n>INFO:partial"
                )
                stream.receive()
                self.assertTrue(stream.auth_pending and stream.hold_pending)
                self.assertTrue(stream.buffer)
                stream.request_stop()
                self.assertEqual(peer.recv(1024), b"signal SIGTERM\n")
                self.assertTrue(stream.stopping)
                self.assertFalse(stream.auth_pending or stream.hold_pending)
                self.assertEqual(stream.buffer, b"")
                self.assertIsNone(stream.partial_since)
                with self.assertRaises(ClientError):
                    getattr(stream, action)(ticket()) if action == "credentials" else getattr(
                        stream, action
                    )()
                # A rejected repeat/state command need not close a still-owned socket,
                # but cannot write anything else to it.
                peer.setblocking(False)
                try:
                    self.assertEqual(peer.recv(1024), b"")
                except BlockingIOError:
                    pass

    def test_observation_only_stop_can_retire_hold_without_releasing_it(self):
        stream, peer = self.pair(expected=False)
        stream.request_stop()
        self.assertEqual(peer.recv(1024), b"signal SIGTERM\n")
        self.assertTrue(stream.stopping)
        self.assertFalse(stream.auth_pending or stream.hold_pending)

    def test_stop_is_terminal_before_entering_socket_io(self):
        connection = Mock()
        stream = _ManagementStream(connection, binding=binding())
        stream.auth_pending = stream.hold_pending = True

        def sending(data):
            self.assertEqual(data, b"signal SIGTERM\n")
            self.assertTrue(stream.stopping)
            self.assertFalse(stream.auth_pending or stream.hold_pending)
            with self.assertRaises(ClientError):
                stream.enable_state()

        connection.sendall.side_effect = sending
        stream.request_stop()
        connection.sendall.assert_called_once_with(b"signal SIGTERM\n")

    def test_stop_send_failure_or_cancellation_is_terminal_and_preserves_identity(self):
        for original in (OSError("send fixture"), KeyboardInterrupt(), SystemExit(7)):
            connection = Mock()
            connection.sendall.side_effect = original
            stream = _ManagementStream(connection, binding=binding())
            stream.auth_pending = stream.hold_pending = True
            with self.assertRaises(BaseException) as result:
                stream.request_stop()
            if isinstance(original, OSError):
                self.assertIsInstance(result.exception, ClientError)
            else:
                self.assertIs(result.exception, original)
            self.assertTrue(stream.failed and stream.stopping)
            self.assertFalse(stream.auth_pending or stream.hold_pending)
            connection.close.assert_called_once()
            with self.assertRaises(ClientError):
                stream.request_stop()
            connection.sendall.assert_called_once_with(b"signal SIGTERM\n")

    def test_observation_only_cannot_release_hold_and_exit_is_terminal(self):
        stream, peer = self.pair(expected=False)
        peer.sendall(b">HOLD:Waiting for hold release:0\n")
        self.assertEqual(stream.receive(), [Event("hold")])
        self.assert_rejected(stream, stream.hold_release)
        self.assertEqual(peer.recv(1024), b"")
        stream, peer = self.pair()
        peer.sendall(b">PASSWORD:Need 'Auth' username/password\n>STATE:1,EXITING,exit\n")
        self.assertEqual(stream.receive(), [Event("auth"), Event("exiting")])
        self.assertTrue(stream.failed)
        self.assert_rejected(stream, lambda: stream.credentials(ticket()))
        self.assertEqual(peer.recv(1024), b"")

    def test_ticket_scope_expiry_injection_and_observation_only_rejected(self):
        variants = [
            replace(ticket(), password='x"\npassword "Auth" bad'),
            replace(ticket(), binding_id="00" * 16),
            replace(ticket(), generation=True),
            replace(ticket(), generation=4),
            replace(ticket(), expires_at=int(time.time()) - 1),
            replace(ticket(), expires_at=int(time.time()) + 100),
            replace(ticket(), username="other"),
            object(),
        ]
        for value in variants:
            with self.subTest(value_type=type(value).__name__):
                stream, peer = self.pair()
                peer.sendall(b">PASSWORD:Need 'Auth' username/password\n")
                stream.receive()
                self.assert_rejected(
                    stream,
                    lambda current_stream=stream, current_value=value: current_stream.credentials(
                        current_value
                    ),
                )
                self.assertEqual(peer.recv(4096), b"")
        stream, peer = self.pair(expected=False)
        peer.sendall(b">PASSWORD:Need 'Auth' username/password\n")
        stream.receive()
        self.assert_rejected(stream, lambda: stream.credentials(ticket()))

    def test_unsupported_auth_error_bad_frame_and_flood_are_terminal(self):
        variants = [
            b">PASSWORD:Auth-Token:not-a-real-secret\n",
            b">PASSWORD:Verification Failed: server-private-reason\n",
            b">PASSWORD:Need 'Private Key' password\n",
            b"ERROR:detail\n",
            b">HOLD:Waiting for hold release:-1\n",
            b">HOLD:Waiting for hold release:3601\n",
            b">STATE:1,CONNECTED,FAILED\n",
            b">STATE:not-time,CONNECTED,SUCCESS\n",
            b">INFO:bad\x00value\n",
            b">INFO:bad\rvalue\n",
            b">INFO:\xff\n",
            b"SUCCESS: ok\n" * 65,
            b">INFO:" + b"x" * 9000,
        ]
        for payload in variants:
            with self.subTest(size=len(payload)):
                stream, peer = self.pair()
                peer.sendall(payload)
                with self.assertRaises(ClientError) as result:
                    for _ in range(4):
                        stream.receive()
                self.assertEqual(result.exception.code, "vpn_management_failed")
                self.assertTrue(stream.failed)
                self.assertNotIn("server-private-reason", str(result.exception))

    def test_partial_frame_deadline_and_eof_are_not_success(self):
        stream, peer = self.pair()
        peer.sendall(b">PASSWORD:Need 'Auth'")
        self.assertEqual(stream.receive(), [])
        time.sleep(2.05)
        self.assert_rejected(stream, stream.receive)
        stream, peer = self.pair()
        peer.sendall(b">HOLD:Waiting for hold release:0")
        self.assertEqual(stream.receive(), [])
        peer.close()
        self.assert_rejected(stream, stream.receive)

    def test_duplicate_pending_auth_or_hold_and_cancel_rejects_reuse(self):
        for payload in (
            b">PASSWORD:Need 'Auth' username/password\n",
            b">HOLD:Waiting for hold release:0\n",
        ):
            stream, peer = self.pair()
            peer.sendall(payload + payload)
            self.assert_rejected(stream, stream.receive)
        stream, _peer = self.pair()
        error = KeyboardInterrupt()
        with patch.object(stream, "_line", side_effect=error):
            _peer.sendall(b">INFO:fixture\n")
            with self.assertRaises(KeyboardInterrupt) as result:
                stream.receive()
        self.assertIs(result.exception, error)
        self.assertTrue(stream.failed)


class TableTests(unittest.TestCase):
    @staticmethod
    def row(pid=100, *, state=5, local_port=50000, remote_port=44000):
        ip = struct.unpack("<I", socket.inet_aton("127.0.0.1"))[0]
        return struct.pack(
            "<6I", state, ip, socket.htons(local_port), ip, socket.htons(remote_port), pid
        )

    def test_exact_reversed_tuple_and_pid_required(self):
        table = (
            struct.pack("<I", 2)
            + self.row(pid=200, local_port=44000, remote_port=50000)
            + self.row()
        )
        self.assertTrue(table_owns_peer(table, ("127.0.0.1", 50000), ("127.0.0.1", 44000), 100))
        for pid in (101, 200):
            self.assertFalse(
                table_owns_peer(table, ("127.0.0.1", 50000), ("127.0.0.1", 44000), pid)
            )
        for row in (self.row(state=8), self.row(local_port=50001), self.row(remote_port=44001)):
            self.assertFalse(
                table_owns_peer(
                    struct.pack("<I", 1) + row, ("127.0.0.1", 50000), ("127.0.0.1", 44000), 100
                )
            )

    def test_incomplete_oversized_and_non_loopback_table_inputs_rejected(self):
        for raw in (b"", b"123", struct.pack("<I", 2) + self.row(), b"x" * (4 * 1024 * 1024 + 1)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                table_owns_peer(raw, ("127.0.0.1", 50000), ("127.0.0.1", 44000), 100)
        with self.assertRaises(ValueError):
            table_owns_peer(
                struct.pack("<I", 1) + self.row(), ("192.0.2.1", 50000), ("127.0.0.1", 44000), 100
            )


class PeerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-vpn-management-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name).resolve()
        if os.name != "nt":
            self.directory.chmod(0o700)
        self.listener = ManagementListener(self.directory, binding=binding())
        self.addCleanup(self.listener.close)

    def command(self, mode="good", name="good.json"):
        return [
            sys._base_executable,
            str(Path(__file__).with_name("vpn_management_fixture.py").resolve()),
            mode,
            str(self.directory / name),
        ]

    def start(self, mode="good"):
        process = GuardedProcess(self.command(mode))
        self.addCleanup(process.close)
        return process

    def feed(self, process):
        process.write_input(json.dumps(dict(address=self.listener.address)).encode())

    def cleanup_child(self, process):
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)

    def test_real_owned_peer_gets_scoped_credentials_and_wrong_peer_gets_zero_bytes(self):
        expected = self.start()
        wrong = subprocess.Popen(
            self.command("wrong", "wrong.json"),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        self.addCleanup(self.cleanup_child, wrong)
        wrong.stdin.write(json.dumps(dict(address=self.listener.address)).encode())
        wrong.stdin.close()
        wrong.stdin = None
        wait_file(self.directory / "wrong.ready")
        self.feed(expected)
        stream = self.listener.accept(expected)
        self.addCleanup(stream.close)
        events_until(stream, "hold")
        stream.hold_release()
        events_until(stream, "auth")
        current = ticket()
        stream.credentials(current)
        events_until(stream, "connected")
        stream.close()
        output, error = wrong.communicate(timeout=5)
        self.assertEqual(wrong.returncode, 0, error.decode(errors="replace"))
        self.assertEqual(output, b"")
        self.assertEqual(json.loads(wait_file(self.directory / "wrong.json")), dict(received=0))
        result = json.loads(wait_file(self.directory / "good.json"))
        commands = (
            'state on\nhold release\nusername "Auth" '
            + current.username
            + '\npassword "Auth" '
            + current.password
            + "\n"
        ).encode()
        self.assertEqual(
            result, dict(size=len(commands), sha256=hashlib.sha256(commands).hexdigest())
        )

    def test_eight_wrong_connections_stop_acceptance_before_overall_timeout(self):
        expected = self.start("hold")
        wrong = subprocess.Popen(
            self.command("wrong8", "wrong8.json"),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        self.addCleanup(self.cleanup_child, wrong)
        wrong.stdin.write(json.dumps(dict(address=self.listener.address)).encode())
        wrong.stdin.close()
        wrong.stdin = None
        wait_file(self.directory / "wrong8.ready")
        started = time.monotonic()
        with self.assertRaises(ClientError):
            self.listener.accept(expected, timeout=4)
        self.assertLess(time.monotonic() - started, 3)
        output, error = wrong.communicate(timeout=5)
        self.assertEqual(wrong.returncode, 0, error.decode(errors="replace"))
        self.assertEqual(output, b"")
        self.assertEqual(
            json.loads(wait_file(self.directory / "wrong8.json")), dict(received=[0] * 8)
        )
        self.assertFalse((self.directory / "good.ready").exists())

    def test_timeout_does_not_authorize_or_send_to_unconnected_child(self):
        process = self.start("hold")
        with self.assertRaises(ClientError):
            self.listener.accept(process, timeout=0.15)
        self.assertIsNone(self.listener.socket)
        self.assertFalse((self.directory / "good.ready").exists())

    @unittest.skipUnless(os.name == "nt", "Windows unknown native lookup denial")
    def test_unknown_windows_tcp_ownership_never_sends_state_command(self):
        process = self.start("hold")
        self.feed(process)
        with patch(
            "maskproxy_device.vpn_peer_windows.owns_peer", side_effect=OSError("lookup fixture")
        ):
            with self.assertRaises(ClientError):
                self.listener.accept(process)
        result = json.loads(wait_file(self.directory / "good.json"))
        self.assertNotIn("fixture_error", result, result)
        self.assertEqual(result["size"], 0)

    @unittest.skipIf(os.name == "nt", "Linux actual peer UID check")
    def test_wrong_peer_uid_is_rejected_even_with_correct_pid(self):
        process = self.start("hold")
        self.feed(process)
        actual = os.geteuid()
        with patch("maskproxy_device.vpn_management.os.geteuid", return_value=actual + 1):
            with self.assertRaises(ClientError):
                self.listener.accept(process, timeout=0.3)
        result = json.loads(wait_file(self.directory / "good.json"))
        self.assertEqual(result["size"], 0)

    @unittest.skipIf(os.name == "nt", "Linux private owned socket inode cleanup")
    def test_unix_socket_private_and_cleanup_preserves_replacement(self):
        path = self.listener.path
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        path.unlink()
        path.write_text("replacement fixture")
        self.listener.close()
        self.assertEqual(path.read_text(), "replacement fixture")

    @unittest.skipIf(os.name == "nt", "Linux owned socket initialization failure")
    def test_unix_chmod_failure_cleans_only_own_created_socket(self):
        self.listener.close()
        sentinel = self.directory / "sentinel"
        sentinel.write_text("retained")
        with patch.object(Path, "chmod", side_effect=OSError("chmod fixture")):
            with self.assertRaises(ClientError):
                ManagementListener(self.directory)
        self.assertEqual(list(self.directory.iterdir()), [sentinel])

    @unittest.skipUnless(OPENVPN, "Pass --openvpn absolute-exe for held real OpenVPN")
    def test_real_standard_openvpn_hold_uses_verified_management_peer(self):
        self.listener.close()
        self.listener = ManagementListener(self.directory)  # observation only
        self.addCleanup(self.listener.close)
        profile_fixture.ProfileTests.setUpClass()
        profile = replace(
            parse_profile(profile_fixture.ProfileTests.data), host="127.0.0.1", port=9
        )
        command = [
            OPENVPN,
            "--config",
            "stdin",
            "--dev",
            "null",
            "--disable-dco",
            "--route-noexec",
            "--ifconfig-noexec",
            "--script-security",
            "0",
            "--auth-user-pass",
            "--auth-nocache",
            *self.listener.arguments,
        ]
        with GuardedProcess(command) as process:
            process.write_input(profile.configuration().encode())
            with self.listener.accept(process) as stream:
                self.assertTrue(any(event.kind == "hold" for event in events_until(stream, "hold")))
                self.assertTrue(stream.hold_pending)
                self.assertFalse(stream.auth_pending)
                # Deliberately never release HOLD: no tunnel or actual dial.


class ShutdownReceiptTests(unittest.TestCase):
    pair = ProtocolTests.pair

    def terminal_pair(self):
        stream, peer = self.pair()
        stream.dns_required = stream.retirement_required = True
        stream.ever_hold_released = True
        return stream, peer

    def test_actual_signal_is_replayed_after_result_adoption_without_closing_peer(self):
        for malformed in (False, True):
            stream, peer = self.terminal_pair()
            payload = (
                b">LOG:1,I,dns down command exited with status 0\n"
                if not malformed
                else b"unknown\n"
            )
            peer.sendall(payload)
            receive = socket.socket.recv

            def signaled(connection, size, _receive=receive):
                signal.raise_signal(signal.SIGINT)
                return _receive(connection, size)

            with patch.object(socket.socket, "recv", signaled):
                if malformed:
                    with self.assertRaises(ClientError) as caught:
                        stream.receive()
                    self.assertEqual(caught.exception.code, "vpn_management_failed")
                    self.assertTrue(stream.failed)
                    self.assertTrue(stream.dns_uncertain)
                else:
                    with self.assertRaises(KeyboardInterrupt):
                        stream.receive()
            if not malformed:
                self.assertFalse(stream.failed)
                self.assertEqual(stream.last_dns, "down")
                self.assertEqual(stream.buffer, b"")
                stream.begin_shutdown(send_signal=False)
                peer.shutdown(socket.SHUT_WR)
                stream.drain_shutdown(time.monotonic() + 1)
                stream.final_exit = 0
                self.assertEqual(stream.shutdown_receipt(), "dns-down-eof")

    def test_real_socket_eof_final_down_and_normal_exit_all_required(self):
        stream, peer = self.terminal_pair()
        stream.begin_shutdown()
        self.assertEqual(peer.recv(1024), b"signal SIGTERM\n")
        peer.sendall(
            b">LOG:1,I,dns up command exited with status 0\n"
            b">LOG:2,I,dns down command exited with status 0\n"
        )
        peer.shutdown(socket.SHUT_WR)
        stream.drain_shutdown(time.monotonic() + 1)
        self.assertIsNone(stream.shutdown_receipt())
        stream.final_exit = 0
        self.assertEqual(stream.shutdown_receipt(), "dns-down-eof")
        stream.close()
        self.assertEqual(stream.shutdown_receipt(), "dns-down-eof")
        for code in (True, 1, -9, None):
            stream.final_exit = code
            self.assertIsNone(stream.shutdown_receipt())

    def test_partial_eof_error_nonzero_last_up_and_unknown_lines_cannot_attest(self):
        for payload in (
            b">LOG:1,I,dns down command exited with status 0",
            b">LOG:1,I,dns down command exited with status 1\n",
            b">LOG:1,I,dns down command exited with status 0\n"
            b">LOG:2,I,dns up command exited with status 0\n",
            b">LOG:1,I,dns down command exited with status 256\n",
            b">FATAL:fixture\n",
            b">LOG:1,I,dns down command exited with status 0\n>STATE:bad\n",
            b">LOG:1,I,dns down command exited with status 0\n>HOLD:bad\n",
            b">LOG:1,I,dns down command exited with status 0\n>PASSWORD:bad\n",
            b"unknown\n",
            b"x" * 8193 + b"\n",
        ):
            stream, peer = self.terminal_pair()
            stream.begin_shutdown(send_signal=False)
            peer.sendall(payload)
            peer.shutdown(socket.SHUT_WR)
            try:
                stream.drain_shutdown(time.monotonic() + 1)
            except ClientError:
                pass
            stream.final_exit = 0
            self.assertIsNone(stream.shutdown_receipt())

    def test_terminal_reads_never_answer_auth_or_hold_and_timeout_is_not_eof(self):
        stream, peer = self.terminal_pair()
        stream.begin_shutdown(send_signal=False)
        peer.sendall(b">PASSWORD:Need 'Auth' username/password\n>HOLD:Waiting for hold release:0\n")
        with self.assertRaises(ClientError):
            stream.drain_shutdown(time.monotonic() + 0.02)
        self.assertFalse(stream.shutdown_eof)
        self.assertIsNone(stream.shutdown_receipt())
        with self.assertRaises(TimeoutError):
            peer.recv(128)

    def test_preexisting_buffer_and_prior_nonzero_failure_are_not_discarded(self):
        stream, peer = self.terminal_pair()
        stream.buffer = b">LOG:1,I,dns down command exited with status 0\n"
        stream.dns_uncertain = True
        stream.begin_shutdown(send_signal=False)
        peer.shutdown(socket.SHUT_WR)
        stream.drain_shutdown(time.monotonic() + 1)
        stream.final_exit = 0
        self.assertTrue(stream.shutdown_eof)
        self.assertIsNone(stream.shutdown_receipt())

    def test_hold_receipt_requires_observed_hold_and_release_is_sticky_before_io(self):
        stream, peer = self.pair()
        stream.dns_required = True
        self.assertIsNone(stream.shutdown_receipt())
        self.assertEqual(stream._line(">HOLD:Waiting for hold release:0").kind, "hold")
        self.assertEqual(stream.shutdown_receipt(), "held-before-network")
        with (
            patch.object(stream, "_send", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            stream.hold_release()
        self.assertTrue(stream.ever_hold_released)
        self.assertIsNone(stream.shutdown_receipt())


if __name__ == "__main__":
    unittest.main()
