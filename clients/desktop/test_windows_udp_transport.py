"""Explicit fake-only socket/readonly API tests; never open a local native socket."""

import struct
import threading
import unittest
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from unittest.mock import patch

from maskproxy_device import windows_udp_transport as module
from maskproxy_device.errors import ClientError

GUID = "{12345678-1234-5678-9ABC-123456789ABC}"
IDENTITY = module.identifiers.InterfaceIds(GUID, "1689399716741120", 128)
SOURCE, PEER = "192.0.2.10", "192.0.2.20"
REAL_SUPPORTED = module._supported


def source_row(identity=IDENTITY, **overrides):
    values = dict.fromkeys(module.addresses._NAMES, 0)
    values.update(
        ValidLifetime=60,
        PreferredLifetime=50,
        DadState=4,
        OnLinkPrefixLength=24,
        PrefixOrigin=1,
        SuffixOrigin=1,
    )
    values.update(overrides)
    return module.addresses.IpAddress(identity, 2, SOURCE, None, tuple(values.items()))


class FakeSocket:
    def __init__(self, fail=None, close_error=None):
        self.fail, self.close_error = fail, close_error
        self.events, self.hooks = [], {}
        self.inheritable, self.timeout, self.option = False, None, 0
        self.local, self.peer, self.close_count = None, None, 0
        self.payload, self.send_result, self.raw_option = b"reply", None, None

    def event(self, name, *args):
        self.events.append((name, *args))
        if name in self.hooks:
            self.hooks[name]()
        if self.fail == name:
            raise OSError("private-provider-text")

    def get_inheritable(self):
        self.event("get_inheritable")
        return self.inheritable

    def getsockopt(self, level, option, size):
        self.event("getsockopt", level, option, size)
        if (level, option, size) != (module.socket.IPPROTO_IP, 31, 4):
            raise AssertionError("Exact DWORD query required")
        return self.raw_option if self.raw_option is not None else struct.pack("=I", self.option)

    def setsockopt(self, level, option, value):
        self.event("setsockopt", level, option, value)
        if level == module.socket.IPPROTO_IP and option == 31:
            if type(value) is not bytes or len(value) != 4:
                raise AssertionError("DWORD bytes required")
            self.option = struct.unpack("!I", value)[0]

    def settimeout(self, value):
        self.event("settimeout", value)
        self.timeout = value

    def gettimeout(self):
        self.event("gettimeout")
        return self.timeout

    def bind(self, value):
        self.event("bind", value)
        if value != (SOURCE, 0):
            raise AssertionError("Existing source port0 required")
        self.local = (SOURCE, 53000)

    def getsockname(self):
        self.event("getsockname")
        return self.local

    def connect(self, value):
        self.event("connect", value)
        self.peer = value

    def getpeername(self):
        self.event("getpeername")
        return self.peer

    def send(self, payload):
        self.event("send", payload)
        if isinstance(self.send_result, BaseException):
            raise self.send_result
        return len(payload) if self.send_result is None else self.send_result

    def recv(self, limit):
        self.event("recv", limit)
        if limit != 16385:
            raise AssertionError("Fixed datagram receive cap required")
        if isinstance(self.payload, BaseException):
            raise self.payload
        return self.payload

    def close(self):
        self.close_count += 1
        self.event("close")
        if self.close_error is not None:
            raise self.close_error
        return None


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.owners_before = set(module._OWNERS)
        self.sockets = []
        self.next_fail = None
        self.next_close_error = None
        self.owner = None
        self.stack.enter_context(patch.object(module, "_supported", return_value=True))
        self.factory = self.stack.enter_context(
            patch.object(module, "_new_socket", side_effect=self.factory_call)
        )
        self.stack.enter_context(
            patch.object(module.socket, "socket", side_effect=AssertionError("No local socket"))
        )
        self.stack.enter_context(
            patch.object(module.socket, "SO_EXCLUSIVEADDRUSE", -5, create=True)
        )
        self.ids = self.stack.enter_context(
            patch.object(
                module.identifiers,
                "observe_interface",
                side_effect=lambda guid, expected=None: expected,
            )
        )
        self.address = self.stack.enter_context(
            patch.object(module.addresses, "observe_address", return_value=source_row())
        )

    def tearDown(self):
        # Release only known test doubles after asserting unknown-close retention;
        # this is not a product recovery path or an actual socket close retry.
        for owner in set(module._OWNERS) - self.owners_before:
            self.assertTrue(owner._socket is None or type(owner._socket) is FakeSocket)
            if not owner._close_attempted:
                owner.close()
            module._OWNERS.discard(owner)

    def factory_call(self):
        sock = FakeSocket(self.next_fail, self.next_close_error)
        self.sockets.append(sock)
        return sock

    def make(self, identity=IDENTITY):
        self.owner = module.WindowsUdpTransport.__new__(module.WindowsUdpTransport)
        self.owner.__init__(identity, SOURCE, PEER, 1194)
        return self.owner

    @property
    def sock(self):
        return self.sockets[-1]

    def test_original_connected_exclusive_socket_network_dword_and_known_close(self):
        owner = self.make()
        sock = self.sock
        self.assertIn(owner, module._OWNERS)
        self.assertFalse(owner.closed)
        self.assertEqual(owner.local_address, (SOURCE, 53000))
        self.assertIn(("setsockopt", module.socket.SOL_SOCKET, -5, 1), sock.events)
        self.assertIn(("setsockopt", module.socket.IPPROTO_IP, 31, b"\0\0\0\x80"), sock.events)
        self.assertEqual(sock.timeout, 0.2)
        owner.send(b"opaque-vpn-frame")
        self.assertEqual(owner.receive(), b"reply")
        owner.close()
        owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual(sock.close_count, 1)
        self.assertNotIn(owner, module._OWNERS)

    def test_invalid_identifiers_rejected_before_any_observer_or_socket(self):
        for identity in [
            None,
            object(),
            replace(IDENTITY, index=True),
            replace(IDENTITY, index=0),
            replace(IDENTITY, index=0x1000000),
            replace(IDENTITY, luid="01"),
            replace(IDENTITY, luid=str(2**64)),
            replace(IDENTITY, guid=GUID.lower()),
        ]:
            with self.subTest(identity=identity), self.assertRaises(ClientError) as caught:
                module.WindowsUdpTransport(identity, SOURCE, PEER, 1194)
            self.assertEqual(caught.exception.code, "invalid_windows_udp_transport")
        self.factory.assert_not_called()
        self.ids.assert_not_called()
        self.address.assert_not_called()

    def test_invalid_numeric_ipv4_port_aliases_before_native_effects(self):
        for address in [
            "example.test",
            "::1",
            "192.0.2.01",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.10\n",
            b"192.0.2.10",
            None,
        ]:
            for source, peer in [(address, PEER), (SOURCE, address)]:
                with self.assertRaises(ClientError):
                    module.WindowsUdpTransport(IDENTITY, source, peer, 1194)
        for port in [True, False, 0, 65536, -1, 1194.0, "1194", None]:
            with self.assertRaises(ClientError):
                module.WindowsUdpTransport(IDENTITY, SOURCE, PEER, port)
        self.factory.assert_not_called()
        self.ids.assert_not_called()

    def test_unsupported_context_refuses_before_observer_or_socket(self):
        with patch.object(module, "_supported", return_value=False), self.assertRaises(ClientError):
            self.make()
        self.factory.assert_not_called()
        self.ids.assert_not_called()

    def test_actual_platform_predicate_refuses_arm32_arm64_and_non_windows(self):
        for name, bits, tag, expected in [
            ("nt", 8, "win-amd64", True),
            ("nt", 8, "win-arm64", False),
            ("nt", 4, "win32", False),
            ("posix", 8, "linux-x86_64", False),
        ]:
            with (
                patch.object(module.os, "name", name),
                patch.object(module.struct, "calcsize", return_value=bits),
                patch.object(module.sysconfig, "get_platform", return_value=tag),
            ):
                self.assertEqual(REAL_SUPPORTED(), expected)

    def test_interface_copy_cannot_be_changed_through_original_input(self):
        caller = replace(IDENTITY)
        owner = self.make(caller)
        object.__setattr__(caller, "index", 1)
        self.assertEqual(owner._interface, IDENTITY)
        self.assertIsNot(owner._interface, caller)
        owner.send(b"x")
        owner.close()

    def test_source_identity_missing_unusable_or_wrong_family_refused_before_socket(self):
        for row in [
            None,
            source_row(DadState=0),
            source_row(ValidLifetime=0),
            replace(source_row(), interface=replace(IDENTITY, index=129)),
            replace(source_row(), address="192.0.2.11"),
        ]:
            self.address.return_value = row
            with self.assertRaises(ClientError):
                self.make()
            self.assertTrue(self.owner.closed)
            self.assertNotIn(self.owner, module._OWNERS)
        self.factory.assert_not_called()

    def test_constructor_partial_failures_close_the_single_original_once(self):
        for method in [
            "get_inheritable",
            "getsockopt",
            "setsockopt",
            "settimeout",
            "bind",
            "connect",
            "getsockname",
            "getpeername",
        ]:
            self.next_fail = method
            with self.subTest(method=method), self.assertRaises(ClientError) as caught:
                self.make()
            self.assertTrue(self.owner.closed)
            self.assertEqual(self.sock.close_count, 1)
            self.assertNotIn("private-provider-text", str(caught.exception))
            self.owner.close()
            self.assertEqual(self.sock.close_count, 1)

    def test_constructor_unknown_close_retains_original_owner_and_never_retries(self):
        self.next_fail = "bind"
        self.next_close_error = OSError("private-close-text")
        with self.assertRaises(ClientError) as caught:
            self.make()
        self.assertIs(caught.exception.cleanup_owner, self.owner)
        self.assertFalse(self.owner.closed)
        self.assertIn(self.owner, module._OWNERS)
        self.assertIs(self.owner._socket, self.sock)
        with self.assertRaises(ClientError):
            self.owner.close()
        self.assertEqual(self.sock.close_count, 1)

    def test_creation_failure_and_constructor_cancellation_keep_original_error_kind(self):
        with (
            patch.object(module, "_new_socket", side_effect=KeyboardInterrupt()),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.make()
        self.assertTrue(self.owner.closed)
        self.assertNotIn(self.owner, module._OWNERS)
        original = self.factory_call

        def cancelled():
            sock = original()
            sock.hooks["bind"] = lambda: (_ for _ in ()).throw(KeyboardInterrupt())
            return sock

        with (
            patch.object(module, "_new_socket", side_effect=cancelled),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.make()
        self.assertTrue(self.owner.closed)
        self.assertEqual(self.sock.close_count, 1)

    def test_invalid_send_payload_has_no_io_and_preserves_active_owner(self):
        owner = self.make()
        events = list(self.sock.events)
        for payload in [b"", b"x" * 16385, bytearray(b"x"), memoryview(b"x"), "x", None]:
            with self.assertRaises(ClientError):
                owner.send(payload)
        self.assertEqual(self.sock.events, events)
        self.assertFalse(owner.closed)
        owner.send(b"x" * 16384)
        owner.close()

    def test_short_wrong_type_and_failed_send_poison_without_replay(self):
        for result in [
            0,
            1,
            True,
            "3",
            3.0,
            OSError("private-send-text"),
            TimeoutError("private-timeout"),
        ]:
            owner = self.make()
            sock = self.sock
            sock.send_result = result
            with self.subTest(result=result), self.assertRaises(ClientError):
                owner.send(b"abc")
            self.assertEqual(sum(e[0] == "send" for e in sock.events), 1)
            self.assertTrue(owner.closed)
            self.assertEqual(sock.close_count, 1)
            events = list(sock.events)
            with self.assertRaises(ClientError):
                owner.send(b"abc")
            self.assertEqual(sock.events, events)

    def test_receive_timeout_is_no_data_without_retry_or_close(self):
        owner = self.make()
        self.sock.payload = TimeoutError("private-timeout")
        self.assertIsNone(owner.receive())
        self.assertFalse(owner.closed)
        self.assertEqual(sum(e[0] == "recv" for e in self.sock.events), 1)
        self.sock.payload = b"x" * 16384
        self.assertEqual(len(owner.receive()), 16384)
        owner.close()

    def test_empty_oversize_wrong_type_and_failed_receive_are_terminal(self):
        for payload in [b"", b"x" * 16385, bytearray(b"x"), "x", None, OSError("private-receive")]:
            owner = self.make()
            sock = self.sock
            sock.payload = payload
            with self.subTest(payload_type=type(payload)), self.assertRaises(ClientError):
                owner.receive()
            self.assertTrue(owner.closed)
            self.assertEqual(sock.close_count, 1)
            self.assertEqual(sum(e[0] == "recv" for e in sock.events), 1)

    def test_changed_native_state_is_refused_before_any_send(self):
        for attribute, wrong in [
            ("option", 2),
            ("inheritable", True),
            ("timeout", None),
            ("local", (SOURCE, 53001)),
            ("peer", (PEER, 1195)),
            ("raw_option", b"12"),
            ("raw_option", True),
        ]:
            owner = self.make()
            sock = self.sock
            setattr(sock, attribute, wrong)
            with self.subTest(attribute=attribute), self.assertRaises(ClientError):
                owner.send(b"x")
            self.assertFalse(any(e[0] == "send" for e in sock.events))
            self.assertTrue(owner.closed)

    def test_changed_readonly_identity_and_address_stop_before_io(self):
        owner = self.make()
        self.ids.side_effect = lambda *a, **k: replace(IDENTITY, index=129)
        with self.assertRaises(ClientError):
            owner.send(b"x")
        self.assertFalse(any(e[0] == "send" for e in self.sock.events))
        self.assertTrue(owner.closed)
        self.ids.side_effect = lambda guid, expected=None: expected
        owner = self.make()
        self.address.return_value = source_row(DadState=3)
        with self.assertRaises(ClientError):
            owner.receive()
        self.assertFalse(any(e[0] == "recv" for e in self.sock.events))
        self.assertTrue(owner.closed)

    def test_post_io_mismatch_never_exposes_received_data_or_replays_send(self):
        for operation in ["send", "recv"]:
            owner = self.make()
            sock = self.sock
            sock.hooks[operation] = lambda sock=sock: setattr(sock, "option", 2)
            with self.assertRaises(ClientError):
                if operation == "send":
                    owner.send(b"x")
                else:
                    owner.receive()
            self.assertTrue(owner.closed)
            self.assertEqual(sum(e[0] == operation for e in sock.events), 1)

    def test_io_cancel_is_terminal_and_preserves_cancellation(self):
        owner = self.make()
        self.sock.send_result = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            owner.send(b"x")
        self.assertTrue(owner.closed)
        self.assertEqual(self.sock.close_count, 1)

    def test_deferred_cancel_after_one_send_retires_without_replay(self):
        owner = self.make()
        contexts = []

        @contextmanager
        def cancel_once():
            contexts.append(True)
            yield
            if len(contexts) == 1:
                raise KeyboardInterrupt()

        with (
            patch.object(module, "defer_worker_interrupt", cancel_once),
            self.assertRaises(KeyboardInterrupt),
        ):
            owner.send(b"x")
        self.assertTrue(owner.closed)
        self.assertFalse(owner._busy)
        self.assertEqual(self.sock.close_count, 1)
        self.assertEqual(sum(e[0] == "send" for e in self.sock.events), 1)

    def test_unknown_close_after_uncertain_send_retains_socket_and_owner(self):
        owner = self.make()
        sock = self.sock
        sock.send_result = TimeoutError("private-send")
        sock.close_error = OSError("private-close")
        with self.assertRaises(ClientError) as caught:
            owner.send(b"x")
        self.assertIs(caught.exception.cleanup_owner, owner)
        self.assertIs(owner._socket, sock)
        self.assertFalse(owner.closed)
        self.assertIn(owner, module._OWNERS)
        for operation in [owner.close, lambda: owner.send(b"x"), owner.receive]:
            with self.assertRaises(ClientError):
                operation()
        self.assertEqual(sock.close_count, 1)

    def test_explicit_unknown_close_and_close_cancellation_are_not_retried(self):
        for error in [OSError("private-close"), KeyboardInterrupt()]:
            owner = self.make()
            sock = self.sock
            sock.close_error = error
            with self.assertRaises(
                type(error) if isinstance(error, KeyboardInterrupt) else ClientError
            ) as caught:
                owner.close()
            self.assertIs(caught.exception.cleanup_owner, owner)
            self.assertFalse(owner.closed)
            with self.assertRaises(ClientError):
                owner.close()
            self.assertEqual(sock.close_count, 1)

    def test_noncanonical_socket_endpoints_and_unexpected_close_result_refuse(self):
        for attribute, wrong in [
            ("local", (SOURCE, 53000.0)),
            ("peer", (PEER, 1194.0)),
            ("local", [SOURCE, 53000]),
            ("peer", [PEER, 1194]),
        ]:
            owner = self.make()
            setattr(self.sock, attribute, wrong)
            with self.assertRaises(ClientError):
                owner.send(b"x")
            self.assertTrue(owner.closed)
        owner = self.make()
        with patch.object(self.sock, "close", return_value=1) as close:
            with self.assertRaises(ClientError):
                owner.close()
            self.assertIn(owner, module._OWNERS)
            self.assertFalse(owner.closed)
            with self.assertRaises(ClientError):
                owner.close()
            self.assertEqual(close.call_count, 1)

    def test_other_thread_cannot_operate_or_close_original_socket(self):
        owner = self.make()
        events = list(self.sock.events)
        results = []

        def worker():
            for action in [lambda: owner.send(b"x"), owner.receive, owner.close]:
                try:
                    action()
                except ClientError:
                    results.append("refused")

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, ["refused"] * 3)
        self.assertEqual(self.sock.events, events)
        owner.close()

    def test_reentry_receive_and_close_are_refused_without_touching_owner(self):
        owner = self.make()
        refusals = []

        def reenter():
            for action in [owner.receive, owner.close]:
                with self.assertRaises(ClientError):
                    action()
                refusals.append(True)

        self.sock.hooks["send"] = reenter
        owner.send(b"x")
        self.assertEqual(refusals, [True, True])
        self.assertFalse(owner.closed)
        self.assertFalse(any(e[0] == "recv" for e in self.sock.events))
        owner.close()


if __name__ == "__main__":
    unittest.main()
