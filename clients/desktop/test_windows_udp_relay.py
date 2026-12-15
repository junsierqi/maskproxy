"""Fake-only original resource tests. Never create a native local socket."""

import threading
import unittest
from contextlib import ExitStack, contextmanager
from unittest.mock import patch

from maskproxy_device import windows_udp_relay as module
from maskproxy_device.errors import ClientError
from test_windows_udp_transport import IDENTITY, PEER, SOURCE


class FakeLocal:
    def __init__(self):
        self.events = []
        self.local = ("127.0.0.1", 53001)
        self.sender = ("127.0.0.1", 53002)
        self.payload = b"encrypted-request"
        self.inheritable, self.timeout, self.exclusive = False, None, None
        self.faults, self.hooks = {}, {}
        self.close_count = 0
        self.send_result = None

    def event(self, name, *args):
        self.events.append((name, *args))
        if name in self.hooks:
            self.hooks[name]()
        if name in self.faults:
            raise self.faults[name]

    def get_inheritable(self):
        self.event("get_inheritable")
        return self.inheritable

    def setsockopt(self, level, option, value):
        self.event("setsockopt", level, option, value)
        if (level, option, value) != (
            module.socket.SOL_SOCKET,
            module.socket.SO_EXCLUSIVEADDRUSE,
            1,
        ):
            raise AssertionError("Only original exclusive loopback setting allowed")
        self.exclusive = value

    def getsockopt(self, level, option):
        self.event("getsockopt", level, option)
        return self.exclusive

    def settimeout(self, value):
        self.event("settimeout", value)
        self.timeout = value

    def gettimeout(self):
        self.event("gettimeout")
        return self.timeout

    def bind(self, value):
        self.event("bind", value)
        if value != ("127.0.0.1", 0):
            raise AssertionError("Exclusive original loopback port0 only")

    def getsockname(self):
        self.event("getsockname")
        return self.local

    def recvfrom(self, size):
        self.event("recvfrom", size)
        if size != 16385:
            raise AssertionError("Oversize detection required")
        return self.payload, self.sender

    def sendto(self, payload, target):
        self.event("sendto", payload, target)
        return len(payload) if self.send_result is None else self.send_result

    def close(self):
        self.close_count += 1
        self.event("close")


class FakeTransport:
    def __init__(self):
        self.events, self.faults, self.hooks = [], {}, {}
        self.closed, self.close_count = False, 0
        self.payload = b"encrypted-response"

    def event(self, name, *args):
        self.events.append((name, *args))
        if name in self.hooks:
            self.hooks[name]()
        if name in self.faults:
            raise self.faults[name]

    def send(self, payload):
        self.event("send", payload)

    def receive(self):
        self.event("receive")
        return self.payload

    def close(self):
        self.close_count += 1
        self.event("close")
        self.closed = True


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.local, self.remote = FakeLocal(), FakeTransport()
        self.socket_factory = self.stack.enter_context(
            patch.object(module, "_new_socket", return_value=self.local)
        )
        self.remote_factory = self.stack.enter_context(
            patch.object(module.transport, "WindowsUdpTransport", return_value=self.remote)
        )
        self.stack.enter_context(
            patch.object(module.socket, "socket", side_effect=AssertionError("Native IO forbidden"))
        )
        self.stack.enter_context(patch.object(module.transport, "_supported", return_value=True))
        # Test cleanup alone clears fake retained owners, never real native owners.
        self.assertFalse(module._OWNERS)
        self.addCleanup(module._OWNERS.clear)

    def open(self):
        return module.WindowsUdpRelay(IDENTITY, SOURCE, PEER, 1194, 53002)

    def assert_retired(self, relay):
        self.assertTrue(relay.closed)
        self.assertNotIn(relay, module._OWNERS)
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))

    def test_bidirectional_exact_payload_and_original_close(self):
        relay = self.open()
        self.remote_factory.assert_called_once_with(IDENTITY, SOURCE, PEER, 1194)
        self.assertEqual(relay.local_address, ("127.0.0.1", 53001))
        self.assertEqual(relay.step(), (1, 1))
        self.assertEqual(self.remote.events, [("send", b"encrypted-request"), ("receive",)])
        self.assertIn(("sendto", b"encrypted-response", ("127.0.0.1", 53002)), self.local.events)
        relay.close()
        relay.close()
        self.assert_retired(relay)

    def test_both_timeouts_return_no_datagrams_without_poison(self):
        relay = self.open()
        self.local.faults["recvfrom"] = TimeoutError()
        self.remote.payload = None
        self.assertEqual(relay.step(), (0, 0))
        self.assertFalse(relay.closed)
        self.assertEqual(self.remote.events, [("receive",)])
        relay.close()
        self.assert_retired(relay)

    def test_foreign_tuple_drops_one_and_remote_still_serviced_no_latching(self):
        relay = self.open()
        for sender in [
            ("127.0.0.1", 53003),
            ("127.0.0.2", 53002),
            ["127.0.0.1", 53002],
            ("127.0.0.1", True),
        ]:
            with self.subTest(sender=sender):
                self.local.sender = sender
                before = len([e for e in self.local.events if e[0] == "recvfrom"])
                self.assertEqual(relay.step(), (0, 1))
                self.assertEqual(
                    len([e for e in self.local.events if e[0] == "recvfrom"]), before + 1
                )
        self.assertFalse(any(e[0] == "send" for e in self.remote.events))
        self.assertTrue(
            all(e[2] == ("127.0.0.1", 53002) for e in self.local.events if e[0] == "sendto")
        )
        relay.close()

    def test_minimum_and_maximum_datagrams_preserved(self):
        relay = self.open()
        for payload in [b"x", b"y" * 16384]:
            self.local.payload = self.remote.payload = payload
            self.assertEqual(relay.step(), (1, 1))
            self.assertIn(("send", payload), self.remote.events)
            self.assertIn(("sendto", payload, self.local.sender), self.local.events)
        relay.close()

    def test_invalid_core_ports_refuse_before_any_factory(self):
        for value in [True, False, 0, -1, 65536, 53002.0, "53002", None]:
            with self.subTest(value=value), self.assertRaises(ClientError):
                module.WindowsUdpRelay(IDENTITY, SOURCE, PEER, 1194, value)
        self.remote_factory.assert_not_called()
        self.socket_factory.assert_not_called()
        self.assertFalse(module._OWNERS)

    def test_invalid_remote_input_refuses_before_any_factory(self):
        with self.assertRaises(ClientError):
            module.WindowsUdpRelay(IDENTITY, SOURCE, "localhost", 1194, 53002)
        self.remote_factory.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_unsupported_platform_refuses_before_any_factory(self):
        with patch.object(module.transport, "_supported", return_value=False):
            with self.assertRaises(ClientError):
                self.open()
        self.remote_factory.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_bad_loopback_bind_or_collision_closes_both(self):
        for local in [("127.0.0.1", 53002), ("0.0.0.0", 53001), ("127.0.0.1", True)]:
            with self.subTest(local=local):
                self.local.local = local
                before = (self.local.close_count, self.remote.close_count)
                with self.assertRaises(ClientError):
                    self.open()
                self.assertEqual(
                    (self.local.close_count, self.remote.close_count),
                    (before[0] + 1, before[1] + 1),
                )
                self.assertFalse(module._OWNERS)
                self.remote.closed = False

    def test_constructor_socket_failure_retires_original_transport(self):
        self.socket_factory.side_effect = OSError("private-path")
        with self.assertRaises(ClientError) as caught:
            self.open()
        self.assertNotIn("private-path", str(caught.exception))
        self.assertEqual(self.remote.close_count, 1)
        self.assertEqual(self.local.close_count, 0)
        self.assertFalse(module._OWNERS)

    def test_constructor_remote_unknown_witness_retained_without_retry(self):
        error = ClientError("fixture", "private-provider-text")
        error.cleanup_owner = self.remote
        self.remote.close_count = 1  # Original failed constructor attempted once.
        self.remote_factory.side_effect = error
        with self.assertRaises(ClientError) as caught:
            self.open()
        relay = caught.exception.cleanup_owner
        self.assertIs(relay._transport, self.remote)
        self.assertIn(relay, module._OWNERS)
        with self.assertRaises(ClientError):
            relay.close()
        self.assertEqual(self.remote.close_count, 1)
        self.socket_factory.assert_not_called()

    def test_constructor_setup_error_closes_both(self):
        self.local.faults["bind"] = OSError()
        with self.assertRaises(ClientError):
            self.open()
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))
        self.assertFalse(module._OWNERS)

    def test_invalid_local_payload_terminal_without_forwarding(self):
        for payload in [b"", b"x" * 16385, bytearray(b"x")]:
            with self.subTest(size=len(payload)):
                self.remote.closed = False
                relay = self.open()
                self.local.payload = payload
                with self.assertRaises(ClientError):
                    relay.step()
                self.assertTrue(relay.closed)
        self.assertFalse(any(e[0] in {"send", "receive"} for e in self.remote.events))

    def test_invalid_remote_payload_terminal_without_local_send(self):
        for payload in [b"", b"x" * 16385, bytearray(b"x")]:
            with self.subTest(size=len(payload)):
                self.remote.closed = False
                relay = self.open()
                self.remote.payload = payload
                with self.assertRaises(ClientError):
                    relay.step()
                self.assertTrue(relay.closed)
        self.assertFalse(any(e[0] == "sendto" for e in self.local.events))

    def test_short_local_send_never_replayed(self):
        relay = self.open()
        self.local.send_result = 1
        with self.assertRaises(ClientError):
            relay.step()
        with self.assertRaises(ClientError):
            relay.step()
        self.assertEqual(len([e for e in self.local.events if e[0] == "sendto"]), 1)
        self.assert_retired(relay)

    def test_remote_uncertain_send_closes_without_read_or_retry(self):
        relay = self.open()
        self.remote.faults["send"] = OSError("secret-provider-context")
        with self.assertRaises(ClientError) as caught:
            relay.step()
        self.assertNotIn("secret-provider-context", str(caught.exception))
        self.assertEqual(self.remote.events, [("send", b"encrypted-request"), ("close",)])
        self.assert_retired(relay)

    def test_non_timeout_local_read_error_terminal(self):
        relay = self.open()
        self.local.faults["recvfrom"] = OSError()
        with self.assertRaises(ClientError):
            relay.step()
        self.assertEqual(self.remote.events, [("close",)])
        self.assert_retired(relay)

    def test_remote_receive_error_terminal_after_only_one_outbound(self):
        relay = self.open()
        self.remote.faults["receive"] = OSError()
        with self.assertRaises(ClientError):
            relay.step()
        self.assertEqual(
            self.remote.events, [("send", b"encrypted-request"), ("receive",), ("close",)]
        )
        self.assert_retired(relay)

    def test_local_integrity_change_before_read_no_forwarding(self):
        relay = self.open()
        self.local.inheritable = True
        with self.assertRaises(ClientError):
            relay.step()
        self.assertFalse(any(e[0] == "recvfrom" for e in self.local.events))
        self.assert_retired(relay)

    def test_integrity_change_during_read_no_forwarding(self):
        relay = self.open()
        self.local.hooks["recvfrom"] = lambda: setattr(self.local, "timeout", 1.0)
        with self.assertRaises(ClientError):
            relay.step()
        self.assertEqual(self.remote.events, [("close",)])
        self.assert_retired(relay)

    def test_first_close_error_still_attempts_other_original_once(self):
        relay = self.open()
        self.local.faults["close"] = OSError()
        with self.assertRaises(ClientError) as caught:
            relay.close()
        self.assertIs(caught.exception.cleanup_owner, relay)
        self.assertFalse(relay.closed)
        self.assertIs(relay._socket, self.local)
        self.assertIsNone(relay._transport)
        with self.assertRaises(ClientError):
            relay.close()
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))
        self.assertIn(relay, module._OWNERS)

    def test_both_close_errors_retain_both_actual_objects(self):
        relay = self.open()
        self.local.faults["close"] = OSError()
        self.remote.faults["close"] = OSError()
        with self.assertRaises(ClientError):
            relay.close()
        self.assertIs(relay._socket, self.local)
        self.assertIs(relay._transport, self.remote)
        with self.assertRaises(ClientError):
            relay.step()
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))

    def test_remote_false_close_refuses_and_does_not_retry(self):
        relay = self.open()
        self.remote.hooks["close"] = lambda: None
        with patch.object(self.remote, "close", return_value=None) as closer:
            with self.assertRaises(ClientError):
                relay.close()
            with self.assertRaises(ClientError):
                relay.close()
            closer.assert_called_once()
        self.assertFalse(relay.closed)

    def test_keyboard_interrupt_during_send_retires_both_no_replay(self):
        relay = self.open()
        self.remote.faults["send"] = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            relay.step()
        self.assert_retired(relay)

    def test_base_exception_in_first_close_still_closes_sibling(self):
        relay = self.open()
        self.local.faults["close"] = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt) as caught:
            relay.close()
        self.assertIs(caught.exception.cleanup_owner, relay)
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))

    def test_wrong_thread_refuses_step_and_close_before_io(self):
        relay = self.open()
        before = (list(self.local.events), list(self.remote.events))
        errors = []

        def wrong():
            for action in [relay.step, relay.close]:
                try:
                    action()
                except ClientError as error:
                    errors.append(error)

        thread = threading.Thread(target=wrong)
        thread.start()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 2)
        self.assertEqual(before, (self.local.events, self.remote.events))
        relay.close()
        self.assert_retired(relay)

    def test_reentry_refuses_without_nested_io(self):
        relay = self.open()
        errors = []

        def reenter():
            for action in [relay.step, relay.close]:
                try:
                    action()
                except ClientError:
                    errors.append(True)

        self.local.hooks["recvfrom"] = reenter
        self.assertEqual(relay.step(), (1, 1))
        self.assertEqual(len(errors), 2)
        self.assertEqual(len([e for e in self.local.events if e[0] == "recvfrom"]), 1)
        relay.close()

    def test_deferred_interrupt_after_step_retires_both(self):
        relay = self.open()
        depth = 0
        triggered = False

        @contextmanager
        def deferred():
            nonlocal depth, triggered
            depth += 1
            try:
                yield
            finally:
                depth -= 1
                if depth == 0 and not triggered:
                    triggered = True
                    raise KeyboardInterrupt()

        with patch.object(module, "defer_worker_interrupt", deferred):
            with self.assertRaises(KeyboardInterrupt):
                relay.step()
        self.assertEqual(len([e for e in self.remote.events if e[0] == "send"]), 1)
        self.assert_retired(relay)

    def test_constructor_interrupt_retires_acquired_originals(self):
        self.local.faults["bind"] = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.open()
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))
        self.assertFalse(module._OWNERS)

    def test_constructor_partial_failure_unknown_original_stays_retained(self):
        self.local.faults["bind"] = OSError()
        self.remote.faults["close"] = OSError()
        with self.assertRaises(ClientError) as caught:
            self.open()
        relay = caught.exception.cleanup_owner
        self.assertIs(relay._transport, self.remote)
        self.assertIsNone(relay._socket)
        with self.assertRaises(ClientError):
            relay.close()
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))

    def test_non_none_original_close_return_remains_unknown(self):
        relay = self.open()
        with patch.object(self.local, "close", return_value=1) as closer:
            with self.assertRaises(ClientError):
                relay.close()
            with self.assertRaises(ClientError):
                relay.close()
            closer.assert_called_once()
        self.assertIs(relay._socket, self.local)
        self.assertEqual(self.remote.close_count, 1)

    def test_send_timeout_is_terminal_and_never_retried(self):
        relay = self.open()
        self.local.faults["sendto"] = TimeoutError()
        with self.assertRaises(ClientError):
            relay.step()
        self.assertEqual(len([e for e in self.local.events if e[0] == "sendto"]), 1)
        self.assert_retired(relay)

    def test_remote_already_closed_refuses_before_local_io(self):
        relay = self.open()
        self.remote.closed = True
        with self.assertRaises(ClientError):
            relay.step()
        self.assertFalse(any(e[0] == "recvfrom" for e in self.local.events))
        self.assert_retired(relay)

    def test_tuple_match_is_not_sender_authentication(self):
        relay = self.open()
        # Opaque bytes with the configured tuple are forwarded unchanged; the
        # relay does not claim to verify OpenVPN crypto or the sender process.
        self.local.payload = b"untrusted-opaque-datagram"
        self.assertEqual(relay.step(), (1, 1))
        self.assertEqual(self.remote.events[0], ("send", self.local.payload))
        relay.close()

    def test_cancel_during_error_cleanup_preserved_after_sibling_attempt(self):
        relay = self.open()
        self.local.faults["recvfrom"] = OSError()
        self.local.faults["close"] = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt) as caught:
            relay.step()
        self.assertIs(caught.exception.cleanup_owner, relay)
        self.assertEqual((self.local.close_count, self.remote.close_count), (1, 1))
        self.assertIn(relay, module._OWNERS)


if __name__ == "__main__":
    unittest.main()
