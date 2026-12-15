"""Real owned worker threads with explicit slow/error/clock fixtures; no TPM claim."""

import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import ticket_buffer as module
from maskproxy_device.authorization import Ticket
from maskproxy_device.errors import ClientError
from maskproxy_device.ticket_buffer import PreparedTickets


class AuthorizationFixture:
    binding = SimpleNamespace(id="ab" * 16, generation=3)

    def __init__(self):
        self.calls = 0
        self.entered = [threading.Event() for _ in range(8)]
        self.release = [threading.Event() for _ in range(8)]
        self.errors = {}
        self.responses = {}

    def ticket(self):
        index = self.calls
        self.calls += 1
        if index >= len(self.entered):
            raise AssertionError("Unbounded fixture requests")
        self.entered[index].set()
        if not self.release[index].wait(3):
            raise AssertionError("Owned preparation fixture was not released")
        if index in self.errors:
            raise self.errors[index]
        if index in self.responses:
            return self.responses[index]
        return Ticket(
            "mpd_" + self.binding.id,
            f"{index + 1:064x}",
            int(module.time.time()) + 45,
            self.binding.id,
            self.binding.generation,
        )


class PreparedTests(unittest.TestCase):
    def setUp(self):
        self.authorization = AuthorizationFixture()
        self.buffer = PreparedTickets(self.authorization)

    def tearDown(self):
        for event in self.authorization.release:
            event.set()
        try:
            self.buffer.close(timeout=3)
        except BaseException as error:
            if not self.buffer.closed or error is not self.buffer.failure:
                raise
        self.assertTrue(self.buffer.closed)
        if self.buffer.thread is not None:
            self.assertFalse(self.buffer.thread.is_alive())

    def start(self):
        self.buffer.start()
        self.assertTrue(self.authorization.entered[0].wait(2))

    def ready(self):
        self.authorization.release[0].set()
        self.start()
        deadline = time.monotonic() + 2
        with self.buffer.condition:
            while self.buffer.ready is None:
                self.buffer.poll()
                remaining = deadline - time.monotonic()
                self.assertGreater(remaining, 0)
                self.buffer.condition.wait(remaining)

    def failure(self):
        deadline = time.monotonic() + 2
        with self.buffer.condition:
            while self.buffer.failure is None:
                remaining = deadline - time.monotonic()
                self.assertGreater(remaining, 0)
                self.buffer.condition.wait(remaining)

    def test_slow_proof_never_blocks_main_take_or_starts_another_worker(self):
        self.start()
        before = time.monotonic()
        for _ in range(20):
            self.assertIsNone(self.buffer.take())
            self.buffer.poll()
        self.assertLess(time.monotonic() - before, 0.1)
        self.assertEqual(self.authorization.calls, 1)

    def test_ready_ticket_is_taken_exactly_once_under_competing_threads(self):
        self.ready()
        barrier = threading.Barrier(9)
        output = []

        def take():
            barrier.wait(timeout=2)
            output.append(self.buffer.take())

        threads = [threading.Thread(target=take) for _ in range(8)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=2)
        for thread in threads:
            thread.join(2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(sum(value is not None for value in output), 1)
        self.assertTrue(self.authorization.entered[1].wait(2))
        self.assertEqual(self.authorization.calls, 2)
        self.assertIsNone(self.buffer.take())

    def test_valid_ticket_remains_usable_during_background_refresh(self):
        self.ready()
        with self.buffer.condition:
            ticket, created, wall = self.buffer.ready
            # A wall jump leaves8seconds: usable >5, refresh threshold10.
            clock = SimpleNamespace(monotonic=time.monotonic, time=lambda: ticket.expires_at - 8)
            with patch.object(module, "time", clock):
                self.buffer.condition.notify_all()
                while not self.authorization.entered[1].is_set():
                    self.buffer.condition.wait(0.01)
                self.assertIs(self.buffer.take(), ticket)
                self.assertIsNone(self.buffer.take())
            self.assertLessEqual(self.authorization.calls, 2)

    def test_age_refresh_starts_before_hard_cutoff_and_old_ticket_bridges_slow_proof(self):
        self.ready()
        with self.buffer.condition:
            ticket, created, wall = self.buffer.ready
        clock = SimpleNamespace(
            monotonic=lambda: created + 25,
            time=lambda: wall + 25,
        )
        with patch.object(module, "time", clock):
            with self.buffer.condition:
                self.buffer.condition.notify_all()
            self.assertTrue(self.authorization.entered[1].wait(2), "Renewal began too late")
            self.assertFalse(self.authorization.release[1].is_set())
            self.assertIs(self.buffer.take(), ticket)
            self.assertIsNone(self.buffer.take())
            self.assertEqual(self.authorization.calls, 2)
            self.assertTrue(self.buffer.thread.is_alive())

    def test_slow_age_refresh_never_extends_hard_cutoff_to_serve_old_ticket(self):
        self.ready()
        with self.buffer.condition:
            ticket, created, wall = self.buffer.ready
        state = SimpleNamespace(age=25.0)
        clock = SimpleNamespace(
            monotonic=lambda: created + state.age,
            time=lambda: wall + state.age,
        )
        with patch.object(module, "time", clock):
            with self.buffer.condition:
                self.buffer.condition.notify_all()
            self.assertTrue(self.authorization.entered[1].wait(2))
            state.age = 30.1
            self.assertGreater(ticket.expires_at - clock.time(), 5)
            self.assertIsNone(self.buffer.take())
            self.assertIsNone(self.buffer.ready)
            self.assertEqual(self.authorization.calls, 2)
            self.assertFalse(self.authorization.release[1].is_set())

    def test_reconnect_discards_success_from_previous_inflight_epoch(self):
        self.start()
        self.buffer.invalidate()
        self.authorization.release[0].set()
        self.assertTrue(self.authorization.entered[1].wait(2))
        self.assertIsNone(self.buffer.take())
        self.authorization.release[1].set()
        deadline = time.monotonic() + 2
        while (ticket := self.buffer.take()) is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)
        self.assertEqual(ticket.password, f"{2:064x}")

    def test_reconnect_never_discards_error_or_replays_an_uncertain_proof(self):
        original = ClientError("control_timeout", "fixture timeout")
        self.authorization.errors[0] = original
        self.start()
        self.buffer.invalidate()
        self.authorization.release[0].set()
        self.failure()
        for operation in (self.buffer.poll, self.buffer.take, self.buffer.invalidate):
            with self.assertRaises(ClientError) as result:
                operation()
            self.assertIs(result.exception, original)
        self.assertTrue(self.buffer.uncertain)
        self.assertEqual(self.authorization.calls, 1)

    def test_wall_rollback_expiry_and_monotonic_age_never_serve_stale_ticket(self):
        for kind in ("rollback", "expiry", "age", "monotonic-rollback"):
            with self.subTest(kind=kind):
                if self.buffer.thread is not None:
                    self.tearDown()
                    self.setUp()
                self.ready()
                with self.buffer.condition:
                    ticket, created, wall = self.buffer.ready
                    clock = SimpleNamespace(
                        time=Mock(
                            return_value=(
                                wall - 1
                                if kind == "rollback"
                                else ticket.expires_at - 4
                                if kind == "expiry"
                                else wall + 1
                            )
                        ),
                        monotonic=Mock(
                            return_value=(
                                created + 31
                                if kind == "age"
                                else created - 1
                                if kind == "monotonic-rollback"
                                else created + 1
                            )
                        ),
                    )
                    with patch.object(module, "time", clock):
                        self.assertIsNone(self.buffer.take())

    def test_refresh_error_is_terminal_even_with_previous_valid_ticket(self):
        original = ClientError("device_unbound", "fixture revoked")
        self.authorization.errors[1] = original
        self.ready()
        with self.buffer.condition:
            ticket, _, _ = self.buffer.ready
            clock = SimpleNamespace(monotonic=time.monotonic, time=lambda: ticket.expires_at - 8)
            with patch.object(module, "time", clock):
                self.authorization.release[1].set()
                self.buffer.condition.notify_all()
                self.failure()
                with self.assertRaises(ClientError) as result:
                    self.buffer.take()
                self.assertIs(result.exception, original)
        self.assertFalse(self.buffer.uncertain)
        self.assertEqual(self.authorization.calls, 2)

    def test_close_timeout_retains_exact_worker_and_allows_explicit_retry(self):
        self.start()
        with self.assertRaises(ClientError) as result:
            self.buffer.close(timeout=0.02)
        self.assertEqual(result.exception.code, "ticket_buffer_cleanup")
        self.assertIs(result.exception.ticket_owner, self.buffer)
        self.assertFalse(self.buffer.closed)
        self.assertTrue(self.buffer.thread.is_alive())
        with self.assertRaises(ClientError):
            self.buffer.take()
        self.authorization.release[0].set()
        self.buffer.close(timeout=2)
        self.assertTrue(self.buffer.closed)
        self.assertIsNone(self.buffer.ready)
        self.assertEqual(self.authorization.calls, 1)

    def test_close_of_ready_worker_stops_refresh_and_clears_cache(self):
        self.ready()
        self.buffer.close(timeout=2)
        self.assertIsNone(self.buffer.ready)
        self.assertEqual(self.authorization.calls, 1)
        with self.assertRaises(ClientError):
            self.buffer.start()

    def test_close_before_start_creates_no_thread_or_ticket(self):
        self.buffer.close()
        self.assertIsNone(self.buffer.thread)
        self.assertEqual(self.authorization.calls, 0)

    def test_dead_preparation_thread_keeps_actual_pending_helper_until_verified_retry(self):
        from key_process_fixture import pending_failure
        from test_vpn_process import Watch

        owner, original = pending_failure()
        watch = Watch(owner.process.pid)
        try:
            self.authorization.errors[0] = original
            self.authorization.release[0].set()
            self.start()
            self.failure()
            with self.assertRaises(ClientError) as result:
                self.buffer.poll()
            self.assertIs(result.exception, original)
            self.buffer.thread.join(2)
            self.assertFalse(self.buffer.thread.is_alive())
            self.assertFalse(watch.exited())
            with patch.object(owner, "close", side_effect=OSError("Injected refusal")):
                with self.assertRaises(OSError) as failure:
                    self.buffer.close(timeout=2)
            self.assertIs(failure.exception.ticket_owner, self.buffer)
            self.assertFalse(self.buffer.closed)
            self.assertTrue(self.buffer.uncertain)
            self.assertFalse(owner.closed)
            self.assertFalse(watch.exited())
            with patch.object(owner, "close", return_value=None):
                with self.assertRaises(ClientError) as unconfirmed:
                    self.buffer.close(timeout=2)
            self.assertEqual(unconfirmed.exception.code, "ticket_buffer_cleanup")
            self.assertIs(unconfirmed.exception.ticket_owner, self.buffer)
            self.assertFalse(self.buffer.closed)
            self.buffer.close(timeout=2)
            self.assertTrue(owner.closed)
            self.assertTrue(self.buffer.closed)
            self.assertTrue(watch.wait())
            self.assertTrue(
                self.buffer.uncertain
            )  # Cleanup does not prove a request was unapplied.
        finally:
            owner.close()
            watch.close()

    def test_invalid_ticket_or_unexpected_worker_failure_never_becomes_ready(self):
        original = RuntimeError("fixture failure")
        self.authorization.errors[0] = original
        self.authorization.release[0].set()
        self.start()
        self.failure()
        with self.assertRaises(RuntimeError) as result:
            self.buffer.poll()
        self.assertIs(result.exception, original)
        self.assertTrue(self.buffer.uncertain)
        self.assertIsNone(self.buffer.ready)

    def test_invalid_type_expiring_or_wrong_binding_is_not_a_ready_ticket(self):
        binding = self.authorization.binding
        now = int(time.time())
        for value in (
            object(),
            Ticket("mpd_" + binding.id, "ab" * 32, now + 4, binding.id, 3),
            Ticket("mpd_" + binding.id, "ab" * 32, now + 45, "cd" * 16, 3),
            Ticket("mpd_" + binding.id, "ab" * 32, now + 45, binding.id, 4),
        ):
            with self.subTest(value=type(value).__name__):
                if self.buffer.thread is not None:
                    self.tearDown()
                    self.setUp()
                self.authorization.responses[0] = value
                self.authorization.release[0].set()
                self.start()
                self.failure()
                with self.assertRaises(ClientError) as result:
                    self.buffer.take()
                self.assertEqual(result.exception.code, "invalid_prepared_ticket")
                self.assertIsNone(self.buffer.ready)
                self.assertEqual(self.authorization.calls, 1)


if __name__ == "__main__":
    unittest.main()
