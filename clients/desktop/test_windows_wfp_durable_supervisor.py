"""Fixed parent protocol/ownership models; synthetic resources never execute code."""

import errno
import json
import os
import threading
import unittest
import weakref
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from maskproxy_device import windows_wfp_durable_supervisor as supervisor
from maskproxy_device import windows_wfp_supervisor as inherited
from maskproxy_device.errors import ClientError


def ready(run, hold=1000):
    return dict(
        v=1,
        stage="ready",
        run=run,
        hold_ms=hold,
        key_le_hex="a" * 32,
        operation_id="b" * 64,
        revision=1,
    )


def terminal(run, reason="released"):
    return dict(
        v=1,
        stage="closed",
        run=run,
        reason=reason,
        normal=reason == "released",
        original_resources_retired=True,
        engine_close_confirmed=True,
        durable_closed=True,
    )


def line(value):
    return (json.dumps(value) + "\n").encode()


def resources(owner):
    binding = supervisor._OWNERS[owner]
    return binding.context, binding.child


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.root_path = Path("C:/private/journal")
        self.runtime_path = Path("C:/approved")
        self.before = dict(supervisor._OWNERS)
        self.created, self.events, self.writes = [], [], []
        self.mode = "normal"
        self.write_fault = None
        test = self

        class Stream:
            def __init__(self):
                self.closed = False

            def fileno(self):
                return 111

            def close(self):
                self.closed = True

        class Pin:
            def __init__(self, path, *, directory):
                owner = next(iter(supervisor._OWNERS))
                test.assertIs(supervisor._OWNERS[owner].pins[-1], self)
                self.path, self.handle = path, object()
                self.close_count = 0

            def close(self):
                self.close_count += 1
                test.events.append("pin.close")
                owner = test.created[-1] if test.created else next(iter(supervisor._OWNERS))
                child = resources(owner)[1]
                if child is not None:
                    test.assertTrue(child.closed and child.exit_confirmed and child.job_drained)
                self.handle = None

        class Runtime:
            def __init__(self, root):
                owner = next(iter(supervisor._OWNERS))
                test.created.append(owner)
                test.assertIs(resources(owner)[0], self)
                test.assertEqual(root, "explicit")
                self.closed, self.pending = False, False
                self.executable = test.runtime_path / "python.exe"

            def close(self):
                test.events.append("runtime.close")
                owner = test.created[-1]
                child = resources(owner)[1]
                if child is not None:
                    test.assertTrue(child.closed and child.exit_confirmed and child.job_drained)
                if self.pending:
                    raise OSError("fixture runtime pins pending")
                self.closed = True

        class Child:
            def __init__(self, command, environment, *, capture_output):
                owner = test.created[-1]
                test.assertIs(resources(owner)[1], self)
                test.assertEqual(
                    command,
                    [str(test.runtime_path / "python.exe"), "-I", "-B", "-c", supervisor.BOOTSTRAP],
                )
                test.assertEqual(environment, {})
                test.assertIs(capture_output, True)
                self.closed = self.exit_confirmed = self.job_drained = False
                self.job_empty_before_close = self.job_terminated = False
                self.exit_code = None
                self.stdin, self.stdout = Stream(), Stream()
                self.input = bytearray()
                self.ready_sent = self.terminal_sent = False
                self.pending = test.mode == "init_pending"
                self.owner = owner
                if self.pending:
                    raise OSError("fixture partial child initialization")

            def poll(self):
                if self.terminal_sent:
                    self.exit_code = 2 if test.mode == "invalid" else 0
                return self.exit_code

            def close(self):
                if self.closed:
                    return
                test.events.append("child.close")
                if self.pending:
                    raise OSError("fixture child remains pending")
                self.job_terminated = not self.terminal_sent
                self.job_empty_before_close = self.exit_code == 0
                self.closed = self.exit_confirmed = self.job_drained = True
                self.stdin.close()
                self.stdout.close()

        class Reader:
            def __init__(self, stream):
                self.child = resources(test.created[-1])[1]
                test.assertIs(stream, self.child.stdout)
                self.queue = []

            def read(self, limit):
                if self.queue:
                    return self.queue.pop(0)
                child = self.child
                if test.mode == "withheld":
                    return None
                if not child.ready_sent:
                    if not child.input.endswith(b"\n"):
                        return None
                    child.ready_sent = True
                    return line(ready(child.owner.run))
                if child.terminal_sent:
                    return b""
                reason = None
                if test.mode == "timeout":
                    reason = "timeout"
                elif test.mode == "invalid":
                    reason = "invalid_control"
                elif child.input.endswith(b"q"):
                    reason = "released"
                elif child.stdin.closed:
                    reason = "peer_eof"
                if reason is None:
                    return None
                child.terminal_sent = True
                return line(terminal(child.owner.run, reason))

        self.runtime_type, self.child_type = Runtime, Child
        self.stack = ExitStack()
        patches = {
            "ApprovedWorkerRuntime": Runtime,
            "PinnedPath": Pin,
            "private_directory": lambda root: test.root_path,
            "NativeWindowsProcess": Child,
            "NativeReadPipe": Reader,
            "single_threaded": lambda: True,
            "clean_environment": lambda: {},
            "source_capsule": lambda: b"fixture:",
            "normal_job_closed": lambda child: bool(
                child.closed
                and child.exit_confirmed
                and child.job_drained
                and child.job_empty_before_close
                and type(child.exit_code) is int
                and child.exit_code == 0
            ),
        }
        for name, value in patches.items():
            self.stack.enter_context(patch.object(supervisor, name, value))
        self.stack.enter_context(patch.object(inherited, "single_threaded", return_value=True))
        self.stack.enter_context(patch.object(supervisor.os, "name", "nt"))
        self.stack.enter_context(patch.object(supervisor.platform, "machine", return_value="AMD64"))
        self.stack.enter_context(patch.object(supervisor.os, "set_blocking"))
        self.stack.enter_context(patch.object(supervisor.os, "write", self.write))
        self.stack.enter_context(patch.object(supervisor.time, "sleep"))

    def tearDown(self):
        try:
            for owner in self.created:
                if owner in supervisor._OWNERS:
                    context, child = resources(owner)
                    if child is not None:
                        child.pending = False
                    if context is not None:
                        context.pending = False
                    owner.pid, owner.thread = os.getpid(), threading.current_thread()
                    owner.abort()
            self.assertEqual(supervisor._OWNERS, self.before)
        finally:
            self.stack.close()

    def write(self, fd, raw):
        self.assertEqual(fd, 111)
        self.writes.append(raw)
        if self.write_fault is not None:
            error, self.write_fault = self.write_fault, None
            raise error
        child = resources(self.created[-1])[1]
        child.input.extend(raw)
        return len(raw)

    def start(self):
        return supervisor.DurableWfpWorker("explicit", "journal", hold_ms=1000)

    def test_fixed_command_original_registration_and_startup(self):
        owner = self.start()
        context, child = resources(owner)
        request = json.loads(bytes(child.input).removeprefix(b"fixture:"))
        self.assertEqual(request, dict(v=1, run=owner.run, root=str(self.root_path), hold_ms=1000))
        self.assertEqual(len(owner.run), 32)
        self.assertFalse(context.closed)
        owner.abort()

    def test_release_close_receipt_and_child_before_runtime_pins(self):
        owner = self.start()
        owner.close()
        self.assertTrue(owner.closed and owner.normal_release and owner.engine_close_confirmed)
        self.assertEqual(owner.exit_code, 0)
        self.assertEqual(
            self.events,
            ["child.close"] + ["pin.close"] * (len(self.root_path.parents) + 1) + ["runtime.close"],
        )
        self.assertEqual(self.writes.count(b"q"), 1)
        owner.close()
        self.assertEqual(self.writes.count(b"q"), 1)

    def test_disconnect_has_known_engine_close_but_not_normal_release(self):
        owner = self.start()
        owner.disconnect()
        self.assertTrue(owner.closed and owner.engine_close_confirmed and owner.job_normal)
        self.assertFalse(owner.normal_release)
        self.assertNotIn(b"q", self.writes)

    def test_elapsed_hold_wait_and_close_do_not_send_late_control(self):
        for action in ("wait", "close"):
            self.mode = "normal"
            owner = self.start()
            self.mode = "timeout"
            getattr(owner, action)()
            self.assertTrue(owner.closed and owner.engine_close_confirmed and owner.job_normal)
            self.assertFalse(owner.normal_release)
        self.assertNotIn(b"q", self.writes)

    def test_abort_retirement_is_not_engine_close_or_observed_zero(self):
        owner = self.start()
        owner.abort()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed or owner.job_normal or owner.normal_release)
        self.assertIsNone(owner.exit_code)

    def test_invalid_control_receipt_retained_with_negative_status(self):
        owner = self.start()
        self.mode = "invalid"
        with self.assertRaises(ClientError):
            owner.close()
        self.assertTrue(owner.closed and owner.engine_close_confirmed)
        self.assertEqual(owner.exit_code, 2)
        self.assertFalse(owner.job_normal or owner.normal_release)

    def test_ready_exact_types_and_keys(self):
        value = ready("a" * 32)
        for changes in (
            dict(v=True),
            dict(v=1.0),
            dict(hold_ms=True),
            dict(hold_ms=1000.0),
            dict(run="wrong"),
            dict(key_le_hex="A" * 32),
            dict(extra=1),
        ):
            with self.assertRaises(ClientError):
                supervisor._ready(dict(value, **changes), "a" * 32, 1000)

    def test_terminal_exact_types_and_meanings(self):
        value = terminal("a" * 32)
        for changes in (
            dict(v=True),
            dict(v=1.0),
            dict(normal=1),
            dict(normal=1.0),
            dict(engine_close_confirmed=1),
            dict(engine_close_confirmed=False),
            dict(reason="timeout"),
            dict(run="wrong"),
            dict(extra=1),
        ):
            with self.assertRaises(ClientError):
                supervisor._terminal(dict(value, **changes), "a" * 32)

    def test_extra_duplicate_malformed_and_oversized_output_refuses(self):
        for raw in (b"x" * 2049, b"x" * 1025, b'{"v":1,"v":1}\n', b"[]\n"):
            owner = self.start()
            owner._reader.queue = [raw]
            with self.assertRaises((ClientError, ValueError)):
                owner._pump()
            owner.abort()

    def test_partial_terminal_eof_does_not_confirm_engine_close(self):
        owner = self.start()
        child = resources(owner)[1]
        owner._reader.queue = [b'{"v":1', b""]
        child.terminal_sent = True
        with self.assertRaises(ClientError):
            owner.wait()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)

    def test_known_zero_blocking_write_can_retry_initial_data(self):
        self.write_fault = BlockingIOError(errno.EAGAIN, "fixture busy", 0)
        owner = self.start()
        self.assertEqual(len(self.writes), 2)
        child = resources(owner)[1]
        self.assertEqual(bytes(child.input), self.writes[-1])
        owner.abort()

    def test_partial_exception_write_cannot_replay_initial_data(self):
        self.write_fault = BlockingIOError(errno.EAGAIN, "fixture partial", 1)
        with self.assertRaises(ClientError) as raised:
            self.start()
        self.assertEqual(len(self.writes), 1)
        self.assertTrue(raised.exception.worker_owner.closed)

    def test_unknown_control_attempt_is_never_replayed(self):
        owner = self.start()
        self.write_fault = OSError("fixture unknown write")
        with self.assertRaises(OSError):
            owner.close()
        owner.close()
        self.assertTrue(owner._control_attempted)
        self.assertEqual(self.writes.count(b"q"), 1)
        self.assertFalse(owner.engine_close_confirmed)

    def test_unknown_child_blocks_runtime_release_and_replacement(self):
        owner = self.start()
        context, child = resources(owner)
        child.pending = True
        with self.assertRaises(OSError):
            owner.abort()
        self.assertFalse(context.closed or owner.closed)
        self.assertNotIn("runtime.close", self.events)
        with self.assertRaises(ClientError):
            self.start()
        child.pending = False
        owner.close()
        self.assertTrue(context.closed and owner.closed)
        self.assertNotIn(b"q", self.writes)

    def test_first_nested_resource_failure_survives_later_diagnostic(self):
        class ResourceError(OSError):
            pass

        owner = self.start()
        error = ResourceError("fixture resource uncertainty")
        error.nested = object()
        reference = weakref.ref(error)
        owner._remember(error)
        del error
        owner._remember(ValueError("later diagnostic"))
        self.assertIsNotNone(reference())
        self.assertIs(owner._resource_failure, reference())
        owner.abort()

    def test_reinit_foreign_process_thread_and_saved_object_refuse(self):
        owner = self.start()
        with self.assertRaises(ClientError):
            owner.__init__("replacement", "journal")
        owner.pid += 1
        with self.assertRaises(ClientError):
            owner.abort()
        owner.pid = os.getpid()
        owner.thread = object()
        with self.assertRaises(ClientError):
            owner.abort()
        owner.thread = threading.current_thread()
        self.assertEqual(self.events, [])
        with self.assertRaises(ClientError):
            supervisor.DurableWfpWorker.__new__(supervisor.DurableWfpWorker)._owner()
        owner.abort()

    def test_source_refusal_creates_no_child_and_closes_context(self):
        with patch.object(
            supervisor, "source_capsule", side_effect=ClientError("source", "Refused")
        ):
            with self.assertRaises(ClientError) as raised:
                self.start()
        self.assertTrue(raised.exception.worker_owner.closed)
        self.assertEqual(
            self.events, ["pin.close"] * (len(self.root_path.parents) + 1) + ["runtime.close"]
        )

    def test_fixed_startup_deadline_model_forces_original_cleanup(self):
        self.mode = "withheld"
        ticks = iter(range(100))
        with patch.object(supervisor.time, "monotonic", side_effect=lambda: next(ticks)):
            with self.assertRaises(ClientError) as raised:
                self.start()
        owner = raised.exception.worker_owner
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)
        self.assertEqual(
            self.events,
            ["child.close"] + ["pin.close"] * (len(self.root_path.parents) + 1) + ["runtime.close"],
        )

    def test_partial_constructor_retains_original_then_cleans_without_relaunch(self):
        self.mode = "init_pending"
        with self.assertRaises(OSError) as raised:
            self.start()
        owner = raised.exception.worker_owner
        context, child = resources(owner)
        self.assertFalse(context.closed or owner.closed)
        self.assertEqual(self.writes, [])
        child.pending = False
        owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual(len(self.created), 1)

    def test_pending_runtime_retries_only_original_cleanup(self):
        owner = self.start()
        context, child = resources(owner)
        context.pending = True
        with self.assertRaises(OSError):
            owner.close()
        self.assertTrue(child.closed)
        self.assertFalse(owner.closed)
        context.pending = False
        owner.close()
        self.assertTrue(owner.closed and owner.normal_release)
        self.assertEqual(self.writes.count(b"q"), 1)

    def test_overlap_refuses_before_child_and_preserves_vendor(self):
        for root in (self.runtime_path, self.runtime_path / "state", self.runtime_path.parent):
            with patch.object(supervisor, "private_directory", return_value=root):
                with self.assertRaises(ClientError) as raised:
                    self.start()
            owner = raised.exception.worker_owner
            self.assertTrue(owner.closed)
            self.assertIsNone(owner._retired[1])
            self.assertFalse(owner.engine_close_confirmed or owner.durable_close_confirmed)
        self.assertEqual(self.writes, [])

    def test_private_root_refusal_precedes_any_pin_or_runtime(self):
        with patch.object(supervisor, "private_directory", side_effect=ValueError("policy")):
            with patch.object(supervisor, "PinnedPath") as pins:
                with self.assertRaises(ValueError) as raised:
                    self.start()
                pins.assert_not_called()
        self.assertTrue(raised.exception.worker_owner.closed)
        self.assertEqual(self.created, [])

    def test_root_pin_unknown_close_is_not_replayed_and_retains_runtime(self):
        owner = self.start()
        binding = supervisor._OWNERS[owner]
        pin = binding.pins[-1]
        count = []

        def unknown():
            count.append(True)
            raise OSError("unknown pin close")

        pin.close = unknown
        try:
            with self.assertRaises(OSError):
                owner.abort()
            self.assertTrue(binding.child.closed)
            self.assertFalse(binding.context.closed or owner.closed)
            with self.assertRaises(ClientError):
                owner.abort()
            self.assertEqual(count, [True])
            self.assertIs(binding.pins[0], pin)
        finally:
            # Synthetic fixture only: model a positive externally observed retirement.
            pin.handle = None
            owner.abort()

    def test_constructor_unknown_pin_cleanup_is_never_replayed(self):
        class RefusedPin:
            def __init__(self, path, *, directory):
                self.handle = object()
                self.calls = 1  # Original constructor already attempted native cleanup.
                error = OSError("partial pin with uncertain close")
                error.pin_owner = self
                raise error

            def close(self):
                self.calls += 1
                raise AssertionError("must not replay uncertain native close")

        with patch.object(supervisor, "PinnedPath", RefusedPin):
            with self.assertRaises(OSError) as raised:
                self.start()
        owner = raised.exception.worker_owner
        binding = supervisor._OWNERS[owner]
        pin = binding.pins[0]
        self.assertEqual(pin.calls, 1)
        self.assertIsNone(binding.context)
        try:
            with self.assertRaises(ClientError):
                owner.abort()
            self.assertEqual(pin.calls, 1)
        finally:
            pin.handle = None
            owner.abort()

    def test_interruption_after_known_pin_close_does_not_keep_live_pin(self):
        owner = self.start()
        binding = supervisor._OWNERS[owner]
        pin = binding.pins[-1]

        def interrupted():
            pin.handle = None
            raise KeyboardInterrupt()

        pin.close = interrupted
        with self.assertRaises(KeyboardInterrupt):
            owner.abort()
        self.assertTrue(owner.closed and binding.context.closed)
        self.assertIn(pin, owner._retired_root_pins)
        self.assertIsNone(pin.handle)

    def test_nested_security_owner_blocks_release_until_positive_retirement(self):
        owner = self.start()
        binding = supervisor._OWNERS[owner]
        nested = type("Nested", (), {"pending": True})()
        error = type("ResourceError", (OSError,), {})("nested uncertainty")
        error.security_owners = (nested,)
        reference = weakref.ref(error)
        owner._remember(error)
        del error
        owner._remember(ValueError("later diagnostic"))
        with self.assertRaises(ClientError):
            owner.abort()
        self.assertIsNotNone(reference())
        self.assertIs(binding.nested[0], nested)
        self.assertFalse(binding.context.closed)
        nested.pending = False
        owner.abort()
        self.assertTrue(owner.closed)
        self.assertEqual(len(owner._retired_root_pins), len(self.root_path.parents) + 1)

    def test_durable_ready_revision_id_and_zero_key_refuse(self):
        value = ready("a" * 32)
        for changes in (
            dict(revision=True),
            dict(revision=1.0),
            dict(revision=2),
            dict(operation_id="b" * 63),
            dict(operation_id="B" * 64),
            dict(key_le_hex="0" * 32),
            dict(operation_id=123),
        ):
            with self.assertRaises(ClientError):
                supervisor._ready(dict(value, **changes), "a" * 32, 1000)

    def test_all_three_terminal_witnesses_are_required_exact_booleans(self):
        value = terminal("a" * 32)
        for field in ("original_resources_retired", "engine_close_confirmed", "durable_closed"):
            for bad in (False, 1, 1.0, None, "true"):
                with self.assertRaises(ClientError):
                    supervisor._terminal(dict(value, **{field: bad}), "a" * 32)

    def test_abort_has_no_worker_or_durable_completion_witness(self):
        owner = self.start()
        owner.abort()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.worker_resources_retired or owner.durable_close_confirmed)

    def test_release_confirms_each_distinct_completion_witness(self):
        owner = self.start()
        owner.close()
        self.assertTrue(owner.closed and owner.worker_resources_retired)
        self.assertTrue(owner.durable_close_confirmed and owner.engine_close_confirmed)
        self.assertTrue(all(pin.handle is None for pin in owner._retired_root_pins))

    def test_valid_terminal_then_malformed_output_never_marks_normal_release(self):
        owner = self.start()
        child = resources(owner)[1]
        owner._reader.queue = [line(terminal(owner.run)) + b"bad\n"]
        child.terminal_sent, child.exit_code = True, 0
        with self.assertRaises(ClientError):
            owner.close()
        self.assertTrue(owner.closed and owner.job_normal and owner.engine_close_confirmed)
        self.assertFalse(owner.normal_release or owner._protocol_complete)


if __name__ == "__main__":
    unittest.main()
