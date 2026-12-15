"""Real private SQLite and pinned OS processes; injected crash/boot branches labeled."""

import ctypes
import json
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_state as state_fixture
import test_vpn_process as process_fixture
import vpn_process_fixture as child_fixture
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.process_identity import (
    ProcessReference,
    boot_identity,
    process_identity,
    terminate_record,
)
from maskproxy_device.session_journal import SessionJournal
from maskproxy_device.session_lock import SessionLock
from maskproxy_device.vpn_process import GuardedProcess
from test_network_state import baseline as network_baseline

IDENTITY = "a1" * 32


class BootEpochTests(unittest.TestCase):
    def test_schema_preserves_legacy_decode_but_rejects_invalid_new_markers(self):
        from maskproxy_device.process_identity import valid_boot

        for value in ("a" * 32, "win-system-v1:1", "win-system-v1:" + str(2**64 - 1)):
            self.assertTrue(valid_boot(value))
        for value in (
            None,
            1,
            "",
            "A" * 32,
            "win-system-v1:0",
            "win-system-v1:01",
            "win-system-v1:-1",
            "win-system-v1:" + str(2**64),
            "win-system-v2:1",
            "win-system-v1:1\n",
        ):
            self.assertFalse(valid_boot(value), repr(value))

    def test_windows_legacy_and_mixed_epochs_are_unknown_even_if_equal(self):
        from maskproxy_device import process_identity as identity_module

        current = "win-system-v1:134415704357132492"
        with patch.object(identity_module, "os", SimpleNamespace(name="nt")):
            self.assertFalse(identity_module.boot_changed(current, current))
            self.assertTrue(identity_module.boot_changed(current, "win-system-v1:2"))
            for previous, actual in (
                ("a" * 32, current),
                (current, "a" * 32),
                ("a" * 32, "a" * 32),
                ("a" * 32, "b" * 32),
            ):
                with self.assertRaises(ClientError):
                    identity_module.boot_changed(previous, actual)
        with patch.object(identity_module, "os", SimpleNamespace(name="posix")):
            self.assertFalse(identity_module.boot_changed("a" * 32, "a" * 32))
            self.assertTrue(identity_module.boot_changed("a" * 32, "b" * 32))
            with self.assertRaises(ClientError):
                identity_module.boot_changed(current, "a" * 32)

    def native(self, *, opened=71, times=True, value=134415704357132492, closed=True):
        from maskproxy_device import process_identity_windows as native_module

        def read(_handle, created, *_rest):
            created._obj.dwLowDateTime = value & 0xFFFFFFFF
            created._obj.dwHighDateTime = value >> 32
            return times

        api = SimpleNamespace(
            OpenProcess=Mock(return_value=opened),
            GetProcessTimes=Mock(side_effect=read),
            CloseHandle=Mock(return_value=closed),
        )
        return native_module, api

    def test_native_uses_fixed_system_process_minimum_rights_and_closes_before_result(self):
        module, api = self.native()
        with patch.object(ctypes, "WinDLL", return_value=api, create=True) as library:
            self.assertEqual(module.boot_identity(), "win-system-v1:134415704357132492")
        library.assert_called_once_with("kernel32", use_last_error=True)
        api.OpenProcess.assert_called_once_with(0x1000, False, 4)
        api.CloseHandle.assert_called_once_with(71)

    def test_native_failed_open_time_zero_and_close_never_return_identity(self):
        for options in ({"opened": None}, {"times": False}, {"value": 0}, {"closed": False}):
            with self.subTest(options=options):
                module, api = self.native(**options)
                with patch.object(ctypes, "WinDLL", return_value=api, create=True):
                    with self.assertRaises(OSError):
                        module.boot_identity()
                if options.get("opened", 71):
                    api.CloseHandle.assert_called_once_with(71)
                else:
                    api.CloseHandle.assert_not_called()
                    api.GetProcessTimes.assert_not_called()

    def test_native_unexpected_time_exception_still_closes_owned_query_handle(self):
        module, api = self.native()
        api.GetProcessTimes.side_effect = RuntimeError("fixture")
        with patch.object(ctypes, "WinDLL", return_value=api, create=True):
            with self.assertRaises(RuntimeError):
                module.boot_identity()
        api.CloseHandle.assert_called_once_with(71)

    def test_native_cancellation_is_not_replaced_by_uncertain_query_handle_close(self):
        module, api = self.native(closed=False)
        original = KeyboardInterrupt()
        api.GetProcessTimes.side_effect = original
        with patch.object(ctypes, "WinDLL", return_value=api, create=True):
            with self.assertRaises(KeyboardInterrupt) as result:
                module.boot_identity()
        self.assertIs(result.exception, original)
        self.assertIn("closure could not be confirmed", original.__notes__[0])
        api.CloseHandle.assert_called_once_with(71)

    def test_legacy_termination_refuses_before_opening_numeric_pid(self):
        from maskproxy_device import process_identity as module

        record = dict(
            pid=999,
            boot="a" * 32,
            start="1",
            owner="fixture",
            executable=str(Path(sys.executable).resolve()),
        )
        with (
            patch.object(module, "os", SimpleNamespace(name="nt")),
            patch.object(module, "boot_identity", return_value="win-system-v1:1"),
            patch.object(module, "ProcessReference") as reference,
        ):
            with self.assertRaises(ClientError):
                module.terminate_record(record)
            reference.assert_not_called()

    def test_legacy_session_and_adapter_refuse_before_recovery_effects(self):
        from maskproxy_device import session_journal as sessions
        from maskproxy_device import windows_adapter as adapters

        legacy = SimpleNamespace(controller={"boot": "a" * 32})
        session = SessionJournal.__new__(SessionJournal)
        session.load = Mock(return_value=legacy)
        session._connection = Mock(side_effect=AssertionError("DB mutation"))
        with (
            patch.object(sessions, "boot_identity", return_value="win-system-v1:1"),
            patch.object(sessions, "ProcessReference") as reference,
            patch.object(sessions, "terminate_record") as terminate,
        ):
            with self.assertRaises(ClientError):
                session.recover(IDENTITY)
            reference.assert_not_called()
            terminate.assert_not_called()
            session._connection.assert_not_called()
        adapter = adapters.WindowsAdapter.__new__(adapters.WindowsAdapter)
        adapter.closed = adapter.closing = False
        adapter.intent = None
        adapter.identity = IDENTITY
        adapter.journal = Mock(load=Mock(return_value=legacy))
        adapter._stop_worker = Mock(side_effect=AssertionError("adapter mutation"))
        with (
            patch.object(adapters, "boot_identity", return_value="win-system-v1:1"),
            patch.object(adapters, "ProcessReference") as reference,
        ):
            with self.assertRaises(ClientError):
                adapter.recover()
            reference.assert_not_called()
            adapter._stop_worker.assert_not_called()
            adapter.journal.update.assert_not_called()
            self.assertIsNone(adapter.intent)

    def test_typed_guard_must_return_actual_boot_boolean_before_session_effects(self):
        from maskproxy_device import session_journal as module
        from maskproxy_device.windows_network_journal import WindowsNetworkJournal

        guard = WindowsNetworkJournal.__new__(WindowsNetworkJournal)
        session = SessionJournal.__new__(SessionJournal)
        session.load = Mock(return_value=SimpleNamespace(identity=IDENTITY))
        session._connection = Mock(side_effect=AssertionError("DB effects"))
        for proof in (None, 1, "yes"):
            guard.authorize_session = Mock(return_value=proof)
            with patch.object(module, "os", SimpleNamespace(name="nt")):
                with self.assertRaises(ClientError):
                    session.recover(IDENTITY, windows_guard=guard)
            session._connection.assert_not_called()


class IdentityTests(unittest.TestCase):
    def test_current_identity_is_stable_kernel_identity_not_environment(self):
        before = process_identity(os.getpid())
        with patch.dict(os.environ, {"USERPROFILE": "invalid", "HOME": "invalid"}):
            after = process_identity(os.getpid())
        self.assertEqual(before, after)
        self.assertEqual(before["boot"], boot_identity())
        self.assertEqual(before["pid"], os.getpid())
        self.assertTrue(Path(before["executable"]).is_absolute())

    def test_exact_record_terminates_only_pinned_owned_child_and_replacements_are_untouched(self):
        with tempfile.TemporaryDirectory() as temp:
            child = GuardedProcess(child_fixture.command("block", Path(temp).resolve()))
            watch = process_fixture.Watch(child.pid)
            try:
                record = process_identity(child.pid)
                with ProcessReference(child.pid) as reference:
                    reference.terminate(record | dict(start=str(int(record["start"]) + 1)))
                    self.assertFalse(watch.exited())
                    with self.assertRaises(ClientError):
                        reference.terminate(
                            record | dict(executable=record["executable"] + "-other")
                        )
                    self.assertFalse(watch.exited())
                    reference.terminate(record)
                    self.assertTrue(watch.wait())
                terminate_record(record)  # Already exited is safe; never a bare-PID retry.
            finally:
                child.close()
                watch.close()

    def test_closed_reference_is_not_process_exit_evidence(self):
        reference = ProcessReference(os.getpid())
        reference.close()
        self.assertTrue(reference.closed)
        with self.assertRaises(ClientError):
            reference.exited()
        with self.assertRaises(ClientError):
            reference.__enter__()

    def test_invalid_identity_is_rejected_before_os_reference(self):
        for value in (None, True, 0, 1, -1, "2", 2**31, 2**32):
            with self.subTest(kind=type(value).__name__), self.assertRaises(ClientError):
                ProcessReference(value)
        with self.assertRaises(ClientError):
            terminate_record({"pid": os.getpid()})

    @unittest.skipIf(os.name == "nt", "Linux pidfd poll error is not exit proof")
    def test_invalid_pidfd_poll_event_never_claims_process_exit(self):
        with ProcessReference(os.getpid()) as reference:
            with patch("maskproxy_device.process_identity.select.poll") as poll:
                poll.return_value.poll.return_value = [(reference.fd, select.POLLNVAL)]
                with self.assertRaises(ClientError):
                    reference.exited()
            self.assertFalse(reference.exited())

    @unittest.skipUnless(os.name == "nt", "Windows reference handle explicit retirement")
    def test_failed_reference_close_retains_handle_and_original_context_error(self):
        reference = ProcessReference(os.getpid())
        native = reference.native
        original = RuntimeError("reference body fixture")
        try:
            with patch.object(native.api, "CloseHandle", return_value=0):
                with self.assertRaises(RuntimeError) as result:
                    with reference:
                        raise original
                self.assertIs(result.exception, original)
                self.assertIs(original.reference_owner, reference)
                self.assertIsNotNone(native.handle)
                self.assertFalse(reference.closed)
            reference.close()
            self.assertTrue(reference.closed)
        finally:
            reference.close()


class JournalTests(unittest.TestCase):
    def setUp(self):
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            self.skipTest("Unsafe host fixture ancestors; no ACL repair")
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-journal-")
        self.addCleanup(self.temp.cleanup)
        self.directory = private_directory(Path(self.temp.name).resolve() / "private", create=True)
        self.journal = SessionJournal(self.directory, initialize=True)

    def assert_code(self, code, operation):
        with self.assertRaises(ClientError) as result:
            operation()
        self.assertEqual(result.exception.code, code)

    def test_durable_intent_blocks_reuse_stale_writer_and_live_owner_recovery(self):
        intent = self.journal.begin(IDENTITY)
        reopened = SessionJournal(self.directory)
        self.assertEqual(reopened.load(IDENTITY), intent)
        self.assert_code("session_recovery_required", lambda: reopened.begin(IDENTITY))
        self.assert_code("session_recovery_required", lambda: reopened.require_clear(IDENTITY))
        self.assert_code("session_owner_alive", lambda: reopened.recover(IDENTITY))
        self.assert_code(
            "session_journal_conflict", lambda: reopened.complete(replace(intent, revision=1))
        )
        self.journal.complete(intent)
        self.assertIsNone(reopened.load(IDENTITY))

    def test_attach_and_complete_require_actual_closed_child_and_current_snapshot(self):
        intent = self.journal.begin(IDENTITY)
        child = GuardedProcess(child_fixture.command("block", self.directory))
        try:
            attached = self.journal.attach(intent, child)
            self.assertEqual(attached.child, process_identity(child.pid))
            self.assert_code(
                "invalid_session_journal", lambda: self.journal.complete(attached, child)
            )
            self.assert_code("session_journal_conflict", lambda: self.journal.attach(intent, child))
            child.close()
            self.assert_code("invalid_session_journal", lambda: self.journal.complete(attached))
            self.journal.complete(attached, child)
            self.assertIsNone(self.journal.load(IDENTITY))
        finally:
            child.close()

    @unittest.skipIf(os.name == "nt", "Linux PID context before process operations")
    def test_foreign_pid_context_never_opens_or_signals_any_process(self):
        from maskproxy_device import session_journal as module

        intent = self.journal.begin(IDENTITY)
        self.assertEqual(intent.version, 4)
        with (
            patch.object(module, "pid_namespace", return_value=[1, 999]),
            patch.object(module, "ProcessReference") as reference,
            patch.object(module, "terminate_record") as terminate,
        ):
            self.assert_code(
                "session_process_context_changed", lambda: self.journal.recover(IDENTITY)
            )
        reference.assert_not_called()
        terminate.assert_not_called()
        self.assertEqual(self.journal.load(IDENTITY), intent)

    @unittest.skipIf(os.name == "nt", "Legacy Linux PID scope is unknown")
    def test_legacy_v3_never_interprets_saved_pids_in_current_namespace(self):
        from maskproxy_device import session_journal as module

        intent = self.journal.begin(IDENTITY)
        value = dict(
            v=3,
            revision=0,
            token=intent.token,
            controller=intent.controller,
            child=None,
            helper_descendants=False,
            network_guard=None,
        )
        with self.journal._connection() as connection:
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (self.journal._encode(IDENTITY, value), IDENTITY),
            )
        with patch.object(module, "ProcessReference") as reference:
            self.assert_code(
                "session_process_context_changed", lambda: self.journal.recover(IDENTITY)
            )
        reference.assert_not_called()
        self.assertEqual(self.journal.load(IDENTITY).version, 3)

    @unittest.skipIf(os.name == "nt", "Linux group existence is read-only")
    def test_group_absence_uses_only_signal_zero_and_unknown_never_means_empty(self):
        from maskproxy_device import session_journal as module

        for error in (None, PermissionError(), OSError()):
            with patch.object(module.os, "killpg", side_effect=error) as kill:
                self.assert_code(
                    "session_dns_retirement_uncertain", lambda: module.require_group_empty(123)
                )
            kill.assert_called_once_with(123, 0)
        with patch.object(module.os, "killpg", side_effect=ProcessLookupError()) as kill:
            module.require_group_empty(123)
        kill.assert_called_once_with(123, 0)

    @unittest.skipIf(os.name == "nt", "Linux retirement CAS")
    def test_retirement_commit_failure_and_stale_replay_keep_exact_intent(self):
        attached, child = self.guarded()
        armed = self.journal.arm(attached)
        child.close()
        with patch.object(self.journal, "_encode", side_effect=OSError("fixture disk failure")):
            self.assert_code(
                "invalid_device_state", lambda: self.journal.retire_network(armed, child)
            )
        self.assertEqual(self.journal.load(IDENTITY), armed)
        retired = self.journal.retire_network(armed, child)
        self.assert_code(
            "session_journal_conflict", lambda: self.journal.retire_network(armed, child)
        )
        self.assertEqual(self.journal.retire_network(retired, child), retired)
        with patch("maskproxy_device.session_journal.network_state.verify"):
            self.journal.complete(retired, child)
        self.assertIsNone(self.journal.load(IDENTITY))

    @unittest.skipIf(os.name == "nt", "Service IPC cannot be inferred drained")
    def test_service_crash_without_receipt_refuses_even_equal_network_snapshot(self):
        from maskproxy_device import network_state
        from maskproxy_device import session_journal as module
        from test_resolved_observer import observation

        value = network_baseline()
        value.update(
            v=2,
            backend="linux-systemd-resolved",
            namespaces=network_state.namespaces(include_pid=True),
            dns=observation(),
        )
        value["dns"]["caller"] = {k: value["namespaces"][k] for k in ("mnt", "net")}
        value["dns"]["service"]["namespaces"]["net"] = value["namespaces"]["net"]
        intent = self.journal.begin(IDENTITY, network_baseline=value)
        child = GuardedProcess(child_fixture.command("block", self.directory))
        self.addCleanup(child.close)
        intent = self.journal.arm(self.journal.attach(intent, child))
        child.close()
        self.assert_code(
            "session_dns_retirement_uncertain", lambda: self.journal.retire_network(intent, child)
        )
        # A strict persisted model of dead controller birth, never an actual reboot.
        payload = dict(
            v=4,
            revision=intent.revision,
            token=intent.token,
            controller=dict(intent.controller, start=str(int(intent.controller["start"]) + 1)),
            child=intent.child,
            helper_descendants=False,
            pid_namespace=intent.pid_namespace,
            network_guard=intent.network_guard,
        )
        with self.journal._connection() as connection:
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (self.journal._encode(IDENTITY, payload), IDENTITY),
            )
        pending = self.journal.load(IDENTITY)
        with patch.object(module.network_state, "verify") as verify:
            self.assert_code(
                "session_dns_retirement_uncertain", lambda: self.journal.recover(IDENTITY)
            )
        verify.assert_not_called()  # Equal configured data is never a drain oracle.
        self.assertEqual(self.journal.load(IDENTITY), pending)

    def guarded(self):
        intent = self.journal.begin(IDENTITY, network_baseline=network_baseline())
        child = GuardedProcess(child_fixture.command("block", self.directory))
        self.addCleanup(child.close)
        return self.journal.attach(intent, child), child

    def test_network_baseline_and_before_input_arm_are_durable_cas_phases(self):
        attached, child = self.guarded()
        self.assertFalse(attached.network_guard["armed"])
        reopened = SessionJournal(self.directory)
        self.assertEqual(reopened.load(IDENTITY), attached)
        armed = self.journal.arm(attached)
        self.assertEqual(armed.revision, attached.revision + 1)
        self.assertTrue(reopened.load(IDENTITY).network_guard["armed"])
        self.assert_code("session_journal_conflict", lambda: self.journal.arm(attached))
        self.assert_code("invalid_session_journal", lambda: self.journal.arm(armed))
        self.assert_code("invalid_session_journal", lambda: self.journal.complete(armed, child))
        child.close()
        if os.name != "nt":
            self.assert_code(
                "session_dns_retirement_uncertain", lambda: self.journal.complete(armed, child)
            )
            armed = self.journal.retire_network(armed, child)
            self.assertEqual(armed.network_guard["retirement"], "file-group-empty")
        with patch("maskproxy_device.session_journal.network_state.verify") as verify:
            self.journal.complete(armed, child)
        verify.assert_called_once_with(network_baseline(), allow_new_namespace=False)
        self.assertIsNone(reopened.load(IDENTITY))

    def test_failed_arm_encoding_does_not_commit_network_effect_phase(self):
        attached, child = self.guarded()
        with patch.object(self.journal, "_encode", side_effect=OSError("fixture disk error")):
            # _PrivateStore's established disk/I/O boundary returns this fixed
            # storage code; no row/phase/EOF assertion is relaxed.
            self.assert_code("invalid_device_state", lambda: self.journal.arm(attached))
        self.assertEqual(self.journal.load(IDENTITY), attached)
        self.assertFalse(attached.network_guard["armed"])
        child.close()
        with patch("maskproxy_device.session_journal.network_state.verify") as verify:
            self.journal.complete(attached, child)
        verify.assert_not_called()  # Configuration was never allowed to be sent.

    def test_dirty_network_or_verifier_owner_error_retains_row_and_blocks_other_identity(self):
        attached, child = self.guarded()
        armed = self.journal.arm(attached)
        child.close()
        if os.name != "nt":
            armed = self.journal.retire_network(armed, child)
        failure = ClientError("network_state_changed", "fixed model error")
        failure.cleanup_owner = object()
        with patch("maskproxy_device.session_journal.network_state.verify", side_effect=failure):
            with self.assertRaises(ClientError) as error:
                self.journal.complete(armed, child)
        self.assertIs(error.exception, failure)
        self.assertIs(error.exception.cleanup_owner, failure.cleanup_owner)
        self.assertEqual(SessionJournal(self.directory).load(IDENTITY), armed)
        self.assertTrue(self.journal.network_pending())
        self.assert_code("network_recovery_required", self.journal.require_network_clear)
        self.assert_code(
            "network_recovery_required",
            lambda: self.journal.begin("b2" * 32, network_baseline=network_baseline()),
        )
        with patch("maskproxy_device.session_journal.network_state.verify"):
            self.journal.complete(armed, child)
        self.assertFalse(self.journal.network_pending())

    def test_guarded_recovery_after_modeled_boot_change_still_verifies_persistent_state(self):
        attached, child = self.guarded()
        armed = self.journal.arm(attached)
        child.close()  # Actual owner is retired before the explicit boot-policy model.
        with (
            patch(
                "maskproxy_device.session_journal.boot_identity",
                return_value=("win-system-v1:1" if os.name == "nt" else "f" * 32),
            ),
            patch(
                "maskproxy_device.session_journal.network_state.verify",
                side_effect=ClientError("network_state_changed", "model dirty DNS"),
            ) as verify,
        ):
            self.assert_code("network_state_changed", lambda: self.journal.recover(IDENTITY))
            self.assertEqual(self.journal.load(IDENTITY), armed)
            verify.assert_called_once_with(network_baseline(), allow_new_namespace=True)
            verify.side_effect = None
            self.assertTrue(self.journal.recover(IDENTITY))
        self.assertIsNone(self.journal.load(IDENTITY))

    def test_strict_v3_guard_schema_never_defaults_armed_or_missing_baseline(self):
        intent = self.journal.begin(IDENTITY)
        payload = dict(
            v=3,
            revision=0,
            token=intent.token,
            controller=intent.controller,
            child=None,
            helper_descendants=False,
            network_guard=None,
        )
        bad = [
            False,
            {},
            dict(baseline=network_baseline(), armed=True),
            dict(baseline=network_baseline(), armed=1),
            dict(baseline={}, armed=False),
            dict(baseline=network_baseline(), armed=False, extra=True),
        ]
        for guard in bad:
            blob = self.journal._encode(IDENTITY, {**payload, "network_guard": guard})
            self.assert_code(
                "invalid_session_journal", lambda blob=blob: self.journal._decode(IDENTITY, 0, blob)
            )
        missing = dict(payload)
        del missing["network_guard"]
        self.assert_code(
            "invalid_session_journal",
            lambda: self.journal._decode(IDENTITY, 0, self.journal._encode(IDENTITY, missing)),
        )
        self.journal.complete(intent)

    @unittest.skipIf(os.name == "nt", "Linux legacy network baseline migration policy")
    def test_linux_legacy_baseline_missing_never_clears_even_after_modeled_reboot(self):
        intent = self.journal.begin(IDENTITY)
        payload = dict(
            v=2,
            revision=0,
            token=intent.token,
            controller=intent.controller,
            child=None,
            helper_descendants=False,
        )
        with self.journal._connection() as connection:
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (self.journal._encode(IDENTITY, payload), IDENTITY),
            )
        legacy = self.journal.load(IDENTITY)
        self.assertTrue(legacy.legacy_network)
        self.assert_code("session_network_baseline_missing", lambda: self.journal.complete(legacy))
        with patch(
            "maskproxy_device.session_journal.boot_identity",
            return_value=("win-system-v1:1" if os.name == "nt" else "f" * 32),
        ):
            self.assert_code(
                "session_network_baseline_missing", lambda: self.journal.recover(IDENTITY)
            )
        self.assertEqual(self.journal.load(IDENTITY), legacy)
        self.assertTrue(self.journal.network_pending())

    def test_competing_network_identities_cannot_commit_parallel_baselines(self):
        workers = [
            subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--network-begin-once",
                    str(self.directory),
                    str(index),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for index in range(2)
        ]
        try:
            deadline = time.monotonic() + 8
            while not all(
                (self.directory / ("ready-" + str(index))).exists() for index in range(2)
            ):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            (self.directory / "start").write_text("go")
            results = []
            for worker in workers:
                output, error = worker.communicate(timeout=8)
                self.assertEqual(worker.returncode, 0, error.decode(errors="replace"))
                results.append(json.loads(output))
            self.assertEqual(sum(value.get("created", False) for value in results), 1)
            self.assertEqual(
                [value["error"] for value in results if "error" in value],
                ["network_recovery_required"],
            )
            self.assertTrue(self.journal.network_pending())
        finally:
            for worker in workers:
                if worker.poll() is None:
                    worker.kill()  # Exact owned Popen fixture only.
                worker.communicate(timeout=5)

    def test_competing_process_begins_commit_exactly_one_durable_intent(self):
        workers = [
            subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--begin-once",
                    str(self.directory),
                    str(index),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for index in range(2)
        ]
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if all((self.directory / ("ready-" + str(index))).exists() for index in range(2)):
                    break
                time.sleep(0.01)
            self.assertTrue(
                all((self.directory / ("ready-" + str(index))).exists() for index in range(2))
            )
            (self.directory / "start").write_text("go")
            results = []
            for worker in workers:
                output, error = worker.communicate(timeout=8)
                self.assertEqual(worker.returncode, 0, error.decode(errors="replace"))
                results.append(json.loads(output))
            self.assertEqual(sum(value.get("created", False) for value in results), 1)
            self.assertEqual(
                [value["error"] for value in results if "error" in value],
                ["session_recovery_required"],
            )
            self.assertIsNotNone(self.journal.load(IDENTITY))
        finally:
            for worker in workers:
                if worker.poll() is None:
                    worker.kill()
                worker.communicate(timeout=5)

    def test_malformed_payload_is_not_cleared_or_replaced(self):
        intent = self.journal.begin(IDENTITY)
        with self.journal._connection() as connection:
            blob = self.journal._encode(
                IDENTITY,
                dict(
                    v=1,
                    revision=0,
                    token=intent.token,
                    controller=intent.controller,
                    child=None,
                    extra=True,
                ),
            )
            connection.execute("UPDATE profiles SET payload=? WHERE identity=?", (blob, IDENTITY))
        self.assert_code("invalid_session_journal", lambda: self.journal.load(IDENTITY))
        self.assert_code("invalid_session_journal", lambda: self.journal.begin(IDENTITY))
        with self.journal._connection() as connection:
            self.assertEqual(connection.execute("SELECT payload FROM profiles").fetchone()[0], blob)

    def test_private_v2_helper_policy_is_strict_and_legacy_windows_is_conservative(self):
        for value in (None, 0, 1, "true"):
            self.assert_code(
                "invalid_session_journal",
                lambda value=value: self.journal.begin(
                    IDENTITY,
                    helper_descendants=value,
                ),
            )
        intent = self.journal.begin(IDENTITY, helper_descendants=True)
        self.assertTrue(self.journal.load(IDENTITY).helper_descendants)
        legacy = dict(v=1, revision=0, token=intent.token, controller=intent.controller, child=None)
        with self.journal._connection() as connection:
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (
                    self.journal._encode(IDENTITY, legacy),
                    IDENTITY,
                ),
            )
        loaded = self.journal.load(IDENTITY)
        self.assertEqual(loaded.helper_descendants, os.name == "nt")
        if os.name != "nt":
            self.assert_code(
                "session_network_baseline_missing", lambda: self.journal.complete(loaded)
            )
            # Restore only this known model's pre-conversion v3 bytes; it never
            # created a child/input/network effect. This is no legacy migration.
            with self.journal._connection() as connection:
                connection.execute(
                    "UPDATE profiles SET payload=? WHERE identity=?",
                    (
                        self.journal._encode(
                            IDENTITY,
                            dict(
                                v=3,
                                revision=0,
                                token=intent.token,
                                controller=intent.controller,
                                child=None,
                                helper_descendants=True,
                                network_guard=None,
                            ),
                        ),
                        IDENTITY,
                    ),
                )
            loaded = self.journal.load(IDENTITY)
        self.journal.complete(loaded)  # This fixture never created a child.
        for value in (None, 0, 1, "true"):
            current = self.journal.begin(IDENTITY)
            invalid = dict(
                v=2,
                revision=0,
                token=current.token,
                controller=current.controller,
                child=None,
                helper_descendants=value,
            )
            with self.journal._connection() as connection:
                connection.execute(
                    "UPDATE profiles SET payload=? WHERE identity=?",
                    (
                        self.journal._encode(IDENTITY, invalid),
                        IDENTITY,
                    ),
                )
            self.assert_code("invalid_session_journal", lambda: self.journal.load(IDENTITY))
            # Exact test-only repair of deliberately corrupted data; no process
            # or native resource exists in this payload fixture.
            with self.journal._connection() as connection:
                connection.execute("DELETE FROM profiles WHERE identity=?", (IDENTITY,))

    def parent(self, mode):
        parent = subprocess.Popen(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--intent-parent",
                str(self.directory),
                mode,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        # Read only the bounded owned fixture line; the subprocess deadline also
        # bounds any failed readiness. File output is public process metadata.
        deadline = time.monotonic() + 8
        ready = self.directory / "parent-ready.json"
        while time.monotonic() < deadline:
            if ready.exists():
                try:
                    return parent, json.loads(ready.read_text())
                except (FileNotFoundError, ValueError):
                    pass
            if parent.poll() is not None:
                break
            time.sleep(0.01)
        intent = self.journal.load(IDENTITY)
        if intent is not None:
            terminate_record(intent.controller)
            if intent.child is not None:
                terminate_record(intent.child)
        else:
            parent.kill()
        _, error = parent.communicate(timeout=5)
        self.fail("Owned parent did not initialize: " + error.decode(errors="replace")[:1000])

    def test_controller_crash_does_not_clear_intent_and_exact_recovery_proves_child_exit(self):
        parent, data = self.parent("attached")
        watch = process_fixture.Watch(data["child"]["pid"])
        try:
            with self.assertRaises(ClientError) as busy:
                SessionLock(self.directory, IDENTITY)
            self.assertEqual(busy.exception.code, "session_busy")
            terminate_record(data["controller"])
            parent.communicate(timeout=5)
            self.assertTrue(watch.wait())
            self.assertIsNotNone(self.journal.load(IDENTITY))
            with SessionLock(self.directory, IDENTITY):
                self.assertTrue(self.journal.recover(IDENTITY))
            self.assertIsNone(self.journal.load(IDENTITY))
        finally:
            if parent.poll() is None:
                terminate_record(data["controller"])
            parent.communicate(timeout=5)
            watch.close()

    def test_crash_before_child_record_stays_uncertain_and_only_verified_boot_change_branch_clears(
        self,
    ):
        parent, data = self.parent("starting")
        try:
            terminate_record(data["controller"])
            parent.communicate(timeout=5)
            self.assert_code("session_spawn_uncertain", lambda: self.journal.recover(IDENTITY))
            self.assertIsNotNone(self.journal.load(IDENTITY))
            # Explicit branch fixture, not a real reboot or physical acceptance.
            with patch(
                "maskproxy_device.session_journal.boot_identity",
                return_value=("win-system-v1:1" if os.name == "nt" else "f" * 32),
            ):
                self.assertTrue(self.journal.recover(IDENTITY))
        finally:
            if parent.poll() is None:
                terminate_record(data["controller"])
            parent.communicate(timeout=5)

    def test_helper_capable_crash_keeps_intent_after_known_child_exit_until_boot_change(self):
        parent, data = self.parent("helpers")
        watchers = [process_fixture.Watch(data["child"]["pid"])]
        if data.get("grandchild") is not None:
            watchers.append(process_fixture.Watch(data["grandchild"]["pid"]))
        try:
            terminate_record(data["controller"])
            parent.communicate(timeout=5)
            self.assertTrue(all(watcher.wait() for watcher in watchers))
            record = self.journal.load(IDENTITY)
            self.assertTrue(record.helper_descendants)
            with SessionLock(self.directory, IDENTITY):
                self.assert_code(
                    "session_descendants_uncertain", lambda: self.journal.recover(IDENTITY)
                )
                self.assertEqual(self.journal.load(IDENTITY), record)
                # Explicit policy-branch fixture, never a real host reboot.
                with patch(
                    "maskproxy_device.session_journal.boot_identity",
                    return_value=("win-system-v1:1" if os.name == "nt" else "f" * 32),
                ):
                    self.assertTrue(self.journal.recover(IDENTITY))
            self.assertIsNone(self.journal.load(IDENTITY))
        finally:
            if parent.poll() is None:
                terminate_record(data["controller"])
            parent.communicate(timeout=5)
            for watcher in watchers:
                watcher.close()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in ("--begin-once", "--network-begin-once"):
        directory, index = Path(sys.argv[2]), sys.argv[3]
        (directory / ("ready-" + index)).write_text("ready")
        deadline = time.monotonic() + 8
        while not (directory / "start").exists():
            if time.monotonic() >= deadline:
                raise RuntimeError("Concurrent fixture start timeout")
            time.sleep(0.01)
        try:
            network = sys.argv[1] == "--network-begin-once"
            SessionJournal(directory).begin(
                ("b2" * 32 if index == "1" else IDENTITY) if network else IDENTITY,
                network_baseline=network_baseline() if network else None,
            )
            print(json.dumps(dict(created=True)))
        except ClientError as error:
            print(json.dumps(dict(error=error.code)))
    elif len(sys.argv) == 4 and sys.argv[1] == "--intent-parent":
        # Publish only after the durable begin/attach returned; no private data.
        directory, mode = Path(sys.argv[2]), sys.argv[3]
        journal = SessionJournal(directory)
        with SessionLock(directory, IDENTITY):
            intent = journal.begin(IDENTITY, helper_descendants=mode == "helpers")
            child = (
                GuardedProcess(
                    child_fixture.command(
                        "tree" if mode == "helpers" and os.name == "nt" else "block", directory
                    )
                )
                if mode in {"attached", "helpers"}
                else None
            )
            if child is not None:
                intent = journal.attach(intent, child)
            pending = directory / "parent-ready.tmp"
            grandchild = (
                child_fixture.wait_file(directory / "grandchild.json")
                if mode == "helpers" and os.name == "nt"
                else None
            )
            pending.write_text(
                json.dumps(
                    dict(controller=intent.controller, child=intent.child, grandchild=grandchild)
                )
            )
            os.replace(pending, directory / "parent-ready.json")
            while True:
                time.sleep(1)
    else:
        unittest.main()
