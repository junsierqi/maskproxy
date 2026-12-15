"""Private SQLite/native-child fixtures, not actual VPN or host reboot proof."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

import test_state as state_fixture
from maskproxy_device import windows_network_journal as module
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.process_identity import boot_identity
from maskproxy_device.session_journal import SessionJournal
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.windows_adapter import WindowsAdapter
from test_windows_network_state import observation

IDENTITY, OTHER = "a1" * 32, "b2" * 32


def baseline():
    value = observation()
    value["boot"] = value["dns"]["boot"] = boot_identity()
    return value


def stores(root):
    sessions = SessionJournal(root)
    adapters = WindowsAdapter.open_journal(root)
    return sessions, adapters, module.WindowsNetworkJournal(root, sessions, adapters)


@unittest.skipUnless(os.name == "nt", "Windows DPAPI and exact native Job guard fixtures")
class JournalTests(unittest.TestCase):
    def setUp(self):
        if not state_fixture.windows_environment_safe():
            self.skipTest("Unsafe host fixture ancestors; no ACL repair")
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-win-network-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name).resolve() / "private", create=True)
        self.sessions = SessionJournal(self.root, initialize=True)
        self.adapters = WindowsAdapter.open_journal(self.root)
        self.journal = module.WindowsNetworkJournal.open(self.root, self.sessions, self.adapters)
        self.verify_patch = patch.object(module.windows_network_state, "verify")
        self.verify = self.verify_patch.start()
        self.addCleanup(self.verify_patch.stop)

    def assert_code(self, code, operation):
        with self.assertRaises(ClientError) as error:
            operation()
        self.assertEqual(error.exception.code, code)
        return error.exception

    def prepared(self):
        guard = self.journal.begin(IDENTITY, baseline())
        session = self.sessions.begin(IDENTITY, helper_descendants=True)
        guard = self.journal.bind_session(guard, session)
        return guard, session

    def child(self, guard, session, source="import sys;sys.stdin.buffer.read()", *, normal=True):
        child = GuardedProcess([sys.executable, "-c", source])
        self.addCleanup(child.close)
        self.journal.remember_child(guard, child)
        session = self.sessions.attach(session, child)
        child.write_input(b"fixture")
        if normal:
            deadline = time.monotonic() + 5
            while child.poll() is None:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
        child.close()
        return child, session

    def orphan(self, mode):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--orphan", str(self.root), mode],
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertTrue(json.loads(result.stdout)["created"])
        return self.journal.load(IDENTITY)

    def test_first_guard_is_durable_before_resource_intents_and_blocks_other_profile(self):
        guard = self.journal.begin(IDENTITY, baseline())
        self.assertEqual(self.journal.load(IDENTITY), guard)
        self.assertIsNone(self.sessions.load(IDENTITY))
        self.assertIsNone(self.adapters.load(IDENTITY))
        self.assert_code("network_recovery_required", lambda: self.journal.begin(OTHER, baseline()))
        self.assert_code("network_recovery_required", self.journal.require_clear)
        self.verify.assert_not_called()

    def test_missing_or_wrong_boot_baseline_never_creates_a_guard(self):
        for value in ({}, {**baseline(), "boot": "a" * 32}):
            with self.assertRaises(ClientError):
                self.journal.begin(IDENTITY, value)
        self.assertFalse(self.journal.pending())

    def test_before_effect_encode_failure_commits_no_guard_or_related_intent(self):
        with patch.object(self.journal, "_encode", side_effect=OSError("fixture disk")):
            with self.assertRaises(ClientError):
                self.journal.begin(IDENTITY, baseline())
        self.assertFalse(self.journal.pending())
        self.assertFalse(self.sessions.any_pending())
        self.assertFalse(self.adapters.any_pending())

    def test_session_affiliation_and_stale_revision_are_exact(self):
        guard = self.journal.begin(IDENTITY, baseline())
        session = self.sessions.begin(IDENTITY, helper_descendants=True)
        current = self.journal.bind_session(guard, session)
        self.assertEqual(current.session_token, session.token)
        self.assert_code(
            "windows_network_journal_conflict", lambda: self.journal.bind_session(guard, session)
        )
        self.assertEqual(self.journal.load(IDENTITY), current)
        with self.assertRaises(ClientError):
            self.journal.bind_session(current, replace(session, token="f" * 32))

    def test_actual_normal_job_receipt_precedes_session_and_final_guard_clear(self):
        guard, session = self.prepared()
        child, session = self.child(guard, session)
        retired = self.journal.retire(guard, child, None)
        self.assertEqual(retired.retirement["kind"], "normal")
        self.assertIsNotNone(self.sessions.load(IDENTITY))
        self.verify.assert_not_called()
        self.sessions.complete(session, child)
        self.assertTrue(self.journal.pending())
        self.journal.complete(retired)
        self.verify.assert_called_once_with(retired.baseline, allow_new_boot=False)
        self.assertFalse(self.journal.pending())

    def test_exact_adapter_affiliation_is_durable_before_model_create_and_normal_remove(self):
        guard, session = self.prepared()
        model = self.root / "model-device.json"
        resource = WindowsAdapter(
            self.root,
            IDENTITY,
            _worker_command=lambda _request: [
                sys.executable,
                str(Path(__file__).with_name("windows_adapter_fixture.py")),
                "--model-worker",
                "normal",
                str(model),
            ],
        )
        self.addCleanup(resource.close)
        self.journal.remember_adapter(guard, resource)

        def affiliate(prepared):
            nonlocal guard
            self.assertFalse(model.exists())
            guard = self.journal.bind_adapter(guard, resource, prepared)
            self.assertEqual(self.journal.load(IDENTITY).adapter_link["token"], prepared.token)

        resource.create(before_mutation=affiliate)
        self.assertTrue(model.exists())
        resource.close()
        self.assertTrue(resource.network_writers_retired)
        retired = self.journal.retire(guard, None, resource)
        self.sessions.complete(session)
        self.journal.complete(retired)
        self.assertFalse(self.journal.pending())

    def test_forced_or_nonzero_job_close_cannot_manufacture_retirement(self):
        for source, normal in (
            ("import time;time.sleep(30)", False),
            ("import sys;sys.exit(7)", True),
        ):
            with self.subTest(source=source):
                # Separate private root per case; model data is not forgiven.
                directory = private_directory(self.root / ("case-" + str(normal)), create=True)
                sessions = SessionJournal(directory, initialize=True)
                adapters = WindowsAdapter.open_journal(directory)
                journal = module.WindowsNetworkJournal.open(directory, sessions, adapters)
                guard = journal.begin(IDENTITY, baseline())
                session = sessions.begin(IDENTITY, helper_descendants=True)
                guard = journal.bind_session(guard, session)
                child = GuardedProcess(
                    [sys.executable, "-c", "import sys;sys.stdin.buffer.read();" + source]
                )
                self.addCleanup(child.close)
                journal.remember_child(guard, child)
                session = sessions.attach(session, child)
                child.write_input(b"fixture")
                if normal:
                    deadline = time.monotonic() + 5
                    while child.poll() is None:
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                child.close()
                self.assertTrue(child.closed)
                self.assert_code(
                    "windows_writer_retirement_uncertain",
                    lambda journal=journal, guard=guard, child=child: journal.retire(
                        guard, child, None
                    ),
                )
                self.assertEqual(journal.load(IDENTITY), guard)
                self.assertEqual(sessions.load(IDENTITY), session)
        self.verify.assert_not_called()

    def test_different_closed_child_cannot_be_substituted_for_tracked_owner(self):
        guard, session = self.prepared()
        child, session = self.child(guard, session)
        other = GuardedProcess([sys.executable, "-c", "pass"])
        self.addCleanup(other.close)
        other.close()
        with self.assertRaises(ClientError):
            self.journal.retire(guard, other, None)
        self.assertEqual(self.journal.load(IDENTITY), guard)
        self.assertIsNotNone(self.sessions.load(IDENTITY))

    def test_receipt_encode_failure_retains_unretired_row_and_core_intent(self):
        guard, session = self.prepared()
        child, session = self.child(guard, session)
        with patch.object(self.journal, "_encode", side_effect=OSError("fixture disk")):
            with self.assertRaises(ClientError):
                self.journal.retire(guard, child, None)
        self.assertEqual(self.journal.load(IDENTITY), guard)
        self.assertEqual(self.sessions.load(IDENTITY), session)

    def test_dirty_view_after_actual_retirement_keeps_last_marker_and_original_reader_owner(self):
        guard, session = self.prepared()
        child, session = self.child(guard, session)
        retired = self.journal.retire(guard, child, None)
        self.sessions.complete(session, child)
        error = ClientError("windows_network_changed", "Fixture changed view.")
        error.cleanup_owner = object()
        self.verify.side_effect = error
        with self.assertRaises(ClientError) as caught:
            self.journal.complete(retired)
        self.assertIs(caught.exception, error)
        self.assertIs(caught.exception.cleanup_owner, error.cleanup_owner)
        self.assertEqual(self.journal.load(IDENTITY), retired)
        self.assertIsNone(self.sessions.load(IDENTITY))
        self.assert_code("network_recovery_required", self.journal.require_clear)
        self.verify.side_effect = None
        self.journal.complete(retired)
        self.assertFalse(self.journal.pending())

    def test_guardless_legacy_windows_session_is_preserved_before_process_or_device_work(self):
        session = self.sessions.begin(IDENTITY, helper_descendants=True)
        with patch.object(module, "ProcessReference") as reference:
            self.assert_code(
                "windows_network_baseline_missing", lambda: self.journal.recover(IDENTITY, None)
            )
        reference.assert_not_called()
        self.verify.assert_not_called()
        self.assertEqual(self.sessions.load(IDENTITY), session)

    def test_live_creating_controller_cannot_be_recovered_even_with_equal_mock_view(self):
        guard = self.journal.begin(IDENTITY, baseline())
        self.assert_code(
            "windows_network_owner_alive", lambda: self.journal.recover(IDENTITY, None)
        )
        self.verify.assert_not_called()
        self.assertEqual(self.journal.load(IDENTITY), guard)

    def test_actual_dead_controller_without_receipt_stays_uncertain_same_boot(self):
        guard = self.orphan("begin-only")
        self.assert_code(
            "windows_writer_retirement_uncertain", lambda: self.journal.recover(IDENTITY, None)
        )
        self.verify.assert_not_called()
        self.assertEqual(self.journal.load(IDENTITY), guard)

    def test_legacy_boot_record_remains_readable_but_never_authorizes_old_pid_access(self):
        legacy, session = self.legacy_fixture()
        with patch.object(
            module, "ProcessReference", side_effect=AssertionError("old PID access")
        ) as reference:
            self.assert_code(
                "windows_legacy_restart_required", lambda: self.journal.recover(IDENTITY, None)
            )
            observed = self.journal.load(IDENTITY)
            self.assertEqual(observed.legacy_observed_boot, boot_identity())
            self.assertEqual(observed.revision, legacy.revision + 1)
            self.assert_code(
                "windows_legacy_restart_required", lambda: self.journal.recover(IDENTITY, None)
            )
        reference.assert_not_called()
        self.verify.assert_not_called()
        self.assertEqual(self.journal.load(IDENTITY), observed)
        self.assertEqual(self.sessions.load(IDENTITY), session)
        self.assertEqual(observed.baseline, legacy.baseline)
        self.assertIsNone(observed.retirement)
        self.assertIsNone(observed.recovery_owner)
        self.assertTrue(self.journal.pending())

    def legacy_fixture(self, *, session=True):
        guard, prior_session = (
            self.prepared() if session else (self.journal.begin(IDENTITY, baseline()), None)
        )
        payload = asdict(guard)
        del payload["identity"]
        del payload["legacy_observed_boot"]
        payload["v"] = 1
        payload["controller"]["boot"] = "a" * 32
        payload["baseline"]["boot"] = payload["baseline"]["dns"]["boot"] = "a" * 32
        # Explicit old DPAPI/SQLite fixture, never actual boot or host migration.
        with self.journal._connection() as connection:
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (self.journal._encode(IDENTITY, payload), IDENTITY),
            )
        if prior_session is not None:
            value = dict(
                v=4,
                revision=prior_session.revision,
                token=prior_session.token,
                controller=payload["controller"],
                # Fictitious prior child: every path must avoid its numeric PID.
                child=payload["controller"] | {"pid": 2147483000, "start": "1"},
                helper_descendants=True,
                pid_namespace=None,
                network_guard=None,
            )
            with self.sessions._connection() as connection:
                connection.execute(
                    "UPDATE profiles SET payload=? WHERE identity=?",
                    (self.sessions._encode(IDENTITY, value), IDENTITY),
                )
        return self.journal.load(IDENTITY), self.sessions.load(IDENTITY)

    def modeled_later_boot(self):
        import maskproxy_device.session_journal as session_module

        # Explicit lifetime-policy model. No physical restart is inferred.
        stack = ExitStack()
        native = module.process_identity

        def current(pid):
            return native(pid) | {"boot": "win-system-v1:1"}

        for target, name, value in (
            (module, "boot_identity", "win-system-v1:1"),
            (session_module, "boot_identity", "win-system-v1:1"),
        ):
            stack.enter_context(patch.object(target, name, return_value=value))
        stack.enter_context(patch.object(module, "process_identity", side_effect=current))
        for target, name in (
            (module, "ProcessReference"),
            (session_module, "ProcessReference"),
            (session_module, "terminate_record"),
        ):
            stack.enter_context(patch.object(target, name, side_effect=AssertionError("old PID")))
        return stack

    def observe_fixture(self):
        self.assert_code(
            "windows_legacy_restart_required", lambda: self.journal.recover(IDENTITY, None)
        )
        return self.journal.load(IDENTITY)

    def test_legacy_later_boot_retires_only_affiliated_session_then_checks_unchanged_baseline(self):
        legacy, _session = self.legacy_fixture()
        observed = self.observe_fixture()
        with self.modeled_later_boot():
            self.assertTrue(self.journal.recover(IDENTITY, None))
        self.assertIsNone(self.sessions.load(IDENTITY))
        self.assertIsNone(self.journal.load(IDENTITY))
        self.verify.assert_called_once_with(legacy.baseline, allow_new_boot=True)
        self.assertEqual(observed.baseline, legacy.baseline)

    def test_legacy_later_boot_full_state_mismatch_keeps_final_receipt_and_baseline(self):
        legacy, _session = self.legacy_fixture()
        observed = self.observe_fixture()
        self.verify.side_effect = ClientError("windows_network_changed", "fixture drift")
        with self.modeled_later_boot():
            self.assert_code(
                "windows_network_changed", lambda: self.journal.recover(IDENTITY, None)
            )
        pending = self.journal.load(IDENTITY)
        self.assertEqual(pending.baseline, legacy.baseline)
        self.assertEqual(pending.legacy_observed_boot, observed.legacy_observed_boot)
        self.assertEqual(pending.retirement["kind"], "after-boot")
        self.assertIsNone(self.sessions.load(IDENTITY))
        self.assertTrue(self.journal.pending())

    def test_legacy_observation_is_immutable_and_stale_write_cannot_replace_it(self):
        legacy, _session = self.legacy_fixture()
        observed = self.observe_fixture()
        self.assert_code(
            "windows_network_journal_conflict",
            lambda: self.journal._update(legacy, legacy_observed_boot=boot_identity()),
        )
        for value in (None, observed.legacy_observed_boot, "win-system-v1:2"):
            self.assert_code(
                "invalid_windows_network_journal",
                lambda value=value: self.journal._update(observed, legacy_observed_boot=value),
            )
        self.assertEqual(self.journal.load(IDENTITY), observed)

    def test_legacy_observation_concurrent_cas_commits_once(self):
        legacy, _session = self.legacy_fixture()
        current = module.process_identity(os.getpid())

        def attempt():
            try:
                self.journal.recover(IDENTITY, None)
            except ClientError as error:
                return error.code
            self.fail("observation must refuse")

        with (
            patch.object(self.journal, "load", return_value=legacy),
            patch.object(module, "process_identity", return_value=current),
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                codes = list(pool.map(lambda _: attempt(), range(2)))
        self.assertCountEqual(
            codes, ["windows_legacy_restart_required", "windows_network_journal_conflict"]
        )
        self.assertEqual(self.journal.load(IDENTITY).revision, legacy.revision + 1)

    def test_legacy_pending_adapter_or_wrong_session_affiliation_never_observes(self):
        legacy, session = self.legacy_fixture()
        with patch.object(self.adapters, "any_pending", return_value=True):
            self.assert_code(
                "windows_legacy_adapter_pending", lambda: self.journal.recover(IDENTITY, None)
            )
        for candidate in (
            replace(session, token="b" * 32),
            replace(session, version=3),
            replace(session, pid_namespace=[1, 2]),
            replace(session, network_guard={}),
            replace(session, helper_descendants=False),
        ):
            with patch.object(self.sessions, "load", return_value=candidate):
                self.assert_code(
                    "invalid_windows_network_journal", lambda: self.journal.recover(IDENTITY, None)
                )
        self.assertEqual(self.journal.load(IDENTITY), legacy)

    def test_legacy_observation_commits_before_cancellation_and_retry_never_retires(self):
        _legacy, session = self.legacy_fixture()
        original = KeyboardInterrupt()
        update = self.journal._update

        def interrupted(*args, **kwargs):
            update(*args, **kwargs)
            raise original

        with patch.object(self.journal, "_update", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt) as result:
                self.journal.recover(IDENTITY, None)
        self.assertIs(result.exception, original)
        observed = self.journal.load(IDENTITY)
        self.assertIsNotNone(observed.legacy_observed_boot)
        self.assert_code(
            "windows_legacy_restart_required", lambda: self.journal.recover(IDENTITY, None)
        )
        self.assertEqual(self.journal.load(IDENTITY), observed)
        self.assertEqual(self.sessions.load(IDENTITY), session)

    def test_legacy_recovery_crash_after_owner_claim_requires_another_epoch(self):
        _legacy, session = self.legacy_fixture()
        self.observe_fixture()
        with self.modeled_later_boot():
            with patch.object(self.sessions, "recover", side_effect=KeyboardInterrupt()):
                with self.assertRaises(KeyboardInterrupt):
                    self.journal.recover(IDENTITY, None)
            claimed = self.journal.load(IDENTITY)
            self.assertIsNotNone(claimed.recovery_owner)
            self.assertIsNone(claimed.retirement)
            self.assert_code(
                "windows_writer_retirement_uncertain", lambda: self.journal.recover(IDENTITY, None)
            )
        self.assertEqual(self.journal.load(IDENTITY), claimed)
        self.assertEqual(self.sessions.load(IDENTITY), session)

    def test_legacy_epoch_schema_rejects_missing_mixed_or_unknown_observations(self):
        legacy, _session = self.legacy_fixture()
        value = asdict(legacy)
        del value["identity"]
        value["v"] = 2
        missing = dict(value)
        del missing["legacy_observed_boot"]
        invalid = [missing, dict(value, v=1)]
        invalid.extend(
            dict(value, legacy_observed_boot=observation)
            for observation in (True, "", "a" * 32, "win-system-v1:0", "win-system-v2:1")
        )
        for payload in invalid:
            with self.assertRaises(ClientError):
                self.journal._decode(
                    IDENTITY, legacy.revision, self.journal._encode(IDENTITY, payload)
                )
        # A new-format controller cannot carry a legacy observation.
        current = module.process_identity(os.getpid())
        value["controller"] = current
        value["baseline"]["boot"] = value["baseline"]["dns"]["boot"] = current["boot"]
        value["legacy_observed_boot"] = current["boot"]
        with self.assertRaises(ClientError):
            self.journal._decode(IDENTITY, legacy.revision, self.journal._encode(IDENTITY, value))
        self.assertEqual(self.journal.load(IDENTITY), legacy)

    def test_legacy_observation_refuses_wrong_current_owner_without_mutation(self):
        legacy, _session = self.legacy_fixture()
        current = module.process_identity(os.getpid()) | {"owner": "S-1-5-18"}
        self.assertNotEqual(current["owner"], legacy.controller["owner"])
        with patch.object(module, "process_identity", return_value=current):
            self.assert_code(
                "invalid_windows_network_journal", lambda: self.journal.recover(IDENTITY, None)
            )
        self.assertEqual(self.journal.load(IDENTITY), legacy)

    def test_legacy_session_delegate_refuses_other_store_and_wrong_session(self):
        legacy, session = self.legacy_fixture()
        other = SessionJournal.__new__(SessionJournal)
        other.directory = self.root / "foreign"
        for store, candidate in (
            (other, session),
            (self.sessions, replace(session, token="b" * 32)),
        ):
            self.assert_code(
                "invalid_windows_network_journal",
                lambda store=store, candidate=candidate: self.journal.authorize_session(
                    store, candidate
                ),
            )
        self.assertEqual(self.journal.load(IDENTITY), legacy)

    def test_legacy_prior_recovery_owner_also_predates_the_observation_barrier(self):
        legacy, _session = self.legacy_fixture()
        payload = asdict(legacy)
        del payload["identity"]
        del payload["legacy_observed_boot"]
        payload["v"] = 1
        payload["recovery_owner"] = legacy.controller | {"boot": "b" * 32}
        with self.journal._connection() as connection:
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (self.journal._encode(IDENTITY, payload), IDENTITY),
            )
        self.observe_fixture()
        with self.modeled_later_boot():
            self.assertTrue(self.journal.recover(IDENTITY, None))
        self.assertIsNone(self.sessions.load(IDENTITY))
        self.assertIsNone(self.journal.load(IDENTITY))

    def test_legacy_saved_receipts_still_need_later_boot_and_exact_full_verification(self):
        for kind in ("normal", "after-boot"):
            with self.subTest(kind=kind):
                legacy, _session = self.legacy_fixture()
                payload = asdict(legacy)
                del payload["identity"]
                del payload["legacy_observed_boot"]
                payload["v"] = 1
                owner = legacy.controller
                if kind == "after-boot":
                    owner = legacy.controller | {"boot": "b" * 32}
                    payload["recovery_owner"] = owner
                payload["retirement"] = dict(kind=kind, owner=owner)
                with self.journal._connection() as connection:
                    connection.execute(
                        "UPDATE profiles SET payload=? WHERE identity=?",
                        (self.journal._encode(IDENTITY, payload), IDENTITY),
                    )
                self.observe_fixture()
                self.verify.assert_not_called()
                with self.modeled_later_boot():
                    self.assertTrue(self.journal.recover(IDENTITY, None))
                self.verify.assert_called_once_with(legacy.baseline, allow_new_boot=True)
                self.verify.reset_mock()
                self.assertIsNone(self.sessions.load(IDENTITY))
                self.assertIsNone(self.journal.load(IDENTITY))

    def test_verified_boot_branch_never_opens_or_signals_saved_old_process_ids(self):
        import maskproxy_device.session_journal as session_module

        guard, _session = self.prepared()
        new_boot = "win-system-v1:1"
        native_identity = module.process_identity

        def reboot_identity(pid):
            return {**native_identity(pid), "boot": new_boot}

        with (
            patch.object(module, "boot_identity", return_value=new_boot),
            patch.object(module, "process_identity", side_effect=reboot_identity),
            patch.object(session_module, "boot_identity", return_value=new_boot),
            patch.object(
                module, "ProcessReference", side_effect=AssertionError("old PID access")
            ) as reference,
            patch.object(
                session_module, "terminate_record", side_effect=AssertionError("old PID signal")
            ) as terminate,
        ):
            self.assertTrue(self.journal.recover(IDENTITY, None))
        reference.assert_not_called()
        terminate.assert_not_called()
        self.assertFalse(self.journal.pending())
        self.verify.assert_called_once_with(guard.baseline, allow_new_boot=True)
        # This explicitly injected policy branch is not a physical reboot.

    def test_recovery_attempt_is_durable_before_adapter_factory_and_same_boot_retry_refuses(self):
        import maskproxy_device.session_journal as session_module

        guard, _session = self.prepared()
        model = self.root / "recovery-model.json"
        resource = WindowsAdapter(
            self.root,
            IDENTITY,
            _worker_command=lambda _request: [
                sys.executable,
                str(Path(__file__).with_name("windows_adapter_fixture.py")),
                "--model-worker",
                "normal",
                str(model),
            ],
        )
        self.addCleanup(resource.close)
        self.journal.remember_adapter(guard, resource)

        def affiliate(prepared):
            nonlocal guard
            guard = self.journal.bind_adapter(guard, resource, prepared)

        resource.create(before_mutation=affiliate)
        new_boot = "win-system-v1:1"
        native_identity = module.process_identity

        def reboot_identity(pid):
            return {**native_identity(pid), "boot": new_boot}

        called = []

        def refuse(_identity):
            saved = self.journal.load(IDENTITY)
            self.assertEqual(saved.recovery_owner["boot"], new_boot)
            self.assertEqual(saved.adapter_link["token"], resource.intent.token)
            self.assertIsNone(saved.retirement)
            called.append(True)
            raise RuntimeError("fixture recovery factory failure")

        with (
            patch.object(module, "boot_identity", return_value=new_boot),
            patch.object(module, "process_identity", side_effect=reboot_identity),
            patch.object(session_module, "boot_identity", return_value=new_boot),
            patch.object(module, "ProcessReference", side_effect=AssertionError("old PID access")),
            patch.object(
                session_module, "terminate_record", side_effect=AssertionError("old PID signal")
            ),
        ):
            with self.assertRaises(RuntimeError):
                self.journal.recover(IDENTITY, refuse)
            pending = self.journal.load(IDENTITY)
            self.assert_code(
                "windows_writer_retirement_uncertain",
                lambda: self.journal.recover(IDENTITY, refuse),
            )
            self.assertEqual(self.journal.load(IDENTITY), pending)
        self.assertEqual(called, [True])
        self.verify.assert_not_called()

    def test_concurrent_different_profile_begin_commits_only_one_network_marker(self):
        children = [
            subprocess.Popen(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--race",
                    str(self.root),
                    identity,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for identity in (IDENTITY, OTHER)
        ]
        try:
            deadline = time.monotonic() + 8
            while not all(
                (self.root / ("ready-" + identity)).exists() for identity in (IDENTITY, OTHER)
            ):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            (self.root / "go").write_text("go", encoding="ascii")
            values = []
            for child in children:
                output, errors = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
                values.append(json.loads(output))
            self.assertEqual(sum(v.get("created") is True for v in values), 1)
            self.assertEqual(
                [v["error"] for v in values if "error" in v], ["network_recovery_required"]
            )
            self.assertEqual(sum(self.journal.load(i) is not None for i in (IDENTITY, OTHER)), 1)
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)

    def test_actual_durable_receipt_replays_after_creator_exit_before_session_delete(self):
        self.orphan("receipt-before-session-delete")
        self.assertIsNotNone(self.sessions.load(IDENTITY))
        self.assertTrue(self.journal.recover(IDENTITY, None))
        self.assertIsNone(self.sessions.load(IDENTITY))
        self.assertIsNone(self.journal.load(IDENTITY))
        self.assertFalse(self.journal.recover(IDENTITY, None))

    def test_dead_creator_retired_receipt_cannot_hide_dirty_network_on_explicit_recover(self):
        guard = self.orphan("receipt-only")
        error = ClientError("windows_network_changed", "Fixture changed view.")
        self.verify.side_effect = error
        with self.assertRaises(ClientError) as caught:
            self.journal.recover(IDENTITY, None)
        self.assertIs(caught.exception, error)
        self.assertEqual(self.journal.load(IDENTITY), guard)
        self.verify.side_effect = None
        self.assertTrue(self.journal.recover(IDENTITY, None))

    def test_foreign_root_guard_cannot_authorize_a_core_intent(self):
        self.orphan("receipt-before-session-delete")
        other = private_directory(self.root / "other", create=True)
        sessions = SessionJournal(other, initialize=True)
        with self.assertRaises(ClientError):
            self.journal.authorize_session(sessions, self.sessions.load(IDENTITY))
        self.assertIsNotNone(self.sessions.load(IDENTITY))

    def test_changed_saved_row_during_verification_is_not_deleted(self):
        guard, session = self.prepared()
        retired = self.journal.retire(guard, None, None)
        self.sessions.complete(session)
        changed = None

        def concurrent(_baseline, **_kwargs):
            nonlocal changed
            changed = self.journal._update(retired, retirement=retired.retirement)

        self.verify.side_effect = concurrent
        self.assert_code("windows_network_journal_conflict", lambda: self.journal.complete(retired))
        self.assertEqual(self.journal.load(IDENTITY), changed)

    def test_malformed_saved_links_and_retirement_types_refuse_without_os_calls(self):
        guard = self.journal.begin(IDENTITY, baseline())
        from dataclasses import asdict

        value = asdict(guard)
        del value["identity"]
        del value["legacy_observed_boot"]
        value["v"] = 1
        for change in (
            {"v": True},
            {"session_token": "bad"},
            {"adapter_link": {}},
            {"retirement": True},
            {"recovery_owner": guard.controller},
            {"retirement": {"kind": "after-boot", "owner": guard.controller}},
        ):
            blob = self.journal._encode(IDENTITY, {**value, **change})
            with self.assertRaises(ClientError):
                self.journal._decode(IDENTITY, guard.revision, blob)
        self.assertEqual(self.journal.load(IDENTITY), guard)


def orphan(root, mode):
    sessions, _adapters, journal = stores(root)
    guard = journal.begin(IDENTITY, baseline())
    if mode != "begin-only":
        session = sessions.begin(IDENTITY, helper_descendants=True)
        guard = journal.bind_session(guard, session)
        journal.retire(guard, None, None)
        if mode == "receipt-only":
            sessions.complete(session)
    print(json.dumps(dict(created=True)), flush=True)


def race(root, identity):
    # The parent already initialized the schemas; race only the intended
    # network-marker transaction, not the separate database-creation lease.
    sessions, adapters = SessionJournal(root), module.AdapterJournal(root)
    journal = module.WindowsNetworkJournal(root, sessions, adapters)
    (root / ("ready-" + identity)).write_text("ready", encoding="ascii")
    deadline = time.monotonic() + 8
    while not (root / "go").exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("fixture start barrier")
        time.sleep(0.01)
    try:
        journal.begin(identity, baseline())
        result = dict(created=True)
    except ClientError as error:
        result = dict(error=error.code)
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--orphan":
        orphan(Path(sys.argv[2]), sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "--race":
        race(Path(sys.argv[2]), sys.argv[3])
    else:
        unittest.main()
