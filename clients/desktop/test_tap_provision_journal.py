"""Strict installer history/schema and actual private storage, no device installation."""

import copy
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from maskproxy_device import tap_provision_journal as journal
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.windows_driver_package import FILES
from maskproxy_device.windows_driver_selection import PROVIDER


def package_report():
    facts = {name: dict(size=size, sha256=digest) for name, (size, digest) in FILES.items()}
    facts["published"] = facts["OemVista.inf"].copy()
    return dict(
        **{"return": 1, "error": 0},
        destination=r"C:\Windows\INF\oem6.inf",
        repository=r"C:\Windows\System32\DriverStore\FileRepository\fixture\OemVista.inf",
        files=facts,
    )


def native_data(instance):
    return (
        dict(
            instance=instance,
            guid="{11111111-2222-3333-4444-555555555555}",
            hardware=["tap0901"],
            service="tap0901",
        ),
        dict(
            inf="oem6.inf",
            version="9.27.0.0",
            provider=PROVIDER,
            inf_sha256=FILES["OemVista.inf"][1],
            image_sha256=FILES["tap0901.sys"][1],
        ),
        {"return": 0, "status": 8, "problem": 0},
    )


def completed_value():
    controller = dict(
        pid=201,
        boot="win-system-v1:1234567890",
        start="1",
        owner="fixture-owner",
        executable=str(Path(sys.executable).resolve()),
    )
    worker = dict(controller, pid=controller["pid"] + 1)
    token = "a" * 32
    instance = "ROOT\\MASKPROXYTAP\\" + token.upper()
    device, driver, status = native_data(instance)
    return dict(
        v=1,
        sequence=1,
        revision=9,
        token=token,
        phase="retired",
        controller=controller,
        worker=worker,
        source=str(Path(__file__).resolve().parent),
        sdk_sha256="b" * 64,
        package=package_report(),
        instance=instance,
        registration_attempted=True,
        registration={"return": 1, "error": 0},
        installation={"return": 1, "error": 0, "reboot": 0},
        device=device,
        driver=driver,
        native_status=status,
        context_closed=True,
        reason="",
        helper_retired=True,
    )


class SchemaTests(unittest.TestCase):
    def test_ready_requires_full_native_evidence_and_is_only_a_snapshot(self):
        value = completed_value()
        entry = journal._entry(9, value)
        self.assertTrue(entry.ready)
        self.assertFalse(entry.permits_new_operation)
        changed = entry.value()
        changed["driver"]["provider"] = "changed caller copy"
        self.assertEqual(entry.value()["driver"]["provider"], PROVIDER)

    def test_false_zero_and_reboot_never_become_ready_or_retryable(self):
        for kind in (
            "register-zero",
            "install-zero",
            "reboot",
            "missing-driver",
            "problem",
            "not-started",
        ):
            value = completed_value()
            value["reason"] = "verification_failed"
            if kind == "register-zero":
                value.update(
                    registration={"return": 0, "error": 0},
                    installation=None,
                    device=None,
                    driver=None,
                    native_status=None,
                )
            elif kind == "install-zero":
                value["installation"]["return"] = 0
                value.update(device=None, driver=None, native_status=None)
            elif kind == "reboot":
                value["installation"]["reboot"] = 1
            elif kind == "missing-driver":
                value["driver"] = None
            elif kind == "problem":
                value["native_status"]["problem"] = 1
            else:
                value["native_status"]["status"] = 0
            with self.subTest(kind=kind):
                entry = journal._entry(9, value)
                self.assertFalse(entry.ready)
                self.assertFalse(entry.permits_new_operation)

    def test_only_retired_closed_known_no_registration_allows_new_operation(self):
        value = completed_value()
        value.update(
            registration_attempted=False,
            registration=None,
            installation=None,
            device=None,
            driver=None,
            native_status=None,
            reason="candidate_unavailable",
        )
        self.assertTrue(journal._entry(9, value).permits_new_operation)
        for key, replacement in (
            ("context_closed", False),
            ("helper_retired", False),
            ("registration_attempted", True),
            ("reason", "verification_failed"),
        ):
            changed = copy.deepcopy(value)
            changed[key] = replacement
            with self.subTest(key=key):
                try:
                    entry = journal._entry(9, changed)
                except ClientError:
                    pass
                else:
                    self.assertFalse(entry.permits_new_operation)

    def test_boolean_ranges_unknown_fields_and_inconsistent_phases_refuse(self):
        for key, replacement in (
            ("v", True),
            ("sequence", 0),
            ("sequence", 9),
            ("revision", True),
            ("phase", "reset"),
            ("source", "relative"),
            ("sdk_sha256", "f" * 63),
            ("token", "a" * 31),
            ("registration_attempted", 1),
            ("helper_retired", 1),
            ("instance", r"ROOT\OTHER\INSTANCE"),
            ("extra", 1),
        ):
            value = completed_value()
            value[key] = replacement
            with self.subTest(key=key), self.assertRaises(ClientError):
                journal._entry(9, value)

    def test_false_native_flags_and_uncertain_cm_fields_are_not_coerced(self):
        for key, replacement in (
            ("registration", {"return": True, "error": 0}),
            ("installation", {"return": 1, "error": False, "reboot": 0}),
            ("installation", {"return": 1, "error": 5, "reboot": 0}),
            ("installation", {"return": 1, "error": 0, "reboot": True}),
            ("native_status", {"return": False, "status": 8, "problem": 0}),
            ("native_status", {"return": 1, "status": 0, "problem": 0}),
            ("native_status", {"return": 0, "status": None, "problem": None}),
        ):
            value = completed_value()
            value[key] = replacement
            with self.subTest(key=key), self.assertRaises(ClientError):
                journal._entry(9, value)

    def test_unknown_cm_return_preserved_with_no_success_claim(self):
        value = completed_value()
        value.update(
            reason="verification_failed",
            native_status={"return": 13, "status": None, "problem": None},
        )
        entry = journal._entry(9, value)
        self.assertFalse(entry.ready)
        self.assertEqual(entry.value()["native_status"]["return"], 13)

    def test_duplicate_nonfinite_deep_and_oversized_frames_refuse(self):
        for raw in (b'{"v":1,"v":2}', b'{"x":NaN}', b"[" * 2000, b"x" * (journal.LIMIT + 1)):
            with self.subTest(size=len(raw)), self.assertRaises(ClientError):
                journal.decode(raw)


def safe_environment():
    if os.name != "nt":
        return True
    try:
        private_directory(Path(tempfile.gettempdir()).resolve())
        return True
    except ClientError:
        return False


@unittest.skipUnless(safe_environment(), "Existing temp ancestors are unsafe; no ACL repair")
class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="tap-history-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.store = journal.TapProvisionJournal.open(self.root, create=True)
        self.source = self.root / "source"

    def begin(self):
        return self.store.begin(self.source, package_report(), "b" * 64)

    def attached(self):
        expected = self.begin()
        child = GuardedProcess(
            [sys._base_executable, "-I", "-c", "import sys;sys.stdin.buffer.read()"]
        )
        self.addCleanup(child.close)
        return self.store.attach(expected, child), child

    def terminal_no_registration(self):
        expected, child = self.attached()
        with patch.object(journal, "process_identity", return_value=expected.value()["worker"]):
            allocated = self.store.advance(expected, "allocating")
            reported = self.store.advance(
                allocated, "reported", reason="allocation_failed", context_closed=True
            )
        child.write_input(b"declared fixture, no native device work")
        deadline = time.monotonic() + 5
        while child.poll() is None:
            if time.monotonic() > deadline:
                raise AssertionError("Owned fixture exit missing")
            time.sleep(0.01)
        child.close()
        return self.store.retire(reported, child)

    def test_full_sync_reopen_and_pending_never_replaced(self):
        expected = self.begin()
        self.assertEqual(journal.TapProvisionJournal.open(self.root).load(), expected)
        with self.store._connection() as connection:
            self.assertEqual(connection.execute("PRAGMA synchronous").fetchone(), (2,))
        with self.assertRaises(ClientError):
            self.begin()
        self.assertEqual(self.store.load(), expected)

    def test_concurrent_begin_has_exactly_one_durable_winner(self):
        def start(_index):
            try:
                return self.begin()
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            values = list(pool.map(start, range(4)))
        winners = [value for value in values if value is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.store.load(), winners[0])

    def test_exact_worker_cas_and_immutable_advance_replay(self):
        attached, _child = self.attached()
        with self.assertRaises(ClientError):
            self.store.advance(attached, "allocating")
        with patch.object(journal, "process_identity", return_value=attached.value()["worker"]):
            allocated = self.store.advance(attached, "allocating")
            self.assertEqual(self.store.advance(attached, "allocating"), allocated)
            with self.assertRaises(ClientError):
                self.store.advance(
                    attached, "reported", reason="allocation_failed", context_closed=True
                )
            with self.assertRaises(ClientError):
                self.store.advance(allocated, "prepared")
        self.assertEqual(self.store.load(), allocated)

    def test_known_no_registration_keeps_history_and_explicit_new_identity(self):
        previous = self.terminal_no_registration()
        self.assertTrue(previous.permits_new_operation)
        current = self.begin()
        self.assertEqual(current.value()["sequence"], 2)
        self.assertNotEqual(current.value()["token"], previous.value()["token"])
        self.assertEqual(self.store.history(), (previous, current))
        with self.assertRaises(ClientError):
            self.begin()
        self.assertEqual(self.store.history(), (previous, current))

    def test_registration_attempt_never_allows_another_operation(self):
        attached, _child = self.attached()
        with patch.object(journal, "process_identity", return_value=attached.value()["worker"]):
            allocating = self.store.advance(attached, "allocating")
            allocated = self.store.advance(allocating, "allocated")
            calling = self.store.advance(allocated, "register_calling")
            with self.assertRaises(ClientError):
                self.store.advance(
                    calling, "reported", reason="registration_failed", context_closed=True
                )
            returned = self.store.advance(
                calling, "register_returned", registration={"return": 0, "error": 0}
            )
            reported = self.store.advance(
                returned, "reported", reason="registration_failed", context_closed=True
            )
            self.assertFalse(reported.permits_new_operation)
        with self.assertRaises(ClientError):
            self.begin()
        self.assertEqual(self.store.load(), reported)

    def test_history_capacity_keeps_all_old_immutable_results(self):
        previous = []
        for _index in range(journal.MAX_OPERATIONS):
            previous.append(self.terminal_no_registration())
        before = self.store.history()
        self.assertEqual(before, tuple(previous))
        with self.assertRaises(ClientError) as result:
            self.begin()
        self.assertEqual(result.exception.code, "tap_provision_capacity")
        self.assertEqual(self.store.history(), before)

    def test_modified_expected_and_foreign_owner_refuse(self):
        expected = self.begin()
        value = expected.value()
        value["sdk_sha256"] = "c" * 64
        changed = replace(expected, payload=journal.canonical(value))
        with self.assertRaises(ClientError), self.store._connection() as connection:
            self.store._current(connection, changed)
        value = expected.value()
        value["controller"]["pid"] += 1
        foreign = journal._entry(expected.revision, value)
        with self.assertRaises(ClientError):
            self.store.actor(foreign)

    def test_transaction_interrupt_rolls_back_and_corrupt_schema_is_not_reset(self):
        expected = self.begin()
        with self.assertRaises(KeyboardInterrupt), self.store._connection() as connection:
            connection.execute("DELETE FROM profiles")
            raise KeyboardInterrupt("declared pre-commit cut")
        self.assertEqual(self.store.load(), expected)
        connection = sqlite3.connect(self.store.path)
        try:
            with connection:
                connection.execute("PRAGMA application_id=1")
        finally:
            connection.close()
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            journal.TapProvisionJournal.open(self.root)
        self.assertEqual(self.store.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
