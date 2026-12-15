"""Strict driver history with actual private storage; no native installation."""

import os
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import driver_stage_fixture as fixture
from maskproxy_device import driver_stage_journal as journal
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.vpn_process import GuardedProcess


class SchemaTests(unittest.TestCase):
    def test_false_zero_or_already_exists183_cannot_claim_available(self):
        report = fixture.public_report()
        self.assertTrue(journal.available(report))
        for error in (0, 5, 183):
            with self.subTest(error=error):
                self.assertFalse(journal.available(dict(report, **{"return": 0, "error": error})))
        self.assertTrue(journal.available(dict(report, **{"return": 0, "error": 80})))

    def test_missing_hash_wrong_path_or_wrong_file_fact_is_not_availability(self):
        for kind in ("missing", "wrong-hash", "path"):
            report = fixture.public_report()
            if kind == "missing":
                report["files"]["tap0901.cat"] = None
            elif kind == "wrong-hash":
                report["files"]["tap0901.sys"]["sha256"] = "0" * 64
            else:
                report["repository"] = r"C:\other\OemVista.inf"
            with self.subTest(kind=kind):
                self.assertFalse(journal.available(report))

    def test_duplicate_nan_deep_and_oversized_json_refuse(self):
        for raw in (b'{"v":1,"v":2}', b'{"x":NaN}', b"[" * 2000, b"x" * (journal.LIMIT + 1)):
            with self.subTest(size=len(raw)), self.assertRaises(ClientError):
                journal.decode(raw)

    def test_report_types_ranges_and_unknown_fields_refuse(self):
        for key, value in (
            ("return", True),
            ("return", 2**31),
            ("error", False),
            ("error", -1),
            ("destination", "x\0y"),
            ("repository", r"\\server\share\OemVista.inf"),
            ("extra", 1),
        ):
            report = fixture.public_report()
            report[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ClientError):
                journal.validate_report(report)


def safe_environment():
    if os.name != "nt":
        return True
    try:
        private_directory(Path(tempfile.gettempdir()).resolve())
        return True
    except ClientError:
        return False


@unittest.skipUnless(
    safe_environment(), "Existing Windows temp ancestors are unsafe; no ACL repair"
)
class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="driver-journal-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.store = journal.DriverStageJournal.open(self.root, create=True)
        self.source = self.root / "source"

    def begin(self):
        return self.store.begin(str(self.source))

    def bound(self):
        expected = self.begin()
        child = GuardedProcess(
            [sys._base_executable, "-I", "-c", "import sys;sys.stdin.buffer.read()"]
        )
        self.addCleanup(child.close)
        return self.store.attach(expected, child), child

    def worker_identity(self, entry):
        return patch.object(journal, "process_identity", return_value=entry.value()["worker"])

    def test_full_sync_reopen_exact_begin_and_capacity_pending(self):
        entry = self.begin()
        reopened = journal.DriverStageJournal.open(self.root)
        self.assertEqual(reopened.load(), entry)
        with self.assertRaises(ClientError):
            self.begin()
        with self.store._connection() as connection:
            self.assertEqual(connection.execute("PRAGMA synchronous").fetchone(), (2,))

    def test_concurrent_begin_has_exactly_one_durable_winner(self):
        def begin(_index):
            try:
                return self.store.begin(str(self.source))
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(begin, range(4)))
        winners = [value for value in results if value is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.store.load(), winners[0])

    def test_attach_and_calling_require_current_exact_worker(self):
        entry, _child = self.bound()
        self.assertEqual(entry.revision, 1)
        with self.assertRaises(ClientError):
            self.store.start(entry)
        with self.worker_identity(entry):
            calling = self.store.start(entry)
            self.store.assert_worker(calling)
            with self.assertRaises(ClientError):
                self.store.start(entry)
        self.assertEqual(self.store.load(), calling)

    def test_report_exact_replay_conflict_and_unknown_retained(self):
        attached, _child = self.bound()
        with self.worker_identity(attached):
            calling = self.store.start(attached)
            report = fixture.public_report()
            current = self.store.report(calling, report)
            self.assertEqual(self.store.report(calling, report), current)
            changed = dict(report, **{"return": 0, "error": 80})
            with self.assertRaises(ClientError):
                self.store.report(calling, changed)
        self.assertEqual(self.store.load(), current)
        with self.assertRaises(ClientError):
            self.begin()

    def test_stale_modified_entry_and_foreign_creator_refuse(self):
        entry = self.begin()
        modified = entry.value()
        modified["source"] = str(self.root / "other")
        bad = replace(entry, payload=journal.canonical(modified))
        with self.assertRaises(ClientError):
            with self.store._connection() as connection:
                self.store._current(connection, bad)
        foreign = entry.value()
        foreign["controller"]["owner"] = "foreign-owner"
        bad = replace(entry, payload=journal.canonical(foreign))
        with self.assertRaises(ClientError):
            self.store._actor(bad)
        self.assertEqual(self.store.load(), entry)

    def test_interrupt_before_commit_rolls_back_without_replacing_file(self):
        with patch.object(self.store, "_decode", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.begin()
        self.assertIsNone(self.store.load())
        self.assertEqual(self.begin().revision, 0)

    def test_corrupt_schema_or_wrong_application_refuses_without_reset(self):
        with closing(sqlite3.connect(self.store.path)) as connection:
            connection.execute("PRAGMA application_id=12")
            connection.commit()
        original = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            journal.DriverStageJournal.open(self.root)
        self.assertEqual(self.store.path.read_bytes(), original)

    def test_defensive_value_copy_cannot_change_durable_context(self):
        entry = self.begin()
        value = entry.value()
        value["controller"]["owner"] = "changed"
        self.assertNotEqual(value, self.store.load().value())
        self.assertEqual(self.store.load(), entry)


if __name__ == "__main__":
    unittest.main()
