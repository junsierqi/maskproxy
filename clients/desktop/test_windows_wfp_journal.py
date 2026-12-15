"""Strict WFP history and real private SQLite fixtures; no native filtering calls."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_wfp_journal as journal
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.process_identity import process_identity


def actor():
    return dict(
        pid=os.getpid(),
        boot="win-system-v1:12345",
        start="123456",
        owner="S-1-5-21-123",
        executable=str(Path(sys.executable).resolve()),
    )


def intent(identity=None, key=None):
    return journal.canonical(
        dict(
            v=1,
            operation="add_empty_dynamic_sublayer",
            key=key or uuid.uuid4().hex,
            process=identity or actor(),
            flags=0,
            provider_key=None,
            provider_data_bytes=0,
            weight=0,
            no_filters=True,
        )
    )


def entry(raw, *, phase="calling", revision=0, report=None, closure=None):
    return journal._entry(
        journal.identity_for(raw),
        revision,
        dict(
            v=1,
            revision=revision,
            phase=phase,
            intent=json.loads(raw),
            report=report,
            closure=closure,
        ),
    )


class SchemaTests(unittest.TestCase):
    def test_unapproved_windows_temp_skips_without_any_path_probe(self):
        current = sys.modules[__name__]
        with (
            patch.object(current, "os", SimpleNamespace(name="nt")),
            patch.object(tempfile, "tempdir", None),
            patch.object(tempfile, "gettempdir", side_effect=AssertionError("No env probe")) as get,
            patch.object(current, "private_directory", Mock()) as check,
        ):
            self.assertFalse(safe_environment())
        get.assert_not_called()
        check.assert_not_called()

    def test_explicit_windows_temp_reaches_policy_before_resolve(self):
        current = sys.modules[__name__]
        unsupported = r"\\example.invalid\private-fixture"
        with (
            patch.object(current, "os", SimpleNamespace(name="nt")),
            patch.object(tempfile, "tempdir", unsupported),
            patch.object(
                Path, "resolve", side_effect=AssertionError("No target resolve")
            ) as resolve,
            patch.object(
                current, "private_directory", side_effect=ClientError("unsafe", "Fixture")
            ) as check,
        ):
            self.assertFalse(safe_environment())
        check.assert_called_once_with(Path(unsupported))
        resolve.assert_not_called()

    def test_exact_canonical_identity_is_bound_to_full_intent(self):
        raw = intent(key="a" * 32)
        self.assertEqual(journal.validate_intent(raw)["key"], "a" * 32)
        self.assertEqual(
            journal.identity_for(raw), hashlib.sha256(journal.DOMAIN + raw).hexdigest()
        )
        changed = json.loads(raw)
        changed["process"]["start"] = "999"
        self.assertNotEqual(
            journal.identity_for(journal.canonical(changed)), journal.identity_for(raw)
        )

    def test_boolean_float_and_extra_field_intents_refuse(self):
        value = json.loads(intent())
        for key, other in (
            ("v", True),
            ("v", 1.0),
            ("flags", False),
            ("flags", 1),
            ("weight", False),
            ("weight", 1),
            ("provider_data_bytes", False),
            ("provider_data_bytes", 1),
            ("provider_key", "a" * 32),
            ("no_filters", 1),
            ("operation", "delete"),
            ("key", "0" * 32),
            ("extra", 1),
        ):
            with self.subTest(key=key, other=other), self.assertRaises(ClientError):
                journal.validate_intent(journal.canonical(dict(value, **{key: other})))

    def test_duplicate_nan_deep_oversized_and_noncanonical_json_refuse(self):
        for raw in (
            b'{"x":1,"x":2}',
            b'{"x":NaN}',
            b"[" * 2000,
            b"x" * (journal.LIMIT + 1),
            bytearray(intent()),
        ):
            with self.subTest(kind=type(raw)), self.assertRaises(ClientError):
                journal.decode(raw)
        with self.assertRaises(ClientError):
            journal.validate_intent(json.dumps(json.loads(intent()), indent=2).encode())

    def test_actor_boot_and_pid_invalid_refuse(self):
        for key, other in (
            ("pid", True),
            ("boot", "linux-boot"),
            ("owner", ""),
            ("executable", "relative"),
        ):
            with self.subTest(key=key), self.assertRaises(ClientError):
                journal.validate_intent(intent(dict(actor(), **{key: other})))

    def test_all_valid_phase_revision_shapes_are_explicit(self):
        raw = intent()
        report = dict(status=0, engine_key="b" * 32)
        closure = dict(original_closed=True, engine_close_confirmed=True)
        for phase, revision, applied, closed in (
            ("calling", 0, None, None),
            ("active", 1, report, None),
            ("closing", 1, None, None),
            ("closing", 2, report, None),
            ("closed", 2, None, closure),
            ("closed", 3, report, closure),
        ):
            self.assertEqual(
                entry(raw, phase=phase, revision=revision, report=applied, closure=closed).value()[
                    "phase"
                ],
                phase,
            )

    def test_unknown_status_and_boolean_closure_never_become_success(self):
        raw = intent()
        for status in (False, True, 0.0, None, 5):
            with self.subTest(status=status), self.assertRaises(ClientError):
                entry(
                    raw, phase="active", revision=1, report=dict(status=status, engine_key="b" * 32)
                )
        for value in (0, 1, None):
            with self.subTest(value=value), self.assertRaises(ClientError):
                entry(
                    raw,
                    phase="closed",
                    revision=2,
                    closure=dict(original_closed=True, engine_close_confirmed=value),
                )
        with self.assertRaises(ClientError):
            entry(
                raw,
                phase="closed",
                revision=3,
                report=dict(status=0, engine_key="b" * 32),
                closure=dict(original_closed=True, engine_close_confirmed=False),
            )

    def test_phase_jump_identity_payload_or_revision_changes_refuse(self):
        raw = intent()
        current = entry(raw)
        for candidate in (
            dict(current.value(), phase="closed"),
            dict(current.value(), revision=True),
            dict(current.value(), phase="active"),
            dict(current.value(), extra=1),
        ):
            with self.assertRaises(ClientError):
                journal._entry(current.identity, 0, candidate)
        with self.assertRaises(ClientError):
            journal._entry("f" * 64, 0, current.value())


def safe_environment():
    if os.name != "nt":
        return True
    if not isinstance(tempfile.tempdir, (str, Path)):
        return False  # No environment-driven tempfile probe before Windows policy.
    try:
        private_directory(Path(tempfile.tempdir))
        return True
    except ClientError:
        return False


@unittest.skipUnless(safe_environment(), "Approved private temp context required; no ACL repair")
class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wfp-journal-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.identity = process_identity(os.getpid()) if os.name == "nt" else actor()
        patcher = patch.object(journal, "process_identity", return_value=self.identity)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = journal.WfpJournal.open(self.root, create=True)

    def request(self):
        return intent(self.identity)

    def test_full_sync_reopen_and_exact_report_replay_across_closed_history(self):
        raw = self.request()
        calling = self.store.begin(raw)
        self.assertEqual(journal.WfpJournal.open(self.root).snapshot(), (calling,))
        self.assertEqual(self.store.begin(raw), calling)
        applied = self.store.applied(calling, "b" * 32)
        self.assertEqual(self.store.applied(calling, "b" * 32), applied)
        closing = self.store.closing(applied)
        closed = self.store.closed(closing, engine_close_confirmed=True)
        self.assertEqual(self.store.begin(raw), closed)
        self.assertEqual(self.store.applied(calling, "b" * 32), closed)
        self.assertEqual(self.store.closing(applied), closed)
        self.assertEqual(self.store.closed(closing, engine_close_confirmed=True), closed)
        self.assertEqual(journal.WfpJournal.inspect_readonly(self.root), (closed,))
        with self.store._connection() as connection:
            self.assertEqual(connection.execute("PRAGMA synchronous").fetchone(), (2,))

    def test_pending_history_and_changed_replay_refuse(self):
        calling = self.store.begin(self.request())
        with self.assertRaises(ClientError):
            self.store.begin(self.request())
        applied = self.store.applied(calling, "b" * 32)
        with self.assertRaises(ClientError):
            self.store.applied(calling, "c" * 32)
        with self.assertRaises(ClientError):
            self.store.closed(applied, engine_close_confirmed=True)
        self.assertEqual(self.store.snapshot(), (applied,))

    def test_concurrent_begin_has_exactly_one_committed_winner(self):
        requests = [self.request() for _ in range(4)]

        def begin(raw):
            try:
                return self.store.begin(raw)
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(begin, requests))
        winners = [value for value in results if value is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.store.snapshot(), (winners[0],))

    def test_capacity_preserves_all_closed_history(self):
        for _ in range(journal.MAX_OPERATIONS):
            calling = self.store.begin(self.request())
            closing = self.store.closing(calling)
            self.store.closed(closing, engine_close_confirmed=False)
        before = self.store.snapshot()
        with self.assertRaises(ClientError):
            self.store.begin(self.request())
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(len(before), 32)

    def test_transaction_failure_before_commit_rolls_back(self):
        raw = self.request()
        record = entry(raw)
        with self.assertRaises(RuntimeError), self.store._connection() as connection:
            self.store._save(connection, record.value(), record.identity, insert=True)
            raise RuntimeError("Before commit")
        self.assertEqual(self.store.snapshot(), ())

    def test_lost_commit_acknowledgement_allows_exact_data_replay_only(self):
        original = self.store._connection

        @contextmanager
        def lose_ack():
            with original() as connection:
                yield connection
            raise OSError("Commit succeeded, acknowledgement lost")

        raw = self.request()
        with patch.object(self.store, "_connection", lose_ack), self.assertRaises(OSError):
            self.store.begin(raw)
        committed = self.store.snapshot()[0]
        self.assertEqual(self.store.begin(raw), committed)
        with patch.object(self.store, "_connection", lose_ack), self.assertRaises(OSError):
            self.store.applied(committed, "b" * 32)
        applied = self.store.snapshot()[0]
        self.assertEqual(self.store.applied(committed, "b" * 32), applied)
        with self.assertRaises(ClientError):
            self.store.applied(committed, "c" * 32)

    def test_foreign_actor_and_future_expected_entry_refuse(self):
        calling = self.store.begin(self.request())
        with patch.object(
            journal, "process_identity", return_value=dict(self.identity, start="999")
        ):
            with self.assertRaises(ClientError):
                self.store.closing(calling)
        future = entry(journal.canonical(calling.value()["intent"]), phase="closing", revision=1)
        with self.assertRaises(ClientError):
            self.store.closing(future)
        with self.assertRaises(ClientError):
            self.store.closing(replace(calling, payload=b"{}"))

    def test_readonly_sidecar_refusal_preserves_saved_bytes(self):
        calling = self.store.begin(self.request())
        database_before = self.store.path.read_bytes()
        sidecar = self.store.path.with_name(self.store.path.name + "-journal")
        sidecar.write_bytes(b"owned fixture pending journal")
        with self.assertRaises(ClientError):
            journal.WfpJournal.inspect_readonly(self.root)
        self.assertEqual(sidecar.read_bytes(), b"owned fixture pending journal")
        self.assertEqual(self.store.path.read_bytes(), database_before)
        self.assertEqual(calling.value()["phase"], "calling")

    def test_readonly_missing_header_refuses_before_sqlite(self):
        self.store.path.write_bytes(b"invalid")
        with patch.object(journal.sqlite3, "connect", Mock()) as connect:
            with self.assertRaises(ClientError):
                journal.WfpJournal.inspect_readonly(self.root)
        connect.assert_not_called()

    def test_wrong_schema_and_changed_native_key_are_not_repaired(self):
        calling = self.store.begin(self.request())
        self.store.applied(calling, "b" * 32)
        for key in (True, "0" * 32, "b" * 31):
            with self.subTest(key=key), self.assertRaises(ClientError):
                self.store.applied(calling, key)
        with self.store._connection() as connection:
            connection.execute("PRAGMA application_id=0")
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            journal.WfpJournal.open(self.root)
        self.assertEqual(self.store.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
