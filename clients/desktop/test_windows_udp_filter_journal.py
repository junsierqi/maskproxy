"""Real owned SQLite; explicit ACL/DPAPI/actor/initialization-lock substitutes."""

import copy
import ctypes
import gc
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from contextlib import closing as closing_connection
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_udp_filter_journal as journal
from maskproxy_device.errors import ClientError
from maskproxy_device.windows_wfp_udp_intent import UdpBlockCandidate


def actor():
    return dict(
        pid=os.getpid(),
        boot="win-system-v1:12345",
        start="123456",
        owner="S-1-5-21-123",
        executable=str(Path(sys.executable).resolve()),
    )


def intent(key="a" * 32):
    return journal.canonical(
        dict(
            v=1,
            operation="add_dynamic_udp_block",
            candidate=UdpBlockCandidate(
                r"C:\Users\test\owned\openvpn.exe", "a" * 64, "192.0.2.20", 1194
            ).value(),
            application_id_sha256="c" * 64,
            filter_key_le=key,
            sublayer_key_le="b" * 32,
            process=actor(),
        )
    )


class ContractTests(unittest.TestCase):
    def test_report_and_closure_fields_require_exact_types_and_confirmed_close(self):
        raw = intent()
        identity = journal.identity_for(raw)
        report = dict(status=0, filter_id=123, engine_key_le="d" * 32)
        value = dict(
            v=1, revision=1, phase="active", intent=json.loads(raw), report=report, closure=None
        )
        journal._entry(identity, 1, value)
        for key, bad in (
            ("status", False),
            ("status", 1),
            ("filter_id", True),
            ("filter_id", 123.0),
            ("filter_id", 0),
            ("filter_id", 2**64),
            ("engine_key_le", "0" * 32),
            ("extra", 1),
        ):
            with self.assertRaises(ClientError):
                journal._entry(identity, 1, dict(value, report=dict(report, **{key: bad})))
        closed = dict(
            value,
            revision=3,
            phase="closed",
            closure=dict(original_closed=True, engine_close_confirmed=True),
        )
        journal._entry(identity, 3, closed)
        for key in closed["closure"]:
            for bad in (False, 1, None):
                with self.assertRaises(ClientError):
                    journal._entry(
                        identity, 3, dict(closed, closure=dict(closed["closure"], **{key: bad}))
                    )

    def test_fixed_intent_identity_and_detached_candidate(self):
        raw = intent()
        self.assertEqual(
            journal.identity_for(raw), hashlib.sha256(journal.DOMAIN + raw).hexdigest()
        )
        value = journal.validate_intent(raw)
        value["candidate"]["remote"]["port"] = 443
        self.assertEqual(journal.validate_intent(raw)["candidate"]["remote"]["port"], 1194)

    def test_wrong_types_keys_operation_and_noncanonical_inputs(self):
        value = json.loads(intent())
        for key, bad in (
            ("v", True),
            ("v", 1.0),
            ("operation", "delete_filter"),
            ("application_id_sha256", "0" * 64),
            ("application_id_sha256", b"a"),
            ("filter_key_le", "A" * 32),
            ("filter_key_le", "0" * 32),
            ("filter_key_le", "b" * 32),
            ("candidate", {}),
            ("process", {}),
            ("extra", 1),
        ):
            with self.subTest(key=key, bad=bad), self.assertRaises(ClientError):
                journal.validate_intent(journal.canonical(dict(value, **{key: bad})))
        for raw in (intent() + b" ", b"[]", b"{}", b"x" * 16385, "text", bytearray(intent())):
            with self.subTest(raw_type=type(raw)), self.assertRaises(ClientError):
                journal.validate_intent(raw)

    def test_process_weak_identity_and_candidate_bypass_refuse(self):
        original = json.loads(intent())
        for key, bad in (
            ("pid", True),
            ("boot", "a" * 32),
            ("start", str(2**64)),
            ("owner", "123"),
            ("executable", "relative"),
        ):
            value = copy.deepcopy(original)
            value["process"][key] = bad
            with self.assertRaises(ClientError):
                journal.validate_intent(journal.canonical(value))
        value = copy.deepcopy(original)
        value["candidate"]["remote"]["port"] = True
        with self.assertRaises(ClientError):
            journal.validate_intent(journal.canonical(value))


class Connection:
    """Fault wrapper: close faults occur after actually closing this owned fixture."""

    def __init__(self, original, *, commit=None, close=None):
        self.original, self.commit_fault, self.close_fault = original, commit, close
        self.close_calls = 0

    def execute(self, *args):
        return self.original.execute(*args)

    def commit(self):
        if self.commit_fault == "before":
            raise OSError("Fixture before commit")
        self.original.commit()
        if self.commit_fault == "after":
            raise OSError("Fixture after commit")

    def close(self):
        self.close_calls += 1
        self.original.close()
        if self.close_fault is not None:
            raise self.close_fault


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory(
                    prefix="task190-sqlite-", dir=Path(__file__).resolve().parents[2] / "build"
                )
            )
        )
        self.actor = actor()
        # These are deliberate substitutes, not Windows storage-security evidence.
        self.stack.enter_context(
            patch.object(journal, "private_directory", side_effect=lambda p: Path(p))
        )

        def file_check(path):
            if not Path(path).is_file():
                raise ClientError("fixture_file", "Missing fixture")
            return Path(path)

        self.stack.enter_context(patch.object(journal, "private_file", side_effect=file_check))
        self.stack.enter_context(
            patch.object(journal, "present", side_effect=lambda p: Path(p).exists())
        )
        self.stack.enter_context(
            patch.object(journal, "SessionLock", side_effect=lambda *a: nullcontext())
        )
        self.stack.enter_context(
            patch.object(
                journal, "process_identity", side_effect=lambda pid: copy.deepcopy(self.actor)
            )
        )
        self.stack.enter_context(patch.object(journal, "_FAILED_CONNECTIONS", {}))
        self.stack.enter_context(patch.object(journal, "_FAILED_DESCRIPTORS", {}))

        def crypto(raw, entropy, *, decrypt=False):
            self.assertTrue(entropy.startswith(journal.DOMAIN))
            if decrypt:
                if not raw.startswith(b"fixture:"):
                    raise ClientError("fixture_crypto", "Wrong fixture")
                return raw[8:]
            return b"fixture:" + raw

        self.stack.enter_context(patch.object(journal, "dpapi", side_effect=crypto))
        self.native = Mock(side_effect=AssertionError("No native/filter/process effect permitted"))
        self.stack.enter_context(patch.object(ctypes, "WinDLL", self.native, create=True))
        self.stack.enter_context(patch.object(subprocess, "Popen", self.native))
        self.store = journal.UdpFilterJournal.open(self.root, create=True)

    def tearDown(self):
        self.native.assert_not_called()

    def active(self, key="a" * 32):
        initial = self.store.begin(intent(key))
        return initial, self.store.applied(initial, filter_id=123, engine_key_le="d" * 32)

    def complete(self, key="a" * 32):
        initial, active = self.active(key)
        closing = self.store.closing(active)
        return initial, active, closing, self.store.closed(closing, engine_close_confirmed=True)

    def test_complete_reopen_and_exact_replay_never_changes_report(self):
        initial, active, closing, closed = self.complete()
        self.assertEqual(
            (initial.revision, active.revision, closing.revision, closed.revision), (0, 1, 2, 3)
        )
        reopened = journal.UdpFilterJournal.open(self.root)
        self.assertEqual(reopened.snapshot(), (closed,))
        self.assertEqual(reopened.begin(intent()), closed)
        self.assertEqual(reopened.applied(initial, filter_id=123, engine_key_le="d" * 32), closed)
        self.assertEqual(reopened.closing(active), closed)
        self.assertEqual(reopened.closed(closing, engine_close_confirmed=True), closed)
        self.assertEqual(reopened.snapshot(), (closed,))

    def test_unreported_call_can_close_original_confirmed_engine_without_inventing_report(self):
        initial = self.store.begin(intent())
        closing = self.store.closing(initial)
        closed = self.store.closed(closing, engine_close_confirmed=True)
        self.assertEqual((closing.revision, closed.revision), (2, 3))
        self.assertIsNone(closed.value()["report"])
        with self.assertRaises(ClientError):
            self.store.applied(initial, filter_id=123, engine_key_le="d" * 32)

    def test_pending_different_operation_refuses_and_closed_history_is_retained(self):
        initial = self.store.begin(intent())
        with self.assertRaisesRegex(ClientError, "history"):
            self.store.begin(intent("e" * 32))
        closed = self.store.closed(self.store.closing(initial), engine_close_confirmed=True)
        second = self.store.begin(intent("e" * 32))
        self.assertEqual(len(self.store.snapshot()), 2)
        self.assertIn(closed, self.store.snapshot())
        self.assertNotEqual(second.identity, closed.identity)

    def test_actor_change_refuses_mutation_but_snapshot_remains_data(self):
        initial, active = self.active()
        before = self.store.path.read_bytes()
        self.actor["start"] = "9999"
        for call in (
            lambda: self.store.begin(intent()),
            lambda: self.store.closing(active),
            lambda: self.store.applied(initial, filter_id=123, engine_key_le="d" * 32),
        ):
            with self.assertRaises(ClientError):
                call()
        self.assertEqual(self.store.snapshot(), (active,))
        self.assertEqual(before, self.store.path.read_bytes())

    def test_conflicting_report_stale_cas_and_false_closure_refuse(self):
        initial, active = self.active()
        for id_value, key in (
            (True, "d" * 32),
            (123.0, "d" * 32),
            (124, "d" * 32),
            (123, "e" * 32),
            (0, "d" * 32),
        ):
            with self.assertRaises(ClientError):
                self.store.applied(initial, filter_id=id_value, engine_key_le=key)
        with self.assertRaises(ClientError):
            self.store.closing(initial)
        for confirmed in (False, 1, None, "true"):
            with self.assertRaises(ClientError):
                self.store.closed(active, engine_close_confirmed=confirmed)
        with self.assertRaises(ClientError):
            self.store.closed(active, engine_close_confirmed=True)
        forged = replace(active, revision=2)
        with self.assertRaises(ClientError):
            self.store.closing(forged)
        self.assertEqual(self.store.snapshot(), (active,))

    def test_equal_concurrent_begin_and_applied_are_exact_data_replays(self):
        barrier = threading.Barrier(2)

        def begin():
            store = journal.UdpFilterJournal.open(self.root)
            barrier.wait(timeout=5)
            return store.begin(intent())

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(begin) for _ in range(2)]
            values = [f.result(timeout=10) for f in futures]
        self.assertEqual(values[0], values[1])
        self.assertEqual(len(self.store.snapshot()), 1)
        barrier = threading.Barrier(2)

        def applied():
            store = journal.UdpFilterJournal.open(self.root)
            barrier.wait(timeout=5)
            return store.applied(values[0], filter_id=123, engine_key_le="d" * 32)

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(applied) for _ in range(2)]
            rows = [f.result(timeout=10) for f in futures]
        self.assertEqual(rows[0], rows[1])
        self.assertEqual(self.store.snapshot(), (rows[0],))

    def test_different_concurrent_begin_cannot_both_win(self):
        barrier = threading.Barrier(2)

        def begin(key):
            store = journal.UdpFilterJournal.open(self.root)
            barrier.wait(timeout=5)
            try:
                return store.begin(intent(key))
            except ClientError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(begin, key) for key in ("a" * 32, "e" * 32)]
            values = [f.result(timeout=10) for f in futures]
        self.assertEqual(sum(type(v) is journal.UdpEntry for v in values), 1)
        self.assertIn("udp_filter_history_pending", values)
        self.assertEqual(len(self.store.snapshot()), 1)

    def test_commit_before_failure_rolls_back_after_failure_replays_durable_record(self):
        connect = sqlite3.connect
        for fault in ("before", "after"):
            with patch.object(
                journal.sqlite3,
                "connect",
                side_effect=lambda *a, fault=fault, **k: Connection(connect(*a, **k), commit=fault),
            ):
                with self.assertRaises(OSError):
                    self.store.begin(intent())
            reopened = journal.UdpFilterJournal.open(self.root)
            rows = reopened.snapshot()
            self.assertEqual(len(rows), 0 if fault == "before" else 1)
        self.assertEqual(self.store.begin(intent()), rows[0])

    def test_original_connection_close_error_retains_owner_blocks_path_without_retry(self):
        connect = sqlite3.connect
        fault = RuntimeError("Fixture close reported unknown")
        held = []

        def factory(*a, **kw):
            wrapper = Connection(connect(*a, **kw), close=fault)
            held.append(wrapper)
            return wrapper

        with patch.object(journal.sqlite3, "connect", side_effect=factory):
            with self.assertRaises(RuntimeError) as caught:
                self.store.snapshot()
        self.assertIs(caught.exception, fault)
        wrapper = held[0]
        self.assertIs(fault.udp_journal_connection, wrapper)
        self.assertIs(fault.udp_journal_owner, self.store)
        for call in (
            self.store.snapshot,
            lambda: journal.UdpFilterJournal.open(self.root),
            lambda: journal.UdpFilterJournal.inspect_readonly(self.root),
        ):
            with self.assertRaises(ClientError) as blocked:
                call()
            self.assertIs(blocked.exception.original_error, fault)
        reference = weakref.ref(wrapper)
        held.clear()
        del wrapper
        gc.collect()
        self.assertIsNotNone(reference())
        self.assertEqual(reference().close_calls, 1)

    def test_primary_error_is_preserved_when_original_close_also_reports_unknown(self):
        connect = sqlite3.connect

        class FalseError(RuntimeError):
            def __bool__(self):
                return False

        primary = FalseError("Fixture primary")
        secondary = RuntimeError("Fixture close")
        with patch.object(
            journal.sqlite3,
            "connect",
            side_effect=lambda *a, **k: Connection(connect(*a, **k), close=secondary),
        ):
            with self.assertRaises(RuntimeError) as caught:
                with self.store._connection():
                    raise primary
        self.assertIs(caught.exception, primary)
        self.assertIs(journal._FAILED_CONNECTIONS[self.store.path][0][1], primary)
        self.assertEqual(primary.udp_journal_connection.close_calls, 1)

    def test_unknown_create_descriptor_close_is_retained_without_retry(self):
        root = self.root / "descriptor"
        root.mkdir()
        real_close = os.close
        failure = RuntimeError("Fixture create close uncertainty")
        calls = []

        def close(descriptor):
            real_close(descriptor)  # Fixture really retires before reporting uncertainty.
            calls.append(descriptor)
            raise failure

        with patch.object(journal.os, "close", side_effect=close):
            with self.assertRaises(RuntimeError) as caught:
                journal.UdpFilterJournal.open(root, create=True)
        self.assertIs(caught.exception, failure)
        self.assertEqual(calls, [failure.udp_journal_descriptor])
        with self.assertRaises(ClientError) as blocked:
            journal.UdpFilterJournal.open(root, create=True)
        self.assertIs(blocked.exception.original_error, failure)
        self.assertEqual(len(calls), 1)

    def test_report_commit_before_and_after_failure_replay_only_durable_data(self):
        initial = self.store.begin(intent())
        connect = sqlite3.connect
        for fault in ("before", "after"):
            with patch.object(
                journal.sqlite3,
                "connect",
                side_effect=lambda *a, fault=fault, **k: Connection(connect(*a, **k), commit=fault),
            ):
                with self.assertRaises(OSError):
                    self.store.applied(initial, filter_id=123, engine_key_le="d" * 32)
            row = journal.UdpFilterJournal.open(self.root).snapshot()[0]
            self.assertEqual(row.revision, 0 if fault == "before" else 1)
        self.assertEqual(self.store.applied(initial, filter_id=123, engine_key_le="d" * 32), row)

    def test_oversized_sidecar_is_refused_before_sqlite_recovery(self):
        side = self.store.path.with_name(self.store.path.name + "-journal")
        with side.open("xb") as stream:
            stream.truncate(2 * journal.MAX_BYTES + 1)
        with patch.object(
            journal.sqlite3, "connect", side_effect=AssertionError("No SQLite recovery")
        ) as connect:
            with self.assertRaises(ClientError):
                self.store.snapshot()
        connect.assert_not_called()

    def test_readonly_retains_bytes_and_refuses_sidecars_missing_and_orphan_initialize(self):
        self.complete()
        before = self.store.path.read_bytes()
        self.assertEqual(
            journal.UdpFilterJournal.inspect_readonly(self.root), self.store.snapshot()
        )
        self.assertEqual(before, self.store.path.read_bytes())
        for suffix in ("-journal", "-wal", "-shm"):
            side = self.store.path.with_name(self.store.path.name + suffix)
            side.write_bytes(b"fixture")
            with self.assertRaises(ClientError):
                journal.UdpFilterJournal.inspect_readonly(self.root)
            side.unlink()  # This test owns the exact injected sidecar, not recovery cleanup.
        other = self.root / "missing"
        other.mkdir()
        with self.assertRaises(ClientError):
            journal.UdpFilterJournal.inspect_readonly(other)
        self.assertEqual(list(other.iterdir()), [])
        orphan = other / (journal.UdpFilterJournal.filename + "-journal")
        orphan.write_bytes(b"fixture")
        with self.assertRaises(ClientError):
            journal.UdpFilterJournal.open(other, create=True)
        self.assertEqual(list(other.iterdir()), [orphan])

    def test_unknown_schema_application_header_and_corrupt_payload_refuse(self):
        self.store.begin(intent())
        original = self.store.path.read_bytes()
        for position in (0, 60, 68):
            altered = bytearray(original)
            altered[position] ^= 1
            self.store.path.write_bytes(altered)
            with self.assertRaises(ClientError):
                journal.UdpFilterJournal.inspect_readonly(self.root)
            self.store.path.write_bytes(original)
        with closing_connection(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE profiles SET payload=?", (b"corrupt",))
        with self.assertRaises(ClientError):
            self.store.snapshot()

    def test_wrong_schema_and_row_revision_refuse_without_replacing_data(self):
        self.store.begin(intent())
        with closing_connection(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE profiles SET revision=3")
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            self.store.snapshot()
        self.assertEqual(before, self.store.path.read_bytes())
        with closing_connection(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("CREATE TABLE unknown (x INTEGER)")
        with self.assertRaises(ClientError):
            journal.UdpFilterJournal.open(self.root)

    def test_capacity_keeps_all_closed_history_and_new_begin_refuses(self):
        for number in range(1, 33):
            self.complete(f"{number:032x}")
        rows = self.store.snapshot()
        self.assertEqual(len(rows), 32)
        self.assertTrue(all(row.value()["phase"] == "closed" for row in rows))
        with self.assertRaises(ClientError) as caught:
            self.store.begin(intent("e" * 32))
        self.assertEqual(caught.exception.code, "udp_filter_history_capacity")
        self.assertEqual(self.store.snapshot(), rows)

    def test_malformed_entry_type_and_payload_do_not_grant_cas(self):
        initial = self.store.begin(intent())
        for value in (
            SimpleNamespace(**dict(identity=initial.identity, revision=0, payload=initial.payload)),
            replace(initial, payload=initial.payload + b" "),
            replace(initial, revision=True),
        ):
            with self.assertRaises(ClientError):
                self.store.closing(value)

    def test_payload_row_and_database_size_bounds_refuse(self):
        initial = self.store.begin(intent())
        original = self.store.path.read_bytes()
        with closing_connection(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE profiles SET payload=?", (b"x" * (journal.LIMIT + 4097),))
        with self.assertRaises(ClientError):
            self.store.snapshot()
        self.store.path.write_bytes(original)
        with closing_connection(sqlite3.connect(self.store.path)) as connection, connection:
            for number in range(1, 33):
                connection.execute(
                    "INSERT INTO profiles VALUES (?,?,?)",
                    (f"{number:064x}", initial.revision, b"fixture"),
                )
        with self.assertRaises(ClientError):
            self.store.snapshot()
        self.store.path.write_bytes(original)
        with self.store.path.open("r+b") as stream:
            stream.truncate(journal.MAX_BYTES + 4096)
        with self.assertRaises(ClientError):
            journal.UdpFilterJournal.inspect_readonly(self.root)

    def test_tampered_saved_closure_never_becomes_confirmed(self):
        closed = self.complete()[-1]
        value = closed.value()
        value["closure"]["engine_close_confirmed"] = False
        blob = (
            b"fixture:" + journal.canonical(value) if os.name == "nt" else journal.canonical(value)
        )
        with closing_connection(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE profiles SET payload=?", (blob,))
        with self.assertRaises(ClientError):
            journal.UdpFilterJournal.inspect_readonly(self.root)


class UnstartedContractTests(unittest.TestCase):
    def value(self):
        raw = intent()
        return journal.identity_for(raw), dict(
            v=1,
            revision=3,
            phase="closed",
            intent=json.loads(raw),
            report=None,
            closure=dict(
                original_closed=True, engine_close_confirmed=False, engine_open_attempted=False
            ),
        )

    def test_unstarted_closure_requires_exact_distinct_booleans(self):
        identity, value = self.value()
        journal._entry(identity, 3, value)
        for field, changes in (
            ("original_closed", (False, 1, None)),
            ("engine_close_confirmed", (True, 0, None)),
            ("engine_open_attempted", (True, 0, None)),
        ):
            for bad in changes:
                with self.subTest(field=field, bad=bad), self.assertRaises(ClientError):
                    journal._entry(
                        identity, 3, dict(value, closure=dict(value["closure"], **{field: bad}))
                    )
        with self.assertRaises(ClientError):
            journal._entry(
                identity,
                3,
                dict(value, closure=dict(original_closed=True, engine_close_confirmed=False)),
            )
        with self.assertRaises(ClientError):
            journal._entry(identity, 3, dict(value, closure=dict(value["closure"], extra=True)))

    def test_unstarted_cannot_describe_reported_filter_or_nonclosed_phase(self):
        identity, value = self.value()
        with self.assertRaises(ClientError):
            journal._entry(
                identity,
                3,
                dict(value, report=dict(status=0, filter_id=123, engine_key_le="d" * 32)),
            )
        for phase, revision in (("calling", 0), ("active", 1), ("closing", 2)):
            with self.assertRaises(ClientError):
                journal._entry(identity, revision, dict(value, phase=phase, revision=revision))


class UnstartedStorageTests(unittest.TestCase):
    # Reuse only fixture lifecycle, not the twenty inherited test methods.
    setUp = StorageTests.setUp
    tearDown = StorageTests.tearDown

    def test_exact_unstarted_replay_reopen_and_retained_history(self):
        raw = intent()
        initial = self.store.begin(raw)
        with self.assertRaises(ClientError):
            self.store.unstarted(initial)
        closing = self.store.closing(initial)
        final = self.store.unstarted(closing)
        self.assertEqual(final.revision, 3)
        self.assertEqual(
            final.value()["closure"],
            dict(original_closed=True, engine_close_confirmed=False, engine_open_attempted=False),
        )
        self.assertIsNone(final.value()["report"])
        self.assertEqual(self.store.unstarted(closing), final)
        self.assertEqual(self.store.closing(final), final)
        reopened = journal.UdpFilterJournal.open(self.root)
        self.assertEqual(reopened.snapshot(), (final,))
        self.assertEqual(reopened.begin(raw), final)
        second = reopened.begin(intent("e" * 32))
        self.assertEqual(len(reopened.snapshot()), 2)
        self.assertIn(final, reopened.snapshot())
        reopened.unstarted(reopened.closing(second))

    def test_false_native_close_and_cross_kind_replay_remain_refused(self):
        initial = self.store.begin(intent())
        closing = self.store.closing(initial)
        final = self.store.unstarted(closing)
        before = self.store.path.read_bytes()
        for proof in (False, True, 0, 1, None):
            with self.assertRaises(ClientError):
                self.store.closed(closing, engine_close_confirmed=proof)
        with self.assertRaises(ClientError):
            self.store.applied(initial, filter_id=123, engine_key_le="d" * 32)
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(self.store.snapshot(), (final,))

    def test_true_engine_closure_or_report_never_becomes_unstarted(self):
        initial = self.store.begin(intent())
        active = self.store.applied(initial, filter_id=123, engine_key_le="d" * 32)
        with self.assertRaises(ClientError):
            self.store.unstarted(active)
        closing = self.store.closing(active)
        with self.assertRaises(ClientError):
            self.store.unstarted(closing)
        closed = self.store.closed(closing, engine_close_confirmed=True)
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            self.store.unstarted(closed)
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(self.store.snapshot(), (closed,))

    def test_old_actor_cannot_complete_unstarted_record(self):
        initial = self.store.begin(intent())
        closing = self.store.closing(initial)
        before = self.store.path.read_bytes()
        self.actor["start"] = "999999"
        with self.assertRaises(ClientError) as raised:
            self.store.unstarted(closing)
        self.assertEqual(raised.exception.code, "udp_filter_history_actor")
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_concurrent_equal_unstarted_replay_is_one_exact_fact(self):
        initial = self.store.begin(intent())
        closing = self.store.closing(initial)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.store.unstarted(closing), range(2)))
        self.assertEqual(results[0], results[1])
        self.assertEqual(self.store.snapshot(), (results[0],))

    def test_concurrent_opposite_closure_facts_conflict_without_overwrite(self):
        closing = self.store.closing(self.store.begin(intent()))

        def finish(real):
            try:
                return (
                    self.store.closed(closing, engine_close_confirmed=True)
                    if real
                    else self.store.unstarted(closing)
                )
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(finish, (True, False)))
        successful = [entry for entry in results if entry is not None]
        self.assertEqual(len(successful), 1)
        self.assertEqual(self.store.snapshot(), (successful[0],))


if __name__ == "__main__":
    unittest.main()
