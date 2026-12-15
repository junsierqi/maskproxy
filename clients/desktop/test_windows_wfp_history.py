"""Real private SQLite and explicit actor/fault fixtures; no native WFP calls."""

import hashlib
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

import test_windows_wfp_journal as fixture
from maskproxy_device import windows_wfp_history as history
from maskproxy_device import windows_wfp_journal as legacy
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.process_identity import process_identity


@unittest.skipUnless(fixture.safe_environment(), "Approved private temp required; no ACL repair")
class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wfp-history-v2-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.actor = process_identity(os.getpid()) if os.name == "nt" else fixture.actor()
        patcher = patch.object(legacy, "process_identity", return_value=self.actor)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = history.WfpHistory.open(self.root, create=True)

    def request(self):
        return fixture.intent(self.actor)

    def close(self, raw=None):
        raw = raw or self.request()
        calling = self.store.begin(raw)
        applied = self.store.applied(calling, "b" * 32)
        closing = self.store.closing(applied)
        return (
            raw,
            calling,
            applied,
            closing,
            self.store.closed(closing, engine_close_confirmed=True),
        )

    def fill(self):
        return [self.close() for _ in range(32)]

    def blobs(self):
        with self.store._connection() as connection:
            return {
                table: dict(connection.execute(f"SELECT identity,payload FROM {table}"))
                for table in ("profiles", "archived")
            }

    def test_rollover_preserves_every_ciphertext_and_exact_original_actor_replay(self):
        records = self.fill()
        before = self.blobs()["profiles"]
        pending = self.store.begin(self.request())
        after = self.blobs()
        self.assertEqual(after["archived"], before)
        self.assertEqual(set(after["profiles"]), {pending.identity})
        for raw, calling, applied, closing, closed in records:
            self.assertEqual(self.store.begin(raw), closed)
            self.assertEqual(self.store.applied(calling, "b" * 32), closed)
            self.assertEqual(self.store.closing(applied), closed)
            self.assertEqual(self.store.closed(closing, engine_close_confirmed=True), closed)
        self.assertEqual(len(history.WfpHistory.inspect_readonly(self.root)), 33)

    def test_pending_cannot_roll_or_hide_behind_closed_cache(self):
        self.fill()
        pending = self.store.begin(self.request())
        before = self.blobs()
        with self.assertRaises(ClientError):
            self.store.begin(self.request())
        self.assertEqual(self.blobs(), before)
        self.assertIn(pending, self.store.snapshot())

    def test_concurrent_rollover_has_one_winner_and_no_duplicate_move(self):
        self.fill()
        before = self.blobs()["profiles"]
        requests = [self.request() for _ in range(4)]

        def begin(raw):
            try:
                return self.store.begin(raw)
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            winners = [r for r in pool.map(begin, requests) if r is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.blobs()["archived"], before)
        self.assertEqual(set(self.blobs()["profiles"]), {winners[0].identity})

    def test_fault_after_move_before_intent_commit_rolls_everything_back(self):
        self.fill()
        before = self.blobs()
        with patch.object(self.store, "_save", side_effect=RuntimeError("Before commit")):
            with self.assertRaises(RuntimeError):
                self.store.begin(self.request())
        self.assertEqual(self.blobs(), before)

    def test_lost_commit_ack_replays_same_intent_without_second_archive(self):
        self.fill()
        original = self.store._connection

        @contextmanager
        def lose_ack():
            with original() as connection:
                yield connection
            raise OSError("Committed, acknowledgement lost")

        raw = self.request()
        with patch.object(self.store, "_connection", lose_ack), self.assertRaises(OSError):
            self.store.begin(raw)
        before = self.blobs()
        result = self.store.begin(raw)
        self.assertEqual(result.value()["phase"], "calling")
        self.assertEqual(self.blobs(), before)
        self.assertEqual(len(before["archived"]), 32)

    def test_changed_ciphertext_invalidates_cache_and_refuses_before_new_intent(self):
        self.fill()
        raw = self.request()
        current = self.store.begin(raw)
        closed = self.store.closed(self.store.closing(current), engine_close_confirmed=False)
        self.store.snapshot()  # Populate the immutable cold cache.
        with self.store._connection() as connection:
            identity = connection.execute("SELECT identity FROM archived LIMIT 1").fetchone()[0]
            connection.execute("UPDATE archived SET payload=? WHERE identity=?", (b"{}", identity))
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            self.store.begin(self.request())
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(closed.value()["phase"], "closed")

    def test_valid_closed_duplicate_identity_across_tiers_refuses(self):
        closed = self.close()[4]
        blob = self.blobs()["profiles"][closed.identity]
        with self.store._connection() as connection:
            connection.execute("INSERT INTO archived VALUES (?,?,?)", (closed.identity, 3, blob))
        with self.assertRaises(ClientError):
            self.store.snapshot()

    def test_valid_pending_cold_payload_invalidates_previously_closed_cache(self):
        records = self.fill()
        self.close()
        self.store.snapshot()
        active = records[0][2]
        value = active.value()
        value.update(phase="closing", revision=2)
        with self.store._connection() as connection:
            connection.execute(
                "UPDATE archived SET revision=2,payload=? WHERE identity=?",
                (self.store._encode(active.identity, value), active.identity),
            )
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError) as caught:
            self.store.begin(self.request())
        self.assertEqual(caught.exception.code, "wfp_history_pending")
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_foreign_actor_cannot_replay_closed_archived_operation(self):
        records = self.fill()
        self.close()
        with patch.object(legacy, "process_identity", return_value=dict(self.actor, start="999")):
            with self.assertRaises(ClientError):
                self.store.applied(records[0][1], "b" * 32)

    def test_actual_cold_limit_and_hot32_refuse_without_pruning(self):
        # Synthetic closed data exercises storage capacity, not native retirement.
        with self.store._connection() as connection:
            for number in range(history.MAX_ARCHIVED + legacy.MAX_OPERATIONS):
                raw = fixture.intent(self.actor, f"{number + 1:032x}")
                closed = fixture.entry(
                    raw,
                    phase="closed",
                    revision=2,
                    closure=dict(original_closed=True, engine_close_confirmed=False),
                )
                table = "archived" if number < history.MAX_ARCHIVED else "profiles"
                connection.execute(
                    f"INSERT INTO {table} VALUES (?,?,?)",
                    (
                        closed.identity,
                        closed.revision,
                        self.store._encode(closed.identity, closed.value()),
                    ),
                )
        before = self.blobs()
        with self.assertRaises(ClientError) as caught:
            self.store.begin(self.request())
        self.assertEqual(caught.exception.code, "wfp_history_capacity")
        self.assertEqual(self.blobs(), before)
        self.assertLessEqual(self.store.path.stat().st_size, history.MAX_BYTES)

    def test_original_physical_page_limit_rolls_back_full_database_write(self):
        self.close()
        before = self.blobs()
        with self.assertRaises(ClientError):
            with self.store._connection() as connection:
                self.assertEqual(connection.execute("PRAGMA max_page_count").fetchone(), (4096,))
                connection.execute(
                    "UPDATE profiles SET payload=zeroblob(?)", (history.MAX_BYTES + 4096,)
                )
        self.assertEqual(self.blobs(), before)
        self.assertLessEqual(self.store.path.stat().st_size, history.MAX_BYTES)

    def test_legacy_v1_root_refuses_before_sqlite_and_preserves_all_bytes(self):
        root = private_directory(Path(self.temp.name) / "legacy", create=True)
        store = legacy.WfpJournal.open(root, create=True)
        calling = store.begin(self.request())
        before = store.path.read_bytes()
        with patch.object(history.sqlite3, "connect", Mock()) as connect:
            with self.assertRaises(ClientError) as caught:
                history.WfpHistory.open(root, create=True)
        connect.assert_not_called()
        self.assertEqual(caught.exception.code, "wfp_history_legacy")
        self.assertEqual(store.path.read_bytes(), before)
        self.assertEqual(store.snapshot(), (calling,))

    def test_legacy_reader_refuses_v2_and_readonly_sidecar_never_recovers(self):
        self.close()
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            legacy.WfpJournal.open(self.root)
        self.assertEqual(self.store.path.read_bytes(), before)
        sidecar = self.store.path.with_name(self.store.path.name + "-journal")
        sidecar.write_bytes(b"explicit fixture incomplete journal")
        with self.assertRaises(ClientError):
            history.WfpHistory.inspect_readonly(self.root)
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(sidecar.read_bytes(), b"explicit fixture incomplete journal")

    def test_orphan_sidecar_refuses_without_creating_a_new_database(self):
        root = private_directory(Path(self.temp.name) / "orphan", create=True)
        sidecar = root / (history.WfpHistory.filename + "-journal")
        sidecar.write_bytes(b"retained unknown journal")
        with self.assertRaises(ClientError):
            history.WfpHistory.open(root, create=True)
        self.assertFalse((root / history.WfpHistory.filename).exists())
        self.assertEqual(sidecar.read_bytes(), b"retained unknown journal")

    def test_cold_cache_avoids_redecrypt_but_still_reads_hot_rows(self):
        self.fill()
        pending = self.store.begin(self.request())
        self.store.snapshot()
        original = self.store._decode
        seen = []

        def decode(identity, revision, blob):
            seen.append(identity)
            return original(identity, revision, blob)

        with patch.object(self.store, "_decode", decode):
            self.store.snapshot()
        self.assertEqual(seen, [pending.identity])

    def test_readonly_snapshot_preserves_file_hash(self):
        self.fill()
        self.close()
        before = hashlib.sha256(self.store.path.read_bytes()).hexdigest()
        self.assertEqual(len(history.WfpHistory.inspect_readonly(self.root)), 33)
        self.assertEqual(hashlib.sha256(self.store.path.read_bytes()).hexdigest(), before)

    def test_untrusted_schema_and_unknown_phase_are_not_repaired(self):
        self.close()
        with self.store._connection() as connection:
            connection.execute("CREATE TABLE extra(value)")
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            history.WfpHistory.open(self.root)
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_original_connection_is_retained_when_close_is_unknown(self):
        error = RuntimeError("Original failure")
        connection = Mock()
        connection.close.side_effect = OSError("Unknown close")
        history.WfpHistory._close_connection(connection, error)
        self.assertIs(error.wfp_history_connection, connection)
        connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
