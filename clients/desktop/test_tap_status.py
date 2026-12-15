"""Read-only private SQLite/DPAPI and public historical status, no driver actions."""

import io
import json
import os
import signal
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_tap_provision_journal as fixtures  # noqa: E402
from maskproxy_device import tap_provision_journal as journal  # noqa: E402
from maskproxy_device import windows_tap_status as status  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.private_storage import WindowsSecurity, private_directory  # noqa: E402


class PublicModels(unittest.TestCase):
    def test_pending_success_and_historical_complete_never_grant_current_authority(self):
        for retired in (False, True):
            value = fixtures.completed_value()
            if not retired:
                value.update(phase="reported", revision=8, helper_retired=False)
            entry = journal._entry(value["revision"], value)
            observed = status.public_snapshot((entry,))
            self.assertEqual(observed["state"], "historical_complete" if retired else "pending")
            self.assertEqual(observed["historical_receipt_ready"], retired)
            for key in (
                "current_device_verified",
                "may_use_device",
                "may_retry_installation",
                "may_cleanup",
            ):
                self.assertIs(observed[key], False)
            self.assertFalse(
                {"source", "controller", "worker", "token", "sdk_sha256", "package"}
                & observed.keys()
            )
            serialized = json.dumps(observed)
            self.assertNotIn(value["source"], serialized)
            self.assertNotIn(value["controller"]["owner"], serialized)

    def test_unsupported_platform_refuses_before_target_probe(self):
        with (
            patch.object(status.provision, "_supported", return_value=False),
            patch.object(status, "present") as probe,
            self.assertRaises(ClientError),
        ):
            status.inspect_status()
        probe.assert_not_called()

    def test_retired_negative_result_is_historical_failure_not_pending_writer(self):
        value = fixtures.completed_value()
        value["installation"]["reboot"] = 1
        value["reason"] = "reboot_required"
        observed = status.public_snapshot((journal._entry(9, value),))
        self.assertEqual(observed["state"], "historical_failed")
        self.assertTrue(observed["helper_retired"])
        self.assertFalse(observed["may_retry_installation"])
        self.assertFalse(observed["may_use_device"])

    def test_unc_profile_refuses_before_target_probe(self):
        with (
            patch.object(status.provision, "_supported", return_value=True),
            patch.object(
                status.provision,
                "WindowsSecurity",
                return_value=SimpleNamespace(profile=Path(r"\\server\share\user")),
            ),
            patch.object(status, "present") as probe,
            self.assertRaises(ClientError),
        ):
            status.inspect_status()
        probe.assert_not_called()

    def test_no_alternate_root_parameter_or_cli_option(self):
        with self.assertRaises(TypeError):
            status.inspect_status(root=Path("alternate"))
        with (
            patch.object(status, "inspect_status") as inspect,
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as error,
        ):
            status.main(["--root", "alternate"])
        self.assertEqual(error.exception.code, 2)
        inspect.assert_not_called()

    def test_cli_minimal_json_and_sanitized_unexpected_error(self):
        output, error = io.StringIO(), io.StringIO()
        with (
            patch.object(status, "inspect_status", return_value={"state": "pending"}),
            redirect_stdout(output),
        ):
            self.assertEqual(status.main([]), 0)
        self.assertEqual(json.loads(output.getvalue()), {"state": "pending"})
        with (
            patch.object(status, "inspect_status", side_effect=OSError("private secret path")),
            redirect_stderr(error),
        ):
            self.assertEqual(status.main([]), 1)
        self.assertNotIn("private secret path", error.getvalue())
        self.assertEqual(json.loads(error.getvalue())["error"], "tap_status_unavailable")
        error = io.StringIO()
        with (
            patch.object(status, "inspect_status", side_effect=KeyboardInterrupt),
            redirect_stderr(error),
        ):
            self.assertEqual(status.main([]), 130)
        self.assertEqual(json.loads(error.getvalue())["error"], "client_cancelled")

    def test_only_confirmed_absence_is_absent(self):
        with (
            patch.object(
                status.provision,
                "_trusted_profile",
                return_value=(Path.cwd(), SimpleNamespace()),
            ),
            patch.object(
                status, "present", side_effect=ClientError("unsafe_key_storage", "Denied")
            ),
            self.assertRaises(ClientError),
        ):
            status.inspect_status()


@unittest.skipUnless(fixtures.safe_environment(), "Safe private temp required; no ACL repair")
class ReadonlyStorageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="tap-readonly-")
        self.addCleanup(temporary.cleanup)
        self.profile = private_directory(Path(temporary.name) / "profile", create=True)
        self.security = WindowsSecurity() if os.name == "nt" else SimpleNamespace(sid="fixture")
        self.profile_patch = patch.object(
            status.provision, "_trusted_profile", return_value=(self.profile, self.security)
        )
        self.profile_patch.start()
        self.addCleanup(self.profile_patch.stop)

    def store(self, *, pending=True):
        root = status.provision.canonical_root(create=True)
        store = journal.TapProvisionJournal.open(root, create=True)
        value = fixtures.completed_value()
        if pending:
            value.update(phase="reported", revision=8, helper_retired=False)
        with store._connection() as connection:
            store._save(connection, value, insert=True)
        return root, store

    def facts(self, root):
        return {path.name: path.read_bytes() for path in root.iterdir() if path.is_file()}

    def test_absent_and_marker_only_do_not_create_database_or_locks(self):
        before = tuple(self.profile.iterdir())
        self.assertEqual(status.inspect_status()["state"], "absent")
        self.assertEqual(tuple(self.profile.iterdir()), before)
        root = status.provision.canonical_root(create=True)
        before = self.facts(root)
        self.assertEqual(status.inspect_status()["state"], "marker_only")
        self.assertEqual(self.facts(root), before)
        self.assertEqual(set(before), {"ownership.json"})

    def test_pending_historical_and_empty_snapshots_preserve_all_bytes(self):
        root, store = self.store()
        before = self.facts(root)
        entries = journal.TapProvisionJournal.inspect_readonly(root)
        self.assertEqual(entries[-1].value()["phase"], "reported")
        self.assertEqual(status.inspect_status()["state"], "pending")
        self.assertEqual(self.facts(root), before)
        value = fixtures.completed_value()
        with store._connection() as connection:
            store._save(connection, value)
        before = self.facts(root)
        self.assertEqual(status.inspect_status()["state"], "historical_complete")
        self.assertFalse(status.inspect_status()["may_use_device"])
        self.assertEqual(self.facts(root), before)
        with store._connection() as connection:
            connection.execute("DELETE FROM profiles")  # Explicit owned fixture only.
        before = self.facts(root)
        self.assertEqual(status.inspect_status()["state"], "empty")
        self.assertEqual(self.facts(root), before)

    def test_readonly_uri_refuses_sql_writes_even_without_query_only(self):
        root, _store = self.store()
        original_connect = sqlite3.connect
        before, observed = self.facts(root), []
        testcase = self

        class Connection:
            def __init__(self, real):
                self.real = real

            def execute(self, sql, *args):
                try:
                    result = self.real.execute(sql, *args)
                    if sql == "BEGIN":
                        self.real.execute("PRAGMA query_only=OFF")
                        with testcase.assertRaises(sqlite3.OperationalError):
                            self.real.execute("CREATE TABLE prohibited (value)")
                        self.real.execute("PRAGMA query_only=ON")
                    return result
                except sqlite3.Error as error:
                    raise AssertionError("Readonly fixture query failed at: " + sql) from error

            def close(self):
                self.real.close()

        def connect(database_uri, **kwargs):
            observed.append(database_uri)
            self.assertIn("?mode=ro&cache=private", database_uri)
            self.assertTrue(kwargs["uri"])
            self.assertNotIn("immutable", database_uri)
            self.assertNotIn("nolock", database_uri)
            return Connection(original_connect(database_uri, **kwargs))

        with patch.object(journal.sqlite3, "connect", side_effect=connect):
            self.assertEqual(len(journal.TapProvisionJournal.inspect_readonly(root)), 1)
        self.assertEqual(len(observed), 1)
        self.assertEqual(self.facts(root), before)

    def test_sidecars_are_refused_and_never_recovered_or_deleted(self):
        root, store = self.store()
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = store.path.with_name(store.path.name + suffix)
            sidecar.write_bytes(b"declared retained sidecar fixture")
            before = self.facts(root)
            with (
                patch.object(journal.sqlite3, "connect") as connect,
                self.assertRaises(ClientError),
            ):
                journal.TapProvisionJournal.inspect_readonly(root)
            connect.assert_not_called()
            self.assertEqual(self.facts(root), before)
            sidecar.unlink()  # Only this newly created explicit fixture.

    def test_wal_bad_header_and_app_version_refuse_before_connect(self):
        root, store = self.store()
        original = store.path.read_bytes()
        for offset, replacement in (
            (0, b"BAD"),
            (18, b"\x02\x02"),
            (60, b"\0\0\0\x02"),
            (68, b"\0\0\0\0"),
        ):
            raw = original[:offset] + replacement + original[offset + len(replacement) :]
            store.path.write_bytes(raw)
            with (
                patch.object(journal.sqlite3, "connect") as connect,
                self.assertRaises(ClientError),
            ):
                journal.TapProvisionJournal.inspect_readonly(root)
            connect.assert_not_called()
            self.assertEqual(store.path.read_bytes(), raw)
        store.path.write_bytes(original)  # Owned corruption fixture only.

    def test_extra_schema_and_invalid_encrypted_history_are_not_repaired(self):
        root, store = self.store()
        original = store.path.read_bytes()
        connection = sqlite3.connect(store.path)
        try:
            with connection:
                connection.execute("CREATE TABLE foreign_data (value)")
        finally:
            connection.close()
        before = self.facts(root)
        with self.assertRaises(ClientError):
            journal.TapProvisionJournal.inspect_readonly(root)
        self.assertEqual(self.facts(root), before)
        store.path.write_bytes(original)
        with store._connection() as connection:
            connection.execute("UPDATE profiles SET payload=?", (b"invalid encrypted fixture",))
        before = self.facts(root)
        with self.assertRaises(ClientError):
            journal.TapProvisionJournal.inspect_readonly(root)
        self.assertEqual(self.facts(root), before)

    def test_noncontiguous_history_and_positive_previous_operation_refuse(self):
        root, store = self.store()
        original = store.path.read_bytes()
        with store._connection() as connection:
            value = fixtures.completed_value()
            value.update(token="c" * 32, instance="ROOT\\MASKPROXYTAP\\" + "C" * 32, sequence=2)
            value["device"]["instance"] = value["instance"]
            store._save(connection, value, insert=True)
        before = self.facts(root)
        with self.assertRaises(ClientError):
            journal.TapProvisionJournal.inspect_readonly(root)
        self.assertEqual(self.facts(root), before)
        store.path.write_bytes(original)
        with store._connection() as connection:
            connection.execute("DELETE FROM profiles")
            value = fixtures.completed_value()
            value["sequence"] = 2
            store._save(connection, value, insert=True)
        before = self.facts(root)
        with self.assertRaises(ClientError):
            journal.TapProvisionJournal.inspect_readonly(root)
        self.assertEqual(self.facts(root), before)

    def test_concurrent_readers_preserve_snapshot_and_writing_sidecar_refuses(self):
        root, store = self.store()
        before = self.facts(root)
        with ThreadPoolExecutor(max_workers=4) as pool:
            observed = list(
                pool.map(lambda _: journal.TapProvisionJournal.inspect_readonly(root), range(8))
            )
        self.assertTrue(all(item == observed[0] for item in observed))
        self.assertEqual(self.facts(root), before)
        with self.assertRaisesRegex(RuntimeError, "fixture rollback"):
            with store._connection() as connection:
                connection.execute("UPDATE profiles SET revision=revision+1")
                current = self.facts(root)
                with self.assertRaises(ClientError):
                    journal.TapProvisionJournal.inspect_readonly(root)
                self.assertEqual(self.facts(root), current)
                raise RuntimeError("fixture rollback")
        self.assertEqual(self.facts(root), before)

    def test_close_failure_retains_exact_connection_and_original_error(self):
        root, _store = self.store()
        original_connect, owners = sqlite3.connect, []

        class Connection:
            def __init__(self, real):
                self.real, self.fail_close = real, True

            def execute(self, *args):
                return self.real.execute(*args)

            def close(self):
                if self.fail_close:
                    self.fail_close = False
                    raise OSError("explicit fixture close failure")
                self.real.close()

        def connect(*args, **kwargs):
            owner = Connection(original_connect(*args, **kwargs))
            owners.append(owner)
            return owner

        original = ClientError("invalid_tap_provision", "Declared row failure")
        try:
            with (
                patch.object(journal.sqlite3, "connect", side_effect=connect),
                patch.object(journal.TapProvisionJournal, "_rows", side_effect=original),
                self.assertRaises(ClientError) as result,
            ):
                journal.TapProvisionJournal.inspect_readonly(root)
            self.assertIs(result.exception, original)
            self.assertIs(result.exception.tap_status_connection, owners[0])
        finally:
            for owner in owners:
                owner.close()

    def test_unknown_directory_entry_is_not_silently_accepted(self):
        root, _store = self.store()
        (root / "foreign.txt").write_text("retained fixture", encoding="utf8")
        before = self.facts(root)
        with self.assertRaises(ClientError):
            status.inspect_status()
        self.assertEqual(self.facts(root), before)

    def test_actual_sigint_closes_original_connection_without_writes(self):
        root, _store = self.store()
        original_connect, owners = sqlite3.connect, []

        class Connection:
            def __init__(self, real):
                self.real, self.closed = real, False

            def execute(self, *args):
                return self.real.execute(*args)

            def close(self):
                self.real.close()
                self.closed = True

        def connect(*args, **kwargs):
            owner = Connection(original_connect(*args, **kwargs))
            owners.append(owner)
            return owner

        before = self.facts(root)
        with (
            patch.object(journal.sqlite3, "connect", side_effect=connect),
            patch.object(
                journal.TapProvisionJournal,
                "_rows",
                side_effect=lambda _connection: signal.raise_signal(signal.SIGINT),
            ),
            self.assertRaises(KeyboardInterrupt),
        ):
            journal.TapProvisionJournal.inspect_readonly(root)
        self.assertTrue(owners[0].closed)
        self.assertEqual(self.facts(root), before)

    def test_sigterm_connect_return_window_closes_original_connection(self):
        root, _store = self.store()
        original_connect, owners = sqlite3.connect, []

        class Connection:
            def __init__(self, real):
                self.real, self.closed = real, False

            def close(self):
                self.real.close()
                self.closed = True

        def connect(*args, **kwargs):
            owner = Connection(original_connect(*args, **kwargs))
            owners.append(owner)
            signal.raise_signal(signal.SIGTERM)
            return owner

        def interrupt(_signum, _frame):
            raise KeyboardInterrupt

        previous = signal.signal(signal.SIGTERM, interrupt)
        before = self.facts(root)
        try:
            with (
                patch.object(journal.sqlite3, "connect", side_effect=connect),
                self.assertRaises(KeyboardInterrupt),
            ):
                journal.TapProvisionJournal.inspect_readonly(root)
        finally:
            signal.signal(signal.SIGTERM, previous)
        self.assertTrue(owners[0].closed)
        self.assertEqual(self.facts(root), before)


if __name__ == "__main__":
    unittest.main()
