"""Actual private files/SQLite/processes; key material is explicit public fixture."""

import ctypes
import errno
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import test_profiles as fixture
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from maskproxy_device import private_storage as storage_module
from maskproxy_device import private_store as store_module
from maskproxy_device.authorization import Binding
from maskproxy_device.errors import ClientError
from maskproxy_device.keys import fingerprint
from maskproxy_device.private_storage import (
    WindowsSecurity,
    dpapi,
    local_windows_path,
    private_directory,
)
from maskproxy_device.profiles import parse_profile
from maskproxy_device.state import PROTECTION, StateStore, identity_for


def public_fixture():
    return (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


def windows_environment_safe():
    home = Path(os.environ["USERPROFILE"]).resolve(strict=True)
    path = Path(tempfile.gettempdir()).resolve(strict=True)
    if not path.is_relative_to(home):
        return False
    security = WindowsSecurity()
    try:
        for parent in (path, *path.parents):
            security.check(parent, directory=True, ancestor=True)
            if parent == home:
                return True
    except ClientError:
        return False
    return False


class PathPreflightTests(unittest.TestCase):
    def test_windows_syntax_is_rejected_without_filesystem_or_security_calls(self):
        invalid = [
            None,
            4,
            b"C:\\private",
            "",
            "private",
            "C:private",
            r"\\127.0.0.1\not-a-share\private",
            r"\\?\C:\private",
            r"\\.\C:\private",
            r"\private",
            r"C:\a\..\private",
            r"C:\a\.\private",
            r"C:\a:stream\private",
            "C:\\a \\private",
            "C:\\a.\\private",
            r"C:\NUL\private",
            r"C:\CONIN$\private",
            r"C:\CONOUT$\private",
            r"C:\NUL .txt\private",
            r"C:\COM1.txt\private",
            r"C:\LPT²\private",
            "C:\\a\x00\\private",
            r"C:\a?\private",
        ]
        with (
            patch.object(Path, "resolve", side_effect=AssertionError("resolve")),
            patch.object(Path, "lstat", side_effect=AssertionError("lstat")),
            patch.object(storage_module, "WindowsSecurity", side_effect=AssertionError("security")),
        ):
            for value in invalid:
                with self.subTest(value_type=type(value).__name__):
                    with self.assertRaises(ClientError) as result:
                        local_windows_path(value)
                    self.assertEqual(result.exception.code, "unsafe_state_storage")
                    if os.name == "nt":
                        with self.assertRaises(ClientError):
                            private_directory(value, create=True)

    def test_supported_windows_syntax_is_pure_and_unicode_safe(self):
        with (
            patch.object(Path, "resolve", side_effect=AssertionError("resolve")),
            patch.object(Path, "lstat", side_effect=AssertionError("lstat")),
        ):
            self.assertEqual(
                str(local_windows_path("C:/Users/中文/private")), "C:\\Users\\中文\\private"
            )

    def test_invalid_input_type_has_typed_failure(self):
        for value in (None, 4, b"/private", object()):
            with self.assertRaises(ClientError) as result:
                private_directory(value, create=True)
            self.assertEqual(result.exception.code, "unsafe_state_storage")

    @unittest.skipUnless(os.name == "nt", "Windows native token profile")
    def test_profile_comes_from_token_not_environment(self):
        actual = WindowsSecurity(with_profile=True).profile
        with patch.dict(os.environ, {"USERPROFILE": r"\\127.0.0.1\not-a-share"}):
            self.assertEqual(WindowsSecurity(with_profile=True).profile, actual)

    @unittest.skipUnless(os.name == "nt", "Windows target preflight")
    def test_outside_token_profile_refused_before_any_target_probe_or_create(self):
        security = WindowsSecurity(with_profile=True)
        candidates = [security.profile, security.profile.parent / "other-user" / "private"]
        with (
            patch.object(storage_module, "WindowsSecurity", return_value=security),
            patch.object(Path, "resolve", side_effect=AssertionError("resolve")),
            patch.object(Path, "lstat", side_effect=AssertionError("lstat")),
            patch.object(WindowsSecurity, "create_directory", side_effect=AssertionError("create")),
        ):
            for candidate in candidates:
                with self.assertRaises(ClientError):
                    private_directory(candidate, create=True)

    @unittest.skipUnless(os.name == "nt", "Windows native drive failure gate")
    def test_unknown_or_network_profile_drive_refused_before_target_probe(self):
        native = ctypes.WinDLL
        for drive_type in (0, 1, 2, 4, 5, 6):
            kernel = native("kernel32", use_last_error=True)
            kernel.GetDriveTypeW = Mock(return_value=drive_type)

            def library(name, *args, kernel=kernel, **kwargs):
                return kernel if name == "kernel32" else native(name, *args, **kwargs)

            with (
                patch.object(ctypes, "WinDLL", side_effect=library),
                patch.object(Path, "resolve", side_effect=AssertionError("resolve")),
                patch.object(Path, "lstat", side_effect=AssertionError("lstat")),
                patch.object(
                    WindowsSecurity, "create_directory", side_effect=AssertionError("create")
                ),
            ):
                with self.assertRaises(ClientError):
                    private_directory(Path(os.environ["USERPROFILE"]) / "private", create=True)
                kernel.GetDriveTypeW.assert_called_once()


class EnvironmentTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows actual host-ancestor policy")
    def test_unsafe_existing_environment_is_refused_without_database_creation(self):
        if windows_environment_safe():
            self.skipTest("Host ancestors are safe; hostile parent is covered by StateTests")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / "private"
            with self.assertRaises(ClientError) as result:
                private_directory(path, create=True)
            self.assertEqual(result.exception.code, "unsafe_state_storage")
            self.assertFalse(path.exists())
            self.assertFalse((path / "state.sqlite3").exists())


class StateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name == "nt" and not windows_environment_safe():
            raise unittest.SkipTest(
                "Existing Windows profile/temp ancestors grant other users control; "
                "functional private-state tests require an isolated safe Windows profile"
            )
        fixture.ProfileTests.setUpClass()
        cls.profile = parse_profile(fixture.ProfileTests.data)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = private_directory(Path(self.temp.name).resolve() / "private", create=True)
        self.store = StateStore(self.directory, initialize=True)

    def imported(self):
        return self.store.import_profile(self.profile, "https://portal.example.com")

    @unittest.skipUnless(os.name == "nt", "Windows actual local junction")
    def test_local_junction_is_refused_before_resolve_or_descendant_probe(self):
        target = self.directory / "target"
        target.mkdir()
        junction = self.directory / "junction"
        code = (
            "$ErrorActionPreference='Stop'; "
            "$data=[Console]::In.ReadToEnd()|ConvertFrom-Json; "
            "New-Item -ItemType Junction -Path $data.link -Target $data.target|Out-Null"
        )
        import base64

        encoded = base64.b64encode(code.encode("utf-16le")).decode()
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-EncodedCommand", encoded],
            input=json.dumps({"link": str(junction), "target": str(target)}),
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )
        self.addCleanup(junction.rmdir)
        original = Path.lstat

        def no_descendant(path, *args, **kwargs):
            if path != junction and path.is_relative_to(junction):
                raise AssertionError("junction descendant probed")
            return original(path, *args, **kwargs)

        with (
            patch.object(Path, "lstat", no_descendant),
            patch.object(Path, "resolve", side_effect=AssertionError("resolve before refusal")),
            patch.object(WindowsSecurity, "create_directory", side_effect=AssertionError("create")),
        ):
            self.assert_code(
                "unsafe_state_storage",
                lambda: private_directory(junction / "never-created", create=True),
            )
        self.assertFalse((target / "never-created").exists())

    def assert_code(self, code, action):
        with self.assertRaises(ClientError) as result:
            action()
        self.assertEqual(result.exception.code, code)
        self.assertNotIn("PRIVATE KEY", str(result.exception))

    def child(self, operation="import", **extra):
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("state_process_fixture.py"))],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        data = json.dumps(
            dict(
                directory=str(self.directory),
                operation=operation,
                profile=self.profile.configuration(),
                origin="https://portal.example.com",
                **extra,
            )
        ).encode()
        return process, data

    def test_explicit_initialize_open_and_missing_never_recreates(self):
        self.assert_code(
            "invalid_device_state", lambda: StateStore(self.directory, initialize=True)
        )
        self.store.path.unlink()
        self.assert_code("state_missing", lambda: StateStore(self.directory))
        self.assert_code("unsafe_state_storage", lambda: self.imported())
        self.assertFalse(self.store.path.exists())

    def test_durable_pending_intent_reopen_and_stable_alias(self):
        state = self.imported()
        self.assertTrue(state.fresh)
        self.assertFalse(state.public_key_pem)
        self.assertIsNone(state.binding)
        loaded = StateStore(self.directory).load(state.identity)
        self.assertFalse(loaded.fresh)
        self.assertEqual(loaded.alias, state.alias)
        self.assertEqual(loaded.profile.configuration(), self.profile.configuration())
        self.assertFalse(self.imported().fresh)
        self.assertNotIn("PRIVATE KEY", repr(loaded))
        self.assertEqual(
            identity_for("https://PORTAL.example.com:443/", self.profile.device_id)[1],
            state.identity,
        )
        self.assertNotEqual(
            identity_for("https://other.example.com", self.profile.device_id)[1], state.identity
        )

    def test_key_pin_binding_and_revision_compare_and_swap(self):
        pending = self.imported()
        pem = public_fixture()
        ready = self.store.update(pending, public_key_pem=pem)
        binding = Binding(
            "ab" * 16,
            self.profile.device_id,
            self.profile.serial,
            2,
            fingerprint(pem),
            "Desktop",
            "windows" if os.name == "nt" else "linux",
            PROTECTION,
        )
        bound = self.store.update(ready, binding=binding)
        self.assertEqual(StateStore(self.directory).load(bound.identity).binding, binding)
        self.assert_code("state_conflict", lambda: self.store.update(ready, binding=None))
        self.assert_code(
            "invalid_device_state",
            lambda: self.store.update(bound, public_key_pem=public_fixture()),
        )
        kept = self.store.update(bound)
        self.assertEqual(kept.binding, binding)
        cleared = self.store.update(kept, binding=None)
        self.assertIsNone(cleared.binding)
        self.assertEqual(cleared.public_key_pem, pem)
        self.assertEqual(cleared.profile.configuration(), self.profile.configuration())

    def test_import_changed_profile_or_trust_cannot_overwrite(self):
        state = self.imported()
        changed = replace(self.profile, port=self.profile.port + 1)
        self.assert_code(
            "profile_changed", lambda: self.store.import_profile(changed, state.origin)
        )
        self.assert_code(
            "profile_changed",
            lambda: self.store.import_profile(
                self.profile, state.origin, ca_pem=fixture.pem(fixture.ProfileTests.ca)
            ),
        )
        self.assertEqual(self.store.load(state.identity).revision, 0)

    def test_invalid_binding_rolls_back_without_losing_pin(self):
        state = self.store.update(self.imported(), public_key_pem=public_fixture())
        bad = Binding(
            "ab" * 16,
            "00" * 16,
            self.profile.serial,
            0,
            fingerprint(state.public_key_pem),
            "Desktop",
            "linux",
            PROTECTION,
        )
        self.assert_code("invalid_device_state", lambda: self.store.update(state, binding=bad))
        self.assertEqual(self.store.load(state.identity).revision, state.revision)
        self.assertIsNone(self.store.load(state.identity).binding)

    def test_process_competition_one_fresh_intent(self):
        children = [self.child() for _ in range(6)]
        try:
            for process, data in children:
                process.stdin.write(data)
                process.stdin.close()
                process.stdin = None
            values = []
            for process, _ in children:
                output, error = process.communicate(timeout=15)
                self.assertEqual(process.returncode, 0, error.decode(errors="replace")[-1500:])
                values.append(json.loads(output))
            self.assertEqual(sum(v["fresh"] for v in values), 1)
            self.assertEqual(len({v["identity"] for v in values}), 1)
            self.assertFalse(self.store.load(values[0]["identity"]).fresh)
        finally:
            for process, _ in children:
                if process.poll() is None:
                    process.kill()
                process.communicate()

    def test_committed_reply_lost_and_uncommitted_process_crash(self):
        process, data = self.child("committed-crash")
        output, error = process.communicate(data, timeout=15)
        self.assertEqual(process.returncode, 19, error.decode(errors="replace"))
        identity = json.loads(output)["identity"]
        self.assertFalse(self.store.load(identity).fresh)
        process, data = self.child("rollback")
        _, error = process.communicate(data, timeout=15)
        self.assertEqual(process.returncode, 19, error.decode(errors="replace"))
        self.assertEqual(self.store.load(identity).alias, "maskproxy-device-v1-" + identity)
        self.assertFalse(self.imported().fresh)

    def test_independent_process_stale_key_pins_have_one_cas_winner(self):
        state = self.imported()
        children = [
            self.child("cas", identity=state.identity, revision=0, public_key=public_fixture())
            for _ in range(2)
        ]
        try:
            for process, data in children:
                process.stdin.write(data)
                process.stdin.close()
                process.stdin = None
            results = []
            for process, _ in children:
                output, error = process.communicate(timeout=15)
                self.assertEqual(process.returncode, 0, error.decode(errors="replace"))
                results.append(json.loads(output))
            self.assertEqual(sum(item["updated"] for item in results), 1)
            self.assertEqual(
                [item["code"] for item in results if not item["updated"]], ["state_conflict"]
            )
            loaded = self.store.load(state.identity)
            self.assertEqual(loaded.revision, 1)
            winner = next(index for index, item in enumerate(results) if item["updated"])
            self.assertEqual(loaded.public_key_pem, json.loads(children[winner][1])["public_key"])
        finally:
            for process, _ in children:
                if process.poll() is None:
                    process.kill()
                process.communicate()

    def test_failure_before_commit_leaves_no_intent(self):
        with patch.object(self.store, "_decode", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.imported()
        self.assertTrue(self.imported().fresh)

    def test_peer_removing_transient_journal_during_check_is_safe(self):
        state = self.imported()
        journal = self.store.path.with_name(self.store.path.name + "-journal")
        fd = os.open(journal, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        original = store_module.private_file
        removed = []

        def peer_cleanup(path):
            if path == journal:
                journal.unlink()
                removed.append(True)
            return original(path)

        with patch.object(store_module, "private_file", side_effect=peer_cleanup):
            loaded = self.store.load(state.identity)
        self.assertEqual(removed, [True])
        self.assertEqual(loaded.alias, state.alias)
        self.assertFalse(loaded.fresh)

    def test_extant_unsafe_journal_is_still_rejected_without_repair(self):
        state = self.imported()
        source = self.directory / "linked-journal-source"
        fd = os.open(source, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        journal = self.store.path.with_name(self.store.path.name + "-journal")
        os.link(source, journal)
        self.assert_code("unsafe_state_storage", lambda: self.store.load(state.identity))
        self.assertTrue(journal.exists())
        self.assertEqual(source.stat().st_nlink, 2)

    def test_uncertain_journal_stat_never_counts_as_absence_or_opens_sqlite(self):
        state = self.imported()
        journal = self.store.path.with_name(self.store.path.name + "-journal")
        fd = os.open(journal, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        # pathlib.Path.lstat uses os.stat(follow_symlinks=False), while
        # os.path.lexists uses os.lstat. Inject at the actual helper boundary.
        original = os.stat
        for first_error in (1, 2):
            for error in (
                PermissionError(errno.EACCES, "stat fixture"),
                OSError(errno.EIO, "stat fixture"),
            ):
                with self.subTest(first_error=first_error, error=type(error).__name__):
                    if not journal.exists():
                        fd = os.open(journal, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                        os.close(fd)
                    calls = []

                    def uncertain(
                        path, *args, _calls=calls, _first=first_error, _error=error, **kwargs
                    ):
                        if Path(path) == journal:
                            _calls.append(True)
                            if len(_calls) >= _first:
                                raise _error
                        return original(path, *args, **kwargs)

                    with (
                        patch("os.stat", side_effect=uncertain),
                        patch.object(store_module.sqlite3, "connect") as connect,
                    ):
                        self.assert_code(
                            "unsafe_state_storage", lambda: self.store.load(state.identity)
                        )
                        connect.assert_not_called()
                    self.assertTrue(journal.exists())
                    self.assertEqual(self.store.load(state.identity).revision, state.revision)

    def test_corrupt_database_or_schema_is_not_repaired(self):
        self.store.path.write_bytes(b"invalid database")
        self.assert_code("invalid_device_state", lambda: StateStore(self.directory))
        self.assertEqual(self.store.path.read_bytes(), b"invalid database")

    def test_extra_schema_and_wrong_application_id_denied(self):
        for sql in (
            "CREATE TABLE injected (x)",
            "CREATE TABLE sqliteXunexpected (x)",
            "PRAGMA application_id=99",
        ):
            with self.subTest(sql=sql):
                connection = sqlite3.connect(self.store.path)
                connection.execute(sql)
                connection.commit()
                connection.close()
                self.assert_code("invalid_device_state", lambda: StateStore(self.directory))
                if sql.startswith("CREATE"):
                    connection = sqlite3.connect(self.store.path)
                    table = "sqliteXunexpected" if "sqliteX" in sql else "injected"
                    connection.execute("DROP TABLE " + table)
                    connection.commit()
                    connection.close()

    def test_db_link_refused(self):
        target = self.directory / "other.sqlite3"
        os.link(self.store.path, target)
        self.assert_code("unsafe_state_storage", lambda: StateStore(self.directory))
        target.unlink()
        StateStore(self.directory)

    def test_ciphertext_or_payload_cannot_move_between_origin_identities(self):
        first = self.imported()
        other = self.store.import_profile(self.profile, "https://other.example.com")
        connection = sqlite3.connect(self.store.path)
        raw = connection.execute(
            "SELECT payload FROM profiles WHERE identity=?", (first.identity,)
        ).fetchone()[0]
        connection.execute("UPDATE profiles SET payload=? WHERE identity=?", (raw, other.identity))
        connection.commit()
        connection.close()
        with self.assertRaises(ClientError):
            self.store.load(other.identity)
        self.assertEqual(self.store.load(first.identity).alias, first.alias)

    def test_unknown_ticket_field_rejected_and_caller_snapshot_not_authoritative(self):
        state = self.imported()
        forged = replace(state, profile=replace(self.profile, port=19999))
        ready = self.store.update(forged, public_key_pem=public_fixture())
        self.assertEqual(ready.profile.port, self.profile.port)
        connection = sqlite3.connect(self.store.path)
        blob = connection.execute(
            "SELECT payload FROM profiles WHERE identity=?", (state.identity,)
        ).fetchone()[0]
        raw = dpapi(blob, state.identity.encode(), decrypt=True) if os.name == "nt" else blob
        payload = json.loads(raw)
        payload["ticket"] = "not-a-real-secret"
        data = self.store._encode(state.identity, payload)
        connection.execute("UPDATE profiles SET payload=? WHERE identity=?", (data, state.identity))
        connection.commit()
        connection.close()
        self.assert_code("invalid_device_state", lambda: self.store.load(state.identity))

    def test_capacity_and_shared_profile_key_are_not_bypasses(self):
        state = self.imported()
        shared_pem = (
            self.profile.private_key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode()
        )
        self.assert_code(
            "invalid_device_state", lambda: self.store.update(state, public_key_pem=shared_pem)
        )
        self.assertEqual(self.store.load(state.identity).revision, 0)
        connection = sqlite3.connect(self.store.path)
        connection.executemany(
            "INSERT INTO profiles VALUES (?,0,?)",
            [(f"{i:064x}", b"capacity-fixture") for i in range(127)],
        )
        connection.commit()
        connection.close()
        self.assert_code(
            "state_capacity",
            lambda: self.store.import_profile(self.profile, "https://full.example.com"),
        )
        self.assertFalse(self.imported().fresh)

    @unittest.skipUnless(os.name == "nt", "Windows actual private DACL branch")
    def test_windows_broadened_acl_is_rejected_without_repair(self):
        executable = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        result = subprocess.run(
            [str(executable), str(self.directory), "/grant", "*S-1-1-0:(OI)(CI)R"],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0)
        self.assert_code("unsafe_state_storage", lambda: StateStore(self.directory))
        self.assert_code("unsafe_state_storage", lambda: private_directory(self.directory))

    @unittest.skipUnless(os.name == "nt", "Windows actual ancestor DACL branch")
    def test_windows_private_leaf_below_other_user_writable_parent_is_rejected(self):
        parent = private_directory(self.directory / "parent", create=True)
        leaf = private_directory(parent / "leaf", create=True)
        executable = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        result = subprocess.run(
            [str(executable), str(parent), "/grant", "*S-1-1-0:(OI)(CI)F"],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0)
        self.assert_code("unsafe_state_storage", lambda: private_directory(leaf))
        self.assert_code("unsafe_state_storage", lambda: StateStore(leaf, initialize=True))
        self.assertFalse((leaf / "state.sqlite3").exists())

    @unittest.skipUnless(os.name == "nt", "Windows actual file DACL branch")
    def test_windows_foreign_file_read_access_is_rejected(self):
        executable = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        result = subprocess.run(
            [str(executable), str(self.store.path), "/grant", "*S-1-1-0:R"],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0)
        self.assert_code("unsafe_state_storage", lambda: StateStore(self.directory))

    @unittest.skipUnless(os.name == "nt", "Windows actual read-only ancestor branch")
    def test_windows_read_only_foreign_ancestor_does_not_grant_leaf_access(self):
        parent = private_directory(self.directory / "readable", create=True)
        leaf = private_directory(parent / "leaf", create=True)
        executable = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        result = subprocess.run(
            [str(executable), str(parent), "/grant", "*S-1-1-0:(OI)(CI)R"],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0)
        store = StateStore(leaf, initialize=True)
        state = store.import_profile(self.profile, "https://portal.example.com")
        self.assertTrue(state.fresh)

    @unittest.skipIf(os.name == "nt", "POSIX mode ownership branch")
    def test_posix_unsafe_permissions_and_symlinks_denied(self):
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.store.path.chmod(0o644)
        self.assert_code("unsafe_state_storage", lambda: StateStore(self.directory))
        self.store.path.chmod(0o600)
        moved = self.directory / "original"
        self.store.path.rename(moved)
        self.store.path.symlink_to(moved)
        self.assert_code("unsafe_state_storage", lambda: StateStore(self.directory))

    @unittest.skipUnless(os.name == "nt", "Windows actual DPAPI branch")
    def test_windows_dpapi_context_tamper_and_no_plaintext_profile(self):
        state = self.imported()
        data = self.store.path.read_bytes()
        self.assertNotIn(b"PRIVATE KEY", data)
        self.assertNotIn(b"portal.example.com", data)
        encrypted = dpapi(b"private test", state.identity.encode())
        self.assertEqual(dpapi(encrypted, state.identity.encode(), decrypt=True), b"private test")
        self.assert_code(
            "unsafe_state_storage", lambda: dpapi(encrypted, b"wrong context", decrypt=True)
        )
        damaged = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        self.assert_code(
            "unsafe_state_storage", lambda: dpapi(damaged, state.identity.encode(), decrypt=True)
        )


if __name__ == "__main__":
    unittest.main()
