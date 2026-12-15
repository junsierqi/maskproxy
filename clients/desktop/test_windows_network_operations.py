"""Private storage/cut/concurrency fixtures; no native route or core execution."""

import copy
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path
from unittest.mock import patch

import test_state as state_fixture
from maskproxy_device import windows_network_operations as module
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.process_identity import process_identity
from maskproxy_device.session_lock import SessionLock
from maskproxy_device.windows_network_messages import ABI, RouteRequest
from test_windows_network_state import packed, record

IDENTITY, OTHER = "a1" * 32, "b2" * 32


def context(controller=None):
    # Deliberately synthetic core/driver data; no claim of native authentication.
    core = dict(process_identity(os.getpid()) if controller is None else controller)
    core["pid"] += 1
    return dict(
        network_token="ab" * 16,
        core=core,
        runtime=dict(abi=ABI, version="2.7.10", core_sha256="cd" * 32),
        adapter=dict(
            token="ef" * 16,
            instance="ROOT\\MASKPROXYTAP\\" + "EF" * 16,
            guid="{12345678-1234-1234-1234-123456789ABC}",
            luid="1688849877041152",
            index=7,
            driver=dict(
                inf="oem1.inf",
                version="9.27.0.0",
                provider="public fixture",
                inf_sha256="12" * 32,
                image_sha256="34" * 32,
            ),
        ),
    )


def request():
    return RouteRequest("add", 0, 2, "192.0.2.0/24", "192.0.2.1", 7, 10)


def view(*, present=False):
    row = record("routes")
    row.update(
        DestinationPrefix=request().destination,
        NextHop=request().gateway,
        RouteMetric=10,
        Caption="PRIVATE reported route",
    )
    return packed("routes", [row] if present else [])


def payload():
    controller = dict(
        pid=100,
        start="123",
        owner="fixture-owner",
        boot="win-system-v1:123" if os.name == "nt" else "a" * 32,
        executable=str(Path(sys.executable).absolute()),
    )
    return dict(
        v=1,
        revision=0,
        token="56" * 16,
        controller=controller,
        operations=[],
        **context(controller),
    )


class SchemaTests(unittest.TestCase):
    def assert_bad(self, data, revision=0):
        with self.assertRaises(ClientError) as error:
            module._payload(IDENTITY, revision, data)
        self.assertEqual(error.exception.code, "invalid_windows_operations")
        self.assertNotIn("PRIVATE", str(error.exception))

    def test_context_is_strict_and_metadata_never_claims_native_ownership(self):
        self.assertEqual(module._payload(IDENTITY, 0, payload()).value()["operations"], [])
        for field, replacement in (
            ("network_token", "invalid"),
            ("token", True),
            ("v", True),
            ("operations", {}),
            ("controller", None),
            ("core", {}),
        ):
            self.assert_bad({**payload(), field: replacement})
        self.assert_bad({**payload(), "extra": "PRIVATE"})
        for key, field, replacement in (
            ("runtime", "abi", "other-abi"),
            ("runtime", "version", "2.6"),
            ("runtime", "core_sha256", "short"),
            ("adapter", "token", "a"),
            ("adapter", "instance", "ROOT\\OTHER\\PRIVATE"),
            ("adapter", "guid", "{12345678-1234-1234-1234-123456789abc}"),
            ("adapter", "luid", "01"),
            ("adapter", "luid", str(2**64)),
            ("adapter", "index", True),
            ("adapter", "index", 0),
            ("adapter", "driver", {}),
            ("core", "boot", "a" * 32),
        ):
            data = payload()
            data[key][field] = replacement
            if key == "core" and replacement == data["controller"]["boot"]:
                data[key][field] = "b" * 32
            with self.subTest(key=key, field=field):
                self.assert_bad(data)
        data = payload()
        data["core"]["pid"] = data["controller"]["pid"]
        self.assert_bad(data)

    def test_decoded_payload_is_deeply_immutable_and_repr_has_no_route_data(self):
        value = module._payload(IDENTITY, 0, payload())
        changed = value.value()
        changed["adapter"]["driver"]["provider"] = "PRIVATE mutation"
        self.assertNotEqual(value.value(), changed)
        with self.assertRaises(FrozenInstanceError):
            value.payload = b"changed"
        self.assertNotIn("PRIVATE", repr(value))

    def test_full_selected_view_rejects_unknown_missing_or_foreign_fields(self):
        values = [None, {}, {**view(), "extra": 1}]
        data = view(present=True)
        data["columns"] = data["columns"][:-1]
        values.append(data)
        for field, replacement in (
            ("InterfaceIndex", 8),
            ("DestinationPrefix", "198.18.0.0/24"),
            ("NextHop", "192.0.2.2"),
            ("AddressFamily", 23),
        ):
            row = record("routes")
            row.update(DestinationPrefix=request().destination, NextHop=request().gateway)
            row[field] = replacement
            values.append(packed("routes", [row]))
        for value in values:
            with self.assertRaises(ClientError):
                module._view(value, request())
        value = view(present=True)
        self.assertEqual(module._view(value, request()), value)

    def test_invalid_request_and_report_types_do_not_get_converted_to_success(self):
        for value in (None, {}, {"action": "add"}, {"message_id": True}):
            with self.assertRaises(ClientError):
                module._request(value, payload()["adapter"])
        for status in (True, False, -1, 2**32, "PRIVATE", 0.0):
            with self.assertRaises(ClientError):
                module._report(
                    dict(api="CreateIpForwardEntry2", status=status, after=None), request()
                )
        with self.assertRaises(ClientError):
            module._report(dict(api="DeleteIpForwardEntry2", status=0, after=None), request())

    def test_impossible_revision_duplicate_operation_and_unknown_history_refuse(self):
        data = payload()
        operation = dict(
            id="78" * 16, sequence=1, request=asdict(request()), before=view(), report=None
        )
        data.update(revision=1, operations=[operation])
        module._payload(IDENTITY, 1, copy.deepcopy(data))
        self.assert_bad({**data, "revision": 2}, revision=2)
        altered = copy.deepcopy(data)
        altered["operations"][0]["owned"] = True
        self.assert_bad(altered, revision=1)
        for status in (None, 5):
            altered = copy.deepcopy(data)
            altered["operations"][0]["report"] = dict(
                api="CreateIpForwardEntry2", status=status, after=None
            )
            extra = copy.deepcopy(operation)
            extra["sequence"] = 2
            if status is None:
                extra["id"] = "90" * 16
            altered.update(revision=3, operations=[altered["operations"][0], extra])
            self.assert_bad(altered, revision=3)
        # Individually valid rows can still exceed the aggregate transcript cap.
        row = record("routes")
        row.update(DestinationPrefix=request().destination, NextHop=request().gateway)
        for field in ("Caption", "Description", "ElementName", "InstanceID"):
            row[field] = "x" * 1024
        before = packed("routes", [row])
        module._view(before, request())
        operations = []
        for index in range(module.MAX_OPERATIONS):
            operations.append(
                dict(
                    id=f"{index:032x}",
                    sequence=index + 1,
                    request=asdict(request()),
                    before=copy.deepcopy(before),
                    report=dict(api="CreateIpForwardEntry2", status=5, after=None),
                )
            )
        self.assert_bad({**payload(), "revision": 128, "operations": operations}, revision=128)


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            self.skipTest("Unsafe Windows test ancestors; no ACL repair")
        self.temporary = tempfile.TemporaryDirectory(prefix="maskproxy-operation-log-")
        self.addCleanup(self.temporary.cleanup)
        self.root = private_directory(Path(self.temporary.name).resolve() / "private", create=True)
        self.store = module.WindowsNetworkOperations.open(self.root, create=True)

    def begin(self, identity=IDENTITY):
        return self.store.begin(identity, **context())

    def prepared(self):
        value = self.store.prepare(self.begin(), request(), view())
        return value, value.value()["operations"][0]["id"]

    def assert_code(self, code, function):
        with self.assertRaises(ClientError) as error:
            function()
        self.assertEqual(error.exception.code, code)

    def test_missing_database_is_not_initialized_without_explicit_create(self):
        other = private_directory(self.root / "other", create=True)
        with self.assertRaises(ClientError):
            module.WindowsNetworkOperations.open(other)
        self.assertFalse((other / module.WindowsNetworkOperations.filename).exists())
        self.store.path.unlink()  # Only this empty disposable fixture database.
        with self.assertRaises(ClientError):
            self.store.any_pending()
        self.assertFalse(self.store.path.exists())

    def test_initialization_lock_refuses_competing_open_without_replacing_database(self):
        before = self.store.path.read_bytes()
        with SessionLock(self.root, module.DATABASE_LOCK):
            self.assert_code(
                "session_busy", lambda: module.WindowsNetworkOperations.open(self.root, create=True)
            )
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertFalse(module.WindowsNetworkOperations.open(self.root).any_pending())

    def test_real_private_persistence_exact_report_replay_and_all_results_remain_pending(self):
        prepared, operation = self.prepared()
        completed = self.store.report(prepared, operation, 0, view(present=True))
        self.assertEqual(completed.revision, 2)
        self.assertEqual(self.store.report(prepared, operation, 0, view(present=True)), completed)
        reopened = module.WindowsNetworkOperations.open(self.root)
        self.assertEqual(reopened.load(IDENTITY), completed)
        self.assertTrue(reopened.any_pending())
        self.assertEqual(completed.value()["operations"][0]["report"]["after"], view(present=True))
        with closing(sqlite3.connect(self.store.path)) as db, db:
            stored = db.execute("SELECT payload FROM profiles").fetchone()[0]
        if os.name == "nt":
            self.assertNotIn(b"PRIVATE reported route", stored)
        else:
            self.assertIn(b"PRIVATE reported route", stored)

    def test_unreported_or_unknown_operation_stops_new_intents_and_cannot_be_upgraded(self):
        prepared, operation = self.prepared()
        self.assert_code(
            "windows_operations_pending", lambda: self.store.prepare(prepared, request(), view())
        )
        unknown = self.store.report(prepared, operation, None, view(present=True))
        self.assert_code(
            "windows_operations_pending", lambda: self.store.prepare(unknown, request(), view())
        )
        self.assert_code(
            "windows_operations_conflict",
            lambda: self.store.report(unknown, operation, 0, view(present=True)),
        )
        self.assertEqual(self.store.report(prepared, operation, None, view(present=True)), unknown)
        with patch.object(module, "process_identity", side_effect=AssertionError("Old PID probe")):
            self.assertEqual(self.store.load(IDENTITY), unknown)
            self.assertTrue(self.store.any_pending())

    def test_stale_cross_profile_context_and_conflicting_results_preserve_exact_record(self):
        prepared, operation = self.prepared()
        completed = self.store.report(prepared, operation, 5010, view(present=True))
        self.assert_code(
            "windows_operations_conflict", lambda: self.store.prepare(prepared, request(), view())
        )
        self.assert_code(
            "windows_operations_conflict",
            lambda: self.store.report(completed, operation, 0, view(present=True)),
        )
        other = self.begin(OTHER)
        self.assert_code(
            "windows_operations_conflict",
            lambda: self.store.report(other, operation, 5010, view(present=True)),
        )
        changed = completed.value()
        changed["network_token"] = "98" * 16
        forged = module._payload(IDENTITY, completed.revision, changed)
        self.assert_code(
            "windows_operations_conflict",
            lambda: self.store.report(forged, operation, 5010, view(present=True)),
        )
        self.assertEqual(self.store.load(IDENTITY), completed)

    def test_parallel_exact_replays_have_one_report_revision_and_conflicts_have_one_winner(self):
        prepared, operation = self.prepared()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(lambda _: self.store.report(prepared, operation, 0, view()), range(2))
            )
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0].revision, 2)
        second = self.store.prepare(results[0], request(), view())
        operation = second.value()["operations"][-1]["id"]

        def report(status):
            try:
                return self.store.report(second, operation, status, view())
            except ClientError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(report, (0, 5)))
        self.assertEqual(sum(type(result) is module.Transcript for result in results), 1)
        self.assertIn("windows_operations_conflict", results)
        self.assertEqual(self.store.load(IDENTITY).revision, 4)

    def test_failed_result_persistence_retains_committed_intent_and_exact_retry(self):
        prepared, operation = self.prepared()
        with patch.object(
            self.store, "_encode", side_effect=ClientError("fixture_storage_failure", "fixture")
        ):
            self.assert_code(
                "fixture_storage_failure", lambda: self.store.report(prepared, operation, 0, view())
            )
        self.assertEqual(self.store.load(IDENTITY), prepared)
        self.assertTrue(self.store.any_pending())
        self.assertEqual(self.store.report(prepared, operation, 0, view()).revision, 2)

    def test_operation_capacity_refuses_before_any_new_intent(self):
        current = self.begin()
        for _ in range(module.MAX_OPERATIONS):
            current = self.store.prepare(current, request(), view())
            operation = current.value()["operations"][-1]["id"]
            current = self.store.report(current, operation, 5, None)
        self.assert_code(
            "windows_operations_capacity", lambda: self.store.prepare(current, request(), view())
        )
        self.assertEqual(self.store.load(IDENTITY), current)
        self.assertTrue(self.store.any_pending())

    def test_corrupt_payload_or_database_identity_never_gets_reset(self):
        self.begin()
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("UPDATE profiles SET payload=?", (b"PRIVATE corrupt record",))
        with self.assertRaises(ClientError):
            self.store.load(IDENTITY)
        with self.assertRaises(ClientError):
            self.store.any_pending()
        with closing(sqlite3.connect(self.store.path)) as db, db:
            self.assertEqual(
                db.execute("SELECT payload FROM profiles").fetchone()[0], b"PRIVATE corrupt record"
            )
            db.execute("PRAGMA application_id=0")
        with self.assertRaises(ClientError):
            module.WindowsNetworkOperations.open(self.root, create=True)
        with closing(sqlite3.connect(self.store.path)) as db, db:
            self.assertEqual(db.execute("PRAGMA application_id").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM profiles").fetchone(), (1,))

    def test_real_child_commit_then_exit_survives_and_new_creator_cannot_adopt(self):
        for mode in ("intent", "unknown"):
            child_root = private_directory(self.root / mode, create=True)
            result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--commit-and-exit",
                    str(child_root),
                    mode,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 73, result.stderr.decode(errors="replace"))
            recovered = module.WindowsNetworkOperations.open(child_root)
            saved = recovered.load(IDENTITY)
            self.assertEqual(saved.revision, 1 if mode == "intent" else 2)
            self.assertTrue(recovered.any_pending())
            self.assert_code(
                "windows_operations_owner_changed",
                lambda recovered=recovered, saved=saved: recovered.prepare(
                    saved, request(), view()
                ),
            )
            self.assertEqual(recovered.load(IDENTITY), saved)


def crash_worker(directory, mode):
    store = module.WindowsNetworkOperations.open(private_directory(Path(directory)), create=True)
    saved = store.begin(IDENTITY, **context())
    saved = store.prepare(saved, request(), view())
    if mode == "unknown":
        store.report(saved, saved.value()["operations"][0]["id"], None, None)
    elif mode != "intent":
        raise ValueError("Invalid public crash fixture mode")
    os._exit(73)  # Only this test's SQLite writer; no live native/core operation.


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--commit-and-exit":
        crash_worker(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
