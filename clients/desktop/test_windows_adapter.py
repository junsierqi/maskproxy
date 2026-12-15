"""Owned resource/journal/process tests; real Windows devices require --hardware."""

import ctypes
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_state as state_fixture
import test_vpn_process as process_fixture
import windows_adapter_fixture as fixture
from maskproxy_device.adapter_journal import AdapterJournal
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.windows_adapter import WindowsAdapter
from maskproxy_device.windows_adapter_native import (
    NativeAdapters,
    valid_device,
    valid_driver,
    valid_instance,
)

HARDWARE = "--hardware" in sys.argv
if HARDWARE:
    sys.argv.remove("--hardware")
HERE = Path(__file__).resolve().parent
IDENTITY = "ab" * 32


def wait_ready(path, child, *, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            try:
                return json.loads(path.read_text())
            except ValueError:
                pass
        if child.poll() is not None:
            raise AssertionError("Owned fixture exited before its durable checkpoint")
        time.sleep(0.02)
    raise AssertionError("Owned adapter checkpoint deadline expired")


class SchemaTests(unittest.TestCase):
    def test_signed_setupapi_absence_matches_only_its_documented_dword(self):
        native = NativeAdapters.__new__(NativeAdapters)
        native.api = SimpleNamespace(SetupDiOpenDeviceInfoW=Mock(return_value=0))
        instance = "ROOT\\MASKPROXYTAP\\" + "A" * 32
        for code in (0xE000020B, 0xE000020B - 2**32):
            with patch.object(ctypes, "get_last_error", return_value=code, create=True):
                self.assertIsNone(native.open_device(1, instance))
        for code in (5, 87, 0xE0000204, 0):
            with patch.object(ctypes, "get_last_error", return_value=code, create=True):
                with self.assertRaises(ClientError) as result:
                    native.open_device(1, instance)
                self.assertEqual(result.exception.code, "adapter_native_failed")

    def test_exact_instance_prefix_and_supported_driver_only(self):
        self.assertTrue(valid_instance("ROOT\\MASKPROXYTAP\\" + "A" * 32))
        for value in ("ROOT\\NET\\0000", "ROOT\\MASKPROXYTAP\\" + "a" * 32, "", None):
            self.assertFalse(valid_instance(value))
        self.assertTrue(valid_driver(fixture.DRIVER))
        for changes in ({"inf": "../oem1.inf"}, {"version": "9.26.0.0"}, {"image_sha256": ""}):
            self.assertFalse(valid_driver({**fixture.DRIVER, **changes}))

    def test_device_snapshot_does_not_accept_foreign_hardware_or_missing_identity(self):
        instance = "ROOT\\MASKPROXYTAP\\" + "A" * 32
        value = dict(
            instance=instance,
            guid="{" + str(uuid.uuid4()).upper() + "}",
            hardware=["tap0901"],
            service="tap0901",
        )
        self.assertTrue(valid_device(value, instance, complete=True))
        for changes in (
            {"hardware": ["wintun"]},
            {"service": "ovpn-dco"},
            {"instance": "ROOT\\NET\\0000"},
            {"guid": None},
        ):
            self.assertFalse(valid_device({**value, **changes}, instance, complete=True))


class PrivateCase(unittest.TestCase):
    def setUp(self):
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            self.skipTest("Unsafe fixture ancestors; no host ACL repair")
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-adapter-")
        self.addCleanup(self.cleanup_private_fixture)
        self.root = private_directory(Path(self.temp.name).resolve() / "private", create=True)
        self.mode = self.remove_mode = "normal"
        self.resources, self.operations, self.children = [], [], []
        self.model = self.root / "fixture-device.json"
        self.temp_parent = Path(self.temp.name).resolve().parent
        info = Path(self.temp.name).lstat()
        self.temp_inode = info.st_dev, info.st_ino
        stage = Path.cwd()
        if stage.name.startswith("task29-") and (stage / "source.zip").is_file():
            private_directory(stage)
            path = stage / "created-adapter-fixtures.json"
            values = json.loads(path.read_text()) if path.exists() else []
            values.append(str(self.root))
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w") as stream:
                json.dump(values, stream)
                stream.flush()
                os.fsync(stream.fileno())

    def command(self, request):
        self.operations.append(request["operation"])
        mode = (
            self.mode
            if request["operation"] == "create"
            else self.remove_mode
            if request["operation"] == "remove"
            else "normal"
        )
        return [
            sys.executable,
            str(HERE / "windows_adapter_fixture.py"),
            "--model-worker",
            mode,
            str(self.model),
        ]

    def resource(self, *, identity=IDENTITY, timeout=5):
        value = WindowsAdapter(self.root, identity, timeout=timeout, _worker_command=self.command)
        self.resources.append(value)
        return value

    def creator(self, mode):
        try:
            child = GuardedProcess(
                [
                    sys.executable,
                    str(HERE / "windows_adapter_fixture.py"),
                    "--creator",
                    str(self.root),
                    IDENTITY,
                    mode,
                ]
            )
        except BaseException as error:
            pending = getattr(error, "cleanup_owner", None)
            if isinstance(pending, GuardedProcess):
                self.children.append(pending)
            raise
        self.children.append(child)
        return child

    def cleanup_private_fixture(self):
        uncertain = any(not resource.closed for resource in getattr(self, "resources", []))
        uncertain |= any(not child.closed for child in getattr(self, "children", []))
        try:
            if (self.root / AdapterJournal.filename).exists():
                with AdapterJournal(self.root)._connection() as connection:
                    uncertain |= (
                        connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] != 0
                    )
        except BaseException:
            uncertain = True
        if uncertain:
            # Never remove durable ownership just because a test has failed.
            self.temp._finalizer.detach()
            stage = Path.cwd()
            if stage.name.startswith("task29-") and (stage / "source.zip").is_file():
                private_directory(stage)
                path = stage / "retained-adapter-fixtures.json"
                values = json.loads(path.read_text()) if path.exists() else []
                values.append(str(self.root))
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(descriptor, "w") as stream:
                    json.dump(values, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
            print('{"retained_owned_adapter_fixture":true}', flush=True)
        else:
            target = Path(self.temp.name).resolve(strict=True)
            info = target.lstat()
            if (
                target.parent != self.temp_parent
                or target != self.root.parent
                or not target.name.startswith("maskproxy-adapter-")
                or (info.st_dev, info.st_ino) != self.temp_inode
            ):
                self.temp._finalizer.detach()
                raise AssertionError("Refusing cleanup after private fixture root identity changed")
            self.temp.cleanup()

    def tearDown(self):
        self.mode = self.remove_mode = "normal"
        errors = []
        for child in reversed(self.children):
            try:
                child.close()
            except BaseException as error:
                errors.append(error)
        for resource in reversed(self.resources):
            try:
                resource.close()
            except BaseException as error:
                errors.append(error)
        if not errors and (self.root / AdapterJournal.filename).exists():
            if AdapterJournal(self.root).load(IDENTITY) is not None:
                try:
                    self.resource().recover()
                except BaseException as error:
                    errors.append(error)
        if errors:
            raise errors[0]


class JournalTests(PrivateCase):
    @staticmethod
    def discard_unstarted_fixture(journal, identity):
        # Explicit test-only DB cleanup: these transaction fixtures never launch
        # a native worker. Production finish always requires its real helper.
        with journal._connection() as connection:
            connection.execute("DELETE FROM profiles WHERE identity=?", (identity,))

    def test_missing_worker_is_not_a_device_absence_or_cleanup_attestation(self):
        journal = AdapterJournal(self.root, initialize=True)
        record = journal.begin(IDENTITY, fixture.DRIVER)
        try:
            with self.assertRaises(ClientError):
                journal.finish(record)
            self.assertEqual(journal.load(IDENTITY), record)
        finally:
            self.discard_unstarted_fixture(journal, IDENTITY)

    def test_revision_token_and_application_schema_reject_stale_or_corrupt_snapshot(self):
        journal = AdapterJournal(self.root, initialize=True)
        first = journal.begin(IDENTITY, fixture.DRIVER)
        second = journal.update(first, operation="create", nonce="cd" * 16)
        with self.assertRaises(ClientError) as result:
            journal.update(first, operation="create", nonce="ef" * 16)
        self.assertEqual(result.exception.code, "adapter_journal_conflict")
        with journal._connection() as connection:
            original = connection.execute(
                "SELECT payload FROM profiles WHERE identity=?", (IDENTITY,)
            ).fetchone()[0]
            value = {"v": True}
            connection.execute(
                "UPDATE profiles SET payload=? WHERE identity=?",
                (journal._encode(IDENTITY, value), IDENTITY),
            )
        try:
            with self.assertRaises(ClientError):
                journal.load(IDENTITY)
        finally:
            with journal._connection() as connection:
                connection.execute(
                    "UPDATE profiles SET payload=? WHERE identity=?", (original, IDENTITY)
                )
        self.assertEqual(journal.load(IDENTITY), second)
        self.discard_unstarted_fixture(journal, IDENTITY)

    def test_competing_transactions_commit_only_one_initial_resource_intent(self):
        journal = AdapterJournal(self.root, initialize=True)

        def begin(_index):
            try:
                return journal.begin(IDENTITY, fixture.DRIVER)
            except ClientError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            output = list(pool.map(begin, range(2)))
        self.assertEqual(sum(not isinstance(value, str) for value in output), 1)
        self.assertIn("adapter_recovery_required", output)
        self.discard_unstarted_fixture(journal, IDENTITY)


class ResourceTests(PrivateCase):
    def test_before_mutation_callback_sees_durable_prepared_identity_before_create_worker(self):
        resource = self.resource()
        seen = []

        def before(prepared):
            self.assertEqual(resource.journal.load(IDENTITY), prepared)
            self.assertEqual(prepared.phase, "prepared")
            self.assertEqual(prepared.operation, "")
            self.assertIsNone(prepared.worker)
            self.assertEqual(self.operations, ["driver"])
            self.assertFalse(self.model.exists())
            seen.append(prepared.token)

        resource.create(before_mutation=before)
        self.assertEqual(seen, [resource.intent.token])
        resource.close()
        self.assertEqual(resource.network_writers_retired, os.name == "nt")

    def test_callback_failure_never_releases_create_and_preserves_original_failure(self):
        resource = self.resource()
        original = RuntimeError("fixture durable link failure")

        def refuse(_prepared):
            raise original

        with self.assertRaises(RuntimeError) as error:
            resource.create(before_mutation=refuse)
        self.assertIs(error.exception, original)
        self.assertNotIn("create", self.operations)
        self.assertTrue(resource.closed)
        self.assertFalse(self.model.exists())
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_uncertain_create_receipt_remains_sticky_after_successful_exact_remove(self):
        self.mode = "hang"
        resource = self.resource(timeout=0.8)
        with self.assertRaises(ClientError):
            resource.create()
        self.assertTrue(resource.closed)
        self.assertIn("remove", self.operations)
        self.assertFalse(resource.network_writers_retired)
        resource.close()
        self.assertFalse(resource.network_writers_retired)

    def test_normal_lifecycle_uses_distinct_once_created_identity_and_persistent_lock(self):
        resource = self.resource()
        guid = resource.create()
        self.assertEqual(json.loads(self.model.read_text())["guid"], guid)
        self.assertEqual(
            resource.intent.instance, "ROOT\\MASKPROXYTAP\\" + resource.intent.token.upper()
        )
        self.assertEqual(resource.intent.phase, "created")
        lock_path = resource.lock.path
        resource.close()
        self.assertTrue(resource.closed)
        self.assertFalse(self.model.exists())
        self.assertIsNone(resource.journal.load(IDENTITY))
        self.assertTrue(lock_path.exists())
        self.assertEqual(self.operations, ["driver", "create", "remove"])
        with self.assertRaises(ClientError):
            _ = resource.guid

    def test_same_identity_lease_refuses_another_controller(self):
        resource = self.resource()
        resource.create()
        with self.assertRaises(ClientError) as result:
            self.resource()
        self.assertEqual(result.exception.code, "session_busy")

    def test_bad_nonce_partial_or_oversized_result_never_passes_and_owned_resource_retires(self):
        for mode in ("bad-nonce", "partial", "flood"):
            with self.subTest(mode=mode):
                self.mode = mode
                resource = self.resource(identity=secrets.token_hex(32))
                with self.assertRaises(ClientError) as result:
                    resource.create()
                self.assertEqual(result.exception.code, "adapter_result_invalid")
                self.assertTrue(resource.closed)
                self.assertFalse(self.model.exists())
                self.assertIsNone(resource.journal.load(resource.identity))

    def test_timeout_terminates_exact_worker_before_cleanup_without_retrying_create(self):
        self.mode = "hang"
        resource = self.resource(timeout=0.8)
        with self.assertRaises(ClientError) as result:
            resource.create()
        self.assertEqual(result.exception.code, "adapter_timeout")
        self.assertTrue(resource.closed)
        self.assertEqual(self.operations.count("create"), 1)
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_failed_remove_keeps_owner_journal_and_explicit_retry(self):
        resource = self.resource()
        resource.create()
        self.remove_mode = "deny-remove"
        with self.assertRaises(ClientError) as result:
            resource.close()
        self.assertIs(result.exception.adapter_owner, resource)
        self.assertFalse(resource.closed)
        self.assertEqual(resource.journal.load(IDENTITY).phase, "retiring")
        self.assertTrue(self.model.exists())
        self.remove_mode = "normal"
        resource.close()
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_reboot_needed_keeps_intent_without_automatic_restart_or_same_boot_retry(self):
        self.mode = "reboot-create"
        resource = self.resource()
        try:
            with self.assertRaises(ClientError) as result:
                resource.create()
            self.assertEqual(result.exception.code, "adapter_reboot_required")
            self.assertIs(result.exception.adapter_owner, resource)
            self.assertTrue(self.model.exists())
            self.assertEqual(self.operations, ["driver", "create"])
            record = resource.journal.load(IDENTITY)
            self.assertEqual(record.reboot_boot, record.controller["boot"])
            with self.assertRaises(ClientError):
                resource.close()
            self.assertNotIn("remove", self.operations)
        finally:
            # Explicit software fixture only, never actual reboot evidence.
            with patch(
                "maskproxy_device.windows_adapter.boot_identity",
                return_value=("win-system-v1:1" if os.name == "nt" else "0" * 32),
            ):
                resource.close()
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_changed_guid_is_preserved_and_never_removed_as_owned(self):
        resource = self.resource()
        original = resource.create()
        value = json.loads(self.model.read_text())
        value["guid"] = "{" + str(uuid.uuid4()).upper() + "}"
        fixture.save(self.model, value)
        try:
            with self.assertRaises(ClientError) as result:
                resource.close()
            self.assertEqual(result.exception.code, "adapter_identity_changed")
            self.assertEqual(json.loads(self.model.read_text()), value)
            self.assertIsNotNone(resource.journal.load(IDENTITY))
        finally:
            value["guid"] = original
            fixture.save(self.model, value)

    def test_lost_created_commit_reply_preserves_original_and_reconciles_cleanup_only(self):
        resource = self.resource()
        original = KeyboardInterrupt()
        update = resource.journal.update

        def lose_reply(intent, **changes):
            result = update(intent, **changes)
            if changes.get("phase") == "created":
                raise original
            return result

        with patch.object(resource.journal, "update", side_effect=lose_reply):
            with self.assertRaises(KeyboardInterrupt) as result:
                resource.create()
        self.assertIs(result.exception, original)
        self.assertTrue(resource.closed)
        self.assertEqual(self.operations.count("create"), 1)
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_failed_worker_attach_never_feeds_creation_input(self):
        resource = self.resource()
        original = KeyboardInterrupt()
        attach = resource.journal.attach

        def refuse_create(intent, child):
            if intent.operation == "create":
                raise original
            return attach(intent, child)

        with patch.object(resource.journal, "attach", side_effect=refuse_create):
            with self.assertRaises(KeyboardInterrupt) as result:
                resource.create()
        self.assertIs(result.exception, original)
        self.assertFalse(self.model.exists())
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_kill_failure_preserves_first_timeout_and_live_exact_worker_until_retry(self):
        self.mode = "hang"
        resource = self.resource(timeout=0.8)
        close = GuardedProcess.close

        def refuse_active_creation(child):
            if (
                resource.intent is not None
                and resource.intent.operation == "create"
                and child is resource.child
                and not child.closed
            ):
                raise OSError("Injected exact helper close failure")
            return close(child)

        with patch.object(GuardedProcess, "close", new=refuse_active_creation):
            with self.assertRaises(ClientError) as result:
                resource.create()
        self.assertEqual(result.exception.code, "adapter_timeout")
        self.assertIs(result.exception.adapter_owner, resource)
        self.assertIs(result.exception.cleanup_owner, resource.child)
        watch = process_fixture.Watch(resource.child.pid)
        try:
            self.assertFalse(watch.exited())
            self.assertIsNotNone(resource.journal.load(IDENTITY))
            resource.close()
            self.assertTrue(watch.wait())
            self.assertIsNone(resource.journal.load(IDENTITY))
        finally:
            watch.close()

    def test_live_recorded_controller_refuses_recovery_without_clearing_intent(self):
        resource = self.resource()
        record = resource.journal.begin(IDENTITY, fixture.DRIVER)
        with self.assertRaises(ClientError) as result:
            resource.recover()
        self.assertEqual(result.exception.code, "adapter_owner_alive")
        self.assertEqual(resource.journal.load(IDENTITY), record)
        JournalTests.discard_unstarted_fixture(resource.journal, IDENTITY)

    def test_actual_owner_job_death_then_exact_recovery_of_model_resource(self):
        child = self.creator("model-created")
        try:
            ready = wait_ready(self.root / "fixture-ready.json", child)
            journal = AdapterJournal(self.root)
            record = journal.load(IDENTITY)
            self.assertEqual(record.instance, ready["instance"])
            self.assertIsNotNone(record.worker)
            child.close()
            self.assertTrue(self.model.exists())
            resource = self.resource()
            self.assertTrue(resource.recover())
            self.assertIsNone(journal.load(IDENTITY))
            self.assertFalse(self.model.exists())
        finally:
            child.close()


def foreign_snapshot():
    command = r"""[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference='Stop'
$adapters=@(Get-NetAdapter -IncludeHidden |
 Select-Object InterfaceGuid,Name,InterfaceDescription,ifIndex,Status | Sort-Object InterfaceGuid)
$routes=@(Get-NetRoute |
 Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,PolicyStore |
 Sort-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,PolicyStore)
$dns=@(Get-DnsClientServerAddress |
 Select-Object InterfaceIndex,AddressFamily,ServerAddresses |
 Sort-Object InterfaceIndex,AddressFamily)
$service=Get-CimInstance Win32_SystemDriver -Filter "Name='tap0901'" |
 Select-Object Name,State,StartMode,PathName
[pscustomobject]@{adapters=$adapters;routes=$routes;dns=$dns;service=$service} |
 ConvertTo-Json -Depth 5 -Compress
"""
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        timeout=30,
        check=True,
    )
    # Keep private network details in memory; failure output contains hashes only.
    data = json.loads(result.stdout)
    from maskproxy_device.windows_adapter_native import NativeAdapters

    data["driver"] = NativeAdapters().discover_driver()
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


class HardwareTests(PrivateCase):
    @classmethod
    def setUpClass(cls):
        if not HARDWARE:
            raise unittest.SkipTest("Explicit --hardware Windows adapter context required")
        if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("Explicit elevated Windows and installed supported TAP are required")
        cls.baseline = foreign_snapshot()
        cls.blocked = False
        print(json.dumps(dict(foreign_snapshot_before=cls.baseline)), flush=True)

    def setUp(self):
        if self.blocked:
            raise RuntimeError("Prior adapter retirement is uncertain; no new hardware mutation")
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            raise RuntimeError(
                "Explicit Windows adapter context requires safe private fixture paths"
            )
        super().setUp()
        # A parent exit outside unittest must not finalize away durable device
        # ownership. Explicit cleanup below still removes a confirmed-retired root.
        self.temp._finalizer.detach()
        if foreign_snapshot() != self.baseline:
            raise AssertionError("Foreign host snapshot changed before test; no adapter mutation")

    def resource(self, *, identity=IDENTITY, timeout=45):
        value = WindowsAdapter(self.root, identity, timeout=timeout)
        self.resources.append(value)
        return value

    def tearDown(self):
        try:
            super().tearDown()
            self.assertEqual(
                foreign_snapshot(), self.baseline, "Foreign adapters/routes/DNS/driver changed"
            )
            print('{"foreign_host_snapshot_preserved":true}', flush=True)
        except BaseException:
            type(self).blocked = True
            raise

    def test_actual_new_tap_exact_identity_normal_close_and_foreign_preservation(self):
        from maskproxy_device.windows_adapter_native import NativeAdapters

        resource = self.resource()
        guid = resource.create()
        instance = resource.intent.instance
        self.assertEqual(NativeAdapters().query(instance)["guid"], guid)
        with self.assertRaises(ClientError) as result:
            NativeAdapters().remove(instance, "{" + str(uuid.uuid4()).upper() + "}")
        self.assertEqual(result.exception.code, "adapter_identity_changed")
        self.assertEqual(NativeAdapters().query(instance)["guid"], guid)
        resource.close()
        self.assertIsNone(NativeAdapters().query(instance))
        self.assertIsNone(resource.journal.load(IDENTITY))

    def test_actual_remove_refusal_retains_owned_adapter_for_explicit_retry(self):
        from maskproxy_device.windows_adapter_native import NativeAdapters

        resource = self.resource()
        guid = resource.create()
        instance = resource.intent.instance
        resource.worker_command = lambda _request: [
            sys._base_executable,
            "-I",
            str(HERE / "windows_adapter_fixture.py"),
            "--native-deny-remove",
        ]
        try:
            with self.assertRaises(ClientError) as result:
                resource.close()
            self.assertIs(result.exception.adapter_owner, resource)
            self.assertFalse(resource.closed)
            self.assertIsNotNone(resource.journal.load(IDENTITY))
            self.assertEqual(NativeAdapters().query(instance)["guid"], guid)
        finally:
            resource.worker_command = None
        resource.close()
        self.assertIsNone(NativeAdapters().query(instance))

    def crash_recovery(self, mode):
        from maskproxy_device.windows_adapter_native import NativeAdapters

        child = self.creator(mode)
        record = None
        try:
            ready = wait_ready(self.root / "fixture-ready.json", child, timeout=35)
            journal = AdapterJournal(self.root)
            record = journal.load(IDENTITY)
            self.assertEqual(record.instance, ready["instance"])
            before = NativeAdapters().query(record.instance)
            self.assertIsNotNone(before)
            if mode == "native-preinstall":
                self.assertIsNone(record.guid)
                self.assertIsNotNone(record.worker)
            else:
                self.assertEqual(before["guid"], record.guid)
            child.close()
            self.assertIsNotNone(
                NativeAdapters().query(record.instance), "Owner exit is not adapter cleanup"
            )
            resource = self.resource()
            self.assertTrue(resource.recover())
            self.assertIsNone(NativeAdapters().query(record.instance))
            self.assertIsNone(journal.load(IDENTITY))
        finally:
            child.close()
            if record is not None:
                pending = AdapterJournal(self.root).load(IDENTITY)
                if pending is not None:
                    resource = self.resource()
                    resource.recover()

    def test_actual_preinstall_registration_owner_death_and_known_id_recovery(self):
        self.crash_recovery("native-preinstall")

    def test_actual_full_creation_owner_death_and_exact_guid_recovery(self):
        self.crash_recovery("native-created")


if __name__ == "__main__":
    unittest.main()
