"""Native-return/worker/owned-child fixtures; never preinstalls a real driver."""

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import driver_stage_fixture as fixture
from maskproxy_device import windows_driver_stage as parent
from maskproxy_device import windows_driver_stage_worker as worker
from maskproxy_device import windows_driver_store as native
from maskproxy_device.driver_stage_journal import available
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.windows_driver_package import ApprovedTapPackage
from test_driver_stage_journal import safe_environment

HERE = Path(__file__).resolve().parent


class NativeReturnModels(unittest.TestCase):
    def context(self):
        package = ApprovedTapPackage.__new__(ApprovedTapPackage)
        package._lock = threading.RLock()
        package.closed = package.closing = False
        package.pins = []
        package._inf = (
            Path("C:/private/OemVista.inf") if os.name == "nt" else Path("/private/OemVista.inf")
        )
        return package

    def backend(self, result, error, destination):
        store = native.WindowsDriverStore.__new__(native.WindowsDriverStore)
        store.api = Mock()
        order = []

        def copy(*arguments):
            order.append("api")
            self.assertEqual(arguments[1:4], (None, 1, 8))
            arguments[4].value = destination
            return result

        store.api.SetupCopyOEMInfW.side_effect = copy
        report = fixture.public_report()
        store.inspect = Mock(return_value=(report["repository"], report["files"]))
        journal = Mock(spec=["assert_worker"])
        journal.assert_worker.side_effect = lambda _entry: order.append("journal")
        return store, journal, order

    def test_copy_requires_committed_worker_before_exact_no_overwrite_api(self):
        store, journal, order = self.backend(1, 0, r"C:\Windows\INF\oem999.inf")
        value = store.copy(self.context(), journal, SimpleNamespace(revision=2))
        self.assertEqual(order, ["journal", "api"])
        self.assertTrue(available(value))
        store.inspect.assert_called_once()

    def test_existing80_is_available_but_false_zero_and183_are_not(self):
        for error, expected in ((80, True), (0, False), (183, False), (5, False)):
            store, journal, _order = self.backend(0, error, r"C:\Windows\INF\oem999.inf")
            with patch.object(native.ctypes, "get_last_error", return_value=error, create=True):
                value = store.copy(self.context(), journal, SimpleNamespace(revision=2))
            self.assertEqual(available(value), expected)
            self.assertEqual(value["return"], 0)
            self.assertEqual(value["error"], error)

    def test_rejected_worker_or_wrong_phase_never_calls_copy(self):
        for revision in (1, 2):
            store, journal, _order = self.backend(1, 0, r"C:\Windows\INF\oem999.inf")
            journal.assert_worker.side_effect = ClientError("invalid_driver_stage", "fixture")
            with self.assertRaises(ClientError):
                store.copy(self.context(), journal, SimpleNamespace(revision=revision))
            store.api.SetupCopyOEMInfW.assert_not_called()

    def test_native_success_with_unverified_store_is_preserved_but_unavailable(self):
        store, journal, _order = self.backend(1, 0, r"C:\Windows\INF\oem999.inf")
        store.inspect.side_effect = ClientError("driver_preinstallation_failed", "fixture")
        value = store.copy(self.context(), journal, SimpleNamespace(revision=2))
        self.assertFalse(available(value))
        self.assertEqual(value["return"], 1)
        self.assertEqual(value["destination"], r"C:\Windows\INF\oem999.inf")
        self.assertTrue(all(v is None for v in value["files"].values()))

    def test_native_exception_does_not_invent_a_report_or_retry(self):
        store, journal, _order = self.backend(1, 0, "")
        store.api.SetupCopyOEMInfW.side_effect = OSError("public native injection")
        with self.assertRaises(OSError):
            store.copy(self.context(), journal, SimpleNamespace(revision=2))
        self.assertEqual(store.api.SetupCopyOEMInfW.call_count, 1)


class WorkerFrames(unittest.TestCase):
    def invoke(self, raw):
        stream = io.TextIOWrapper(io.BytesIO(raw), encoding="utf8")
        with patch.object(worker.sys, "stdin", stream):
            return worker.main()

    def test_empty_eof_does_no_native_or_storage_work(self):
        with (
            patch.object(worker, "WindowsDriverStore") as api,
            patch.object(worker.DriverStageJournal, "open") as journal,
        ):
            self.assertEqual(self.invoke(b""), 0)
            api.assert_not_called()
            journal.assert_not_called()

    def test_invalid_partial_duplicate_or_oversized_frame_does_no_work(self):
        valid = {"v": 1, "directory": "public", "token": "a" * 32}
        cases = [
            b"{",
            b"x" * 8193,
            b'{"v":1,"v":1}',
            json.dumps(dict(valid, v=True)).encode(),
            json.dumps(dict(valid, extra=1)).encode(),
            json.dumps(dict(valid, token="bad")).encode(),
        ]
        for raw in cases:
            with (
                self.subTest(size=len(raw)),
                patch.object(worker, "WindowsDriverStore") as api,
                patch.object(worker.DriverStageJournal, "open") as journal,
            ):
                with self.assertRaises(ClientError):
                    self.invoke(raw)
                api.assert_not_called()
                journal.assert_not_called()


class FakePackage:
    def __init__(self, source):
        self.inf = Path(source) / "OemVista.inf"
        self.closed = False

    def close(self):
        self.closed = True


@unittest.skipUnless(
    safe_environment(), "Existing Windows temp ancestors are unsafe; no ACL repair"
)
class LifecycleFixtures(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="driver-stage-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.source = private_directory(self.root / "source", create=True)
        self.state = private_directory(self.root / "state", create=True)
        self.fake = patch.object(parent, "ApprovedTapPackage", FakePackage)
        self.fake.start()
        self.addCleanup(self.fake.stop)

    def command(self, mode):
        return lambda _request: [
            sys._base_executable,
            "-I",
            str(HERE / "driver_stage_fixture.py"),
            mode,
        ]

    def owner(self, mode):
        return parent.WindowsDriverStage(
            self.state, self.source, _worker_command=self.command(mode), timeout=5
        )

    def cleanup_fixture(self, owner):
        # No native install occurred in this fixture. Do not erase its pending row.
        if owner.child is not None:
            owner.child.close()
        if owner.package is not None:
            owner.package.close()
        if owner.lock is not None:
            owner.lock.close()

    def test_bound_helper_report_retirement_and_exact_prepare_replay(self):
        owner = self.owner("replay")
        try:
            with owner:
                value = owner.prepare()
                self.assertEqual(value.revision, 4)
                self.assertTrue(available(value.value()["report"]))
                self.assertTrue(owner.child.closed)
            self.assertTrue(owner.package.closed)
            again = self.owner("must-not-run")
            with again:
                self.assertEqual(again.prepare(), value)
                self.assertIsNone(again.child)
                self.assertEqual(again.journal.load(), value)
        finally:
            self.cleanup_fixture(owner)

    def test_calling_cut_keeps_unknown_row_source_owner_and_blocks_replay(self):
        owner = self.owner("noreport")
        try:
            with self.assertRaises(ClientError) as result:
                owner.prepare()
            self.assertIs(result.exception.driver_stage_owner, owner)
            self.assertTrue(owner.child.closed)
            self.assertFalse(owner.package.closed)
            self.assertEqual(owner.journal.load().revision, 2)
            self.assertFalse(
                json.loads((self.state / "calling.json").read_bytes())["native_API_called"]
            )
            self.cleanup_fixture(owner)
            with self.assertRaises(ClientError):
                self.owner("report")
            self.assertEqual(owner.journal.load().revision, 2)
        finally:
            self.cleanup_fixture(owner)

    def test_before_call_exit_never_invents_native_result(self):
        owner = self.owner("before")
        try:
            with self.assertRaises(ClientError):
                owner.prepare()
            self.assertEqual(owner.journal.load().revision, 1)
            self.assertTrue(owner.child.closed)
            self.assertTrue(owner.package.closed)
            self.assertFalse((self.state / "calling.json").exists())
        finally:
            self.cleanup_fixture(owner)

    def test_concurrent_close_waits_for_inflight_prepare_before_releasing_source(self):
        owner = self.owner("report")
        close_requested = threading.Event()
        errors = []
        attach = owner.journal.attach

        def blocked_attach(expected, child):
            closer.start()
            self.assertTrue(close_requested.wait(5))
            closer.join(0.1)
            self.assertTrue(closer.is_alive())
            self.assertFalse(owner.package.closed)
            self.assertIs(owner.child, child)
            self.assertIsNone(child.poll())
            return attach(expected, child)

        def close():
            close_requested.set()
            try:
                owner.close()
            except BaseException as error:
                errors.append(error)

        with patch.object(owner.journal, "attach", side_effect=blocked_attach):
            closer = threading.Thread(target=close)
            try:
                owner.prepare()
            finally:
                if closer.ident is not None:
                    closer.join(10)
                self.cleanup_fixture(owner)
        self.assertFalse(closer.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(owner.closed)
        self.assertTrue(owner.package.closed)
        self.assertEqual(owner.journal.load().revision, 4)

    def test_calling_timeout_retires_owned_helper_without_replaying_native_call(self):
        owner = self.owner("hang")
        owner.timeout = 1
        try:
            with self.assertRaises(ClientError) as result:
                owner.prepare()
            self.assertIs(result.exception.driver_stage_owner, owner)
            self.assertTrue(owner.child.closed)
            self.assertTrue(owner.child.exit_confirmed)
            self.assertFalse(owner.package.closed)
            current = owner.journal.load()
            self.assertEqual(current.revision, 2)
            self.assertIsNone(current.value()["report"])
            self.cleanup_fixture(owner)
            with self.assertRaises(ClientError):
                self.owner("report")
            self.assertEqual(owner.journal.load(), current)
        finally:
            self.cleanup_fixture(owner)

    def test_false_zero_report_is_retained_without_available_claim(self):
        owner = self.owner("false-zero")
        try:
            with owner:
                entry = owner.prepare()
                self.assertFalse(available(entry.value()["report"]))
            self.assertEqual(owner.journal.load(), entry)
            with self.assertRaises(ClientError):
                self.owner("report")
        finally:
            self.cleanup_fixture(owner)

    def test_conflicting_second_report_cannot_replace_first(self):
        owner = self.owner("conflict")
        try:
            with self.assertRaises(ClientError):
                owner.prepare()
            current = owner.journal.load()
            self.assertEqual(current.revision, 3)
            self.assertEqual(current.value()["report"], fixture.public_report())
            self.assertTrue(owner.child.closed)
        finally:
            self.cleanup_fixture(owner)


if __name__ == "__main__":
    unittest.main()
