"""Actual SIGINT at declared modeled/approved native initializer-return boundaries."""

import argparse
import ctypes
import os
import signal
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from maskproxy_device import windows_driver_stage as stage
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.session_lock import SessionLock
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.windows_driver_package import ApprovedTapPackage

PACKAGE = None
MODEL_PROOF = {}
NATIVE_OBSERVATIONS = {}
RESOURCES, EVENTS = [], []
CLOSE_FAILURE = None


@contextmanager
def interrupt_return(target, attribute, captured):
    """Observe exact Python return, deliver a real signal, preserve prior handlers."""
    previous_trace = sys.gettrace()
    previous_signal = signal.getsignal(signal.SIGINT)
    original = KeyboardInterrupt("Controlled initializer-return cancellation")
    captured["original_error"] = original

    def handler(_number, _frame):
        raise original

    def trace(frame, event, _value):
        if event == "return" and frame.f_code is target.__init__.__code__:
            sys.settrace(None)
            resource = frame.f_locals["self"]
            parent = frame.f_back.f_locals["self"]
            captured.update(
                resource=resource,
                parent=parent,
                registered=getattr(parent, attribute) is resource,
            )
            signal.raise_signal(signal.SIGINT)
        return trace

    try:
        signal.signal(signal.SIGINT, handler)
        sys.settrace(trace)
        yield
    finally:
        sys.settrace(previous_trace)
        signal.signal(signal.SIGINT, previous_signal)


class ModelResource:
    def __init__(self, *_arguments):
        self.closed = False
        RESOURCES.append(self)

    def close(self):
        if self.closed:
            return
        EVENTS.append("attempt-" + self.kind)
        if CLOSE_FAILURE == self.kind:
            raise ClientError("fixture_close_fault", "Declared pre-close model fault")
        self.closed = True
        EVENTS.append("closed-" + self.kind)


class ModelLease(ModelResource):
    kind = "lease"

    def __init__(self, *arguments):
        super().__init__(*arguments)


class ModelPackage(ModelResource):
    kind = "source"

    def __init__(self, source):
        super().__init__(source)
        self.inf = source / "OemVista.inf"


class ModelChild(ModelResource):
    kind = "child"

    def __init__(self, *arguments):
        super().__init__(*arguments)


class ModelJournal:
    def load(self):
        return None

    def begin(self, _source):
        return SimpleNamespace(value=lambda: dict(token="a" * 32))


def harmless_command(_request):
    return [sys._base_executable, "-I", "-c", "import sys;sys.stdin.buffer.read()"]


def model_case(case, *, fault=False):
    global CLOSE_FAILURE
    RESOURCES.clear()
    EVENTS.clear()
    CLOSE_FAILURE = case if fault else None
    target, attribute = {
        "lease": (ModelLease, "lock"),
        "source": (ModelPackage, "package"),
        "child": (ModelChild, "child"),
    }[case]
    captured = {}
    try:
        with (
            patch.object(stage, "private_directory", side_effect=lambda path: path),
            patch.object(stage, "SessionLock", ModelLease),
            patch.object(stage, "ApprovedTapPackage", ModelPackage),
            patch.object(stage, "GuardedProcess", ModelChild),
            patch.object(stage.DriverStageJournal, "open", return_value=ModelJournal()),
        ):
            try:
                with interrupt_return(target, attribute, captured):
                    parent = stage.WindowsDriverStage(
                        Path(__file__).resolve().parent,
                        Path(__file__).resolve().parent / "model-source",
                        _worker_command=harmless_command,
                    )
                    if case == "child":
                        parent.prepare()
            except KeyboardInterrupt as error:
                if error is not captured["original_error"]:
                    raise AssertionError("Original cancellation was replaced") from error
            else:
                raise AssertionError("Actual SIGINT was not delivered")
            parent = captured["parent"]
            if not captured["registered"]:
                raise AssertionError("Original object was not registered before return")
            if fault:
                error = captured["original_error"]
                if getattr(error, "driver_stage_owner", None) is not parent:
                    raise AssertionError("Exact retry owner was lost")
                if parent.closed or captured["resource"].closed:
                    raise AssertionError("Uncertain model cleanup was called complete")
                if case == "child" and (parent.package.closed or parent.lock.closed):
                    raise AssertionError("Source/lease released before uncertain child")
                CLOSE_FAILURE = None
                parent.close()
            if not parent.closed or not all(resource.closed for resource in RESOURCES):
                raise AssertionError("Original modeled resource was not retired")
            expected = {
                "lease": ["lease"],
                "source": ["source", "lease"],
                "child": ["child", "source", "lease"],
            }[case]
            if [e.removeprefix("closed-") for e in EVENTS if e.startswith("closed-")] != expected:
                raise AssertionError("Child/source/lease retirement order changed")
            return dict(registered=True, closed=True, exact_error=True, fault_retry=fault)
    finally:
        # Only explicit modeled objects; no native file/process or driver effects.
        CLOSE_FAILURE = None
        for resource in RESOURCES:
            resource.close()


class OwnershipModels(unittest.TestCase):
    def test_lease_return_signal_retires_original_registered_resource(self):
        MODEL_PROOF["lease"] = model_case("lease")

    def test_source_return_signal_retires_original_registered_resource(self):
        MODEL_PROOF["source"] = model_case("source")

    def test_child_return_signal_retires_original_registered_resource(self):
        MODEL_PROOF["child"] = model_case("child")

    def test_cleanup_faults_keep_exact_original_owner_until_retry(self):
        for case in ("lease", "source", "child"):
            with self.subTest(case=case):
                self.assertTrue(model_case(case, fault=True)["fault_retry"])
        MODEL_PROOF["cleanup_faults"] = dict(registered=True, closed=True)


class WindowsNativeOwnershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "nt" or PACKAGE is None:
            raise unittest.SkipTest("Explicit approved Windows private source required")
        if set(MODEL_PROOF) != {"lease", "source", "child", "cleanup_faults"} or not all(
            value["registered"] and value["closed"] for value in MODEL_PROOF.values()
        ):
            raise AssertionError("Modeled safety proof must pass before native cancellation")
        private_directory(Path(tempfile.gettempdir()).resolve())

    def setUp(self):
        # Keep fixtures if an actual owned cleanup cannot be confirmed.
        self.temp = tempfile.TemporaryDirectory(prefix="stage-owner84-", delete=False)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.parents = []

    def tearDown(self):
        for parent in self.parents:
            parent.close()
        if all(parent.closed for parent in self.parents):
            self.temp.cleanup()

    def case(self, kind, target, attribute):
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess, normal_job_closed

        def cancelled_job_retired(child):
            native = child.process
            return (
                isinstance(child, GuardedProcess)
                and child.closed is True
                and child.exit_confirmed is True
                and child.ownership_lost is False
                and isinstance(native, NativeWindowsProcess)
                and native.closed is True
                and native.exit_confirmed is True
                and native.job_drained is True
                and native.job_terminated is True
                and native.job is None
                and native.handle is None
                and native.port is None
                and not native.members
                and native.pending_new is None
                and not native.auxiliary
                and native.stdin is None
                and native.stdout is None
            )

        captured, observations = {}, {}
        parent = None
        original_close = ApprovedTapPackage.close

        def observe_source_close(package):
            parent = captured.get("parent")
            if parent is not None and parent.package is package:
                observations["source_closed_after_child"] = (
                    parent.child is None or cancelled_job_retired(parent.child)
                )
                self.assertTrue(observations["source_closed_after_child"])
                self.assertFalse(parent.lock.closed)
            return original_close(package)

        try:
            with (
                patch.object(ApprovedTapPackage, "close", observe_source_close),
                interrupt_return(target, attribute, captured),
                self.assertRaises(KeyboardInterrupt) as result,
            ):
                parent = stage.WindowsDriverStage(
                    self.root, PACKAGE, _worker_command=harmless_command
                )
                if kind == "child":
                    parent.prepare()
            self.assertIs(result.exception, captured["original_error"])
        finally:
            owned = captured.get("parent", parent)
            if owned is None:
                owned = getattr(sys.exc_info()[1], "driver_stage_owner", None)
            if owned is not None:
                self.parents.append(owned)
        parent, resource = captured["parent"], captured["resource"]
        self.assertTrue(captured["registered"])
        self.assertTrue(parent.closed)
        self.assertTrue(resource.closed)
        self.assertFalse(parent.sent)
        with SessionLock(self.root, stage.LEASE):
            pass
        observations.update(registered=True, closed=True, lease_reacquired=True, input_sent=False)
        if kind == "child":
            self.assertTrue(parent.child.exit_confirmed)
            self.assertTrue(cancelled_job_retired(parent.child))
            # Before EOF this is owned cancellation, never operation success.
            self.assertFalse(normal_job_closed(parent.child.process))
            entry = parent.journal.load()
            self.assertEqual(entry.revision, 0)
            self.assertIsNone(entry.value()["worker"])
            self.assertIsNone(entry.value()["report"])
            with self.assertRaises(ClientError):
                stage.WindowsDriverStage(self.root, PACKAGE, _worker_command=harmless_command)
            self.assertEqual(parent.journal.load(), entry)
            observations.update(
                job_closed=True,
                job_drained=True,
                forced_job_termination=True,
                normal_exit_receipt=False,
                journal_revision=0,
                no_automatic_replay=True,
            )
        else:
            self.assertFalse((self.root / stage.DriverStageJournal.filename).exists())
        if parent.package is not None:
            self.assertTrue(parent.package.closed)
            self.assertEqual(parent.package.pins, [])
            api = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
            api.CreateFileW.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
            ]
            api.CreateFileW.restype = ctypes.c_void_p
            api.CloseHandle.argtypes = [ctypes.c_void_p]
            api.CloseHandle.restype = ctypes.c_int
            handle = api.CreateFileW(
                str(PACKAGE / "OemVista.inf"), 0x40000000, 7, None, 3, 0x200000, None
            )
            self.assertNotIn(handle, (None, ctypes.c_void_p(-1).value))
            self.assertTrue(api.CloseHandle(handle))  # No write or deletion.
            observations["source_access_restored"] = True
        NATIVE_OBSERVATIONS[kind] = observations

    def test_actual_lease_return_signal_releases_native_byte_lock(self):
        self.case("lease", SessionLock, "lock")

    def test_actual_source_return_signal_retires_original_native_pins(self):
        self.case("source", ApprovedTapPackage, "package")

    def test_actual_helper_return_signal_retires_job_before_source_pins(self):
        self.case("child", GuardedProcess, "child")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path)
    args, remaining = parser.parse_known_args()
    PACKAGE = args.package
    unittest.main(argv=[sys.argv[0], *remaining])
