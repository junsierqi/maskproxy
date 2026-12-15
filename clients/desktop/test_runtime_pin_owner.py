"""Original handle ownership across initialization faults; no VPN connection."""

import argparse
import ctypes
import os
import signal
import tempfile
import time
import unittest
import uuid
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

from maskproxy_device import vpn_runtime as runtime
from maskproxy_device import vpn_runtime_windows as native
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.vpn_process_windows import normal_job_closed

RUNTIME = None


class FakeKernel:
    """Execute production initialization/cleanup with no native API calls."""

    def __init__(self, kind, error, allow_close):
        self.kind, self.error, self.allow_close = kind, error, allow_close
        self.handles, self.closed = {}, Counter()
        self.next_handle = 100
        self.api = Mock()
        self.api.CreateFileW.side_effect = self.create
        self.api.GetFileType.return_value = 1
        self.api.GetFileInformationByHandle.side_effect = self.information
        self.api.CloseHandle.side_effect = self.close

    def create(self, *_arguments):
        handle = self.next_handle
        self.next_handle += 1
        self.handles[handle] = bool(_arguments[5] & 0x02000000)
        return handle

    def information(self, handle, pointer):
        if self.kind == "directory" or not self.handles[handle]:
            raise self.error
        pointer._obj.attributes = 0x10
        return 1

    def close(self, handle):
        self.closed[handle] += 1
        if not self.allow_close and (self.kind == "directory" or not self.handles[handle]):
            return 0
        self.handles.pop(handle)
        return 1


@contextmanager
def fault_model(kind, *, error=None, allow_close=False):
    manifest = runtime.approved_manifest()
    kernel = FakeKernel(kind, error or OSError("public metadata fault"), allow_close)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for name in runtime.WINDOWS_FILES:
            (root / name).write_bytes(b"fake model contents, never native core")
        with (
            patch.object(runtime.os, "name", "nt"),
            patch.object(runtime.platform, "machine", return_value="AMD64"),
            patch.object(runtime, "private_directory", return_value=root),
            patch.object(runtime, "approved_manifest", return_value=manifest),
            patch.object(native.ctypes, "WinDLL", return_value=kernel.api, create=True),
        ):
            yield root, kernel


class ConstructorModels(unittest.TestCase):
    def test_runtime_retains_original_directory_and_file_constructor_owner(self):
        for kind in ("directory", "file"):
            with self.subTest(kind=kind), fault_model(kind) as (root, kernel):
                owner = None
                try:
                    with self.assertRaises(ClientError) as result:
                        runtime.ApprovedRuntime(root)
                    owner = result.exception.runtime_owner
                    self.assertFalse(owner.closed)
                    self.assertTrue(owner.closing)
                    self.assertEqual(len(owner.pins), 1)
                    self.assertEqual(set(kernel.handles), {owner.pins[0].handle})
                    with self.assertRaises(ClientError):
                        _ = owner.executable
                finally:
                    kernel.allow_close = True
                    if owner is not None:
                        owner.close()
                self.assertTrue(owner.closed)
                self.assertFalse(kernel.handles)

    def test_native_constructor_preserves_interrupt_and_exact_pending_pin(self):
        original = KeyboardInterrupt()
        with fault_model("file", error=original) as (root, kernel):
            pin = None
            try:
                with self.assertRaises(KeyboardInterrupt) as result:
                    native.PinnedPath(root / "openvpn.exe", size=1, sha256="0" * 64)
                self.assertIs(result.exception, original)
                pin = original.pin_owner
                self.assertEqual(set(kernel.handles), {pin.handle})
                self.assertIsNotNone(pin.handle)
            finally:
                kernel.allow_close = True
                if pin is not None:
                    pin.close()
            self.assertIsNone(pin.handle)
            self.assertFalse(kernel.handles)

    def test_cancellation_with_completed_cleanup_has_no_pending_owner(self):
        original = KeyboardInterrupt()
        with fault_model("directory", error=original, allow_close=True) as (root, kernel):
            with self.assertRaises(KeyboardInterrupt) as result:
                runtime.ApprovedRuntime(root)
            self.assertIs(result.exception, original)
            self.assertFalse(hasattr(original, "pin_owner"))
            self.assertFalse(hasattr(original, "runtime_owner"))
            self.assertFalse(kernel.handles)
            self.assertEqual(list(kernel.closed.values()), [1])

    def test_retry_never_recloses_completed_original_directory_pin(self):
        with fault_model("file") as (root, kernel):
            owner = None
            try:
                with self.assertRaises(ClientError) as result:
                    runtime.ApprovedRuntime(root)
                owner = result.exception.runtime_owner
                completed = set(kernel.closed) - set(kernel.handles)
                self.assertEqual(len(completed), 1)
                completed_counts = {h: kernel.closed[h] for h in completed}
                kernel.allow_close = True
                owner.close()
                self.assertEqual({h: kernel.closed[h] for h in completed}, completed_counts)
                after = kernel.closed.copy()
                owner.close()
                self.assertEqual(kernel.closed, after)
                self.assertFalse(kernel.handles)
            finally:
                kernel.allow_close = True
                if owner is not None:
                    owner.close()


class NativeOwnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if RUNTIME is None:
            raise unittest.SkipTest("Explicit approved private Windows --runtime is required")
        if os.name != "nt":
            raise AssertionError("Requested native owner cases require Windows")
        cls.source = private_directory(RUNTIME)
        with runtime.ApprovedRuntime(cls.source):
            pass
        cls.root = private_directory(
            cls.source.parent / ("runtime-pin-fixtures-" + uuid.uuid4().hex), create=True
        )
        cls.k = k = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        k.GetHandleInformation.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k.GetHandleInformation.restype = ctypes.c_int
        k.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        k.CreateFileW.restype = ctypes.c_void_p
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        k.CloseHandle.restype = ctypes.c_int

    def clone(self, label):
        root = private_directory(self.root / (label + "-" + uuid.uuid4().hex), create=True)
        for name in runtime.WINDOWS_FILES:
            with (root / name).open("xb") as stream:
                stream.write((self.source / name).read_bytes())
        return root

    def handle_live(self, handle):
        flags = ctypes.c_uint32()
        return bool(self.k.GetHandleInformation(handle, ctypes.byref(flags)))

    def access(self, path, mode, *, denied=False):
        handle = self.k.CreateFileW(str(path), mode, 7, None, 3, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            self.assertTrue(denied)
            self.assertEqual(ctypes.get_last_error(), 32)
            return
        if denied:
            self.k.CloseHandle(handle)
            self.fail("Native pinned core allowed write/delete access")
        self.assertTrue(self.k.CloseHandle(handle))

    def test_actual_core_job_closes_before_original_pins(self):
        root = self.clone("core")
        owner = runtime.ApprovedRuntime(root)
        with owner:
            child = GuardedProcess([str(owner.executable), "--version"])
            process = child.process
            with child:
                deadline = time.monotonic() + 5
                while child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(child.poll(), 0)
            self.assertTrue(child.closed)
            self.assertTrue(normal_job_closed(process))
            self.assertFalse(owner.closed)
            self.access(root / "openvpn.exe", 0x40000000, denied=True)
        self.assertTrue(owner.closed)
        self.access(root / "openvpn.exe", 0x40000000)

    def constructor_fault(self, directory):
        root = self.clone("directory-fault" if directory else "file-fault")
        original = native.PinnedPath.__init__
        captured, faults = [], []
        owner = None
        held = None

        def initialize(pin, path, **arguments):
            original(pin, path, **arguments)
            captured.append(pin)
            if bool(arguments.get("directory")) == directory:
                fault = patch.object(pin.api, "CloseHandle", return_value=0)
                fault.start()
                faults.append(fault)
                pin.close()  # Injected native false return; original handle stays live.

        try:
            with patch.object(native.PinnedPath, "__init__", new=initialize):
                with self.assertRaises(ClientError) as result:
                    runtime.ApprovedRuntime(root)
            owner = result.exception.runtime_owner
            self.assertEqual(len(owner.pins), 1)
            self.assertIn(owner.pins[0], captured)
            held = owner.pins[0].handle
            self.assertTrue(self.handle_live(held))
            with self.assertRaises(ClientError):
                _ = owner.executable
        finally:
            for fault in reversed(faults):
                fault.stop()
            if owner is not None:
                owner.close()
            for pin in captured:
                pin.close()
        self.assertTrue(owner.closed)
        self.assertFalse(self.handle_live(held))
        self.assertEqual(ctypes.get_last_error(), 6)
        target = root.with_name(root.name + "-renamed")
        root.rename(target)
        target.rename(root)

    def test_actual_directory_constructor_close_fault_retains_original_handle(self):
        self.constructor_fault(True)

    def test_actual_file_constructor_close_fault_retains_original_handle(self):
        self.constructor_fault(False)

    def test_actual_raw_pin_interrupt_close_fault_keeps_same_exception_and_handle(self):
        root = self.clone("raw-interrupt")
        path = root / "license.txt"
        item = runtime.approved_manifest()["files"]["license.txt"]
        probe = native.PinnedPath(path, **item)
        api = probe.api
        probe.close()
        original = KeyboardInterrupt()
        owner, held = None, None
        try:
            with (
                patch.object(native.ctypes, "WinDLL", return_value=api),
                patch.object(api, "GetFileInformationByHandle", side_effect=original),
                patch.object(api, "CloseHandle", return_value=0),
            ):
                with self.assertRaises(KeyboardInterrupt) as result:
                    native.PinnedPath(path, **item)
                self.assertIs(result.exception, original)
                owner = original.pin_owner
                held = owner.handle
                self.assertTrue(self.handle_live(held))
        finally:
            if owner is not None:
                owner.close()
        self.assertIsNone(owner.handle)
        self.assertFalse(self.handle_live(held))
        self.assertEqual(ctypes.get_last_error(), 6)
        self.access(path, 0x40000000)

    def test_actual_sigint_after_initializer_retires_registered_handle(self):
        root = self.clone("sigint")
        original = native.PinnedPath.__init__

        def interrupted(pin, *arguments, **keywords):
            original(pin, *arguments, **keywords)
            signal.raise_signal(signal.SIGINT)

        with patch.object(native.PinnedPath, "__init__", new=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                runtime.ApprovedRuntime(root)
        target = root.with_name(root.name + "-renamed")
        root.rename(target)
        target.rename(root)

    def test_actual_existing_writer_refuses_without_lost_owner(self):
        root = self.clone("writer")
        with (root / "openvpn.exe").open("r+b"):
            with self.assertRaises(ClientError) as result:
                runtime.ApprovedRuntime(root)
            self.assertFalse(hasattr(result.exception, "runtime_owner"))
        with runtime.ApprovedRuntime(root):
            pass

    def test_actual_malformed_runtime_refuses_and_releases_completed_pins(self):
        for kind in ("missing", "changed", "extra"):
            with self.subTest(kind=kind):
                root = self.clone(kind)
                if kind == "missing":
                    (root / "libssl-3-x64.dll").unlink()
                elif kind == "changed":
                    path = root / "openvpn.exe"
                    raw = path.read_bytes()
                    path.write_bytes(raw[:128] + bytes([raw[128] ^ 1]) + raw[129:])
                else:
                    (root / "extra.dll").write_bytes(b"owned negative fixture")
                with self.assertRaises(ClientError) as result:
                    runtime.ApprovedRuntime(root)
                self.assertFalse(hasattr(result.exception, "runtime_owner"))
                target = root.with_name(root.name + "-renamed")
                root.rename(target)
                target.rename(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--runtime", type=Path)
    options, remaining = parser.parse_known_args()
    RUNTIME = options.runtime
    unittest.main(argv=[__file__, *remaining])
