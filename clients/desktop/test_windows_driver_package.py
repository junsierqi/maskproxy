"""Package handles only; explicit --package enables native files, never drivers."""

import argparse
import ctypes
import hashlib
import os
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from maskproxy_device import windows_driver_package as package
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory

PACKAGE = None


class FakePin:
    pins = []
    fail_init = None
    fail_close = False

    def __init__(self, _path, **_arguments):
        self.handle = object()
        self.pins.append(self)
        if self.fail_init is not None:
            raise self.fail_init

    def close(self):
        if self.handle is not None:
            if self.fail_close:
                raise ClientError("unapproved_vpn_runtime", "public pin fault")
            self.handle = None


@contextmanager
def model():
    FakePin.pins, FakePin.fail_init, FakePin.fail_close = [], None, False
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for name in package.FILES:
            (root / name).write_bytes(b"model, not approved native bytes")
        with (
            patch.object(package.os, "name", "nt"),
            patch.object(package.platform, "machine", return_value="AMD64"),
            patch.object(package, "private_directory", return_value=root),
            patch.object(package, "PinnedPath", FakePin),
        ):
            try:
                yield root
            finally:
                FakePin.fail_close = False
                for pin in FakePin.pins:
                    pin.close()


class OwnershipModels(unittest.TestCase):
    def test_unsupported_platform_refuses_before_target_or_native_access(self):
        for operating_system, machine, maximum in (
            ("posix", "AMD64", 2**63 - 1),
            ("nt", "ARM64", 2**63 - 1),
            ("nt", "AMD64", 2**31 - 1),
        ):
            with (
                self.subTest(os=operating_system, machine=machine, bits=maximum),
                patch.object(package.os, "name", operating_system),
                patch.object(package.platform, "machine", return_value=machine),
                patch.object(package.sys, "maxsize", maximum),
                patch.object(package, "private_directory") as target,
                patch.object(package, "PinnedPath") as native,
            ):
                with self.assertRaises(ClientError):
                    package.ApprovedTapPackage("public fixture")
                target.assert_not_called()
                native.assert_not_called()

    def test_constructor_failure_keeps_pre_registered_native_owner_until_retry(self):
        with model() as root:
            FakePin.fail_init = ClientError("unapproved_vpn_runtime", "public fault")
            FakePin.fail_close = True
            with self.assertRaises(ClientError) as result:
                package.ApprovedTapPackage(root)
            self.assertEqual(result.exception.code, "unapproved_driver_package")
            owner = result.exception.driver_package_owner
            self.assertFalse(owner.closed)
            self.assertEqual(owner.pins, FakePin.pins)
            self.assertIsNotNone(owner.pins[0].handle)
            with self.assertRaises(ClientError):
                _ = owner.inf
            FakePin.fail_close = False
            owner.close()
            self.assertTrue(owner.closed)
            self.assertIsNone(FakePin.pins[0].handle)

    def test_constructor_cancellation_closes_registered_handle_before_propagating(self):
        with model() as root:
            original = KeyboardInterrupt()
            FakePin.fail_init = original
            with self.assertRaises(KeyboardInterrupt) as result:
                package.ApprovedTapPackage(root)
            self.assertIs(result.exception, original)
            self.assertEqual(len(FakePin.pins), 1)
            self.assertIsNone(FakePin.pins[0].handle)
            self.assertFalse(hasattr(original, "driver_package_owner"))

    def test_context_preserves_original_failure_and_pending_owner(self):
        with model() as root:
            owner = package.ApprovedTapPackage(root)
            original = ValueError("public operation fault")
            FakePin.fail_close = True
            with self.assertRaises(ValueError) as result:
                with owner:
                    raise original
            self.assertIs(result.exception, original)
            self.assertIs(original.driver_package_owner, owner)
            self.assertEqual(len(owner.pins), 4)
            FakePin.fail_close = False
            owner.close()
            self.assertTrue(owner.closed)
            self.assertTrue(all(p.handle is None for p in FakePin.pins))

    def test_partial_close_retains_only_failed_original_pin_and_refuses_reuse(self):
        with model() as root:
            owner = package.ApprovedTapPackage(root)
            failed = owner.pins[1]
            close = failed.close
            with patch.object(
                failed, "close", side_effect=ClientError("unapproved_vpn_runtime", "fault")
            ):
                with self.assertRaises(ClientError) as result:
                    owner.close()
                self.assertIs(result.exception.driver_package_owner, owner)
                self.assertEqual(owner.pins, [failed])
                with self.assertRaises(ClientError):
                    _ = owner.inf
            self.assertIsNotNone(failed.handle)
            self.assertTrue(all(p.handle is None for p in FakePin.pins if p is not failed))
            owner.close()
            self.assertTrue(owner.closed)
            self.assertIsNone(failed.handle)
            with patch.object(failed, "close", wraps=close) as again:
                owner.close()
                again.assert_not_called()

    def test_concurrent_close_serializes_inflight_native_handle_release(self):
        with model() as root:
            owner = package.ApprovedTapPackage(root)
            pin = owner.pins[-1]
            close = pin.close
            entered, release = threading.Event(), threading.Event()

            def slow_close():
                entered.set()
                if not release.wait(5):
                    raise AssertionError("Owned close fixture deadline")
                close()

            with patch.object(pin, "close", side_effect=slow_close) as observed:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    first = pool.submit(owner.close)
                    try:
                        self.assertTrue(entered.wait(5))
                        second = pool.submit(owner.close)
                    finally:
                        release.set()
                    first.result(timeout=5)
                    second.result(timeout=5)
                self.assertEqual(observed.call_count, 1)
            self.assertTrue(owner.closed)
            self.assertTrue(all(p.handle is None for p in FakePin.pins))


class NativePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if PACKAGE is None:
            raise unittest.SkipTest("Explicit approved private Windows --package is required")
        if os.name != "nt":
            raise AssertionError("Requested native package tests require Windows")
        cls.source = private_directory(PACKAGE)
        with package.ApprovedTapPackage(cls.source):
            pass
        cls.fixtures = private_directory(
            cls.source.parent / ("package-fixtures-" + uuid.uuid4().hex), create=True
        )
        cls.kernel = k = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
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
        root = private_directory(self.fixtures / (label + "-" + uuid.uuid4().hex), create=True)
        for name in package.FILES:
            with (root / name).open("xb") as stream:
                stream.write((self.source / name).read_bytes())
        return root

    def access(self, path, mode, *, denied=False):
        handle = self.kernel.CreateFileW(str(path), mode, 7, None, 3, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            self.assertTrue(denied)
            self.assertEqual(ctypes.get_last_error(), 32)
            return None
        if denied:
            self.kernel.CloseHandle(handle)
            self.fail("Native pin allowed later write/delete access")
        return handle

    def close_handle(self, handle):
        self.assertTrue(self.kernel.CloseHandle(handle))

    def refused(self, root):
        with self.assertRaises(ClientError) as result:
            package.ApprovedTapPackage(root)
        self.assertEqual(result.exception.code, "unapproved_driver_package")
        self.assertFalse(hasattr(result.exception, "driver_package_owner"))

    def test_actual_package_pins_all_files_and_directory_until_close(self):
        root = self.clone("good")
        owner = package.ApprovedTapPackage(root)
        with owner:
            self.assertEqual(owner.inf, root / "OemVista.inf")
            self.assertEqual(len(owner.pins), 4)
            for name in package.FILES:
                for mode in (0x40000000, 0x10000):
                    self.access(root / name, mode, denied=True)
        self.assertTrue(owner.closed)
        with self.assertRaises(ClientError):
            _ = owner.inf
        for name, (_size, digest) in package.FILES.items():
            for mode in (0x40000000, 0x10000):
                self.close_handle(self.access(root / name, mode))
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), digest)

    def test_actual_existing_writer_blocks_approval_without_modification(self):
        root = self.clone("writer")
        writer = self.access(root / "tap0901.sys", 0x40000000)
        try:
            self.refused(root)
        finally:
            self.close_handle(writer)
        with package.ApprovedTapPackage(root):
            pass

    def test_actual_missing_file_refuses(self):
        root = self.clone("missing")
        (root / "tap0901.cat").unlink()
        self.refused(root)

    def test_actual_changed_file_refuses(self):
        root = self.clone("changed")
        path = root / "tap0901.sys"
        raw = path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        self.refused(root)

    def test_actual_extra_entry_refuses(self):
        root = self.clone("extra")
        (root / "foreign.txt").write_bytes(b"owned negative fixture")
        self.refused(root)

    def test_actual_hardlinked_file_refuses(self):
        root = self.clone("linked")
        os.link(root / "tap0901.sys", self.fixtures / ("alias-" + uuid.uuid4().hex))
        self.refused(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--package", type=Path)
    options, remaining = parser.parse_known_args()
    PACKAGE = options.package
    unittest.main(argv=[__file__, *remaining])
