"""Original WindowsSecurity output lifetimes; real native checks require approval."""

import ctypes
import gc
import os
import signal
import sys
import tempfile
import threading
import unittest
import weakref
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import private_storage as storage
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")


def kernel():
    return SimpleNamespace(LocalFree=Mock(return_value=None), CloseHandle=Mock(return_value=1))


def output_value(output, value):
    ctypes.cast(ctypes.byref(output), ctypes.POINTER(ctypes.c_void_p)).contents.value = value


def acquire_native(owner, kind):
    api = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    if kind == "local":
        operation = api.ConvertStringSidToSidW
        operation.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        operation.restype = wintypes.BOOL
        return owner.acquire(lambda output: operation("S-1-5-18", ctypes.byref(output)))
    operation = api.OpenProcessToken
    operation.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    operation.restype = wintypes.BOOL
    return owner.acquire(
        lambda output: operation(owner.kernel.GetCurrentProcess(), 8, ctypes.byref(output))
    )


def native_kernel():
    value = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    value.LocalFree.argtypes, value.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    value.CloseHandle.argtypes, value.CloseHandle.restype = [wintypes.HANDLE], wintypes.BOOL
    value.GetCurrentProcess.argtypes, value.GetCurrentProcess.restype = [], wintypes.HANDLE
    return value


def unknown_child(kind, native):
    """Never reset unknown state; its original native owner ends with this helper."""
    api = native_kernel() if native else kernel()
    original = api.LocalFree if kind == "local" else api.CloseHandle

    def lost_return(pointer):
        result = original(pointer)
        assert (not result) if kind == "local" else bool(result)
        raise OSError("Injected release return lost")

    replacement = Mock(side_effect=lost_return)
    if kind == "local":
        api.LocalFree = replacement
    else:
        api.CloseHandle = replacement
    try:
        with storage._security_resource(api, kind) as owner:
            if native:
                assert acquire_native(owner, kind)
            else:
                owner.acquire(lambda output: output_value(output, 123))
    except OSError as error:
        assert error.security_owners == (owner,)
    else:
        raise AssertionError("Unconfirmed release cannot succeed")
    assert owner.release_unknown and owner.pending and not owner.closed
    for action in (owner.close, storage.WindowsSecurity, lambda: storage._security_ready()):
        try:
            action()
        except ClientError:
            pass
        else:
            raise AssertionError("Unknown original release cannot be reused")
    replacement.assert_called_once()
    reference = weakref.ref(owner)
    del owner
    gc.collect()
    assert reference() is not None and reference() in storage._SECURITY_RESOURCES
    sys.stdout.buffer.write(b"WINDOWS_SECURITY_UNKNOWN_ORIGINAL_RETAINED\n")


def isolated_unknown(kind, native):
    from maskproxy_device.key_process import run_bounded

    code = (
        "import sys;assert sys.stdin.buffer.read(1)==b'';"
        f"sys.path.insert(0,{str(Path(__file__).parent)!r});"
        "from test_security_resources import unknown_child;"
        f"unknown_child({kind!r},{native!r})"
    )
    return run_bounded([sys.executable, "-I", "-B", "-c", code], b"")


class Models(unittest.TestCase):
    def setUp(self):
        self.assertFalse(storage._SECURITY_RESOURCES)

    def tearDown(self):
        self.assertFalse(storage._SECURITY_RESOURCES)

    def test_original_output_is_registered_before_native_acquisition(self):
        api = kernel()
        with storage._security_resource(api, "local") as owner:

            def operation(output):
                self.assertIn(owner, storage._SECURITY_RESOURCES)
                self.assertIs(output, owner.output)
                self.assertTrue(owner.acquiring)
                output_value(output, 123)
                return 1

            self.assertEqual(owner.acquire(operation), 1)
        api.LocalFree.assert_called_once_with(123)
        self.assertTrue(owner.closed)

    def test_partial_output_then_native_exception_preserves_primary_and_frees(self):
        api, primary = kernel(), OSError("Primary public fixture")
        with self.assertRaises(OSError) as caught:
            with storage._security_resource(api, "local") as owner:

                def operation(output):
                    output_value(output, 123)
                    raise primary

                owner.acquire(operation)
        self.assertIs(caught.exception, primary)
        api.LocalFree.assert_called_once_with(123)
        self.assertTrue(owner.closed)

    def test_failed_acquisition_without_output_never_calls_release(self):
        api = kernel()
        with self.assertRaises(ClientError):
            with storage._security_resource(api, "handle") as owner:
                self.assertFalse(owner.acquire(lambda output: 0))
                storage.unsafe()
        api.CloseHandle.assert_not_called()
        self.assertTrue(owner.closed)

    def test_known_failed_local_release_blocks_success_until_original_retry(self):
        api = kernel()
        api.LocalFree.return_value = 123
        try:
            with self.assertRaises(ClientError) as caught:
                with storage._security_resource(api, "local") as owner:
                    owner.acquire(lambda output: output_value(output, 123))
            self.assertEqual(caught.exception.security_owners, (owner,))
            self.assertTrue(owner.pending)
            self.assertFalse(owner.release_unknown)
            with self.assertRaises(ClientError):
                storage._security_ready()
            api.LocalFree.return_value = None
            owner.close()
            owner.close()
            self.assertEqual(api.LocalFree.call_count, 2)
        finally:
            api.LocalFree.return_value = None
            owner.close()

    def test_known_failed_token_release_requires_same_original_handle(self):
        api = kernel()
        api.CloseHandle.return_value = 0
        try:
            with self.assertRaises(ClientError):
                with storage._security_resource(api, "handle") as owner:
                    owner.acquire(lambda output: output_value(output, 456))
            self.assertTrue(owner.pending)
            api.CloseHandle.return_value = 1
            owner.close()
            self.assertEqual([c.args for c in api.CloseHandle.call_args_list], [(456,), (456,)])
        finally:
            api.CloseHandle.return_value = 1
            owner.close()

    def test_primary_exception_is_not_masked_by_cleanup_failure(self):
        api, primary = kernel(), ValueError("Primary public fixture")
        api.LocalFree.return_value = 123
        try:
            with self.assertRaises(ValueError) as caught:
                with storage._security_resource(api, "local") as owner:
                    owner.acquire(lambda output: output_value(output, 123))
                    raise primary
            self.assertIs(caught.exception, primary)
            self.assertEqual(primary.security_owners, (owner,))
            self.assertTrue(primary.__notes__)
        finally:
            api.LocalFree.return_value = None
            owner.close()

    def test_nested_resources_keep_both_original_failed_cleanup_owners(self):
        api = kernel()
        api.LocalFree.return_value = 1
        try:
            with self.assertRaises(ClientError) as caught:
                with storage._security_resource(api, "local") as outer:
                    outer.acquire(lambda output: output_value(output, 123))
                    with storage._security_resource(api, "local") as inner:
                        inner.acquire(lambda output: output_value(output, 456))
            self.assertEqual(set(caught.exception.security_owners), {outer, inner})
            self.assertEqual(api.LocalFree.call_count, 2)
        finally:
            api.LocalFree.return_value = None
            inner.close()
            outer.close()

    def test_one_acquisition_no_reentry_and_no_close_while_calling(self):
        api = kernel()
        with storage._security_resource(api, "local") as owner:

            def operation(output):
                with self.assertRaises(ClientError):
                    owner.close()
                output_value(output, 123)
                return 1

            owner.acquire(operation)
            other = Mock()
            with self.assertRaises(ClientError):
                owner.acquire(other)
            other.assert_not_called()

    def test_supported_acquisition_signal_arrives_after_original_cleanup(self):
        api = kernel()
        with self.assertRaises(KeyboardInterrupt):
            with storage._security_resource(api, "local") as owner:

                def operation(output):
                    output_value(output, 123)
                    signal.raise_signal(signal.SIGINT)
                    return 1

                owner.acquire(operation)
        api.LocalFree.assert_called_once_with(123)
        self.assertTrue(owner.closed)

    def test_supported_release_signal_cannot_trigger_second_free(self):
        for kind in ("local", "handle"):
            api = kernel()
            release = api.LocalFree if kind == "local" else api.CloseHandle

            def interrupted(pointer, kind=kind):
                signal.raise_signal(signal.SIGINT)
                return None if kind == "local" else 1

            release.side_effect = interrupted
            with self.assertRaises(KeyboardInterrupt):
                with storage._security_resource(api, kind) as owner:
                    owner.acquire(lambda output: output_value(output, 123))
            self.assertTrue(owner.closed)
            owner.close()
            release.assert_called_once_with(123)

    def test_sid_result_is_not_returned_after_known_failed_free(self):
        api, buffer = kernel(), ctypes.create_unicode_buffer("S-1-5-18")
        pointer = ctypes.addressof(buffer)
        security = storage.WindowsSecurity.__new__(storage.WindowsSecurity)
        security.kernel = api
        security.pointer = ctypes.c_void_p

        def convert(source, output):
            ctypes.cast(output, ctypes.POINTER(ctypes.c_void_p)).contents.value = pointer
            return 1

        security.api = SimpleNamespace(ConvertSidToStringSidW=Mock(side_effect=convert))
        api.LocalFree.return_value = pointer
        try:
            with self.assertRaises(ClientError) as caught:
                security.sid_text(ctypes.c_void_p(1))
            (owner,) = caught.exception.security_owners
            self.assertTrue(owner.pending)
        finally:
            api.LocalFree.return_value = None
            owner.close()
        self.assertEqual(security.sid_text(ctypes.c_void_p(1)), "S-1-5-18")

    def test_unknown_results_are_process_isolated_and_never_retried(self):
        for kind in ("local", "handle"):
            self.assertEqual(
                isolated_unknown(kind, False), b"WINDOWS_SECURITY_UNKNOWN_ORIGINAL_RETAINED\n"
            )

    def test_concurrent_waiter_refuses_after_failed_cleanup_until_original_retry(self):
        api = kernel()
        original_active, waiter_started = threading.Event(), threading.Event()
        body = Mock()
        retained = []

        def failed_release(pointer):
            original_active.set()
            if not waiter_started.wait(3):
                raise AssertionError("Concurrent waiter did not start")
            return pointer

        api.LocalFree.side_effect = failed_release

        def first():
            try:
                with storage._security_resource(api, "local") as owner:
                    owner.acquire(lambda output: output_value(output, 123))
            except ClientError as error:
                retained.extend(error.security_owners)
                return True
            return False

        def second():
            if not original_active.wait(3):
                raise AssertionError("Original cleanup did not start")
            waiter_started.set()
            try:
                with storage._security_resource(api, "local"):
                    body()
            except ClientError:
                return True
            return False

        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                first_result, second_result = pool.submit(first), pool.submit(second)
                self.assertTrue(first_result.result(timeout=5))
                self.assertTrue(second_result.result(timeout=5))
            body.assert_not_called()
            self.assertEqual(len(retained), 1)
            self.assertIn(retained[0], storage._SECURITY_RESOURCES)
        finally:
            api.LocalFree.side_effect = None
            api.LocalFree.return_value = None
            for owner in retained:
                owner.close()
        with storage._security_resource(api, "local"):
            body()
        body.assert_called_once()


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit approved --native context required")
class Native(unittest.TestCase):
    def setUp(self):
        self.assertFalse(storage._SECURITY_RESOURCES)

    def tearDown(self):
        self.assertFalse(storage._SECURITY_RESOURCES)

    def test_actual_profile_sid_and_new_private_directory_roundtrip(self):
        security = storage.WindowsSecurity(with_profile=True)
        self.assertTrue(security.sid.startswith("S-1-5-"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "owned"
            self.assertEqual(storage.private_directory(path, create=True), path)
            security.check(path, directory=True)
            security.check(path.parent, directory=True, ancestor=True)
            storage.private_directory(path)

    def test_actual_sid_failed_free_refuses_result_then_explicit_retry(self):
        security, api = storage.WindowsSecurity(), native_kernel()
        with storage._security_resource(api, "local") as sid:
            self.assertTrue(acquire_native(sid, "local"))
            original, refused = security.kernel.LocalFree, []

            def release(pointer):
                if not refused:
                    refused.append(pointer)
                    return pointer
                return original(pointer)

            with patch.object(security.kernel, "LocalFree", release):
                with self.assertRaises(ClientError) as caught:
                    security.sid_text(sid.output)
                (owner,) = caught.exception.security_owners
                self.assertEqual(ctypes.cast(owner.output, ctypes.c_void_p).value, refused[0])
                owner.close()
                self.assertEqual(security.sid_text(sid.output), "S-1-5-18")

    def test_actual_descriptor_failure_preserves_created_owned_directory(self):
        security = storage.WindowsSecurity()
        original, refused = security.kernel.LocalFree, []

        def release(pointer):
            if not refused:
                refused.append(pointer)
                return pointer
            return original(pointer)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "owned"
            with patch.object(security.kernel, "LocalFree", release):
                with self.assertRaises(ClientError) as caught:
                    security.create_directory(path)
                self.assertTrue(path.is_dir())
                (owner,) = caught.exception.security_owners
                owner.close()
            security.check(path, directory=True)

    def test_actual_token_failed_close_has_original_handle_retry(self):
        api = native_kernel()
        original, refused = api.CloseHandle, []

        def release(handle):
            if not refused:
                refused.append(handle)
                return 0
            return original(handle)

        with patch.object(api, "CloseHandle", release):
            with self.assertRaises(ClientError) as caught:
                with storage._security_resource(api, "handle") as owner:
                    self.assertTrue(acquire_native(owner, "handle"))
            self.assertEqual(caught.exception.security_owners, (owner,))
            self.assertEqual(owner.output.value, refused[0])
            owner.close()

    def test_actual_unknown_local_release_never_retries_or_dereferences(self):
        self.assertEqual(
            isolated_unknown("local", True), b"WINDOWS_SECURITY_UNKNOWN_ORIGINAL_RETAINED\n"
        )

    def test_actual_unknown_token_release_never_retries_reused_handle(self):
        self.assertEqual(
            isolated_unknown("handle", True), b"WINDOWS_SECURITY_UNKNOWN_ORIGINAL_RETAINED\n"
        )

    def test_actual_release_sigint_bookkeeping_for_allocation_and_token(self):
        for kind in ("local", "handle"):
            api = native_kernel()
            name = "LocalFree" if kind == "local" else "CloseHandle"
            original = getattr(api, name)

            def interrupted(pointer, original=original):
                result = original(pointer)
                signal.raise_signal(signal.SIGINT)
                return result

            with patch.object(api, name, interrupted), self.assertRaises(KeyboardInterrupt):
                with storage._security_resource(api, kind) as owner:
                    self.assertTrue(acquire_native(owner, kind))
            self.assertTrue(owner.closed)
            self.assertFalse(owner.release_unknown)

    def test_actual_descriptor_acquire_sigint_releases_before_delivery(self):
        security = storage.WindowsSecurity()
        original = security.api.ConvertStringSecurityDescriptorToSecurityDescriptorW

        def interrupted(*args):
            result = original(*args)
            signal.raise_signal(signal.SIGINT)
            return result

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "owned"
            with (
                patch.object(
                    security.api,
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                    interrupted,
                ),
                self.assertRaises(KeyboardInterrupt),
            ):
                security.create_directory(path)
            self.assertTrue(path.is_dir())
            security.check(path, directory=True)


if __name__ == "__main__":
    unittest.main()
