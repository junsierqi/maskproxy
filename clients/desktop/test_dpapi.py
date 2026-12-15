"""Explicit allocation models and opt-in current-user Windows DPAPI checks."""

import ctypes
import os
import signal
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import private_storage as storage
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")


def unknown_release_child(native):
    """The uncertain owner intentionally survives until this isolated process exits."""
    provider = None if native else Provider()
    loader = ctypes.WinDLL if native else provider.loader
    retained = []

    def load(name, **kwargs):
        api = loader(name, **kwargs)
        if name == "kernel32.dll":
            real_free = api.LocalFree
            real_free.argtypes, real_free.restype = [ctypes.c_void_p], ctypes.c_void_p

            def lost_return(pointer):
                if real_free(pointer):
                    raise AssertionError("Fixture release must succeed before lost return")
                raise OSError("Injected lost release return")

            api = SimpleNamespace(LocalFree=Mock(side_effect=lost_return))
            retained.append((api, real_free))
        return api

    with patch.object(ctypes, "WinDLL", load, create=True):
        try:
            storage.dpapi(b"public-fixture", b"public-context")
        except OSError as error:
            owner = error.dpapi_owner
        else:
            raise AssertionError("No result after uncertain release")
        assert storage._DPAPI_PENDING is owner and owner.release_unknown
        api, real_free = retained[0]
        api.LocalFree = Mock(side_effect=real_free)
        for action in (owner.close, owner.run, lambda: storage.dpapi(b"next", b"ctx")):
            try:
                action()
            except ClientError:
                pass
            else:
                raise AssertionError("Uncertain allocation must remain blocked")
        api.LocalFree.assert_not_called()
        assert storage._DPAPI_PENDING is owner and not owner.closed
    sys.stdout.buffer.write(b"UNKNOWN_RELEASE_RETAINED\n")


def isolated_unknown_release(native):
    from maskproxy_device.key_process import run_bounded

    code = (
        "import sys; assert sys.stdin.buffer.read(1)==b''; "
        f"sys.path.insert(0,{str(Path(__file__).parent)!r}); "
        "from test_dpapi import unknown_release_child; "
        f"unknown_release_child({native!r})"
    )
    return run_bounded([sys.executable, "-I", "-B", "-c", code], b"")


class Provider:
    def __init__(self):
        self.buffer = ctypes.create_string_buffer(b"fixture")
        self.operation = Mock(side_effect=self.operate)
        self.kernel = SimpleNamespace(LocalFree=Mock(return_value=None))
        self.api = SimpleNamespace(
            CryptProtectData=self.operation, CryptUnprotectData=self.operation
        )
        self.loader = Mock(
            side_effect=lambda name, **kw: self.api if name == "crypt32.dll" else self.kernel
        )

    def operate(self, source, description, entropy, reserved, prompt, flags, output):
        self.asserted_flags = flags
        blob = ctypes.cast(output, ctypes.POINTER(storage._DpapiBlob)).contents
        blob.data, blob.size = ctypes.addressof(self.buffer), 7
        return 1


class Models(unittest.TestCase):
    def setUp(self):
        self.assertIsNone(storage._DPAPI_PENDING)
        self.provider = Provider()
        self.patch = patch.object(ctypes, "WinDLL", self.provider.loader, create=True)
        self.patch.start()

    def tearDown(self):
        owner = storage._DPAPI_PENDING
        if owner is not None:
            owner.kernel.LocalFree = Mock(return_value=None)
            owner.close()
        self.patch.stop()
        self.assertIsNone(storage._DPAPI_PENDING)

    def test_fixed_loader_flags_and_cleanup_before_result(self):
        self.assertEqual(storage.dpapi(b"public-fixture", b"context"), b"fixture")
        self.assertEqual(self.provider.asserted_flags, 1)
        self.assertEqual(self.provider.loader.call_count, 2)
        for call in self.provider.loader.call_args_list:
            self.assertEqual(call.kwargs, {"use_last_error": True, "winmode": 0x800})
        self.provider.kernel.LocalFree.assert_called_once_with(
            ctypes.addressof(self.provider.buffer)
        )

    def test_input_bounds_precede_provider(self):
        for value in (b"", b"x" * (256 * 1024 + 1), "text", bytearray(b"x")):
            with self.assertRaises(ClientError):
                storage.dpapi(value, b"context")
        self.provider.loader.assert_not_called()

    def test_failed_free_retains_original_and_blocks_new_operation(self):
        self.provider.kernel.LocalFree.return_value = ctypes.addressof(self.provider.buffer)
        with self.assertRaises(ClientError) as caught:
            storage.dpapi(b"fixture", b"context")
        owner = caught.exception.dpapi_owner
        self.assertIs(storage._DPAPI_PENDING, owner)
        self.assertFalse(owner.closed)
        with self.assertRaises(ClientError) as again:
            storage.dpapi(b"other", b"context")
        self.assertIs(again.exception.dpapi_owner, owner)
        self.assertEqual(self.provider.operation.call_count, 1)
        with self.assertRaises(ClientError):
            owner.run()
        self.provider.kernel.LocalFree.return_value = None
        owner.close()
        owner.close()
        self.assertEqual(self.provider.kernel.LocalFree.call_count, 2)

    def test_invalid_output_and_failed_operation_never_copy(self):
        original = self.provider.operate
        for size, pointer, ok in (
            (0, True, 1),
            (262145, True, 1),
            (7, False, 1),
            (7, True, 0),
        ):

            def operation(*args, size=size, pointer=pointer, ok=ok):
                original(*args)
                blob = ctypes.cast(args[-1], ctypes.POINTER(storage._DpapiBlob)).contents
                blob.size = size
                if not pointer:
                    blob.data = None
                return ok

            self.provider.operation.side_effect = operation
            with patch.object(ctypes, "string_at") as copy:
                with self.assertRaises(ClientError):
                    storage.dpapi(b"fixture", b"context", decrypt=True)
                copy.assert_not_called()
            self.assertIsNone(storage._DPAPI_PENDING)

    def test_inflight_owner_cannot_release_or_repeat(self):
        def operation(*args):
            owner = storage._DPAPI_PENDING
            for action in (owner.close, owner.run):
                with self.assertRaises(ClientError):
                    action()
            self.provider.kernel.LocalFree.assert_not_called()
            return self.provider.operate(*args)

        self.provider.operation.side_effect = operation
        self.assertEqual(storage.dpapi(b"fixture", b"context"), b"fixture")

    def test_signal_replayed_after_release(self):
        original = self.provider.operate

        def operation(*args):
            result = original(*args)
            signal.raise_signal(signal.SIGINT)
            return result

        self.provider.operation.side_effect = operation
        with self.assertRaises(KeyboardInterrupt):
            storage.dpapi(b"fixture", b"context")
        self.assertIsNone(storage._DPAPI_PENDING)
        self.provider.kernel.LocalFree.assert_called_once()

    def test_returning_handler_runs_after_provider_lock_release(self):
        acquired = []

        def handler(signum, frame):
            def worker():
                with storage._DPAPI_LOCK:
                    acquired.append(True)

            thread = threading.Thread(target=worker)
            thread.start()
            thread.join(2)
            self.assertFalse(thread.is_alive())

        old = signal.signal(signal.SIGINT, handler)
        original = self.provider.operate

        def operation(*args):
            result = original(*args)
            signal.raise_signal(signal.SIGINT)
            return result

        self.provider.operation.side_effect = operation
        try:
            self.assertEqual(storage.dpapi(b"fixture", b"context"), b"fixture")
            self.assertEqual(acquired, [True])
        finally:
            signal.signal(signal.SIGINT, old)

    def test_threads_serialize_native_output_lifetime(self):
        active = 0
        maximum = 0

        def operation(*args):
            nonlocal active, maximum
            active += 1
            maximum = max(maximum, active)
            time.sleep(0.005)
            result = self.provider.operate(*args)
            active -= 1
            return result

        self.provider.operation.side_effect = operation
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(
                list(pool.map(lambda _: storage.dpapi(b"fixture", b"ctx"), range(16))),
                [b"fixture"] * 16,
            )
        self.assertEqual(maximum, 1)

    def test_lost_release_return_stays_blocked_in_isolated_process(self):
        self.patch.stop()  # The bounded child's Job uses the real kernel provider.
        try:
            self.assertEqual(isolated_unknown_release(False), b"UNKNOWN_RELEASE_RETAINED\n")
        finally:
            self.patch.start()


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit --native Windows context required")
class Native(unittest.TestCase):
    def tearDown(self):
        self.assertIsNone(storage._DPAPI_PENDING)

    def test_roundtrip_wrong_entropy_and_corruption(self):
        for context in (b"", b"public-context"):
            protected = storage.dpapi(b"public-fixture\x00tail", context)
            self.assertEqual(
                storage.dpapi(protected, context, decrypt=True),
                b"public-fixture\x00tail",
            )
            for blob, entropy in ((protected, b"wrong"), (b"invalid", context)):
                with self.assertRaises(ClientError):
                    storage.dpapi(blob, entropy, decrypt=True)

    def test_native_threads(self):
        def roundtrip(index):
            value = str(index).encode()
            return storage.dpapi(storage.dpapi(value, b"threads"), b"threads", decrypt=True)

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(
                list(pool.map(roundtrip, range(16))),
                [str(i).encode() for i in range(16)],
            )

    def test_known_failed_free_retains_real_allocation_until_explicit_close(self):
        self.native_window(fail_free=True, interrupt=False)

    def test_native_return_interrupt_releases_before_replay(self):
        self.native_window(fail_free=False, interrupt=True)

    def test_interrupt_and_failed_free_keep_original_owner(self):
        self.native_window(fail_free=True, interrupt=True)

    def native_window(self, *, fail_free, interrupt):
        loader = ctypes.WinDLL
        kernels = []

        def load(name, **kwargs):
            api = loader(name, **kwargs)
            if name == "kernel32.dll":
                free = api.LocalFree
                free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
                wrapper = SimpleNamespace(
                    LocalFree=Mock(side_effect=(lambda p: p) if fail_free else free)
                )
                kernels.append((wrapper, free))
                return wrapper
            if interrupt:
                protect = api.CryptProtectData
                protect.argtypes = [
                    ctypes.POINTER(storage._DpapiBlob),
                    ctypes.c_void_p,
                    ctypes.POINTER(storage._DpapiBlob),
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.wintypes.DWORD,
                    ctypes.POINTER(storage._DpapiBlob),
                ]
                protect.restype = ctypes.wintypes.BOOL

                def operation(*args):
                    result = protect(*args)
                    signal.raise_signal(signal.SIGINT)
                    return result

                return SimpleNamespace(CryptProtectData=Mock(side_effect=operation))
            return api

        with patch.object(ctypes, "WinDLL", load):
            try:
                with self.assertRaises(KeyboardInterrupt if interrupt else ClientError):
                    storage.dpapi(b"public-fixture", b"public-context")
                wrapper, free = kernels[0]
                if fail_free:
                    owner = storage._DPAPI_PENDING
                    self.assertIsNotNone(owner)
                    self.assertFalse(owner.release_unknown)
                    with self.assertRaises(ClientError) as caught:
                        storage.dpapi(b"next", b"ctx")
                    self.assertIs(caught.exception.dpapi_owner, owner)
                    wrapper.LocalFree.assert_called_once()
                else:
                    self.assertIsNone(storage._DPAPI_PENDING)
            finally:
                if storage._DPAPI_PENDING is not None:
                    wrapper, free = kernels[0]
                    wrapper.LocalFree = free
                    storage._DPAPI_PENDING.close()

    def test_lost_native_free_return_never_retries_stale_pointer(self):
        self.assertEqual(isolated_unknown_release(True), b"UNKNOWN_RELEASE_RETAINED\n")


if __name__ == "__main__":
    unittest.main()
