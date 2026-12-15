"""Real ctypes buffer/lexical logic, with explicit DLL and actor substitutes."""

import ast
import ctypes
import gc
import os
import threading
import unittest
import weakref
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_wfp_app_id as module
from maskproxy_device.errors import ClientError

PATH = r"C:\Users\test\runtime\openvpn.exe"
REAL_API = module._api


class Models(unittest.TestCase):
    def setUp(self):
        self.registry = {}
        self.events = []
        self.raw = ctypes.create_string_buffer(b"a\0b\xff")
        self.blob = module._Blob(4, ctypes.addressof(self.raw))
        self.status, self.output = 0, ctypes.addressof(self.blob)
        self.get_error = self.free_error = None
        self.free_result = None
        self.api = SimpleNamespace(
            FwpmGetAppIdFromFileName0=Mock(side_effect=self.get),
            FwpmFreeMemory0=Mock(side_effect=self.free),
        )
        self.actor = Mock(return_value=b"original-actor")
        for target, name, value in (
            (module, "_OWNERS", self.registry),
            (module, "_api", Mock(return_value=self.api)),
            (module, "_identity", self.actor),
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
        ):
            context = patch.object(target, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.native = patch("ctypes.WinDLL", side_effect=AssertionError("No DLL"), create=True)
        self.native_mock = self.native.start()
        self.addCleanup(self.native.stop)
        self.child = patch("subprocess.Popen", side_effect=AssertionError("No child"))
        self.child_mock = self.child.start()
        self.addCleanup(self.child.stop)
        self.addCleanup(self.effects)

    def effects(self):
        self.native_mock.assert_not_called()
        self.child_mock.assert_not_called()

    def get(self, path, out):
        self.assertEqual(path, PATH)
        owner, output = next(iter(self.registry.items()))
        self.assertIs(out._obj, output.pointer)
        self.assertTrue(output.attempted)
        self.assertIsNotNone(owner._actor)
        self.events.append("get")
        out._obj.value = self.output
        if self.get_error is not None:
            raise self.get_error
        return self.status

    def free(self, out):
        owner, output = next(iter(self.registry.items()))
        self.assertIs(out._obj, output.pointer)
        self.assertTrue(output.owned and output.free_attempted)
        self.assertFalse(output.freed)
        self.assertEqual(out._obj.value, ctypes.addressof(self.blob))
        self.events.append("free")
        if self.free_error is not None:
            raise self.free_error
        return self.free_result  # Deliberately leave pointer nonnull.

    def failed(self, call=None):
        with self.assertRaises(BaseException) as caught:
            (call or (lambda: module.ApplicationIdFromPath(PATH)))()
        error = caught.exception
        owner = error.wfp_app_id_owner
        self.assertIn(owner, self.registry)
        with self.assertRaises(ClientError):
            _ = owner.observation
        return owner, self.registry[owner], error

    def test_original_slot_get_bounded_binary_copy_free_then_immutable_data(self):
        owner = module.ApplicationIdFromPath(PATH)
        self.assertTrue(owner.closed)
        self.assertEqual(self.events, ["get", "free"])
        self.assertEqual(owner.observation, module.ApplicationId(PATH, b"a\0b\xff"))
        self.assertIsNone(owner._retired.pointer.value)
        self.assertTrue(owner._retired.freed and owner._retired.free_attempted)
        self.assertFalse(self.registry)
        with self.assertRaises(FrozenInstanceError):
            owner.observation.data = b"changed"
        ctypes.memset(ctypes.addressof(self.raw), 0, 4)
        self.assertEqual(owner.observation.data, b"a\0b\xff")
        self.assertEqual(self.actor.call_count, 4)

    def test_maximum_payload_is_exactly_bounded_and_detached(self):
        self.raw = ctypes.create_string_buffer(b"x" * module.MAX_BYTES)
        self.blob.size, self.blob.data = module.MAX_BYTES, ctypes.addressof(self.raw)
        self.assertEqual(module.ApplicationIdFromPath(PATH).observation.data, b"x" * 2048)

    def test_bad_native_statuses_never_dereference_or_free_even_with_output(self):
        for status in (True, False, 0.0, None, -1, 5, 0x80320001):
            for pointer in (None, 123):
                with self.subTest(status=status, pointer=pointer):
                    self.registry.clear()  # Fixture-only independent fake allocation.
                    self.status, self.output = status, pointer
                    with patch.object(module.ctypes, "cast", side_effect=AssertionError("No read")):
                        _, output, _ = self.failed()
                    self.assertTrue(output.attempted)
                    self.assertFalse(output.owned or output.free_attempted)
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_success_null_output_never_read_or_free(self):
        self.output = None
        with patch.object(module.ctypes, "cast", side_effect=AssertionError("No read")):
            _, output, _ = self.failed()
        self.assertFalse(output.owned)
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_unknown_get_exception_and_interrupt_retain_output_without_free(self):
        for error in (OSError("get"), KeyboardInterrupt(), SystemExit(4)):
            self.registry.clear()
            self.get_error = error
            owner, output, caught = self.failed()
            self.assertIs(caught, error)
            self.assertIs(owner._first_error, error)
            self.assertFalse(output.owned or output.free_attempted)
            self.assertEqual(output.pointer.value, self.output)
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_invalid_known_blob_size_frees_without_copy(self):
        for size in (0, 2049, 0xFFFFFFFF):
            self.registry.clear()
            self.blob.size = size
            with patch.object(module.ctypes, "string_at", side_effect=AssertionError("No copy")):
                _, output, _ = self.failed()
            self.assertTrue(output.owned and output.freed)
            self.assertIsNone(output.pointer.value)
        self.assertEqual(self.api.FwpmFreeMemory0.call_count, 3)

    def test_null_blob_data_frees_without_copy(self):
        self.blob.data = None
        with patch.object(module.ctypes, "string_at", side_effect=AssertionError("No copy")):
            _, output, _ = self.failed()
        self.assertTrue(output.freed)

    def test_copy_exception_and_interrupt_free_original_once(self):
        for error in (OSError("copy"), KeyboardInterrupt()):
            self.registry.clear()
            with patch.object(module.ctypes, "string_at", side_effect=error):
                owner, output, caught = self.failed()
            self.assertIs(caught, error)
            self.assertIs(owner._first_error, error)
            self.assertTrue(output.freed)
        self.assertEqual(self.api.FwpmFreeMemory0.call_count, 2)

    def test_copy_result_type_and_length_are_checked_before_result(self):
        for result in (bytearray(b"1234"), b"", b"123", b"12345"):
            self.registry.clear()
            with patch.object(module.ctypes, "string_at", return_value=result):
                _, output, _ = self.failed()
            self.assertTrue(output.freed)

    def test_free_unknown_and_nonvoid_returns_are_consumed_never_retried(self):
        for result in (False, 0, True, 1):
            self.registry.clear()
            self.free_result = result
            owner, output, _ = self.failed()
            self.assertTrue(output.free_attempted)
            self.assertFalse(output.freed)
            self.assertEqual(output.pointer.value, self.output)
            before = self.api.FwpmFreeMemory0.call_count
            with self.assertRaises(ClientError):
                owner._free(output)
            self.assertEqual(self.api.FwpmFreeMemory0.call_count, before)

    def test_free_exception_and_interrupt_remain_original_unknown(self):
        for error in (OSError("free"), KeyboardInterrupt()):
            self.registry.clear()
            self.free_error = error
            owner, output, caught = self.failed()
            self.assertIs(caught, error)
            self.assertTrue(output.free_attempted)
            self.assertFalse(output.freed)
            self.assertIs(owner._first_error, error)
        self.assertEqual(self.api.FwpmFreeMemory0.call_count, 2)

    def test_false_first_copy_error_and_later_free_error_are_strongly_retained(self):
        class FalseError(OSError):
            def __bool__(self):
                return False

        first, later = FalseError("first"), OSError("later")
        self.free_error = later
        with patch.object(module.ctypes, "string_at", side_effect=first):
            owner, output, caught = self.failed()
        self.assertIs(caught, first)
        self.assertIs(owner._first_error, first)
        self.assertIs(first.cleanup_error, later)
        self.assertIn(first, owner._errors.values())
        self.assertIn(later, owner._errors.values())
        ref = weakref.ref(owner)
        del owner, caught
        gc.collect()
        self.assertIs(self.registry[ref()], output)
        self.assertEqual(self.api.FwpmFreeMemory0.call_count, 1)

    def test_actor_change_before_get_never_acquires(self):
        self.actor.side_effect = [b"first", b"different"]
        owner, output, _ = self.failed()
        self.assertTrue(owner._identity_uncertain)
        self.assertFalse(output.attempted)
        self.api.FwpmGetAppIdFromFileName0.assert_not_called()
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_actor_change_after_get_blocks_copy_free_and_all_later_rechecks(self):
        self.actor.side_effect = [b"first", b"first", b"different"]
        with patch.object(module.ctypes, "cast", side_effect=AssertionError("No read")):
            owner, output, _ = self.failed()
        self.assertTrue(output.owned)
        self.assertFalse(output.free_attempted)
        self.assertEqual(self.actor.call_count, 3)
        with self.assertRaises(ClientError):
            owner._free(output)
        self.assertEqual(self.actor.call_count, 3)
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_actor_change_before_free_retains_original_allocation(self):
        self.actor.side_effect = [b"first"] * 3 + [b"changed"]
        owner, output, _ = self.failed()
        self.assertTrue(owner._identity_uncertain and output.owned)
        self.assertFalse(output.free_attempted)
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_actor_probe_exception_before_api_is_retained(self):
        error = OSError("identity")
        self.actor.side_effect = error
        owner, output, caught = self.failed()
        self.assertIs(caught, error)
        self.assertIs(owner._first_error, error)
        self.assertFalse(output.attempted)

    def test_unknown_owner_blocks_new_allocation_and_gc_does_not_free(self):
        self.status = 5
        owner, output, _ = self.failed()
        reference = weakref.ref(owner)
        del owner
        gc.collect()
        with self.assertRaises(ClientError):
            module.ApplicationIdFromPath(PATH)
        self.assertIs(self.registry[reference()], output)
        self.assertEqual(self.api.FwpmGetAppIdFromFileName0.call_count, 1)
        self.api.FwpmFreeMemory0.assert_not_called()

    def test_success_allows_fresh_owner_but_never_reinitializes_original(self):
        first = module.ApplicationIdFromPath(PATH)
        with self.assertRaises(ClientError):
            first.__init__(PATH)
        second = module.ApplicationIdFromPath(PATH)
        self.assertIsNot(first, second)
        self.assertEqual(first.observation, second.observation)

    def test_subclass_foreign_thread_process_and_platform_are_refused(self):
        class Other(module.ApplicationIdFromPath):
            pass

        with self.assertRaises(ClientError):
            Other(PATH)
        errors = []

        def run():
            try:
                module.ApplicationIdFromPath(PATH)
            except ClientError as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        thread.start()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        with patch.object(module, "os", SimpleNamespace(name="posix", getpid=os.getpid)):
            with self.assertRaises(ClientError):
                module.ApplicationIdFromPath(PATH)
        owner = module.ApplicationIdFromPath(PATH)
        with patch.object(module, "os", SimpleNamespace(name="nt", getpid=lambda: -1)):
            with self.assertRaises(ClientError):
                _ = owner.observation

    def test_path_rejections_are_lexical_before_any_actor_or_native_access(self):
        bad = (
            None,
            Path(PATH),
            "",
            "relative.exe",
            "C:/test.exe",
            r"C:\a\..\b.exe",
            r"\\server\share\a.exe",
            r"C:\CON.exe",
            r"C:\a.exe:stream",
            "C:\\a\0.exe",
            r"C:\a.dll",
            r"C:\a.\b.exe",
            "C:\\" + "a" * 256 + ".exe",
            "C:\\" + "\U0001f600" * 128 + ".exe",
            "C:\\x\ud800.exe",
            "C:\\" + "a" * 510 + ".exe",
        )
        for path in bad:
            with self.subTest(path=repr(path)), self.assertRaises(ClientError):
                module.ApplicationIdFromPath(path)
        self.actor.assert_not_called()
        self.api.FwpmGetAppIdFromFileName0.assert_not_called()

    def test_detached_data_validation_rejects_aliases_and_out_of_bounds(self):
        for data in (None, bytearray(b"a"), memoryview(b"a"), "a", b"", b"x" * 2049):
            with self.assertRaises(ClientError):
                module.ApplicationId(PATH, data)
        with self.assertRaises(ClientError):
            module.ApplicationId("relative.exe", b"a")

    def test_system32_two_api_signatures_and_x64_blob_layout(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(module.ctypes, "WinDLL", return_value=self.api) as loader:
            self.assertIs(REAL_API(), self.api)
        loader.assert_called_once_with("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(
            self.api.FwpmGetAppIdFromFileName0.argtypes,
            [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)],
        )
        self.assertIs(self.api.FwpmGetAppIdFromFileName0.restype, ctypes.c_uint32)
        self.assertEqual(self.api.FwpmFreeMemory0.argtypes, [ctypes.POINTER(ctypes.c_void_p)])
        self.assertIsNone(self.api.FwpmFreeMemory0.restype)
        self.assertEqual(
            (ctypes.sizeof(module._Blob), ctypes.alignment(module._Blob), module._Blob.data.offset),
            (16, 8, 8),
        )

    def test_source_has_no_engine_policy_delete_child_or_destructor_capability(self):
        tree = ast.parse(Path(module.__file__).read_bytes())
        native = {
            n.attr
            for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and n.attr.startswith("Fwpm")
        }
        self.assertEqual(native, {"FwpmGetAppIdFromFileName0", "FwpmFreeMemory0"})
        methods = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.assertFalse(methods & {"close", "__del__"})
        self.assertNotIn("subprocess", {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)})

    def test_api_loader_failure_retains_original_before_get(self):
        error = OSError("loader")
        module._api.side_effect = error
        owner, output, caught = self.failed()
        self.assertIs(caught, error)
        self.assertIs(owner._first_error, error)
        self.assertIsNone(output.api)
        self.assertFalse(output.attempted or output.free_attempted)
        self.api.FwpmGetAppIdFromFileName0.assert_not_called()

    def test_unicode_and_maximum_component_paths_are_lexical_data_only(self):
        paths = (
            "C:\\程序\\OpenVPN.EXE",
            "C:\\" + "a" * 251 + ".exe",
            "C:\\" + "\U0001f600" * 125 + "a.exe",
        )
        for path in paths:
            self.assertEqual(module._path(path), path)
        self.actor.assert_not_called()
        self.api.FwpmGetAppIdFromFileName0.assert_not_called()

    def test_api_platform_and_pointer_layout_guards_precede_dll_loading(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(module, "os", SimpleNamespace(name="posix")):
            with self.assertRaises(ClientError):
                REAL_API()
        with patch.object(module.ctypes, "sizeof", return_value=4):
            with self.assertRaises(ClientError):
                REAL_API()
        self.native_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
