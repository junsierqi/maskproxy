"""Original Session code and opaque query ownership with explicit Win32 substitutes."""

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

import test_windows_wfp_session as sessions
from maskproxy_device import windows_wfp_udp_query as module
from maskproxy_device.errors import ClientError

FILTER = "00112233445566778899aabbccddeeff"
SUBLAYER = "ffeeddccbbaa99887766554433221100"
REAL_API = module._api


class Models(unittest.TestCase):
    def setUp(self):
        self.native = sessions.Models()
        self.native.setUp()
        self.addCleanup(self.native.doCleanups)
        self.registry = {}
        self.api = SimpleNamespace(
            FwpmFilterGetByKey0=Mock(side_effect=lambda *a: self.get("filter", *a)),
            FwpmSubLayerGetByKey0=Mock(side_effect=lambda *a: self.get("sublayer", *a)),
            FwpmFreeMemory0=Mock(side_effect=self.free),
        )
        for target, name, value in (
            (module, "_OWNERS", self.registry),
            (module, "_api", Mock(return_value=self.api)),
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
        ):
            context = patch.object(target, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.loader = module._api
        self.dll = patch("ctypes.WinDLL", side_effect=AssertionError("No native DLL"), create=True)
        self.dll_mock = self.dll.start()
        self.addCleanup(self.dll.stop)
        self.process = patch("subprocess.Popen", side_effect=AssertionError("No child"))
        self.process_mock = self.process.start()
        self.addCleanup(self.process.stop)
        self.addCleanup(self.effects)
        self.reset_case()

    def effects(self):
        self.dll_mock.assert_not_called()
        self.process_mock.assert_not_called()

    def reset_case(self):
        # Independent fake resources only; never a product recovery path.
        self.registry.clear()
        self.native.owners.clear()
        self.outputs = {
            "filter": (module.FILTER_NOT_FOUND, None),
            "sublayer": (module.SUBLAYER_NOT_FOUND, None),
        }
        self.get_errors, self.free_error, self.close_error = {}, None, None
        self.free_result, self.close_result = None, 0
        self.events, self.slots = [], []
        for name in ("FwpmFilterGetByKey0", "FwpmSubLayerGetByKey0", "FwpmFreeMemory0"):
            getattr(self.api, name).reset_mock()
        self.native.api.fwp.FwpmEngineClose0.reset_mock()
        self.native.api.fwp.FwpmEngineClose0.side_effect = self.close_engine

    def get(self, label, engine, key, out):
        self.assertEqual(engine.value, 321)
        expected = FILTER if label == "filter" else SUBLAYER
        self.assertEqual(ctypes.string_at(key, 16), bytes.fromhex(expected))
        binding = next(iter(self.registry.values()))
        held = binding.filter_output if label == "filter" else binding.sublayer_output
        self.assertIs(out._obj, held.pointer)
        self.assertTrue(held.attempted)
        self.events.append(label + "-get")
        status, pointer = self.outputs[label]
        out._obj.value = pointer
        error = self.get_errors.get(label)
        if error is not None:
            raise error
        return status

    def free(self, out):
        self.slots.append(out._obj)
        self.events.append("free")
        if self.free_error is not None:
            raise self.free_error
        return self.free_result  # Deliberately do not zero: API docs do not promise that.

    def close_engine(self, engine):
        self.assertEqual(engine.value, 321)
        self.events.append("engine-close")
        if self.close_error is not None:
            raise self.close_error
        return self.close_result

    def query(self):
        return module.ReadOnlyUdpKeys(FILTER, SUBLAYER)

    def failed(self, call=None):
        with self.assertRaises(BaseException) as raised:
            (call or self.query)()
        original = raised.exception.wfp_udp_query_owner
        self.assertIs(self.registry[original].engine, next(iter(self.registry.values())).engine)
        with self.assertRaises(ClientError):
            _ = original.observation
        return original, self.registry[original], raised.exception

    def test_absent_requires_exact_status_nulls_and_original_engine_close(self):
        query = self.query()
        self.assertTrue(query.closed and query.engine_close_confirmed)
        self.assertEqual(
            query.observation.value(),
            dict(
                filter_key_le=FILTER,
                sublayer_key_le=SUBLAYER,
                filter_absent=True,
                sublayer_absent=True,
                query_engine_closed=True,
            ),
        )
        self.assertEqual(self.events, ["filter-get", "sublayer-get", "engine-close"])
        self.api.FwpmFreeMemory0.assert_not_called()
        self.assertFalse(self.registry or self.native.owners)

    def test_found_frees_exact_original_outputs_once_without_pointer_null_promise(self):
        self.outputs = {"filter": (0, 101), "sublayer": (0, 202)}
        query = self.query()
        self.assertEqual(
            self.events, ["filter-get", "free", "sublayer-get", "free", "engine-close"]
        )
        self.assertEqual(len(self.slots), 2)
        binding = query._retired
        self.assertIs(self.slots[0], binding.filter_output.pointer)
        self.assertIs(self.slots[1], binding.sublayer_output.pointer)
        self.assertTrue(binding.filter_output.freed and binding.sublayer_output.freed)
        self.assertIsNone(binding.filter_output.pointer.value)
        self.assertIsNone(binding.sublayer_output.pointer.value)
        self.assertFalse(query.observation.filter_absent or query.observation.sublayer_absent)

    def test_mixed_found_and_absent_are_two_independent_observations(self):
        for label in ("filter", "sublayer"):
            self.reset_case()
            self.outputs[label] = (0, 101)
            query = self.query()
            self.assertEqual(query.observation.filter_absent, label != "filter")
            self.assertEqual(query.observation.sublayer_absent, label != "sublayer")
            self.assertEqual(self.api.FwpmFreeMemory0.call_count, 1)
            self.assertEqual(self.api.FwpmSubLayerGetByKey0.call_count, 1)

    def test_system32_readonly_api_signatures_have_only_two_gets_and_void_free(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(module.ctypes, "WinDLL", return_value=self.api) as loader:
            actual = REAL_API()
        loader.assert_called_once_with("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        self.assertIs(actual, self.api)
        for name in ("FwpmFilterGetByKey0", "FwpmSubLayerGetByKey0"):
            function = getattr(actual, name)
            self.assertEqual(
                function.argtypes,
                [ctypes.c_void_p, ctypes.POINTER(module.Guid), ctypes.POINTER(ctypes.c_void_p)],
            )
            self.assertIs(function.restype, ctypes.c_uint32)
        self.assertEqual(actual.FwpmFreeMemory0.argtypes, [ctypes.POINTER(ctypes.c_void_p)])
        self.assertIsNone(actual.FwpmFreeMemory0.restype)

    def test_keys_types_subclass_and_reinitialization_refuse_before_new_api(self):
        for left, right in (
            (None, SUBLAYER),
            (True, SUBLAYER),
            ("0" * 32, SUBLAYER),
            (FILTER.upper(), SUBLAYER),
            (FILTER, "x" * 32),
            (FILTER, "a" * 31),
        ):
            with self.assertRaises(ClientError):
                module.ReadOnlyUdpKeys(left, right)

        class Other(module.ReadOnlyUdpKeys):
            pass

        with self.assertRaises(ClientError):
            Other(FILTER, SUBLAYER)
        self.loader.assert_not_called()
        query = self.query()
        calls = self.loader.call_count
        with self.assertRaises(ClientError):
            query.__init__(FILTER, SUBLAYER)
        self.assertEqual(self.loader.call_count, calls)

    def test_status_alias_generic_wrong_object_and_rpc_failure_never_absence_or_free(self):
        for status in (False, True, 0.0, None, -1, 5, 0x80320008, module.SUBLAYER_NOT_FOUND, 2**32):
            self.reset_case()
            self.outputs["filter"] = (status, None)
            owner, binding, _ = self.failed()
            self.assertFalse(owner.closed)
            self.assertTrue(owner.engine_close_confirmed)
            self.assertTrue(binding.filter_output.attempted)
            self.api.FwpmFreeMemory0.assert_not_called()
            self.api.FwpmSubLayerGetByKey0.assert_not_called()
            self.assertEqual(self.native.api.fwp.FwpmEngineClose0.call_count, 1)

    def test_status_pointer_inconsistency_never_grants_native_free(self):
        for status, pointer in ((0, None), (module.FILTER_NOT_FOUND, 999), (5, 999)):
            self.reset_case()
            self.outputs["filter"] = (status, pointer)
            _, binding, _ = self.failed()
            self.assertEqual(binding.filter_output.pointer.value, pointer)
            self.assertFalse(binding.filter_output.owned or binding.filter_output.free_attempted)
            self.api.FwpmFreeMemory0.assert_not_called()

    def test_unknown_get_output_retains_original_pointer_without_inspection_or_retry(self):
        self.outputs["filter"] = (0, 123)
        self.get_errors["filter"] = KeyboardInterrupt()
        owner, binding, error = self.failed()
        self.assertIs(error, self.get_errors["filter"])
        self.assertEqual(binding.filter_output.pointer.value, 123)
        self.assertTrue(binding.filter_output.attempted)
        self.assertFalse(binding.filter_output.owned)
        with self.assertRaises(ClientError):
            owner._free(binding, binding.filter_output)
        self.api.FwpmFreeMemory0.assert_not_called()
        self.assertEqual(self.api.FwpmFilterGetByKey0.call_count, 1)

    def test_late_get_error_preserves_known_first_free_and_original_engine_close(self):
        self.outputs["filter"] = (0, 123)
        self.outputs["sublayer"] = (0x80320008, None)
        owner, binding, _ = self.failed()
        self.assertTrue(binding.filter_output.freed and owner.engine_close_confirmed)
        self.assertEqual(self.api.FwpmFreeMemory0.call_count, 1)
        self.assertEqual(self.events, ["filter-get", "free", "sublayer-get", "engine-close"])

    def test_uncertain_free_consumes_attempt_and_never_retries_even_after_effect(self):
        for after in (False, True):
            self.reset_case()
            self.outputs["filter"] = (0, 123)

            def uncertain(out, after=after):
                if after:
                    out._obj.value = None
                raise KeyboardInterrupt()

            self.api.FwpmFreeMemory0.side_effect = uncertain
            owner, binding, _ = self.failed()
            self.assertTrue(binding.filter_output.free_attempted)
            self.assertFalse(binding.filter_output.freed)
            with self.assertRaises(ClientError):
                owner._free(binding, binding.filter_output)
            self.assertEqual(self.api.FwpmFreeMemory0.call_count, 1)
            self.api.FwpmSubLayerGetByKey0.assert_not_called()

    def test_void_free_does_not_accept_integer_or_boolean_success_alias(self):
        for value in (0, True, False):
            self.reset_case()
            self.outputs["filter"] = (0, 123)
            self.free_result = value
            _, binding, _ = self.failed()
            self.assertTrue(binding.filter_output.free_attempted)
            self.assertFalse(binding.filter_output.freed)
            self.assertEqual(binding.filter_output.pointer.value, 123)

    def test_second_free_failure_and_later_close_error_retain_both_original_resources(self):
        self.outputs = {"filter": (0, 101), "sublayer": (0, 202)}
        first = OSError("first free failure")

        def free(out):
            if out._obj.value == 202:
                raise first

        self.api.FwpmFreeMemory0.side_effect = free
        self.close_error = OSError("later original engine")
        owner, binding, error = self.failed()
        self.assertIs(error, first)
        self.assertIs(owner._first_error, first)
        self.assertIs(error.cleanup_error, self.close_error)
        self.assertTrue(binding.filter_output.freed)
        self.assertFalse(binding.sublayer_output.freed)
        self.assertIs(owner._errors["sublayer-free"], first)
        self.assertIs(owner._errors["engine-close"], self.close_error)

    def test_unknown_original_close_never_retries_or_reports_observation(self):
        for code in (5, True, 0.0, None):
            self.reset_case()
            self.close_result = code
            owner, binding, _ = self.failed()
            self.assertFalse(owner.engine_close_confirmed)
            self.assertTrue(owner._engine_close_attempted)
            with self.assertRaises(ClientError):
                owner._close_engine(binding)
            self.assertEqual(self.native.api.fwp.FwpmEngineClose0.call_count, 1)

    def test_identity_failure_before_get_blocks_queries_cleanup_and_future_rechecks(self):
        original = module.session.process_identity
        count = 0

        def identity(pid):
            nonlocal count
            count += 1
            if count > 1:
                raise OSError("identity uncertain")
            return sessions.IDENTITY.copy()

        original.side_effect = identity
        owner, binding, _ = self.failed()
        calls = count
        self.assertTrue(owner._identity_uncertain)
        with self.assertRaises(ClientError):
            owner._check(binding)
        with self.assertRaises(ClientError):
            owner._close_engine(binding)
        self.assertEqual(count, calls)
        self.api.FwpmFilterGetByKey0.assert_not_called()
        self.native.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_identity_failure_after_get_preserves_owned_output_without_free(self):
        self.outputs["filter"] = (0, 123)
        calls = 0

        def identity(pid):
            nonlocal calls
            calls += 1
            if "filter-get" in self.events:
                raise OSError("identity drift before free")
            return sessions.IDENTITY.copy()

        module.session.process_identity.side_effect = identity
        owner, binding, _ = self.failed()
        self.assertTrue(owner._identity_uncertain and binding.filter_output.owned)
        self.assertFalse(binding.filter_output.free_attempted)
        self.api.FwpmFreeMemory0.assert_not_called()
        self.native.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_foreign_pid_after_get_never_frees_or_closes_original_engine(self):
        self.outputs["filter"] = (0, 123)
        original = self.api.FwpmFilterGetByKey0.side_effect

        def changed(*args):
            result = original(*args)
            module.os.getpid = lambda: 99999999
            return result

        self.api.FwpmFilterGetByKey0.side_effect = changed
        _, binding, _ = self.failed()
        self.assertTrue(binding.filter_output.owned)
        self.api.FwpmFreeMemory0.assert_not_called()
        self.native.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_empty_closed_session_is_not_query_engine_close_witness(self):
        def token(thread, access, as_self, out):
            out._obj.value = 77
            return 1

        self.native.api.security.OpenThreadToken.side_effect = token
        owner, binding, _ = self.failed()
        self.assertTrue(binding.engine.closed)
        self.assertFalse(owner.engine_close_confirmed)
        self.native.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.native.api.fwp.FwpmEngineClose0.assert_not_called()
        self.api.FwpmFilterGetByKey0.assert_not_called()

    def test_uncertain_session_open_is_never_empty_success_or_retried(self):
        self.native.api.fwp.FwpmEngineOpen0.side_effect = OSError("open uncertain")
        owner, binding, _ = self.failed()
        self.assertTrue(binding.engine.engine_open_attempted)
        self.assertFalse(binding.engine.engine_open_confirmed or owner.engine_close_confirmed)
        self.native.api.fwp.FwpmEngineClose0.assert_not_called()
        self.api.FwpmFilterGetByKey0.assert_not_called()

    def test_false_valued_first_error_and_nested_session_survive_gc(self):
        class FalseError(OSError):
            def __bool__(self):
                return False

        first = FalseError("first")
        self.get_errors["filter"] = first
        self.close_error = OSError("nested later close")
        owner, binding, error = self.failed()
        reference = weakref.ref(binding.engine)
        error.cleanup_error = OSError("diagnostic overwritten")
        del error, binding
        gc.collect()
        self.assertIs(owner._first_error, first)
        self.assertIs(owner._errors["filter-get"], first)
        self.assertIs(owner._errors["engine-close"], self.close_error)
        self.assertIsNotNone(reference())
        self.assertIs(self.registry[owner].engine, reference())

    def test_unknown_query_blocks_new_owner_before_loader_and_engine_calls(self):
        self.outputs["filter"] = (5, None)
        self.failed()
        before = self.loader.call_count
        opens = self.native.api.fwp.FwpmEngineOpen0.call_count
        with self.assertRaises(ClientError):
            self.query()
        self.assertEqual(self.loader.call_count, before)
        self.assertEqual(self.native.api.fwp.FwpmEngineOpen0.call_count, opens)

    def test_registration_retains_original_session_before_its_native_open(self):
        original = self.native.api.fwp.FwpmEngineOpen0.side_effect

        def opened(*args):
            self.assertEqual(len(self.registry), 1)
            binding = next(iter(self.registry.values()))
            self.assertIn(binding.engine, self.native.owners)
            self.assertIs(type(binding.filter_output.pointer), ctypes.c_void_p)
            self.assertFalse(binding.filter_output.attempted)
            return original(*args)

        self.native.api.fwp.FwpmEngineOpen0.side_effect = opened
        self.query()

    def test_observation_is_detached_typed_data_not_a_handle_or_cleanup_api(self):
        query = self.query()
        observation = query.observation
        with self.assertRaises(FrozenInstanceError):
            observation.filter_absent = False
        changed = observation.value()
        changed["filter_absent"] = False
        self.assertTrue(query.observation.filter_absent)
        self.assertFalse(hasattr(observation, "close"))
        with self.assertRaises(ClientError):
            module.UdpKeyObservation(FILTER, SUBLAYER, 1, True, True)
        calls = self.native.api.kernel.GetCurrentThreadId.call_count
        for _ in range(3):
            self.assertIs(query.observation, observation)
        self.assertEqual(self.native.api.kernel.GetCurrentThreadId.call_count, calls)

    def test_foreign_thread_observation_refuses_without_native_or_new_owner(self):
        query = self.query()
        errors = []

        def read():
            try:
                _ = query.observation
            except ClientError as error:
                errors.append(error.code)

        thread = threading.Thread(target=read)
        thread.start()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, ["windows_wfp_udp_query_unavailable"])
        self.assertFalse(self.registry)

    def test_module_exposes_no_mutation_or_opaque_pointer_dereference(self):
        tree = ast.parse(Path(module.__file__).read_bytes())
        names = {
            n.attr
            for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and n.attr.startswith("Fwpm")
        }
        self.assertEqual(names, {"FwpmFilterGetByKey0", "FwpmSubLayerGetByKey0", "FwpmFreeMemory0"})
        self.assertFalse(
            any(
                isinstance(n, ast.Attribute)
                and n.attr in {"contents", "string_at", "cast", "memmove", "DeleteByKey"}
                for n in ast.walk(tree)
            )
        )


if __name__ == "__main__":
    unittest.main()
