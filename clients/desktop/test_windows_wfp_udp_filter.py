"""Fixed UDP primitive with real projection/session logic, explicit fake Win32."""

import ctypes
import gc
import os
import subprocess
import threading
import unittest
import weakref
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_windows_wfp_session as engine_tests
from maskproxy_device import windows_wfp_udp_filter as module
from maskproxy_device.errors import ClientError
from maskproxy_device.windows_udp_filter_journal import validate_intent
from maskproxy_device.windows_wfp_udp_intent import UdpBlockCandidate

REAL_API = module._api


class Models(unittest.TestCase):
    def setUp(self):
        self.base = engine_tests.Models()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.owners, self.events = {}, []
        self.api = SimpleNamespace(
            FwpmSubLayerAdd0=Mock(side_effect=self.sub_add),
            FwpmFilterAdd0=Mock(side_effect=self.filter_add),
        )
        self.loader = Mock(return_value=self.api)
        self.dll_trap, self.spawn_trap = (
            Mock(side_effect=AssertionError),
            Mock(side_effect=AssertionError),
        )
        for target, name, value in (
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
            (module, "_OWNERS", self.owners),
            (module, "_api", self.loader),
            (module.ctypes, "WinDLL", self.dll_trap),
            (subprocess, "Popen", self.spawn_trap),
        ):
            p = patch.object(target, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.assert_effect_traps)

    def assert_effect_traps(self):
        self.dll_trap.assert_not_called()
        self.spawn_trap.assert_not_called()

    def candidate(self):
        return UdpBlockCandidate(
            r"C:\Users\test\runtime\openvpn.exe", "a" * 64, "10.20.11.99", 1194
        )

    def prepare(self, application_id=b"opaque-app-id"):
        return module.DynamicUdpBlock(self.candidate(), application_id)

    def sub_add(self, handle, row, security):
        self.events.append("sub")
        binding = next(iter(self.owners.values()))
        self.assertIs(handle, binding.engine._engine)
        self.assertIs(row._obj, binding.sublayer)
        self.assertIsNone(security)
        self.assertEqual(row._obj.flags, 0)
        self.assertEqual(row._obj.weight, 0)
        self.assertIsNone(row._obj.providerKey)
        self.assertEqual(row._obj.providerData.size, 0)
        return 0

    def filter_add(self, handle, row, security, identity):
        self.events.append("filter")
        binding = next(iter(self.owners.values()))
        self.assertIs(handle, binding.engine._engine)
        self.assertIs(row._obj, binding.projection._buffers[0])
        self.assertIsNone(security)
        self.assertEqual(row._obj.numFilterConditions, 4)
        self.assertEqual(row._obj.action.type, 0x1001)
        self.assertIs(identity._obj, binding.filter_id)
        identity._obj.value = 987
        return 0

    def live(self):
        owner = self.prepare()
        owner.add()
        return owner

    def test_prepare_canonical_intent_no_wfp_and_owned_copies(self):
        owner = self.prepare()
        value = validate_intent(owner.intent)
        self.assertEqual(value["candidate"], self.candidate().value())
        self.assertEqual(value["process"], engine_tests.IDENTITY)
        self.assertNotEqual(value["filter_key_le"], value["sublayer_key_le"])
        self.assertEqual(len(value["filter_key_le"]), 32)
        self.loader.assert_not_called()
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        projection = self.owners[owner].projection
        self.assertEqual(projection.snapshot()["conditions"][0]["value"], b"opaque-app-id".hex())
        owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_original_engine_registered_before_native_initialization(self):
        original = self.base.open

        def observe(*args):
            binding = next(iter(self.owners.values()))
            self.assertIs(type(binding.engine), module.WfpSession)
            self.assertIn(binding.engine, self.base.owners)
            self.assertFalse(binding.engine.closed)
            return original(*args)

        self.base.api.fwp.FwpmEngineOpen0.side_effect = observe
        self.live().close()

    def test_fixed_add_order_report_and_original_engine_once(self):
        owner = self.live()
        self.assertEqual(self.events, ["sub", "filter"])
        self.assertTrue(owner.ready)
        report = owner.report
        self.assertEqual(report["status"], 0)
        self.assertEqual(report["filter_id"], 987)
        engine = self.owners[owner].engine
        self.assertEqual(report["engine_key_le"], bytes(engine._session.sessionKey).hex())
        report["filter_id"] = 1
        self.assertEqual(owner.report["filter_id"], 987)
        owner.close()
        owner.close()
        self.assertTrue(owner.engine_close_confirmed)
        self.assertFalse(owner.ready)
        self.base.api.fwp.FwpmEngineClose0.assert_called_once_with(engine._engine)
        self.assertFalse(self.owners)
        self.assertFalse(self.base.owners)

    def test_exact_system32_signatures(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(module.ctypes, "WinDLL", return_value=self.api) as load:
            self.assertIs(REAL_API(), self.api)
        load.assert_called_once_with("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(
            self.api.FwpmSubLayerAdd0.argtypes,
            [ctypes.c_void_p, ctypes.POINTER(module._Sublayer), ctypes.c_void_p],
        )
        self.assertEqual(
            self.api.FwpmFilterAdd0.argtypes,
            [
                ctypes.c_void_p,
                ctypes.POINTER(module._Filter),
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint64),
            ],
        )
        self.assertIs(self.api.FwpmFilterAdd0.restype, ctypes.c_uint32)

    def test_repeat_add_cannot_repeat_native_effect(self):
        owner = self.live()
        for _ in range(2):
            with self.assertRaises(ClientError):
                owner.add()
        self.api.FwpmSubLayerAdd0.assert_called_once()
        self.api.FwpmFilterAdd0.assert_called_once()
        owner.close()

    def test_bad_candidate_or_appid_types_refuse_before_wfp(self):
        for value in (None, bytearray(b"x"), b"", b"x" * 65537):
            with self.assertRaises(ClientError):
                self.prepare(value)
        with self.assertRaises(ClientError):
            module.DynamicUdpBlock(self.candidate().value(), b"x")
        self.assertFalse(self.owners)
        self.loader.assert_not_called()

    def test_subclass_reinitialization_and_second_live_owner_refused(self):
        class Child(module.DynamicUdpBlock):
            pass

        with self.assertRaises(ClientError):
            Child(self.candidate(), b"x")
        owner = self.prepare()
        with self.assertRaises(ClientError):
            owner.__init__(self.candidate(), b"x")
        with self.assertRaises(ClientError):
            self.prepare()
        owner.close()
        self.loader.assert_not_called()

    def test_sub_status_bool_float_errors_never_reach_filter(self):
        for status in (False, True, 0.0, None, 5, 0x80320009):
            with self.subTest(status=status):
                self.api.FwpmSubLayerAdd0.side_effect = None
                self.api.FwpmSubLayerAdd0.return_value = status
                owner = self.prepare()
                with self.assertRaises(ClientError):
                    owner.add()
                self.api.FwpmFilterAdd0.assert_not_called()
                with self.assertRaises(ClientError):
                    owner.add()
                owner.close()
        self.assertEqual(self.base.api.fwp.FwpmEngineClose0.call_count, 6)

    def test_filter_status_bool_float_errors_never_report_success(self):
        for status in (False, True, 0.0, None, 5):
            with self.subTest(status=status):
                self.api.FwpmFilterAdd0.side_effect = None
                self.api.FwpmFilterAdd0.return_value = status
                owner = self.prepare()
                with self.assertRaises(ClientError):
                    owner.add()
                self.assertFalse(owner.ready)
                with self.assertRaises(ClientError):
                    _ = owner.report
                owner.close()
        self.assertEqual(self.api.FwpmFilterAdd0.call_count, 5)

    def test_zero_filter_id_refuses_but_max_uint64_is_exact(self):
        self.api.FwpmFilterAdd0.side_effect = lambda *_: 0
        owner = self.prepare()
        with self.assertRaises(ClientError):
            owner.add()
        owner.close()

        def maximum(*args):
            args[-1]._obj.value = 2**64 - 1
            return 0

        self.api.FwpmFilterAdd0.side_effect = maximum
        owner = self.live()
        self.assertEqual(owner.report["filter_id"], 2**64 - 1)
        owner.close()

    def test_owned_projection_tamper_refuses_before_engine_open(self):
        owner = self.prepare()
        self.owners[owner].projection._buffers[1][1].conditionValue.uint8 = 6
        with self.assertRaises(ClientError):
            owner.add()
        self.loader.assert_not_called()
        owner.close()

    def test_sublayer_or_label_tamper_refuses_before_engine_open(self):
        for field in ("sub", "label"):
            owner = self.prepare()
            if field == "sub":
                self.owners[owner].sublayer.flags = 1
            else:
                self.owners[owner].label[0] = "X"
            with self.assertRaises(ClientError):
                owner.add()
            owner.close()
        self.loader.assert_not_called()

    def test_projection_tamper_between_adds_blocks_filter_and_allows_original_close(self):
        original = self.sub_add

        def change(*args):
            result = original(*args)
            next(iter(self.owners.values())).projection._buffers[0].action.type = 0x1002
            return result

        self.api.FwpmSubLayerAdd0.side_effect = change
        owner = self.prepare()
        with self.assertRaises(ClientError):
            owner.add()
        self.api.FwpmFilterAdd0.assert_not_called()
        owner.close()
        self.assertTrue(owner.engine_close_confirmed)

    def test_projection_tamper_after_filter_return_never_becomes_ready(self):
        original = self.filter_add

        def change(*args):
            result = original(*args)
            next(iter(self.owners.values())).projection._buffers[0].flags = 1
            return result

        self.api.FwpmFilterAdd0.side_effect = change
        owner = self.prepare()
        with self.assertRaises(ClientError):
            owner.add()
        self.assertFalse(owner.ready)
        owner.close()

    def test_native_filter_exception_consumes_attempt_and_retains_first_false_error(self):
        class FalseError(OSError):
            def __bool__(self):
                return False

        original = FalseError("native filter completion unknown")
        self.api.FwpmFilterAdd0.side_effect = original
        owner = self.prepare()
        with self.assertRaises(FalseError) as caught:
            owner.add()
        self.assertIs(caught.exception, original)
        with self.assertRaises(ClientError):
            owner.add()
        self.assertIs(owner._first_error, original)
        self.api.FwpmFilterAdd0.assert_called_once()
        owner.close()

    def test_interrupt_after_original_sub_add_does_not_retry_add(self):
        self.api.FwpmSubLayerAdd0.side_effect = KeyboardInterrupt("after native uncertainty")
        owner = self.prepare()
        with self.assertRaises(KeyboardInterrupt):
            owner.add()
        with self.assertRaises(ClientError):
            owner.add()
        self.api.FwpmSubLayerAdd0.assert_called_once()
        self.api.FwpmFilterAdd0.assert_not_called()
        owner.close()

    def test_native_close_failure_retains_engine_buffers_and_refuses_retry_or_new_owner(self):
        owner = self.live()
        binding = self.owners[owner]
        self.base.api.fwp.FwpmEngineClose0.return_value = 5
        with self.assertRaises(ClientError):
            owner.close()
        self.assertIs(self.owners[owner], binding)
        self.assertFalse(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)
        first = owner._first_error
        with self.assertRaises(ClientError):
            owner.close()
        with self.assertRaises(ClientError):
            self.prepare()
        self.assertIs(owner._first_error, first)
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_native_close_interrupt_never_retries_and_original_retained_after_gc(self):
        owner = self.live()
        self.base.api.fwp.FwpmEngineClose0.side_effect = KeyboardInterrupt("close unknown")
        ref = weakref.ref(owner)
        with self.assertRaises(KeyboardInterrupt):
            owner.close()
        del owner
        gc.collect()
        self.assertIsNotNone(ref())
        original = ref()
        with self.assertRaises(ClientError):
            original.close()
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_open_failure_retains_original_engine_and_no_filter_or_retry(self):
        self.base.api.fwp.FwpmEngineOpen0.side_effect = OSError("open unknown")
        owner = self.prepare()
        with self.assertRaises(OSError):
            owner.add()
        original = self.owners[owner].engine
        self.assertIs(type(original), module.WfpSession)
        with self.assertRaises(ClientError):
            owner.add()
        with self.assertRaises(ClientError):
            owner.close()
        with self.assertRaises(ClientError):
            owner.close()
        self.base.api.fwp.FwpmEngineOpen0.assert_called_once()
        self.api.FwpmSubLayerAdd0.assert_not_called()
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_loader_failure_before_engine_has_no_false_engine_confirmation(self):
        self.loader.side_effect = OSError("WFP loader unavailable")
        owner = self.prepare()
        with self.assertRaises(OSError):
            owner.add()
        owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()

    def test_owner_identity_and_pid_change_refuse_before_effect(self):
        owner = self.prepare()
        with patch.object(module, "_identity", return_value=b"foreign"):
            with self.assertRaises(ClientError):
                owner.add()
            with self.assertRaises(ClientError):
                owner.close()
        self.assertFalse(owner._close_attempted)
        with patch.object(module.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaises(ClientError):
                owner.add()
        self.loader.assert_not_called()
        with self.assertRaises(ClientError):
            owner.close()
        self.assertIs(self.owners[owner].engine, None)

    def test_foreign_thread_cannot_add_close_or_prepare(self):
        owner = self.prepare()
        outcomes = []

        def foreign():
            for action in (owner.add, owner.close, self.prepare):
                try:
                    action()
                except ClientError:
                    outcomes.append("refused")

        worker = threading.Thread(target=foreign)
        worker.start()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcomes, ["refused"] * 3)
        self.loader.assert_not_called()
        owner.close()

    def test_closed_observations_refuse_and_no_native_reexecution(self):
        owner = self.live()
        owner.close()
        for field in ("intent", "report"):
            with self.assertRaises(ClientError):
                getattr(owner, field)
        with self.assertRaises(ClientError):
            owner.add()
        owner.close()
        self.api.FwpmFilterAdd0.assert_called_once()
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_ready_report_rechecks_seals_and_engine_identity(self):
        owner = self.live()
        original = self.base.api.kernel.GetCurrentThreadId.return_value
        self.base.api.kernel.GetCurrentThreadId.return_value = original + 1
        with self.assertRaises(ClientError):
            _ = owner.report
        self.base.api.kernel.GetCurrentThreadId.return_value = original
        self.owners[owner].projection._buffers[0].numFilterConditions = 3
        with self.assertRaises(ClientError):
            _ = owner.report
        owner.close()

    def test_constructor_identity_failure_is_registered_before_query_and_retained(self):
        class NativeOwner:
            pass

        original = OSError("identity resource unknown")
        native = NativeOwner()
        ref = weakref.ref(native)
        original.reference_owner = native
        errors = [original]

        def identity():
            self.assertEqual(len(self.owners), 1)
            raise errors[0]

        with patch.object(module, "_identity", side_effect=identity) as query:
            with self.assertRaises(OSError) as caught:
                self.prepare()
            owner = caught.exception.wfp_udp_owner
            self.assertIs(owner._first_error, original)
            for action in (owner.close, owner.add, self.prepare):
                with self.assertRaises(ClientError):
                    action()
            query.assert_called_once()
        errors.clear()
        del caught, native, original
        gc.collect()
        self.assertIsNotNone(ref())
        self.assertFalse(owner.closed)
        self.loader.assert_not_called()

    def test_live_identity_query_failure_blocks_cleanup_requery_and_keeps_original(self):
        owner = self.live()
        original = OSError("identity reference close unknown")
        with patch.object(module, "_identity", side_effect=original) as query:
            with self.assertRaises(OSError):
                _ = owner.report
            for action in (owner.close, owner.add):
                with self.assertRaises(ClientError):
                    action()
            query.assert_called_once()
        self.assertIs(owner._resource_errors["identity-uncertain"], original)
        self.assertFalse(owner.closed)
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_later_nested_identity_error_survives_first_error_and_new_diagnostics(self):
        owner = self.prepare()
        first = OSError("filter result unknown")
        second = OSError("later identity reference unknown")
        self.api.FwpmFilterAdd0.side_effect = first
        with self.assertRaises(OSError):
            owner.add()
        with patch.object(module, "_identity", side_effect=second):
            with self.assertRaises(OSError):
                owner.close()
        with self.assertRaises(ClientError):
            owner.close()
        self.assertIs(owner._first_error, first)
        self.assertIs(owner._resource_errors["filter-add-uncertain"], first)
        self.assertIs(owner._resource_errors["identity-uncertain"], second)
        self.assertLessEqual(len(owner._resource_errors), 6)
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_internal_guid_collision_refuses_before_native_identity_or_wfp(self):
        with patch.object(module.uuid, "uuid4", return_value=SimpleNamespace(bytes_le=b"x" * 16)):
            with patch.object(module, "_identity") as query:
                with self.assertRaises(ClientError):
                    self.prepare()
                query.assert_not_called()
        self.assertFalse(self.owners)
        self.loader.assert_not_called()

    def test_empty_closed_session_cannot_fabricate_engine_close_confirmation(self):
        def token(*args):
            args[-1]._obj.value = 456
            return 1

        self.base.api.security.OpenThreadToken.side_effect = token
        owner = self.prepare()
        with self.assertRaises(ClientError):
            owner.add()
        engine = self.owners[owner].engine
        self.assertIs(engine.closed, True)
        self.assertIs(engine.engine_open_attempted, False)
        self.assertIs(engine.engine_open_confirmed, False)
        owner.close()
        self.assertIs(owner.closed, True)
        self.assertIs(owner.engine_close_confirmed, False)
        self.api.FwpmSubLayerAdd0.assert_not_called()
        self.api.FwpmFilterAdd0.assert_not_called()
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()


if __name__ == "__main__":
    unittest.main()
