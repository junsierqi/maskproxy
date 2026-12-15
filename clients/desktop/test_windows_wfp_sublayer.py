"""Original dynamic sublayer ownership/failure models; native proof is opt-in QA."""

import ctypes
import gc
import json
import os
import struct
import threading
import unittest
import weakref
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_windows_wfp_session as engine_tests
from maskproxy_device import windows_wfp_sublayer as module
from maskproxy_device.errors import ClientError

REAL_API = module._api


def fixture():
    raw = bytearray(72)
    raw[:16] = bytes.fromhex("33221100554477668899aabbccddeeff")
    # Golden has no pointers and no flags/provider data/weight.
    return module._Sublayer.from_buffer_copy(raw)


class Models(unittest.TestCase):
    def setUp(self):
        self.base = engine_tests.Models()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.owners = {}
        self.api = SimpleNamespace(FwpmSubLayerAdd0=Mock(return_value=0))
        for target, name, value in (
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
            (module, "_OWNERS", self.owners),
            (module, "_api", Mock(return_value=self.api)),
        ):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def live(self):
        owner = module.DynamicWfpSublayer()
        owner.add()
        return owner

    def failed(self, action, kind=BaseException):
        with self.assertRaises(kind) as caught:
            action()
        owner = caught.exception.wfp_sublayer_owner
        self.assertIs(owner._failure, caught.exception)
        return owner

    def test_01_complete_sdk_layout_and_golden(self):
        expected = dict(
            subLayerKey=(0, 16),
            displayData=(16, 16),
            flags=(32, 4),
            providerKey=(40, 8),
            providerData=(48, 16),
            weight=(64, 2),
        )
        self.assertEqual(ctypes.sizeof(module._Sublayer), 72)
        self.assertEqual(ctypes.alignment(module._Sublayer), 8)
        self.assertEqual(
            {
                n: (getattr(module._Sublayer, n).offset, ctypes.sizeof(t))
                for n, t in module._Sublayer._fields_
            },
            expected,
        )
        self.assertEqual((ctypes.sizeof(module._Blob), ctypes.alignment(module._Blob)), (16, 8))
        self.assertEqual((module._Blob.size.offset, module._Blob.data.offset), (0, 8))
        self.assertEqual(bytes(fixture())[16:], bytes(56))
        self.assertEqual(struct.unpack_from("<I", bytes(fixture()), 32)[0], 0)

    def test_02_fixed_original_add_and_readonly_key(self):
        owner = self.live()
        engine = self.owners[owner][1]
        handle, row, sd = self.api.FwpmSubLayerAdd0.call_args.args
        self.assertIs(handle, engine._engine)
        self.assertIs(row._obj, owner._row)
        self.assertIsNone(sd)
        self.assertEqual(owner.key_le_hex, bytes(owner._row.subLayerKey).hex())
        self.assertEqual(owner._row.flags, 0)
        self.assertIsNone(owner._row.providerKey)
        self.assertEqual(owner._row.providerData.size, 0)
        self.assertIsNone(owner._row.providerData.data)
        self.assertEqual(owner._row.weight, 0)
        self.assertEqual(owner._label.value, "Maskproxy empty dynamic sublayer")
        owner.close()

    def test_03_close_uses_original_engine_once_and_no_delete(self):
        owner = self.live()
        owner.close()
        owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(self.owners)
        self.assertFalse(self.base.owners)
        self.api.FwpmSubLayerAdd0.assert_called_once()
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_04_error_boolean_and_numeric_aliases_never_succeed(self):
        for status in (False, True, 0.0, None, 5, 0x80320009):
            with self.subTest(status=status):
                self.api.FwpmSubLayerAdd0.return_value = status
                owner = self.failed(self.live, ClientError)
                with self.assertRaises(ClientError):
                    _ = owner.key_le_hex
                owner.close()
                self.assertTrue(owner.closed)
        self.assertEqual(self.api.FwpmSubLayerAdd0.call_count, 6)

    def test_05_nested_first_error_survives_later_close_diagnostic(self):
        class Nested:
            pass

        nested = Nested()
        ref = weakref.ref(nested)
        error = OSError("unknown add")
        error.native_owner = nested
        self.api.FwpmSubLayerAdd0.side_effect = error
        owner = self.failed(self.live)
        self.assertIs(owner._resource_failure, error)
        self.base.api.fwp.FwpmEngineClose0.return_value = 5
        self.failed(owner.close)
        self.assertIs(owner._resource_failure, error)
        self.assertIsNot(owner._failure, error)
        self.api.FwpmSubLayerAdd0.side_effect = None
        del error, nested
        gc.collect()
        self.assertIsNotNone(ref())
        self.assertIn(owner, self.owners)

    def test_06_unknown_engine_close_never_retries_native(self):
        owner = self.live()
        self.base.api.fwp.FwpmEngineClose0.side_effect = OSError("uncertain close")
        self.failed(owner.close)
        self.failed(owner.close)
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()
        self.assertFalse(owner.closed)
        self.assertIn(owner, self.owners)

    def test_07_partial_engine_init_is_retained_before_add(self):
        self.base.api.fwp.FwpmEngineOpen0.side_effect = OSError("uncertain open")
        owner = self.failed(self.live)
        engine = self.owners[owner][1]
        self.assertIn(engine, self.base.owners)
        self.api.FwpmSubLayerAdd0.assert_not_called()
        self.failed(owner.close)
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_08_reinit_and_subclass_refuse_before_effects(self):
        owner = self.live()
        with self.assertRaises(ClientError):
            owner.__init__()

        class Other(module.DynamicWfpSublayer):
            pass

        with self.assertRaises(ClientError):
            Other()
        self.api.FwpmSubLayerAdd0.assert_called_once()
        owner.close()

    def test_09_foreign_python_thread_cannot_use_or_close(self):
        owner = self.live()
        errors = []

        def attempt():
            for action in (owner.close, lambda: owner.key_le_hex):
                try:
                    action()
                except ClientError:
                    errors.append(True)

        t = threading.Thread(target=attempt)
        t.start()
        t.join()
        self.assertEqual(len(errors), 2)
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()
        owner.close()

    def test_10_foreign_process_refuses_even_retired_object(self):
        owner = self.live()
        with patch.object(module.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaises(ClientError):
                owner.close()
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()
        owner.close()
        with patch.object(module.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaises(ClientError):
                owner.close()

    def test_11_strong_mapping_survives_gc_and_blocks_replacement(self):
        owner = self.live()
        ref = weakref.ref(owner)
        del owner
        gc.collect()
        self.assertIsNotNone(ref())
        with self.assertRaises(ClientError):
            module.DynamicWfpSublayer()
        ref().close()

    def test_12_deferred_interrupt_after_add_keeps_ready_owner(self):
        @contextmanager
        def interrupted():
            yield
            raise KeyboardInterrupt

        owner = module.DynamicWfpSublayer()
        with patch.object(module, "defer_worker_interrupt", interrupted):
            self.failed(owner.add, KeyboardInterrupt)
        self.assertEqual(owner._phase, "ready")
        self.assertEqual(len(owner.key_le_hex), 32)
        owner.close()

    def test_13_deferred_interrupt_after_close_is_known_retired(self):
        owner = self.live()

        @contextmanager
        def interrupted():
            yield
            raise KeyboardInterrupt

        with patch.object(module, "defer_worker_interrupt", interrupted):
            self.failed(owner.close, KeyboardInterrupt)
        self.assertTrue(owner.closed)
        self.assertFalse(self.owners)
        owner.close()
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_14_other_attribute_cannot_replace_stored_original(self):
        owner = self.live()
        original = self.owners[owner][1]
        owner._engine = object()
        owner.close()
        self.assertTrue(original.closed)

    def test_15_retired_key_not_available_and_replacement_is_fresh(self):
        owner = self.live()
        first = owner.key_le_hex
        owner.close()
        with self.assertRaises(ClientError):
            _ = owner.key_le_hex
        second = module.DynamicWfpSublayer()
        self.assertNotEqual(second.key_le_hex, first)
        second.close()

    def test_16_system32_typed_api_has_no_delete_entry(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(module.ctypes, "WinDLL", return_value=self.api) as loader:
            self.assertIs(REAL_API(), self.api)
        loader.assert_called_once_with("fwpuclnt.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(self.api.FwpmSubLayerAdd0.restype, ctypes.c_uint32)
        self.assertEqual(
            self.api.FwpmSubLayerAdd0.argtypes,
            [ctypes.c_void_p, ctypes.POINTER(module._Sublayer), ctypes.c_void_p],
        )
        self.assertFalse(hasattr(module.DynamicWfpSublayer, "delete"))
        self.assertFalse(hasattr(module.DynamicWfpSublayer, "adopt"))

    def test_17_pre_add_failure_closes_only_original_engine(self):
        with patch.object(module, "_Sublayer", side_effect=ValueError("no row")):
            owner = self.failed(self.live)
        self.api.FwpmSubLayerAdd0.assert_not_called()
        owner.close()
        self.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_18_api_failure_blocks_replacement_until_known_no_engine_close(self):
        module._api.side_effect = OSError("no API")
        owner = self.failed(self.live)
        self.assertIn(owner, self.owners)
        self.assertIsNone(self.owners[owner][1])
        self.api.FwpmSubLayerAdd0.assert_not_called()
        with self.assertRaises(ClientError):
            module.DynamicWfpSublayer()
        owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()

    def test_19_prepare_intent_and_unused_close_have_no_wfp_effects(self):
        owner = module.DynamicWfpSublayer()
        key, raw = owner.key_le_hex, owner.intent
        value = json.loads(raw)
        self.assertEqual(value["key"], key)
        self.assertEqual(value["operation"], "add_empty_dynamic_sublayer")
        self.assertEqual(value["process"], engine_tests.IDENTITY)
        self.assertEqual(value["flags"], 0)
        self.assertTrue(value["no_filters"])
        self.assertEqual(
            raw, json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        )
        owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.engine_close_confirmed)
        module._api.assert_not_called()
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_20_repeated_add_success_or_uncertainty_cannot_replay(self):
        owner = self.live()
        self.failed(owner.add, ClientError)
        self.api.FwpmSubLayerAdd0.assert_called_once()
        owner.close()
        self.assertTrue(owner.engine_close_confirmed)
        other = module.DynamicWfpSublayer()
        module._api.side_effect = OSError("API load unknown")
        self.failed(other.add)
        count = module._api.call_count
        self.failed(other.add, ClientError)
        self.assertEqual(module._api.call_count, count)
        other.close()
        self.assertFalse(other.engine_close_confirmed)

    def test_21_mutated_copies_and_stale_row_cannot_change_fixed_request(self):
        owner = module.DynamicWfpSublayer()
        key, raw = owner.key_le_hex, owner.intent
        copy = json.loads(raw)
        copy.update(key="b" * 32, flags=1, weight=65535)
        mutable = bytearray(raw)
        mutable[:] = b"changed"
        owner._row = SimpleNamespace(flags=1, weight=65535)
        owner.add()
        self.assertEqual(owner.intent, raw)
        self.assertEqual(owner.key_le_hex, key)
        self.assertEqual(bytes(owner._row.subLayerKey).hex(), key)
        self.assertEqual((owner._row.flags, owner._row.weight), (0, 0))
        owner.close()

    def test_22_identity_change_between_preparation_and_add_refuses_before_api(self):
        owner = module.DynamicWfpSublayer()
        changed = dict(engine_tests.IDENTITY, start="999999")
        with patch.object(engine_tests.module, "process_identity", return_value=changed):
            self.failed(owner.add, ClientError)
            with self.assertRaises(ClientError):
                _ = owner.intent
        module._api.assert_not_called()
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        owner.close()

    def test_23_deferred_interrupt_after_preparation_retains_unused_original(self):
        @contextmanager
        def interrupted():
            yield
            raise KeyboardInterrupt

        with patch.object(module, "defer_worker_interrupt", interrupted):
            owner = self.failed(module.DynamicWfpSublayer, KeyboardInterrupt)
        self.assertEqual(owner._phase, "prepared")
        self.assertEqual(len(owner.key_le_hex), 32)
        owner.close()
        self.assertFalse(owner.engine_close_confirmed)
        module._api.assert_not_called()

    def test_24_saved_intent_or_key_is_not_add_or_constructor_authority(self):
        owner = module.DynamicWfpSublayer()
        saved = owner.intent
        with self.assertRaises(TypeError):
            owner.add(saved)
        with self.assertRaises(TypeError):
            module.DynamicWfpSublayer(saved)
        with self.assertRaises(AttributeError):
            owner.intent = saved
        owner.close()
        module._api.assert_not_called()

    def test_25_foreign_thread_cannot_consume_prepared_operation(self):
        owner = module.DynamicWfpSublayer()
        errors = []

        def attempt():
            try:
                owner.add()
            except ClientError:
                errors.append(True)

        thread = threading.Thread(target=attempt)
        thread.start()
        thread.join()
        self.assertEqual(errors, [True])
        self.assertEqual(owner._phase, "prepared")
        module._api.assert_not_called()
        owner.close()

    def test_26_partial_identity_error_keeps_nested_owner_before_any_wfp(self):
        class Nested:
            pass

        nested = Nested()
        ref = weakref.ref(nested)
        error = OSError("identity reference uncertain")
        error.native_owner = nested
        with patch.object(module, "_identity", side_effect=error):
            owner = self.failed(module.DynamicWfpSublayer)
        self.assertIs(owner._resource_failure, error)
        del error, nested
        gc.collect()
        self.assertIsNotNone(ref())
        self.assertIn(owner, self.owners)
        with self.assertRaises(ClientError):
            owner.close()
        self.assertFalse(owner.closed)
        module._api.assert_not_called()

    def test_27_empty_session_refusal_does_not_claim_native_engine_close(self):
        def token(*args):
            args[-1]._obj.value = 456
            return 1

        self.base.api.security.OpenThreadToken.side_effect = token
        owner = module.DynamicWfpSublayer()
        self.failed(owner.add, ClientError)
        engine = self.owners[owner][1]
        self.assertIs(engine.engine_open_attempted, False)
        owner.close()
        self.assertIs(owner.closed, True)
        self.assertIs(owner.engine_close_confirmed, False)
        self.api.FwpmSubLayerAdd0.assert_not_called()
        self.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.base.api.fwp.FwpmEngineClose0.assert_not_called()


if __name__ == "__main__":
    unittest.main()
