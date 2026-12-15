"""Original no-filter WFP session models, SDK input fixture and opt-in native checks."""

import ctypes
import gc
import os
import struct
import sys
import threading
import unittest
import weakref
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_wfp_session as module
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")
REAL_API = module._api
IDENTITY = dict(
    pid=os.getpid(),
    boot="win-system-v1:12345",
    start="123456",
    owner="S-1-5-21-123",
    executable=str(Path(sys.executable).resolve()),
)


def fixture():
    raw = bytearray(72)
    raw[:16] = bytes.fromhex("33221100554477668899aabbccddeeff")
    struct.pack_into("<II", raw, 32, 1, 1000)
    return module._Session.from_buffer_copy(raw)


class Models(unittest.TestCase):
    def setUp(self):
        self.api = SimpleNamespace(
            fwp=SimpleNamespace(
                FwpmEngineOpen0=Mock(side_effect=self.open), FwpmEngineClose0=Mock(return_value=0)
            ),
            kernel=SimpleNamespace(
                GetCurrentThread=Mock(return_value=ctypes.c_void_p(-2).value),
                GetCurrentThreadId=Mock(return_value=123),
                CloseHandle=Mock(return_value=1),
            ),
            security=SimpleNamespace(OpenThreadToken=Mock(return_value=0)),
        )
        self.owners = set()
        for target, name, value in (
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
            (module, "_OWNERS", self.owners),
            (module, "_api", Mock(return_value=self.api)),
            (module, "process_identity", Mock(return_value=IDENTITY.copy())),
        ):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(module.ctypes, "get_last_error", return_value=1008, create=True)
        self.error = p.start()
        self.addCleanup(p.stop)

    def open(self, server, auth, identity, session, handle):
        handle._obj.value = 321
        return 0

    def failed(self, call):
        with self.assertRaises(BaseException) as caught:
            call()
        owner = caught.exception.wfp_session_owner
        self.assertIs(owner._failure, caught.exception)
        return owner

    def test_01_independent_eight_field_layout_and_input_golden(self):
        expected = dict(
            sessionKey=(0, 16),
            displayData=(16, 16),
            flags=(32, 4),
            txnWaitTimeoutInMSec=(36, 4),
            processId=(40, 4),
            sid=(48, 8),
            username=(56, 8),
            kernelMode=(64, 4),
        )
        self.assertEqual(ctypes.sizeof(module._Session), 72)
        self.assertEqual(ctypes.alignment(module._Session), 8)
        self.assertEqual(
            {
                n: (getattr(module._Session, n).offset, ctypes.sizeof(t))
                for n, t in module._Session._fields_
            },
            expected,
        )
        self.assertEqual(fixture().flags, 1)
        self.assertEqual(fixture().txnWaitTimeoutInMSec, 1000)
        self.assertEqual(fixture().processId, 0)
        self.assertIsNone(fixture().sid)

    def test_02_system32_signatures_only_lifecycle_and_token_queries(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(
            module.ctypes,
            "WinDLL",
            side_effect=[self.api.fwp, self.api.kernel, self.api.security],
            create=True,
        ) as load:
            self.assertIs(REAL_API().fwp, self.api.fwp)
        self.assertEqual(
            [c.args[0] for c in load.call_args_list],
            ["fwpuclnt.dll", "kernel32.dll", "advapi32.dll"],
        )
        self.assertTrue(
            all(c.kwargs == dict(use_last_error=True, winmode=0x800) for c in load.call_args_list)
        )
        self.assertEqual(self.api.fwp.FwpmEngineClose0.argtypes, [ctypes.c_void_p])
        self.assertIs(self.api.fwp.FwpmEngineOpen0.restype, ctypes.c_uint32)
        self.assertEqual(set(vars(self.api.fwp)), {"FwpmEngineOpen0", "FwpmEngineClose0"})

    def test_03_unsupported_platform_no_native_call(self):
        module.os = SimpleNamespace(name="posix", getpid=os.getpid)
        with self.assertRaises(ClientError):
            module.WfpSession()
        module._api.assert_not_called()
        self.assertFalse(self.owners)

    def test_04_nonmain_python_thread_refuses_before_load(self):
        with (
            patch.object(module.threading, "current_thread", return_value=object()),
            self.assertRaises(ClientError),
        ):
            module.WfpSession()
        module._api.assert_not_called()
        self.assertFalse(self.owners)

    def test_05_invalid_identity_retains_no_engine_authority(self):
        module.process_identity.return_value = dict(IDENTITY, boot="a" * 32)
        owner = self.failed(module.WfpSession)
        self.assertIn(owner, self.owners)
        self.assertFalse(owner.closed)
        self.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.owners.clear()  # Only the model registry; no native resources exist.
        pending = Mock()
        reference = weakref.ref(pending)
        error = OSError("injected nested native reference")
        error.reference_owner = pending
        module.process_identity.side_effect = error
        owner = self.failed(module.WfpSession)
        module.process_identity.side_effect = None
        del pending, error
        self.failed(owner.close)
        gc.collect()
        self.assertIsNotNone(reference())
        self.assertIs(owner._resource_failure.reference_owner, reference())
        self.assertIsNot(owner._resource_failure, owner._failure)

    def test_06_fresh_dynamic_local_input_and_zero_bfe_fields(self):
        owner = module.WfpSession()
        args = self.api.fwp.FwpmEngineOpen0.call_args.args
        self.assertEqual(args[:3], (None, 10, None))
        row = args[3]._obj
        self.assertEqual(row.flags, 1)
        self.assertEqual(row.txnWaitTimeoutInMSec, 1000)
        self.assertTrue(any(bytes(row.sessionKey)))
        self.assertEqual((row.processId, row.sid, row.username, row.kernelMode), (0, None, None, 0))
        self.assertEqual(
            ctypes.wstring_at(row.displayData.name), "Maskproxy device network session"
        )
        self.assertIsNone(row.displayData.description)
        owner.close()

    def test_07_nonimpersonated_exact_no_token_status(self):
        owner = module.WfpSession()
        args = self.api.security.OpenThreadToken.call_args.args
        self.assertEqual(args[:3], (ctypes.c_void_p(-2).value, 8, 1))
        self.assertIs(args[3]._obj, owner._token)
        self.api.kernel.CloseHandle.assert_not_called()
        owner.close()

    def test_08_impersonated_query_token_closes_then_refuses_engine(self):
        def token(*args):
            args[-1]._obj.value = 456
            return 1

        self.api.security.OpenThreadToken.side_effect = token
        owner = self.failed(module.WfpSession)
        self.assertTrue(owner.closed)
        self.assertFalse(self.owners)
        self.api.kernel.CloseHandle.assert_called_once()
        self.api.fwp.FwpmEngineOpen0.assert_not_called()

    def test_09_uncertain_query_token_close_retains_original(self):
        def token(*args):
            args[-1]._obj.value = 456
            return 1

        self.api.security.OpenThreadToken.side_effect = token
        self.api.kernel.CloseHandle.return_value = 0
        owner = self.failed(module.WfpSession)
        self.assertEqual(owner._token.value, 456)
        self.assertIn(owner, self.owners)
        self.failed(owner.close)
        self.api.kernel.CloseHandle.assert_called_once()
        self.api.fwp.FwpmEngineOpen0.assert_not_called()

    def test_10_wrong_query_error_or_output_or_pseudohandle_refuses(self):
        self.error.return_value = 5
        owner = self.failed(module.WfpSession)
        self.assertIn(owner, self.owners)
        self.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.owners.clear()  # Model-only registry; no native handles exist.
        self.error.return_value = 1008
        self.api.kernel.GetCurrentThread.return_value = 0
        owner = self.failed(module.WfpSession)
        self.assertIn(owner, self.owners)

    def test_11_open_failure_null_or_wrong_status_is_never_retired(self):
        for value in (5, True, None, "0"):
            self.owners.clear()
            self.api.fwp.FwpmEngineOpen0.side_effect = None
            self.api.fwp.FwpmEngineOpen0.return_value = value
            owner = self.failed(module.WfpSession)
            self.assertIn(owner, self.owners)
            self.assertFalse(owner.closed)
            self.failed(owner.close)
        self.owners.clear()
        self.api.fwp.FwpmEngineOpen0.return_value = 0
        owner = self.failed(module.WfpSession)
        self.assertIsNone(owner._engine.value)
        self.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_12_open_exception_retains_output_and_gc_original(self):
        def fail(*args):
            args[-1]._obj.value = 321
            raise OSError("injected original output")

        self.api.fwp.FwpmEngineOpen0.side_effect = fail
        owner = self.failed(module.WfpSession)
        ref = weakref.ref(owner)
        del owner
        gc.collect()
        self.assertIn(ref(), self.owners)
        self.assertEqual(ref()._engine.value, 321)
        self.failed(ref().close)
        self.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_13_duplicate_owner_blocked_until_known_retired(self):
        owner = module.WfpSession()
        with self.assertRaises(ClientError):
            module.WfpSession()
        self.api.fwp.FwpmEngineOpen0.assert_called_once()
        owner.close()
        next_owner = module.WfpSession()
        next_owner.close()
        self.assertFalse(self.owners)

    def test_14_close_original_once_and_double_close_no_call(self):
        owner = module.WfpSession()
        engine = owner._engine
        owner.close()
        self.assertTrue(owner.closed)
        self.assertIsNone(engine.value)
        self.assertIs(self.api.fwp.FwpmEngineClose0.call_args.args[0], engine)
        owner.close()
        self.api.fwp.FwpmEngineClose0.assert_called_once()
        self.assertFalse(self.owners)

    def test_15_wrong_thread_cannot_close_original(self):
        owner = module.WfpSession()
        failures = []

        def foreign():
            try:
                owner.close()
            except ClientError:
                failures.append(True)

        thread = threading.Thread(target=foreign)
        thread.start()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [True])
        self.api.fwp.FwpmEngineClose0.assert_not_called()
        owner.close()

    def test_16_changed_process_identity_cannot_close_or_retry(self):
        owner = module.WfpSession()
        module.process_identity.return_value = dict(IDENTITY, start="999")
        self.failed(owner.close)
        self.assertEqual(owner._phase, "owner-uncertain")
        module.process_identity.return_value = IDENTITY.copy()
        self.failed(owner.close)
        self.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_17_close_failure_exception_or_bool_never_retries(self):
        for status in (5, True, None, "0", OSError("injected close")):
            self.owners.clear()
            self.api.fwp.FwpmEngineClose0.reset_mock()
            self.api.fwp.FwpmEngineClose0.side_effect = (
                status if isinstance(status, BaseException) else None
            )
            self.api.fwp.FwpmEngineClose0.return_value = status
            owner = module.WfpSession()
            self.failed(owner.close)
            self.failed(owner.close)
            self.assertIn(owner, self.owners)
            self.assertFalse(owner.closed)
            self.assertEqual(owner._engine.value, 321)
            self.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_18_original_library_owner_not_reloaded_on_close(self):
        owner = module.WfpSession()
        module._api.return_value = object()
        owner.close()
        module._api.assert_called_once()
        self.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_19_deferred_cancellation_after_open_retains_ready_owner(self):
        @contextmanager
        def interrupted():
            yield
            raise KeyboardInterrupt

        with patch.object(module, "defer_worker_interrupt", interrupted):
            owner = self.failed(module.WfpSession)
        self.assertEqual(owner._phase, "ready")
        self.assertIn(owner, self.owners)
        owner.close()

    def test_20_deferred_cancellation_after_close_marks_known_retired(self):
        owner = module.WfpSession()

        @contextmanager
        def interrupted():
            yield
            raise KeyboardInterrupt

        with patch.object(module, "defer_worker_interrupt", interrupted):
            self.failed(owner.close)
        self.assertTrue(owner.closed)
        self.assertFalse(self.owners)
        owner.close()
        self.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_21_readonly_open_facts_and_closed_engine_observation(self):
        owner = module.WfpSession()
        self.assertIs(owner.engine_open_attempted, True)
        self.assertIs(owner.engine_open_confirmed, True)
        for name in ("engine_open_attempted", "engine_open_confirmed"):
            with self.assertRaises(AttributeError):
                setattr(owner, name, False)
        with self.assertRaises(ClientError):
            module._closed_engine_state(owner)
        owner.close()
        self.assertIs(module._closed_engine_state(owner), True)
        self.assertIs(owner.engine_open_attempted, True)
        self.assertIs(owner.engine_open_confirmed, True)
        self.api.fwp.FwpmEngineOpen0.assert_called_once()
        self.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_22_empty_token_refusal_is_closed_without_any_engine_attempt(self):
        def token(*args):
            args[-1]._obj.value = 456
            return 1

        self.api.security.OpenThreadToken.side_effect = token
        owner = self.failed(module.WfpSession)
        self.assertIs(owner.closed, True)
        self.assertIs(owner.engine_open_attempted, False)
        self.assertIs(owner.engine_open_confirmed, False)
        self.assertIs(module._closed_engine_state(owner), False)
        owner.close()
        self.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_23_unknown_open_never_becomes_empty_even_with_closed_lookalike(self):
        self.api.fwp.FwpmEngineOpen0.side_effect = OSError("Unknown original RPC")
        owner = self.failed(module.WfpSession)
        self.assertIs(owner.engine_open_attempted, True)
        self.assertIs(owner.engine_open_confirmed, False)
        with self.assertRaises(ClientError):
            module._closed_engine_state(owner)
        owner.closed, owner._phase, owner._engine.value = True, "closed", None
        with self.assertRaises(ClientError):
            module._closed_engine_state(owner)
        owner.closed, owner._phase = False, "open-uncertain"
        owner._engine_open_attempted = 0
        with self.assertRaises(ClientError):
            _ = owner.engine_open_attempted
        owner._engine_open_attempted = True
        self.api.fwp.FwpmEngineClose0.assert_not_called()


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class Native(unittest.TestCase):
    def test_actual_original_empty_dynamic_session_open_close(self):
        self.assertFalse(module._OWNERS)
        owner = module.WfpSession()
        try:
            self.assertIn(owner, module._OWNERS)
            self.assertEqual(owner._phase, "ready")
            self.assertEqual(owner._session.flags, 1)
            self.assertEqual(owner._session.processId, 0)
        finally:
            owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(module._OWNERS)

    def test_actual_independent_replacement_after_known_close(self):
        first = module.WfpSession()
        try:
            key = bytes(first._session.sessionKey)
        finally:
            first.close()
        second = module.WfpSession()
        try:
            self.assertNotEqual(bytes(second._session.sessionKey), key)
        finally:
            second.close()
        self.assertTrue(first.closed and second.closed)
        self.assertFalse(module._OWNERS)


if __name__ == "__main__":
    unittest.main()
