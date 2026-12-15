"""Explicit owner models and opt-in harmless native kernel transport, no VPN claim."""

import ctypes
import os
import signal
import sys
import threading
import time
import unittest
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_message_pipe as module
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")


def modeled():
    pipe = module.MessagePipe.__new__(module.MessagePipe)
    pipe._lock = threading.RLock()
    pipe.closed = pipe._failed = False
    pipe._for_child, pipe._launch_attempted, pipe._child_owner = False, False, None
    pipe._client, pipe._server, pipe._descriptor, pipe._pending = 11, 12, None, None
    pipe._descriptor_owner = None
    pipe._handle_owners = {}
    pipe._acquisition_unknown = pipe._acquisition_pending = None
    pipe._api = SimpleNamespace(
        CreateEventW=Mock(return_value=13),
        CloseHandle=Mock(return_value=1),
        CancelIoEx=Mock(return_value=1),
        GetOverlappedResult=Mock(return_value=0),
        ReadFile=Mock(return_value=0),
        WriteFile=Mock(return_value=0),
        SetHandleInformation=Mock(return_value=1),
    )
    return pipe


def child_owner():
    from maskproxy_device.vpn_process_windows import NativeWindowsProcess

    owner = NativeWindowsProcess.__new__(NativeWindowsProcess)
    owner.closed = False
    return owner


class ChildCapabilityModels(unittest.TestCase):
    def test_invalid_mode_and_generic_pipe_refuse_before_native_allocation(self):
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        with patch.object(module, "_api") as api:
            for mode in (None, 0, 1, "yes", []):
                with self.assertRaises(ClientError):
                    module.MessagePipe(for_child=mode)
            api.assert_not_called()
        for pipe in (True, 12, object(), {}):
            with self.assertRaises(ValueError):
                NativeWindowsProcess(["EXE"], {}, message_pipe=pipe)

    def test_exact_one_use_claim_and_live_original_child_prevents_close(self):
        pipe, owner = modeled(), child_owner()
        pipe._for_child = True
        command = ("EXE", "--msg-channel", pipe.child_handle_argument)
        self.assertEqual(pipe._claim_child(owner, command), 11)
        self.assertIs(pipe._child_owner, owner)
        for action in (
            lambda: pipe._claim_child(owner, command),
            lambda: pipe.child_handle_argument,
        ):
            with self.assertRaises(ClientError):
                action()
        with self.assertRaises(ClientError) as caught:
            pipe.close()
        self.assertIs(caught.exception.pipe_owner, pipe)
        pipe._api.CloseHandle.assert_not_called()
        owner.closed = True
        pipe.close()
        self.assertTrue(pipe.closed)

    def test_wrong_command_or_owner_cannot_claim_or_close_parent_copy(self):
        pipe, owner = modeled(), child_owner()
        pipe._for_child = True
        for command in (
            ("EXE",),
            ("EXE", "--msg-channel"),
            ("EXE", "--msg-channel", "12"),
            ("EXE", "--msg-channel", "11", "--msg-channel", "11"),
        ):
            with self.assertRaises(ClientError):
                pipe._claim_child(owner, command)
        with self.assertRaises(ClientError):
            pipe._claim_child(object(), ("EXE", "--msg-channel", "11"))
        self.assertFalse(pipe._launch_attempted)
        pipe._api.SetHandleInformation.assert_not_called()
        with self.assertRaises(ClientError):
            pipe._close_parent_client(owner)
        pipe.close()

    def test_failed_inherit_flag_is_terminal_and_preserves_exact_owner(self):
        pipe, owner = modeled(), child_owner()
        pipe._for_child = True
        pipe._api.SetHandleInformation.return_value = 0
        with self.assertRaises(ClientError) as caught:
            pipe._claim_child(owner, ("EXE", "--msg-channel", "11"))
        self.assertIs(caught.exception.pipe_owner, pipe)
        self.assertIs(pipe._child_owner, owner)
        self.assertTrue(pipe._launch_attempted)
        self.assertEqual(pipe._client, 11)
        owner.closed = True
        pipe.close()

    def test_parent_close_failure_retains_original_copy_and_never_reopens(self):
        pipe, owner = modeled(), child_owner()
        pipe._for_child = True
        pipe._claim_child(owner, ("EXE", "--msg-channel", "11"))
        pipe._api.CloseHandle.return_value = 0
        with self.assertRaises(ClientError) as caught:
            pipe._close_parent_client(owner)
        self.assertIs(caught.exception.pipe_owner, pipe)
        self.assertEqual(pipe._client, 11)
        pipe._api.CloseHandle.return_value = 1
        pipe._close_parent_client(owner)
        self.assertIsNone(pipe._client)
        owner.closed = True
        pipe.close()
        self.assertTrue(pipe.closed)

    def test_synchronous_client_cannot_use_parent_overlapped_io(self):
        pipe = modeled()
        pipe._for_child = True
        for kind, raw in (("read", None), ("write", b"x")):
            with self.assertRaises(ClientError):
                pipe._transfer(kind, raw=raw, client=True)
        pipe._api.CreateEventW.assert_not_called()
        pipe.close()


class OwnershipModels(unittest.TestCase):
    def test_invalid_inputs_refuse_before_allocation_or_io(self):
        pipe = modeled()
        for timeout in (True, False, 0, -1, 31, 2**2000, float("nan"), float("inf"), "1", None):
            with self.subTest(timeout=timeout), self.assertRaises(ClientError):
                pipe.read_message(timeout=timeout)
        for raw in (b"", b"x" * 4097, bytearray(b"x"), memoryview(b"x"), "PRIVATE", None):
            with self.assertRaises(ClientError):
                pipe.write_message(raw)
        pipe._api.CreateEventW.assert_not_called()
        pipe._api.ReadFile.assert_not_called()

    def test_cancel_request_is_not_completion_and_exact_owner_survives(self):
        pipe = modeled()
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", 12)
        original = pipe._pending
        with (
            patch.object(module.ctypes, "get_last_error", return_value=996, create=True),
            patch.object(module.time, "monotonic", side_effect=[0, 6]),
            self.assertRaises(ClientError) as caught,
        ):
            pipe.close()
        self.assertIs(caught.exception.pipe_owner, pipe)
        self.assertIs(pipe._pending, original)
        self.assertIsNotNone(original.buffer)
        self.assertIsNotNone(original.overlapped)
        self.assertEqual(original.event, 13)
        self.assertEqual((pipe._client, pipe._server), (11, 12))
        pipe._api.CloseHandle.assert_not_called()
        with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
            pipe.close()
        self.assertTrue(pipe.closed)
        self.assertIsNone(pipe._pending)
        self.assertEqual(
            [call.args[0] for call in pipe._api.CloseHandle.call_args_list], [13, 11, 12]
        )

    def test_not_found_cancel_race_still_requires_actual_terminal_result(self):
        pipe = modeled()
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", 12)
        pipe._api.CancelIoEx.return_value = 0
        with patch.object(module.ctypes, "get_last_error", side_effect=[1168, 995], create=True):
            pipe.close()
        self.assertTrue(pipe.closed)
        self.assertEqual(pipe._api.GetOverlappedResult.call_count, 1)

    def test_signal_handler_cannot_replace_native_incomplete_error_with_aborted(self):
        pipe = modeled()
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", 12)
        status = [996]

        def returning_handler(_signum, _frame):
            status[0] = 995  # Models a returning handler that invokes another ctypes API.

        def query(*_args):
            signal.raise_signal(signal.SIGINT)
            return 0

        previous = signal.signal(signal.SIGINT, returning_handler)
        try:
            pipe._api.GetOverlappedResult.side_effect = query
            with patch.object(
                module.ctypes, "get_last_error", side_effect=lambda: status[0], create=True
            ):
                self.assertFalse(pipe._completion())
                self.assertFalse(pipe._pending.finished)
                self.assertEqual(
                    status, [995]
                )  # Handler ran only after the native status was saved.
        finally:
            signal.signal(signal.SIGINT, previous)
            pipe._api.GetOverlappedResult.side_effect = None
            with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
                pipe.close()

    def test_unknown_completion_does_not_free_or_reopen_handles(self):
        pipe = modeled()
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", 12)
        original = pipe._pending
        with patch.object(module.ctypes, "get_last_error", return_value=6, create=True):
            with self.assertRaises(ClientError) as caught:
                pipe.close()
            self.assertIs(caught.exception.pipe_owner, pipe)
            self.assertIs(pipe._pending, original)
            pipe._api.CloseHandle.assert_not_called()
        with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
            pipe.close()

    def test_event_and_endpoint_close_failures_retain_original_objects(self):
        pipe = modeled()
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", 12)
        original = pipe._pending
        pipe._api.CloseHandle.return_value = 0
        with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
            with self.assertRaises(ClientError):
                pipe.close()
        self.assertIs(pipe._pending, original)
        self.assertTrue(original.finished)
        self.assertEqual(original.event, 13)
        pipe._api.CloseHandle.side_effect = [1, 0]
        with self.assertRaises(ClientError):
            pipe.close()
        self.assertIsNone(pipe._pending)
        self.assertEqual((pipe._client, pipe._server), (11, 12))
        pipe._api.CloseHandle.side_effect = None
        pipe._api.CloseHandle.return_value = 1
        pipe.close()
        self.assertTrue(pipe.closed)

    def test_real_sigint_return_window_registers_exact_pending_resources(self):
        pipe = modeled()
        seen = []

        def created(*_args):
            signal.raise_signal(signal.SIGINT)
            return 13

        def started(*_args):
            seen.append(pipe._pending)
            return 0

        pipe._api.CreateEventW.side_effect = created
        pipe._api.ReadFile.side_effect = started
        with patch.object(module.ctypes, "get_last_error", side_effect=[997, 995], create=True):
            with self.assertRaises(KeyboardInterrupt) as caught:
                pipe.read_message()
        self.assertIs(caught.exception.pipe_owner, pipe)
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].finished)
        self.assertIsNone(seen[0].event)
        self.assertIsNone(pipe._pending)
        pipe.close()

    def test_close_is_serialized_idempotent_and_failed_transport_cannot_reuse(self):
        pipe = modeled()
        errors = []

        def close():
            try:
                pipe.close()
            except BaseException as error:
                errors.append(error)

        workers = [threading.Thread(target=close) for _ in range(3)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(2)
            self.assertFalse(worker.is_alive())
        self.assertTrue(pipe.closed)
        self.assertEqual(errors, [])
        self.assertEqual([call.args[0] for call in pipe._api.CloseHandle.call_args_list], [11, 12])
        with self.assertRaises(ClientError):
            pipe.write_message(b"x")
        pipe.close()

    def test_missing_event_does_not_start_io_and_constructor_rejects_unsupported(self):
        pipe = modeled()
        pipe._api.CreateEventW.return_value = 0
        with self.assertRaises(ClientError):
            pipe.read_message()
        pipe._api.ReadFile.assert_not_called()
        pipe.close()
        self.assertTrue(pipe.closed)
        with patch.object(module.os, "name", "posix"), self.assertRaises(ClientError):
            module.MessagePipe()


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class NativeTransport(unittest.TestCase):
    def setUp(self):
        self.pipe = module.MessagePipe()
        self.addCleanup(self.pipe.close)

    def test_actual_message_boundaries_both_directions_and_maximum(self):
        for raw in (b"a", b"second", b"x" * 4096):
            self.pipe._transfer("write", raw=raw, client=True)
        for raw in (b"a", b"second", b"x" * 4096):
            self.assertEqual(self.pipe.read_message(), raw)
        self.pipe.write_message(b"ACK" * 10)
        self.assertEqual(self.pipe._transfer("read", client=True), b"ACK" * 10)

    def test_actual_handles_are_noninherited_and_close_exact_originals(self):
        api = self.pipe._api
        self.assertEqual(ctypes.sizeof(module.Overlapped), 32)
        self.assertEqual(ctypes.sizeof(module.Attributes), 24)
        api.GetHandleInformation.argtypes = [module.H, ctypes.POINTER(module.D)]
        api.GetHandleInformation.restype = ctypes.c_int32
        originals = (self.pipe._client, self.pipe._server)
        for handle in originals:
            flags = module.D()
            self.assertTrue(api.GetHandleInformation(handle, ctypes.byref(flags)))
            self.assertEqual(flags.value & 1, 0)
        security = module.WindowsSecurity()
        pointer = ctypes.POINTER(module.P)
        security.api.GetSecurityInfo.argtypes = [
            module.H,
            module.D,
            module.D,
            pointer,
            pointer,
            pointer,
            pointer,
            pointer,
        ]
        security.api.GetSecurityInfo.restype = module.D
        owner, acl, descriptor = module.P(), module.P(), module.P()
        try:
            self.assertEqual(
                security.api.GetSecurityInfo(
                    self.pipe._server,
                    6,
                    5,
                    ctypes.byref(owner),
                    None,
                    ctypes.byref(acl),
                    None,
                    ctypes.byref(descriptor),
                ),
                0,
            )
            self.assertEqual(security.sid_text(owner), security.sid)
            control, revision = ctypes.c_uint16(), module.D()
            self.assertTrue(
                security.api.GetSecurityDescriptorControl(
                    descriptor, ctypes.byref(control), ctypes.byref(revision)
                )
            )
            self.assertTrue(control.value & 0x1000)  # Protected, explicitly supplied DACL.
            self.assertEqual(ctypes.c_uint16.from_address(acl.value + 4).value, 2)
            principals = set()
            for index in range(2):
                ace = module.P()
                self.assertTrue(security.api.GetAce(acl, index, ctypes.byref(ace)))
                self.assertEqual(ctypes.string_at(ace, 2), b"\0\0")
                self.assertEqual(module.D.from_address(ace.value + 4).value, 0x1F01FF)
                principals.add(security.sid_text(module.P(ace.value + 8)))
            self.assertEqual(principals, {security.sid, "S-1-5-18"})
        finally:
            if descriptor.value:
                self.assertIsNone(api.LocalFree(descriptor))
        self.pipe.close()
        for handle in originals:
            flags = module.D()
            self.assertFalse(api.GetHandleInformation(handle, ctypes.byref(flags)))
            self.assertEqual(ctypes.get_last_error(), 6)
        self.assertTrue(self.pipe.closed)

    def test_actual_empty_read_timeout_cancels_and_retires_original_io(self):
        with self.assertRaises(ClientError) as caught:
            self.pipe.read_message(timeout=0.02)
        self.assertIs(caught.exception.pipe_owner, self.pipe)
        self.assertIsNone(self.pipe._pending)
        with self.assertRaises(ClientError):
            self.pipe.read_message()
        self.pipe.close()
        self.assertTrue(self.pipe.closed)

    def test_actual_oversized_native_message_is_partial_refusal_not_next_frame(self):
        # Deliberate internal raw-native fixture bypasses the public write bound.
        self.pipe._start("write", self.pipe._client, b"x" * 4097)
        self.pipe._wait(5)
        self.pipe._release_pending()
        with self.assertRaises(ClientError):
            self.pipe.read_message()
        self.assertIsNone(self.pipe._pending)
        with self.assertRaises(ClientError):
            self.pipe.read_message()

    def test_actual_zero_length_native_message_refuses(self):
        self.pipe._start("write", self.pipe._client, b"")
        self.pipe._wait(5)
        self.pipe._release_pending()
        original = self.pipe._completion
        terminal = []

        def observed():
            result = original()
            if result:
                terminal.append((self.pipe._pending.error, self.pipe._pending.count))
            return result

        with patch.object(self.pipe, "_completion", observed), self.assertRaises(ClientError):
            self.pipe.read_message(timeout=0.05)
        self.assertEqual(terminal, [(0, 0)])  # A real empty message, not a read timeout.
        self.assertIsNone(self.pipe._pending)

    def test_actual_sigint_after_read_start_keeps_ownership_through_cancellation(self):
        api = self.pipe._api
        original = api.ReadFile
        seen = []

        def started(*args):
            result = original(*args)
            status = ctypes.get_last_error()
            seen.append(self.pipe._pending)
            signal.raise_signal(signal.SIGINT)
            ctypes.set_last_error(status)
            return result

        with patch.object(api, "ReadFile", started), self.assertRaises(KeyboardInterrupt) as caught:
            self.pipe.read_message()
        self.assertIs(caught.exception.pipe_owner, self.pipe)
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].finished)
        self.assertIsNone(seen[0].event)
        self.assertIsNone(self.pipe._pending)

    def test_actual_broken_client_refuses_and_closes_original_server(self):
        self.assertTrue(self.pipe._api.CloseHandle(self.pipe._client))
        self.pipe._client = None
        with self.assertRaises(ClientError):
            self.pipe.read_message()
        self.assertIsNone(self.pipe._pending)
        self.pipe.close()
        self.assertTrue(self.pipe.closed)


SYNC_HELPER = r"""
import ctypes,sys
H,D,P=ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p
a=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
a.GetCurrentProcess.restype=H
a.DuplicateHandle.argtypes=[H,H,H,ctypes.POINTER(H),D,ctypes.c_int32,D]
a.DuplicateHandle.restype=ctypes.c_int32
a.GetHandleInformation.argtypes=[H,ctypes.POINTER(D)]
a.GetHandleInformation.restype=ctypes.c_int32
a.ReadFile.argtypes=a.WriteFile.argtypes=[H,P,D,ctypes.POINTER(D),P]
a.ReadFile.restype=a.WriteFile.restype=ctypes.c_int32
a.CloseHandle.argtypes=[H];a.CloseHandle.restype=ctypes.c_int32
assert sys.argv[-2]=='--msg-channel'
source=int(sys.argv[-1]);flags=D()
assert a.GetHandleInformation(source,ctypes.byref(flags)) and flags.value&1
current=a.GetCurrentProcess();handle=H()
assert a.DuplicateHandle(current,source,current,ctypes.byref(handle),0,False,3)
try:
 assert a.GetHandleInformation(handle,ctypes.byref(flags)) and not flags.value&1
 assert sys.stdin.buffer.read()==b'go'
 raw=b'fixture-request';buffer=ctypes.create_string_buffer(raw);count=D()
 assert a.WriteFile(handle,buffer,len(raw),ctypes.byref(count),None) and count.value==len(raw)
 output=ctypes.create_string_buffer(128)
 assert a.ReadFile(handle,output,len(output),ctypes.byref(count),None)
 assert output.raw[:count.value]==b'fixture-ack'
finally:
 assert a.CloseHandle(handle)
"""


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class NativeChildLaunch(unittest.TestCase):
    def launch(self, *, command=None, start_suspended=False):
        from maskproxy_device.key_process import clean_environment, defer_worker_interrupt
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        pipe = module.MessagePipe(for_child=True)
        self.addCleanup(pipe.close)
        arguments = command or [
            sys.executable,
            "-I",
            "-c",
            SYNC_HELPER,
            "--msg-channel",
            pipe.child_handle_argument,
        ]
        with defer_worker_interrupt():
            child = NativeWindowsProcess.__new__(NativeWindowsProcess)
            self.addCleanup(child.close)
            NativeWindowsProcess.__init__(
                child,
                arguments,
                clean_environment(),
                message_pipe=pipe,
                start_suspended=start_suspended,
            )
        return pipe, child

    def finish(self, child):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        deadline = time.monotonic() + 5
        while child.poll() is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)
        self.assertEqual(child.exit_code, 0)
        child.close()
        self.assertTrue(normal_job_closed(child))

    def test_actual_synchronous_inherited_message_ack_and_normal_job(self):
        pipe, child = self.launch()
        self.assertIsNone(pipe._client)
        self.assertIs(pipe._child_owner, child)
        with self.assertRaises(ClientError):
            pipe.close()
        child.stdin.write(b"go")
        child.stdin.close()
        self.assertEqual(pipe.read_message(), b"fixture-request")
        pipe.write_message(b"fixture-ack")
        self.finish(child)
        pipe.close()
        self.assertTrue(pipe.closed)

    def test_actual_wrong_argument_refuses_before_creating_child(self):
        from maskproxy_device.key_process import clean_environment
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        pipe = module.MessagePipe(for_child=True)
        self.addCleanup(pipe.close)
        with self.assertRaises(ClientError):
            NativeWindowsProcess(
                [sys.executable, "-c", "pass"], clean_environment(), message_pipe=pipe
            )
        self.assertFalse(pipe._launch_attempted)
        self.assertIsNone(pipe._child_owner)

    def test_actual_attempted_pipe_is_never_reused_after_original_child_closes(self):
        pipe, child = self.launch()
        child.close()  # Deliberate forced harmless fixture cancellation, not normal success.
        with self.assertRaises(ClientError):
            _ = pipe.child_handle_argument
        pipe.close()
        self.assertTrue(pipe.closed)

    def test_actual_parent_copy_close_failure_preserves_pipe_and_retires_child(self):
        original = module.MessagePipe._close_parent_client
        observed = []

        def refuse(pipe, owner):
            observed.append((pipe, owner))
            raise OSError("EXPLICIT_PARENT_COPY_CLOSE_FAULT")

        with (
            patch.object(module.MessagePipe, "_close_parent_client", refuse),
            self.assertRaises(OSError),
        ):
            self.launch()
        self.assertEqual(len(observed), 1)
        pipe, child = observed[0]
        self.assertTrue(child.closed)
        self.assertIsNotNone(pipe._client)
        self.assertTrue(pipe._launch_attempted)
        self.assertIsNotNone(original)
        pipe.close()

    def test_actual_createprocess_return_sigint_registers_original_child_before_cleanup(self):
        from maskproxy_device.key_process import clean_environment
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess, ProcessInformation

        original = NativeWindowsProcess._attribute
        observed = []
        handles = []

        def attribute(owner, *args):
            result = original(owner, *args)
            if not observed:
                observed.append(owner)
                create = owner.api.CreateProcessW

                def interrupted(*values):
                    ok = create(*values)
                    status = ctypes.get_last_error()
                    if ok:
                        info = ctypes.cast(values[-1], ctypes.POINTER(ProcessInformation)).contents
                        handles.extend((info.process, info.thread))
                    signal.raise_signal(signal.SIGINT)
                    ctypes.set_last_error(status)
                    return ok

                owner.api.CreateProcessW = interrupted
            return result

        pipe = module.MessagePipe(for_child=True)
        self.addCleanup(pipe.close)
        owner = NativeWindowsProcess.__new__(NativeWindowsProcess)
        self.addCleanup(owner.close)
        command = [
            sys.executable,
            "-I",
            "-c",
            SYNC_HELPER,
            "--msg-channel",
            pipe.child_handle_argument,
        ]
        with (
            patch.object(NativeWindowsProcess, "_attribute", attribute),
            self.assertRaises(KeyboardInterrupt),
        ):
            # No outer defer guard: this specifically exercises the native launcher's window.
            NativeWindowsProcess.__init__(owner, command, clean_environment(), message_pipe=pipe)
        self.assertEqual(len(observed), 1)
        self.assertTrue(observed[0].closed)
        self.assertTrue(observed[0].exit_confirmed)
        self.assertIsNone(observed[0].handle)
        self.assertEqual(len(handles), 2)
        api = owner.api
        api.GetHandleInformation.argtypes = [module.H, ctypes.POINTER(module.D)]
        api.GetHandleInformation.restype = ctypes.c_int32
        for handle in handles:
            flags = module.D()
            self.assertFalse(api.GetHandleInformation(handle, ctypes.byref(flags)))
            self.assertEqual(ctypes.get_last_error(), 6)


def identity_model():
    from maskproxy_device.vpn_process_windows import NativeWindowsProcess

    child = NativeWindowsProcess.__new__(NativeWindowsProcess)
    child.closed = child.closing = False
    child.handle, child.pid = 31, 41
    child.auxiliary, child._identity_allocations = [], []
    child._identity_release_unknown = set()
    child.api = SimpleNamespace(
        WaitForSingleObject=Mock(return_value=258),
        GetProcessId=Mock(return_value=41),
        GetProcessTimes=Mock(return_value=0),
        QueryFullProcessImageNameW=Mock(return_value=0),
        GetCurrentProcess=Mock(return_value=-1),
        OpenProcess=Mock(return_value=51),
        CloseHandle=Mock(return_value=1),
        LocalFree=Mock(return_value=None),
    )
    return child


def identity_release_unknown_child(native):
    """Unknown original allocation is intentionally retained until this helper exits."""
    import gc
    import weakref

    from maskproxy_device import vpn_process_windows as process

    if native:
        case = NativeChildLaunch()
        pipe, child = case.launch(start_suspended=True)
        original = child.api.LocalFree
        freed = []

        def release(pointer):
            result = original(pointer)
            if result:
                raise AssertionError("Fixture original release failed")
            if not freed:
                freed.append(pointer)
                raise OSError("Injected lost original release return")
            return result

        with patch.object(child.api, "LocalFree", release):
            try:
                child.observe_identity(sys.executable)
            except ClientError:
                pass
            else:
                raise AssertionError("No partial identity after unknown release")
        assert child._identity_release_unknown == set(freed)
    else:
        child = identity_model()
        child._identity_allocations = [123]
        child.api.LocalFree.side_effect = OSError("Modeled lost release return")
        try:
            child._close_identity_allocations()
        except OSError:
            pass
        else:
            raise AssertionError("Unknown release must propagate")
    assert child in process._IDENTITY_RELEASE_OWNERS
    unknown = tuple(child._identity_allocations)
    forbidden = Mock(side_effect=AssertionError("Original pointer freed twice"))
    child.api.LocalFree = forbidden
    for _ in range(2):
        try:
            child._close_identity_allocations()
        except ClientError:
            pass
        else:
            raise AssertionError("Unknown original release must stay pending")
    try:
        process.NativeWindowsProcess([], {})
    except ClientError as error:
        assert not hasattr(error, "cleanup_owner")  # No adoption by a new constructor.
    else:
        raise AssertionError("New launch while unknown allocation")
    if native:
        try:
            child.close()
        except ClientError:
            pass
        else:
            raise AssertionError("Unknown allocation cannot confirm whole child close")
        assert not child.closed and child.handle is None and child.job is None
        assert not pipe.closed
        del case, pipe
    forbidden.assert_not_called()
    assert tuple(child._identity_allocations) == unknown and child._identity_release_unknown
    reference = weakref.ref(child)
    del child
    gc.collect()
    assert reference() is not None and reference() in process._IDENTITY_RELEASE_OWNERS
    sys.stdout.buffer.write(b"ORIGINAL_IDENTITY_RELEASE_UNKNOWN_RETAINED\n")


def isolated_identity_release(native):
    from pathlib import Path

    from maskproxy_device.key_process import run_bounded

    code = (
        "import sys;assert sys.stdin.buffer.read(1)==b'';"
        f"sys.path.insert(0,{str(Path(__file__).parent)!r});"
        "from test_windows_message_pipe import identity_release_unknown_child;"
        f"identity_release_unknown_child({native!r})"
    )
    return run_bounded([sys.executable, "-I", "-B", "-c", code], b"")


class IdentityReleaseModels(unittest.TestCase):
    def test_defined_failed_free_retains_original_owner_until_explicit_success(self):
        from maskproxy_device import vpn_process_windows as process

        child = identity_model()
        child._identity_allocations = [123]
        child.api.LocalFree.return_value = 123
        try:
            with self.assertRaises(ClientError):
                child._close_identity_allocations()
            self.assertEqual(child._identity_allocations, [123])
            self.assertFalse(child._identity_release_unknown)
            self.assertIn(child, process._IDENTITY_RELEASE_OWNERS)
            child.api.LocalFree.return_value = None
            child._close_identity_allocations()
            self.assertEqual(child.api.LocalFree.call_args_list, [((123,),), ((123,),)])
            self.assertNotIn(child, process._IDENTITY_RELEASE_OWNERS)
        finally:
            child.api.LocalFree.return_value = None
            child._close_identity_allocations()

    def test_confirmed_success_is_retired_once_and_idempotent(self):
        from maskproxy_device import vpn_process_windows as process

        child = identity_model()
        child._identity_allocations = [123, 456]
        child._close_identity_allocations()
        child._close_identity_allocations()
        self.assertEqual(child.api.LocalFree.call_count, 2)
        self.assertEqual(child._identity_allocations, [])
        self.assertFalse(child._identity_release_unknown)
        self.assertNotIn(child, process._IDENTITY_RELEASE_OWNERS)

    def test_supported_signal_runs_after_confirmed_original_release_bookkeeping(self):
        from maskproxy_device import vpn_process_windows as process

        child = identity_model()
        child._identity_allocations = [123]

        def release(pointer):
            signal.raise_signal(signal.SIGINT)
            return None

        child.api.LocalFree.side_effect = release
        with self.assertRaises(KeyboardInterrupt):
            child._close_identity_allocations()
        self.assertFalse(child._identity_allocations)
        self.assertFalse(child._identity_release_unknown)
        self.assertNotIn(child, process._IDENTITY_RELEASE_OWNERS)
        child._close_identity_allocations()
        child.api.LocalFree.assert_called_once_with(123)

    def test_unknown_release_model_survives_remapping_and_never_retries(self):
        self.assertEqual(
            isolated_identity_release(False), b"ORIGINAL_IDENTITY_RELEASE_UNKNOWN_RETAINED\n"
        )


class IdentityModels(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("maskproxy_device.vpn_process_windows._identity_supported", return_value=True)
        )
        self.enterContext(patch("maskproxy_device.vpn_process.single_threaded", return_value=True))

    def test_token_information_bounds_refuse_before_sid_conversion(self):
        from maskproxy_device import vpn_process_windows as native

        for fault in (
            "zero_size",
            "oversize",
            "null",
            "outside",
            "truncated",
            "revision",
            "convert",
        ):
            child = identity_model()
            api = SimpleNamespace(
                OpenProcessToken=Mock(),
                GetTokenInformation=Mock(),
                ConvertSidToStringSidW=Mock(return_value=0),
            )

            def token(_handle, _access, output):
                ctypes.cast(output, ctypes.POINTER(native.w.HANDLE)).contents.value = 51
                return 1

            def information(_token, _kind, buffer, _size, needed, fault=fault):
                length = 0 if fault == "zero_size" else 4097 if fault == "oversize" else 28
                ctypes.cast(needed, ctypes.POINTER(native.w.DWORD)).contents.value = length
                begin = ctypes.addressof(buffer)
                target = (
                    None if fault == "null" else begin + 4096 if fault == "outside" else begin + 16
                )
                ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents.value = target
                if target is not None and target < begin + 4096:
                    raw = bytes(
                        (2 if fault == "revision" else 1, 15 if fault == "truncated" else 1)
                    )
                    raw += b"\0\0\0\0\0\x05\x15\0\0\0"
                    ctypes.memmove(target, raw, len(raw))
                return 1

            api.OpenProcessToken.side_effect = token
            api.GetTokenInformation.side_effect = information
            with self.subTest(fault=fault), self.assertRaises(ClientError):
                child._identity_token_owner(api, 31)
            if fault != "convert":
                api.ConvertSidToStringSidW.assert_not_called()
            else:
                api.ConvertSidToStringSidW.assert_called_once()
            self.assertEqual(child.auxiliary, [51])
            self.assertEqual(child._identity_allocations, [])
            child._close_auxiliary()

    def test_immutable_private_record_has_defensive_projection_not_authority(self):
        from maskproxy_device.vpn_process_windows import ChildIdentity

        value = ChildIdentity(41, "win-system-v1:1", "2", "S-1-5-21-1", r"C:\Context\app.exe")
        with self.assertRaises(FrozenInstanceError):
            value.pid = 12
        data = value.as_record()
        data["owner"] = "PRIVATE"
        self.assertEqual(value.owner, "S-1-5-21-1")
        self.assertNotIn("Context", repr(value))
        self.assertFalse(hasattr(value, "may_execute"))

    def test_unsafe_selectors_refuse_before_any_native_probe(self):
        child = identity_model()
        for path in (
            None,
            "",
            "app.exe",
            r"\\server\share\app.exe",
            r"C:\x\..\app.exe",
            r"C:\x\app.exe:stream",
            r"C:\x\NUL",
            "C:\\x\\PRIVATE\0.exe",
        ):
            with self.subTest(path=path), self.assertRaises(ClientError):
                child.observe_identity(path)
        child.api.WaitForSingleObject.assert_not_called()
        child.api.OpenProcess.assert_not_called()

    def test_closed_closing_thread_pending_and_exited_states_refuse(self):
        from maskproxy_device import vpn_process

        for field, value in (
            ("closed", True),
            ("closing", True),
            ("handle", None),
            ("pid", True),
            ("auxiliary", [99]),
            ("_identity_allocations", [99]),
        ):
            child = identity_model()
            setattr(child, field, value)
            with self.subTest(field=field), self.assertRaises(ClientError):
                child.observe_identity(r"C:\Context\app.exe")
            child.api.WaitForSingleObject.assert_not_called()
        child = identity_model()
        with (
            patch.object(vpn_process, "single_threaded", return_value=False),
            self.assertRaises(ClientError),
        ):
            child.observe_identity(r"C:\Context\app.exe")
        child.api.WaitForSingleObject.assert_not_called()
        for status in (0, 0xFFFFFFFF, 1):
            child.api.WaitForSingleObject.return_value = status
            with self.assertRaises(ClientError):
                child.observe_identity(r"C:\Context\app.exe")
        child.api.GetProcessId.assert_not_called()

    def test_pid_and_creation_time_failures_never_reopen_child_pid(self):
        for pid in (0, 42, 41.0, True):
            child = identity_model()
            child.api.GetProcessId.return_value = pid
            with self.subTest(pid=pid), self.assertRaises(ClientError):
                child.observe_identity(r"C:\Context\app.exe")
            child.api.GetProcessTimes.assert_not_called()
            child.api.OpenProcess.assert_not_called()
        for result in (0, 1):  # Failure or a successful API returning zero creation time.
            child = identity_model()
            child.api.GetProcessTimes.return_value = result
            with self.assertRaises(ClientError):
                child.observe_identity(r"C:\Context\app.exe")
            child.api.OpenProcess.assert_not_called()

    def test_exact_image_owner_boot_and_live_recheck_are_independent(self):
        from maskproxy_device import vpn_process_windows as native

        def prepared():
            child = identity_model()

            def times(_handle, created, ended, _kernel, _user):
                ctypes.cast(created, ctypes.POINTER(native.w.FILETIME)).contents.dwLowDateTime = 1
                ctypes.cast(ended, ctypes.POINTER(native.w.FILETIME)).contents.dwLowDateTime = 999
                return 1

            def image(_handle, _flags, output, count):
                output.value = r"C:\Context\app.exe"
                ctypes.cast(count, ctypes.POINTER(native.w.DWORD)).contents.value = len(
                    output.value
                )
                return 1

            child.api.GetProcessTimes.side_effect = times
            child.api.QueryFullProcessImageNameW.side_effect = image
            return child

        for fault in ("image", "owner", "boot", "exited", "pid_changed", "none"):
            child = prepared()
            if fault == "image":
                child.api.QueryFullProcessImageNameW.return_value = 0
                child.api.QueryFullProcessImageNameW.side_effect = None
            if fault == "boot":
                child.api.OpenProcess.return_value = None
            if fault == "exited":
                child.api.WaitForSingleObject.side_effect = [258, 0]
            if fault == "pid_changed":
                child.api.GetProcessId.side_effect = [41, 42]
            owners = ["S-1-5-21-1", "S-1-5-21-2" if fault == "owner" else "S-1-5-21-1"]
            with (
                patch.object(native, "_identity_api"),
                patch.object(child, "_identity_token_owner", side_effect=owners),
            ):
                if fault == "none":
                    value = child.observe_identity(r"C:\Context\app.exe")
                    self.assertEqual(value.start, "1")  # Undefined live exit time999 was ignored.
                    self.assertEqual(value.boot, "win-system-v1:1")
                else:
                    with self.subTest(fault=fault), self.assertRaises(ClientError):
                        child.observe_identity(r"C:\Context\app.exe")
            for call in child.api.OpenProcess.call_args_list:
                self.assertEqual(call.args, (0x1000, False, 4))
            self.assertEqual(child.auxiliary, [])
            self.assertEqual(child._identity_allocations, [])


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class NativeIdentity(unittest.TestCase):
    launch, finish = NativeChildLaunch.launch, NativeChildLaunch.finish

    def test_actual_freed_sid_lost_return_never_releases_again_in_owned_helper(self):
        self.assertEqual(
            isolated_identity_release(True), b"ORIGINAL_IDENTITY_RELEASE_UNKNOWN_RETAINED\n"
        )

    def test_actual_sid_free_sigint_retires_original_before_delivery(self):
        from maskproxy_device import vpn_process_windows as process

        _, child = self.launch()
        original, signaled = child.api.LocalFree, []

        def release(pointer):
            result = original(pointer)
            if not signaled:
                signaled.append(pointer)
                signal.raise_signal(signal.SIGINT)
            return result

        with patch.object(child.api, "LocalFree", release), self.assertRaises(KeyboardInterrupt):
            child.observe_identity(sys.executable)
        self.assertFalse(child._identity_allocations)
        self.assertFalse(child._identity_release_unknown)
        self.assertNotIn(child, process._IDENTITY_RELEASE_OWNERS)
        child.close()
        self.assertTrue(child.closed)

    def test_actual_original_handle_identity_matches_native_owner_and_defensive_record(self):
        from maskproxy_device.process_identity import valid_record

        pipe, child = self.launch()
        opened, original = [], child.api.OpenProcess

        def observe(*args):
            opened.append(args)
            return original(*args)

        with patch.object(child.api, "OpenProcess", observe):
            value = child.observe_identity(sys.executable)
        self.assertTrue(value.pid == child.pid, "Original child PID mismatch")
        self.assertTrue(value.owner == module.WindowsSecurity().sid, "Current token owner mismatch")
        self.assertTrue(value.boot.startswith("win-system-v1:"))
        self.assertTrue(valid_record(value.as_record()))
        self.assertEqual(opened, [(0x1000, False, 4)])
        self.assertEqual(child.auxiliary, [])
        self.assertEqual(child._identity_allocations, [])
        child.stdin.write(b"go")
        child.stdin.close()
        self.assertEqual(pipe.read_message(), b"fixture-request")
        pipe.write_message(b"fixture-ack")
        self.finish(child)

    def test_actual_wrong_image_and_exited_original_refuse(self):
        from pathlib import Path

        _, child = self.launch()
        with self.assertRaises(ClientError) as caught:
            child.observe_identity(str(Path(sys.executable).with_name("wrong.exe")))
        self.assertIs(caught.exception.cleanup_owner, child)
        child.close()
        with self.assertRaises(ClientError):
            child.observe_identity(sys.executable)

    def test_actual_token_close_fault_retains_exact_handle_without_partial_snapshot(self):
        _, child = self.launch()
        original, refused = child.api.CloseHandle, []

        def close(handle):
            if handle in child.auxiliary and not refused:
                refused.append(handle)
                return 0
            return original(handle)

        with (
            patch.object(child.api, "CloseHandle", close),
            self.assertRaises(ClientError) as caught,
        ):
            child.observe_identity(sys.executable)
        self.assertIs(caught.exception.cleanup_owner, child)
        self.assertEqual(child.auxiliary, refused)
        self.assertEqual(len(refused), 1)
        with self.assertRaises(ClientError):
            child.observe_identity(sys.executable)
        child.close()
        self.assertTrue(child.closed)
        self.assertEqual(child.auxiliary, [])

    def test_actual_sid_allocation_close_fault_retains_original_memory_owner(self):
        _, child = self.launch()
        original, refused = child.api.LocalFree, []

        def free(pointer):
            if not refused:
                refused.append(pointer)
                return pointer
            return original(pointer)

        with patch.object(child.api, "LocalFree", free), self.assertRaises(ClientError) as caught:
            child.observe_identity(sys.executable)
        self.assertIs(caught.exception.cleanup_owner, child)
        self.assertEqual(child._identity_allocations, refused)
        self.assertEqual(len(refused), 1)
        self.assertEqual(child.auxiliary, [])
        child.close()
        self.assertTrue(child.closed)
        self.assertEqual(child._identity_allocations, [])

    def test_actual_token_return_sigint_closes_all_original_query_resources(self):
        from maskproxy_device import vpn_process_windows as native

        _, child = self.launch()
        api, seen = native._identity_api(), []
        original = api.OpenProcessToken

        def opened(*args):
            result = original(*args)
            status = ctypes.get_last_error()
            if not seen:
                seen.append(ctypes.cast(args[-1], ctypes.POINTER(native.w.HANDLE)).contents.value)
                signal.raise_signal(signal.SIGINT)
            ctypes.set_last_error(status)
            return result

        with (
            patch.object(api, "OpenProcessToken", opened),
            patch.object(native, "_identity_api", return_value=api),
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            child.observe_identity(sys.executable)
        self.assertIs(caught.exception.cleanup_owner, child)
        self.assertEqual(len(seen), 1)
        self.assertEqual(child.auxiliary, [])
        self.assertEqual(child._identity_allocations, [])


def suspended_model():
    from maskproxy_device.vpn_process_windows import ChildIdentity

    child = identity_model()
    identity = ChildIdentity(41, "win-system-v1:1", "2", "S-1-5-21-1", r"C:\Context\app.exe")
    child.primary_thread, child.suspended, child.resume_attempted = 19, True, False
    child.resume_result = child.resume_error = None
    pipe = modeled()
    pipe._for_child, pipe._launch_attempted, pipe._child_owner = True, True, child
    pipe._client = None
    child.message_pipe = pipe
    child.observe_identity = Mock(return_value=identity)
    child.api.ResumeThread = Mock(return_value=1)
    return child, identity


class SuspendedModels(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("maskproxy_device.vpn_process_windows._identity_supported", return_value=True)
        )
        self.enterContext(patch("maskproxy_device.vpn_process.single_threaded", return_value=True))

    def test_invalid_creation_modes_and_forged_identity_refuse_before_native_effect(self):
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        for mode in (None, 0, 1, "yes", []):
            with self.assertRaises(ValueError):
                NativeWindowsProcess(["EXE"], {}, start_suspended=mode)
        with self.assertRaises(ValueError):
            NativeWindowsProcess(["EXE"], {}, start_suspended=True)
        child, identity = suspended_model()

        class Forged:
            def __eq__(self, _other):
                return True

        for value in (
            None,
            identity.as_record(),
            replace(identity, pid=True),
            replace(identity, start=str(2**64)),
            replace(identity, boot="a" * 32),
            replace(identity, owner=Forged()),
            replace(identity, executable=r"\\server\share\a.exe"),
        ):
            with self.assertRaises(ClientError):
                child.resume(value)
        child.observe_identity.assert_not_called()
        child.api.ResumeThread.assert_not_called()

    def test_wrong_lifecycle_and_channel_never_resume(self):
        for name, value in (
            ("closed", True),
            ("closing", True),
            ("suspended", False),
            ("resume_attempted", True),
            ("primary_thread", None),
            ("auxiliary", [99]),
            ("_identity_allocations", [99]),
        ):
            child, identity = suspended_model()
            setattr(child, name, value)
            with self.subTest(name=name), self.assertRaises(ClientError):
                child.resume(identity)
            child.api.ResumeThread.assert_not_called()
        for name, value in (
            ("closed", True),
            ("_failed", True),
            ("_child_owner", object()),
            ("_client", 11),
            ("_pending", object()),
            ("_for_child", False),
        ):
            child, identity = suspended_model()
            setattr(child.message_pipe, name, value)
            with self.subTest(name=name), self.assertRaises(ClientError):
                child.resume(identity)
            child.api.ResumeThread.assert_not_called()

    def test_fresh_identity_and_private_immutable_success_receipt(self):
        child, identity = suspended_model()
        child.observe_identity.return_value = replace(identity, start="3")
        with self.assertRaises(ClientError):
            child.resume(identity)
        child.api.ResumeThread.assert_not_called()
        self.assertFalse(child.resume_attempted)
        child.observe_identity.return_value = identity
        receipt = child.resume(identity)
        self.assertEqual(receipt.previous_count, 1)
        self.assertEqual(receipt.identity, identity)
        with self.assertRaises(FrozenInstanceError):
            receipt.previous_count = 2
        self.assertFalse(child.suspended)
        self.assertIsNone(child.primary_thread)
        self.assertFalse(hasattr(receipt, "may_execute_operation"))

    def test_unexpected_or_failed_counts_are_recorded_once_without_retry(self):
        for count in (0, 2, 0xFFFFFFFF, True, 1.0):
            child, identity = suspended_model()
            child.api.ResumeThread.return_value = count
            with patch.object(module.ctypes, "get_last_error", return_value=5, create=True):
                with self.assertRaises(ClientError) as caught:
                    child.resume(identity)
            self.assertIs(caught.exception.cleanup_owner, child)
            self.assertTrue(child.resume_attempted)
            self.assertIs(child.resume_result, count)
            self.assertEqual(child.primary_thread, 19)
            child.api.CloseHandle.assert_not_called()
            with self.assertRaises(ClientError):
                child.resume(identity)
            self.assertEqual(child.api.ResumeThread.call_count, 1)
            if type(count) is int and count == 0xFFFFFFFF:
                self.assertEqual(child.resume_error, 5)
        child, identity = suspended_model()
        child.api.ResumeThread.side_effect = OSError("EXPLICIT_UNKNOWN_RETURN")
        with self.assertRaises(ClientError):
            child.resume(identity)
        self.assertTrue(child.resume_attempted)
        self.assertIsNone(child.resume_result)
        self.assertEqual(child.primary_thread, 19)
        with self.assertRaises(ClientError):
            child.resume(identity)
        self.assertEqual(child.api.ResumeThread.call_count, 1)

    def test_thread_close_failure_retains_raw_success_and_original_handle(self):
        child, identity = suspended_model()
        child.api.CloseHandle.return_value = 0
        with self.assertRaises(ClientError) as caught:
            child.resume(identity)
        self.assertIs(caught.exception.cleanup_owner, child)
        self.assertEqual(child.resume_result, 1)
        self.assertFalse(child.suspended)
        self.assertEqual(child.primary_thread, 19)
        with self.assertRaises(ClientError):
            child.resume(identity)
        self.assertEqual(child.api.ResumeThread.call_count, 1)


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class NativeSuspended(unittest.TestCase):
    launch, finish = NativeChildLaunch.launch, NativeChildLaunch.finish

    def exchange(self, pipe, child):
        child.stdin.write(b"go")
        child.stdin.close()
        self.assertEqual(pipe.read_message(), b"fixture-request")
        pipe.write_message(b"fixture-ack")
        self.finish(child)

    def test_actual_before_run_identity_single_resume_and_normal_ipc(self):
        pipe, child = self.launch(start_suspended=True)
        self.assertTrue(child.suspended)
        self.assertIsNotNone(child.primary_thread)
        self.assertIsNone(child.resume_result)
        identity = child.observe_identity(sys.executable)
        receipt = child.resume(identity)
        self.assertEqual(receipt.previous_count, 1)
        self.assertEqual(receipt.identity, identity)
        self.assertIsNone(child.primary_thread)
        with self.assertRaises(ClientError):
            child.resume(identity)
        self.exchange(pipe, child)

    def test_actual_never_resumed_child_closes_original_job_and_thread(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        _, child = self.launch(start_suspended=True)
        with patch.object(child.api, "ResumeThread", wraps=child.api.ResumeThread) as called:
            child.close()
        called.assert_not_called()
        self.assertIsNone(child.primary_thread)
        self.assertTrue(child.closed)
        self.assertFalse(normal_job_closed(child))

    def test_actual_wrong_identity_refuses_before_native_resume(self):
        pipe, child = self.launch(start_suspended=True)
        identity = child.observe_identity(sys.executable)
        with patch.object(child.api, "ResumeThread", wraps=child.api.ResumeThread) as called:
            with self.assertRaises(ClientError):
                child.resume(replace(identity, start=str(int(identity.start) + 1)))
            called.assert_not_called()
            self.assertFalse(child.resume_attempted)
            child.resume(identity)
            self.assertEqual(called.call_count, 1)
        self.exchange(pipe, child)

    def test_actual_external_count_zero_and_two_never_trigger_resume_loop(self):
        for expected in (0, 2):
            _, child = self.launch(start_suspended=True)
            identity = child.observe_identity(sys.executable)
            if expected == 0:
                self.assertEqual(child.api.ResumeThread(child.primary_thread), 1)
            else:
                child.api.SuspendThread.argtypes = [module.H]
                child.api.SuspendThread.restype = module.D
                self.assertEqual(child.api.SuspendThread(child.primary_thread), 1)
            with patch.object(child.api, "ResumeThread", wraps=child.api.ResumeThread) as called:
                with self.assertRaises(ClientError):
                    child.resume(identity)
                self.assertEqual(child.resume_result, expected)
                with self.assertRaises(ClientError):
                    child.resume(identity)
                self.assertEqual(called.call_count, 1)
            child.close()
            self.assertTrue(child.closed)

    def test_actual_thread_close_fault_retires_original_without_second_resume(self):
        _, child = self.launch(start_suspended=True)
        identity, thread = child.observe_identity(sys.executable), child.primary_thread
        original = child.api.CloseHandle

        def refuse(handle):
            return 0 if handle == thread else original(handle)

        with (
            patch.object(child.api, "CloseHandle", refuse),
            self.assertRaises(ClientError) as caught,
        ):
            child.resume(identity)
        self.assertIs(caught.exception.cleanup_owner, child)
        self.assertEqual(child.resume_result, 1)
        self.assertEqual(child.primary_thread, thread)
        with self.assertRaises(ClientError):
            child.resume(identity)
        child.close()
        self.assertIsNone(child.primary_thread)
        self.assertTrue(child.closed)

    def test_actual_resume_return_sigint_saves_result_before_thread_release(self):
        _, child = self.launch(start_suspended=True)
        identity = child.observe_identity(sys.executable)
        original = child.api.ResumeThread

        def interrupted(handle):
            result = original(handle)
            status = ctypes.get_last_error()
            signal.raise_signal(signal.SIGINT)
            ctypes.set_last_error(status)
            return result

        with (
            patch.object(child.api, "ResumeThread", interrupted),
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            child.resume(identity)
        self.assertIs(caught.exception.cleanup_owner, child)
        self.assertEqual(child.resume_result, 1)
        self.assertTrue(child.resume_attempted)
        self.assertIsNone(child.primary_thread)
        with self.assertRaises(ClientError):
            child.resume(identity)
        child.close()
        self.assertTrue(child.closed)


def descriptor_pipe(*, native=False):
    from maskproxy_device.private_storage import _SecurityResource

    pipe = modeled()
    pipe._client = pipe._server = None
    pipe._api = module._api() if native else SimpleNamespace(LocalFree=Mock(return_value=None))
    owner = _SecurityResource(pipe._api, "local")
    pipe._descriptor_owner = owner
    if native:
        security = module.WindowsSecurity()
        if not owner.acquire(
            lambda output: security.api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                "D:P(A;;GA;;;SY)", 1, ctypes.byref(output), None
            )
        ):
            raise AssertionError("Actual descriptor conversion failed")
    else:
        owner.acquire(lambda output: setattr(output, "value", 123))
    pipe._descriptor = owner.output.value
    return pipe, owner


def unknown_descriptor_helper(*, native=False):
    from maskproxy_device import private_storage as storage

    pipe, owner = descriptor_pipe(native=native)
    original, calls = owner.release, []

    def release(pointer):
        calls.append(pointer)
        if native:
            assert original(pointer) is None
        raise OSError("Injected lost descriptor release return")

    owner.release = release
    try:
        pipe._free_descriptor()
    except OSError:
        pass
    else:
        raise AssertionError("Unknown free return was accepted")
    assert owner.release_unknown and owner.pending and not owner.closed
    assert owner in storage._SECURITY_RESOURCES
    assert pipe._descriptor_owner is owner
    owner.release = Mock(side_effect=AssertionError("Descriptor freed twice"))
    for _ in range(2):
        try:
            pipe.close()
        except ClientError as error:
            assert error.pipe_owner is pipe
        else:
            raise AssertionError("Unknown descriptor pipe claimed closed")
    owner.release.assert_not_called()
    assert len(calls) == 1 and not pipe.closed
    try:
        storage.WindowsSecurity()
    except ClientError:
        pass
    else:
        raise AssertionError("New security work bypassed pending descriptor")
    with patch.object(module, "_api", return_value=SimpleNamespace()):
        try:
            module.MessagePipe()
        except ClientError:
            pass
        else:
            raise AssertionError("New pipe bypassed pending descriptor")
    sys.stdout.buffer.write(b"UNKNOWN_DESCRIPTOR_OWNER_OK\n")
    sys.stdout.buffer.flush()


def run_descriptor_helper(test, native):
    from pathlib import Path

    from maskproxy_device.key_process import run_bounded

    code = (
        "import sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parent)) + ");"
        "import test_windows_message_pipe as t;t.unknown_descriptor_helper(native="
        + repr(native)
        + ")"
    )
    result = run_bounded([sys.executable, "-I", "-B", "-c", code], b"", timeout=20)
    test.assertEqual(result, b"UNKNOWN_DESCRIPTOR_OWNER_OK\n")


class DescriptorModels(unittest.TestCase):
    def test_partial_false_output_is_owned_before_conversion(self):
        output, api = [], SimpleNamespace(LocalFree=Mock(return_value=None))

        def convert(sddl, revision, slot, size):
            from maskproxy_device import private_storage as storage

            self.assertEqual(len(storage._SECURITY_RESOURCES), 1)
            pointer = ctypes.cast(slot, ctypes.POINTER(module.P))
            pointer[0] = module.P(123)
            output.append(pointer[0])
            return 0

        security = SimpleNamespace(
            sid="fixture",
            api=SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=convert),
        )
        with (
            patch.object(module, "_api", return_value=api),
            patch.object(module, "WindowsSecurity", return_value=security),
        ):
            with self.assertRaises(ClientError):
                module.MessagePipe()
        self.assertEqual(output, [123])
        api.LocalFree.assert_called_once_with(123)
        api.LocalFree.reset_mock()
        security.api.ConvertStringSecurityDescriptorToSecurityDescriptorW = lambda *args: 1
        with (
            patch.object(module, "_api", return_value=api),
            patch.object(module, "WindowsSecurity", return_value=security),
            self.assertRaises(ClientError),
        ):
            module.MessagePipe()  # Success without a descriptor must not select default security.
        api.LocalFree.assert_not_called()

    def test_partial_exception_preserves_primary_and_original_output(self):
        api = SimpleNamespace(LocalFree=Mock(return_value=None))
        primary = RuntimeError("Synthetic primary converter failure")

        def convert(sddl, revision, slot, size):
            ctypes.cast(slot, ctypes.POINTER(module.P))[0] = module.P(123)
            raise primary

        security = SimpleNamespace(
            sid="fixture",
            api=SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=convert),
        )
        with (
            patch.object(module, "_api", return_value=api),
            patch.object(module, "WindowsSecurity", return_value=security),
        ):
            with self.assertRaises(RuntimeError) as caught:
                module.MessagePipe()
        self.assertIs(caught.exception, primary)
        api.LocalFree.assert_called_once_with(123)

    def test_defined_failed_free_requires_original_owner_retry(self):
        pipe, owner = descriptor_pipe()
        owner.release.return_value = 123
        try:
            with self.assertRaises(ClientError):
                pipe._free_descriptor()
            self.assertIs(pipe._descriptor_owner, owner)
            self.assertTrue(owner.pending)
            self.assertFalse(owner.release_unknown)
            owner.release.return_value = None
            pipe.close()
            self.assertTrue(pipe.closed)
            self.assertEqual(owner.release.call_count, 2)
        finally:
            owner.release.return_value = None
            if not pipe.closed:
                pipe.close()

    def test_unknown_model_isolated_strong_owner_no_retry_or_new_security(self):
        run_descriptor_helper(self, False)

    def test_closed_owner_signal_alias_and_mismatched_pointer_do_not_free_again(self):
        pipe, owner = descriptor_pipe()
        pipe._descriptor = 124
        try:
            with self.assertRaises(ClientError):
                pipe._free_descriptor()
            owner.release.assert_not_called()
        finally:
            pipe._descriptor = 123

        def interrupted_release(pointer):
            signal.raise_signal(signal.SIGINT)
            return None

        owner.release.side_effect = interrupted_release
        with self.assertRaises(KeyboardInterrupt):
            pipe._free_descriptor()
        self.assertTrue(owner.closed)
        self.assertEqual(pipe._descriptor, 123)
        pipe.close()
        self.assertTrue(pipe.closed)
        owner.release.assert_called_once_with(123)


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit Windows native context required")
class NativeDescriptor(unittest.TestCase):
    def test_actual_known_failed_free_retry_retires_original_descriptor(self):
        pipe, owner = descriptor_pipe(native=True)
        release = owner.release
        owner.release = lambda pointer: pointer  # Defined failure, actual output still allocated.
        try:
            with self.assertRaises(ClientError):
                pipe._free_descriptor()
            self.assertFalse(owner.closed)
            self.assertTrue(owner.pending)
        finally:
            owner.release = release
            pipe.close()
        self.assertTrue(owner.closed)
        self.assertTrue(pipe.closed)

    def test_actual_partial_conversion_then_exception_frees_original_once(self):
        security, api = module.WindowsSecurity(), module._api()
        convert, release, pointers = (
            security.api.ConvertStringSecurityDescriptorToSecurityDescriptorW,
            api.LocalFree,
            [],
        )
        primary = RuntimeError("Injected exception after actual descriptor allocation")

        def partial(*args):
            if not convert(*args):
                raise AssertionError("Actual converter failed")
            pointers.append(ctypes.cast(args[2], ctypes.POINTER(module.P))[0])
            raise primary

        frees = []

        def retire(pointer):
            frees.append(pointer)
            return release(pointer)

        with (
            patch.object(module, "WindowsSecurity", return_value=security),
            patch.object(module, "_api", return_value=api),
            patch.object(
                security.api, "ConvertStringSecurityDescriptorToSecurityDescriptorW", partial
            ),
            patch.object(api, "LocalFree", retire),
        ):
            with self.assertRaises(RuntimeError) as caught:
                module.MessagePipe()
        self.assertIs(caught.exception, primary)
        self.assertEqual(len(pointers), 1)
        self.assertEqual(frees, pointers)

    def test_actual_unknown_release_only_once_inside_owned_helper(self):
        run_descriptor_helper(self, True)


def unknown_handle_helper(seam, *, native=False):
    from maskproxy_device import private_storage as storage

    pipe = module.MessagePipe(for_child=seam == "parent") if native else modeled()
    marker = None
    if seam == "parent":
        pipe._for_child = True
        marker = child_owner()  # Explicit synthetic marker, not an authenticated native peer.
        pipe._claim_child(marker, ("EXE", "--msg-channel", pipe.child_handle_argument))
    if seam == "event":
        event = pipe._api.CreateEventW(None, True, False, None) if native else 13
        pending = module.PendingIO(
            pipe._server,
            "read",
            ctypes.create_string_buffer(8),
            module.Overlapped(),
            event=event,
            finished=True,
        )
        pending.overlapped.event = event
        pipe._pending = pending
    target = pipe._pending.event if seam == "event" else pipe._client
    release, flags = pipe._api.CloseHandle, pipe._api.SetHandleInformation
    calls, metadata = [], []

    def close(value):
        calls.append(value)
        if native:
            assert release(value)
        raise OSError("Injected lost original handle close return")

    def set_flags(*args):
        metadata.append(args)
        return flags(*args)

    pipe._api.CloseHandle = close
    pipe._api.SetHandleInformation = set_flags
    action = (lambda: pipe._close_parent_client(marker)) if seam == "parent" else pipe.close
    try:
        action()
    except ClientError:
        pass
    else:
        raise AssertionError("Unknown original CloseHandle was accepted")
    original = pipe._handle_owners[target]
    assert original.pending and original.release_unknown and not original.closed
    assert original in storage._SECURITY_RESOURCES
    assert len(calls) == 1 and calls[0] == target
    initial_metadata = list(metadata)
    for _ in range(2):
        try:
            action()
        except ClientError:
            pass
        else:
            raise AssertionError("Unknown original handle was retried/closed")
    assert metadata == initial_metadata and len(calls) == 1
    assert not pipe.closed and pipe._failed
    if seam == "event":
        assert pipe._pending is pending and pending.event == target
        assert pending.buffer is not None and pending.overlapped is not None
    try:
        pipe.read_message()
    except ClientError:
        pass
    else:
        raise AssertionError("Failed transport accepted new IO")
    try:
        storage.WindowsSecurity()
    except ClientError:
        pass
    else:
        raise AssertionError("Unknown handle bypassed shared readiness")
    sys.stdout.buffer.write(b"ORIGINAL_HANDLE_UNKNOWN_RETAINED\n")
    sys.stdout.buffer.flush()


def run_handle_helper(test, seam, native):
    from pathlib import Path

    from maskproxy_device.key_process import run_bounded

    code = (
        "import sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parent)) + ");"
        "import test_windows_message_pipe as t;t.unknown_handle_helper("
        + repr(seam)
        + ",native="
        + repr(native)
        + ")"
    )
    result = run_bounded([sys.executable, "-I", "-B", "-c", code], b"", timeout=20)
    test.assertEqual(result, b"ORIGINAL_HANDLE_UNKNOWN_RETAINED\n")


class HandleReleaseModels(unittest.TestCase):
    def test_only_original_aliases_and_terminal_io_can_release(self):
        pipe = modeled()
        for value in (True, None, -1, 0, module.INVALID_HANDLE, 999):
            with self.assertRaises(ClientError):
                pipe._close_handle(value)
        pipe._api.CloseHandle.assert_not_called()
        pipe.close()
        pipe = modeled()  # An explicitly failed transport must not acquire a new event.
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", pipe._server)
        for value in (pipe._client, pipe._server, pipe._pending.event):
            with self.assertRaises(ClientError):
                pipe._close_handle(value)
        pipe._api.CloseHandle.assert_not_called()
        with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
            pipe.close()
        self.assertTrue(pipe.closed)

    def test_known_failed_original_close_retry_and_failed_io_refusal(self):
        pipe = modeled()
        pipe._api.CloseHandle.return_value = 0
        with self.assertRaises(ClientError):
            pipe.close()
        original = pipe._handle_owners[11]
        self.assertTrue(original.pending)
        self.assertFalse(original.release_unknown)
        with self.assertRaises(ClientError):
            pipe.write_message(b"x")
        pipe._api.WriteFile.assert_not_called()
        pipe._api.CloseHandle.return_value = 1
        pipe.close()
        self.assertTrue(pipe.closed)
        self.assertTrue(original.closed)
        self.assertEqual(pipe._handle_owners, {})
        self.assertEqual(
            [call.args[0] for call in pipe._api.CloseHandle.call_args_list], [11, 11, 12]
        )

    def test_unknown_event_client_and_parent_metadata_are_isolated(self):
        for seam in ("event", "client", "parent"):
            with self.subTest(seam=seam):
                run_handle_helper(self, seam, False)

    def test_signal_closed_owner_skips_parent_metadata_and_same_value_reclose(self):
        pipe, marker = modeled(), child_owner()
        pipe._for_child = True
        pipe._claim_child(marker, ("EXE", "--msg-channel", pipe.child_handle_argument))

        def interrupted(value):
            if value == 11:
                signal.raise_signal(signal.SIGINT)
            return 1

        pipe._api.CloseHandle.side_effect = interrupted
        with self.assertRaises(KeyboardInterrupt):
            pipe._close_handle(11)
        self.assertTrue(pipe._handle_owners[11].closed)
        metadata = pipe._api.SetHandleInformation.call_count
        pipe._close_parent_client(marker)
        self.assertEqual(pipe._api.SetHandleInformation.call_count, metadata)
        self.assertIsNone(pipe._client)
        marker.closed = True
        pipe.close()
        self.assertEqual([call.args[0] for call in pipe._api.CloseHandle.call_args_list], [11, 12])

    def test_terminal_event_buffer_and_owner_survive_failed_close_then_concurrent_retire(self):
        pipe = modeled()
        pending = module.PendingIO(
            12, "read", ctypes.create_string_buffer(8), module.Overlapped(), event=13, finished=True
        )
        pipe._pending = pending
        pipe._api.CloseHandle.return_value = 0
        with self.assertRaises(ClientError):
            pipe.close()
        original = pipe._handle_owners[13]
        self.assertIs(pipe._pending, pending)
        self.assertIsNotNone(pending.buffer)
        pipe._api.CloseHandle.return_value = 1
        errors = []

        def retire():
            try:
                pipe.close()
            except BaseException as error:
                errors.append(error)

        threads = [threading.Thread(target=retire) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(3)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(original.closed)
        self.assertIsNone(pipe._pending)
        self.assertTrue(pipe.closed)
        self.assertEqual(
            [call.args[0] for call in pipe._api.CloseHandle.call_args_list], [13, 13, 11, 12]
        )


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit Windows native context required")
class NativeHandleRelease(unittest.TestCase):
    def test_actual_known_failed_endpoint_close_retry(self):
        pipe = module.MessagePipe()
        target, original = pipe._client, pipe._api.CloseHandle
        calls = []

        def fail_first(value):
            calls.append(value)
            if value == target and calls.count(target) == 1:
                return 0  # Defined failure; do not call the native closer yet.
            return original(value)

        pipe._api.CloseHandle = fail_first
        try:
            with self.assertRaises(ClientError):
                pipe.close()
            self.assertEqual(pipe._client, target)
            self.assertTrue(pipe._handle_owners[target].pending)
            pipe.close()
            self.assertTrue(pipe.closed)
            self.assertEqual(calls.count(target), 2)
        finally:
            # Captured release closure already delegates subsequent attempts to original.
            if not pipe.closed:
                pipe.close()

    def test_actual_unknown_endpoint_event_parent_copy_close_helpers(self):
        for seam in ("client", "event", "parent"):
            with self.subTest(seam=seam):
                run_handle_helper(self, seam, True)

    def test_actual_closed_handle_signal_does_not_touch_replacement_or_metadata(self):
        pipe, marker = module.MessagePipe(for_child=True), child_owner()
        pipe._claim_child(marker, ("EXE", "--msg-channel", pipe.child_handle_argument))
        target = pipe._client
        close, flags = pipe._api.CloseHandle, pipe._api.SetHandleInformation
        closed, metadata = [], []

        def interrupted(value):
            result = close(value)
            closed.append(value)
            if value == target:
                signal.raise_signal(signal.SIGINT)
            return result

        def record_flags(*args):
            metadata.append(args)
            return flags(*args)

        pipe._api.CloseHandle = interrupted
        pipe._api.SetHandleInformation = record_flags
        replacement = None
        try:
            with self.assertRaises(KeyboardInterrupt):
                pipe._close_handle(target)
            self.assertTrue(pipe._handle_owners[target].closed)
            replacement = pipe._api.CreateEventW(None, True, False, None)
            self.assertTrue(
                replacement
            )  # Native reuse is possible, never required by this fixture.
            pipe._close_parent_client(marker)
            self.assertEqual(metadata, [])
            self.assertEqual(closed, [target])
            self.assertTrue(pipe._api.SetHandleInformation(replacement, 1, 0))
        finally:
            marker.closed = True
            pipe.close()
            if replacement is not None:
                self.assertTrue(close(replacement))  # Exact newly acquired fixture handle only.
        self.assertTrue(pipe.closed)


def creator_model_api():
    api = SimpleNamespace(
        CreateNamedPipeW=Mock(return_value=11),
        CreateFileW=Mock(return_value=12),
        CreateEventW=Mock(return_value=13),
        ConnectNamedPipe=Mock(return_value=1),
        GetOverlappedResult=Mock(return_value=1),
        CancelIoEx=Mock(return_value=1),
        CloseHandle=Mock(return_value=1),
        LocalFree=Mock(return_value=None),
        SetNamedPipeHandleState=Mock(return_value=1),
        SetHandleInformation=Mock(return_value=1),
    )

    def convert(sddl, revision, slot, size):
        ctypes.cast(slot, ctypes.POINTER(module.P))[0] = module.P(123)
        return 1

    security = SimpleNamespace(
        sid="fixture",
        api=SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=convert),
    )
    return api, security


def unknown_creation_helper(kind, *, native=False):
    api, security = (module._api(), module.WindowsSecurity()) if native else creator_model_api()
    name = {"server": "CreateNamedPipeW", "client": "CreateFileW", "event": "CreateEventW"}[kind]
    original = getattr(api, name)
    observed, calls = [], []

    def lose_return(*args):
        assert len(module._CREATION_OWNERS) == 1
        owner = next(iter(module._CREATION_OWNERS))
        assert owner._acquisition_unknown == kind and not owner.closed
        if kind == "event":
            assert owner._acquisition_pending is owner._pending and owner._pending.event is None
        observed.append(owner)
        calls.append(kind)
        if native:
            result = original(*args)
            assert result not in (None, 0, module.INVALID_HANDLE)
        raise OSError("Injected lost synchronous handle creation return")

    setattr(api, name, lose_return)
    with (
        patch.object(module, "_api", return_value=api),
        patch.object(module, "WindowsSecurity", return_value=security),
    ):
        try:
            module.MessagePipe()
        except ClientError as error:
            pipe = error.pipe_owner
        else:
            raise AssertionError("Unknown native creation was accepted")
    assert observed == [pipe] and pipe in module._CREATION_OWNERS
    assert not pipe.closed and pipe._failed and pipe._acquisition_unknown == kind
    if kind == "event":
        assert pipe._pending is pipe._acquisition_pending and pipe._pending.buffer is not None
    for _ in range(2):
        try:
            pipe.close()
        except ClientError as error:
            assert error.pipe_owner is pipe
        else:
            raise AssertionError("Unknown creation falsely retired")
    assert calls == [kind] and pipe in module._CREATION_OWNERS and not pipe.closed
    with patch.object(module, "_api") as new_api:
        try:
            module.MessagePipe()
        except ClientError as error:
            assert getattr(error, "pipe_owner", None) is not pipe
        else:
            raise AssertionError("New creation bypassed unknown original")
        new_api.assert_not_called()
    try:
        pipe.read_message()
    except ClientError:
        pass
    else:
        raise AssertionError("Unknown creator accepted new IO")
    sys.stdout.buffer.write(b"ORIGINAL_CREATION_UNKNOWN_RETAINED\n")
    sys.stdout.buffer.flush()


def run_creation_helper(test, kind, native):
    from pathlib import Path

    from maskproxy_device.key_process import run_bounded

    code = (
        "import sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parent)) + ");"
        "import test_windows_message_pipe as t;t.unknown_creation_helper("
        + repr(kind)
        + ",native="
        + repr(native)
        + ")"
    )
    result = run_bounded([sys.executable, "-I", "-B", "-c", code], b"", timeout=20)
    test.assertEqual(result, b"ORIGINAL_CREATION_UNKNOWN_RETAINED\n")


class AcquisitionModels(unittest.TestCase):
    def test_fixed_factory_inputs_original_slots_and_pending_phase_refuse_before_call(self):
        pipe = modeled()
        for kind, arguments in (
            (True, ()),
            ("other", ()),
            ("event", []),
            ("event", ()),
            ("event", (None, True, False, None)),
            ("server", (None,) * 8),
            ("client", (None,) * 7),
        ):
            with self.assertRaises(ClientError):
                pipe._create_handle(kind, arguments)
        pending = module.PendingIO(12, "read", ctypes.create_string_buffer(8), module.Overlapped())
        pipe._pending = pending
        for key, value in (("started", True), ("finished", True), ("event", 13)):
            setattr(pending, key, value)
            with self.assertRaises(ClientError):
                pipe._create_handle("event", (None, True, False, None))
            setattr(pending, key, None if key == "event" else False)
        self.assertNotIn(pipe, module._CREATION_OWNERS)
        pipe._api.CreateEventW.assert_not_called()
        pipe.close()

    def test_known_invalid_returns_remove_only_original_marker(self):
        for value in (None, 0, module.INVALID_HANDLE):
            with self.subTest(value=value):
                pipe = modeled()
                pipe._pending = module.PendingIO(
                    12, "read", ctypes.create_string_buffer(8), module.Overlapped()
                )
                pipe._api.CreateEventW.return_value = value
                with self.assertRaises(ClientError):
                    pipe._create_handle("event", (None, True, False, None))
                self.assertIsNone(pipe._pending.event)
                self.assertIsNone(pipe._acquisition_unknown)
                self.assertNotIn(pipe, module._CREATION_OWNERS)
                pipe.close()
                self.assertTrue(pipe.closed)

    def test_reentry_refuses_before_api_and_known_result_retires_marker(self):
        pipe = modeled()

        def created(*args):
            self.assertEqual(module._CREATION_OWNERS, {pipe})
            with patch.object(module, "_api") as api:
                with self.assertRaises(ClientError) as caught:
                    module.MessagePipe()
                self.assertIsNot(getattr(caught.exception, "pipe_owner", None), pipe)
                api.assert_not_called()
            return 13

        pipe._api.CreateEventW.side_effect = created
        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            pipe._start("read", 12)
        self.assertIsNone(pipe._acquisition_unknown)
        self.assertNotIn(pipe, module._CREATION_OWNERS)
        self.assertEqual(pipe._pending.event, 13)
        with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
            pipe.close()

    def test_unknown_server_client_and_event_are_isolated(self):
        for kind in ("server", "client", "event"):
            with self.subTest(kind=kind):
                run_creation_helper(self, kind, False)

    def test_concurrent_normal_creators_serialize_without_false_unknown(self):
        first, second = modeled(), modeled()
        entered, attempted, release = threading.Event(), threading.Event(), threading.Event()
        order, errors = [], []

        def create_first(*args):
            self.assertEqual(module._CREATION_OWNERS, {first})
            order.append("first-enter")
            entered.set()
            if not release.wait(3):
                raise AssertionError("Bounded factory fixture timed out")
            order.append("first-return")
            return 13

        def create_second(*args):
            self.assertEqual(module._CREATION_OWNERS, {second})
            order.append("second-enter")
            return 13

        first._api.CreateEventW.side_effect = create_first
        second._api.CreateEventW.side_effect = create_second

        def start(pipe, is_second):
            try:
                if is_second:
                    attempted.set()
                pipe._start("read", 12)
            except BaseException as error:
                errors.append(error)

        with patch.object(module.ctypes, "get_last_error", return_value=997, create=True):
            a, b = (
                threading.Thread(target=start, args=(first, False)),
                threading.Thread(target=start, args=(second, True)),
            )
            a.start()
            self.assertTrue(entered.wait(2))
            b.start()
            self.assertTrue(attempted.wait(2))
            release.set()
            a.join(3)
            b.join(3)
        self.assertFalse(a.is_alive() or b.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(order, ["first-enter", "first-return", "second-enter"])
        self.assertEqual(module._CREATION_OWNERS, set())
        with patch.object(module.ctypes, "get_last_error", return_value=995, create=True):
            first.close()
            second.close()


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit Windows native context required")
class NativeAcquisition(unittest.TestCase):
    def test_actual_three_creators_lost_return_only_in_owned_helpers(self):
        for kind in ("server", "client", "event"):
            with self.subTest(kind=kind):
                run_creation_helper(self, kind, True)

    def test_actual_known_creation_signal_records_original_before_cleanup(self):
        api, security = module._api(), module.WindowsSecurity()
        create, close = api.CreateNamedPipeW, api.CloseHandle
        observed, returned, closed = [], [], []

        def interrupted(*args):
            owner = next(iter(module._CREATION_OWNERS))
            self.assertEqual(owner._acquisition_unknown, "server")
            observed.append(owner)
            value = create(*args)
            self.assertNotIn(value, (None, 0, module.INVALID_HANDLE))
            returned.append(value)
            signal.raise_signal(signal.SIGINT)
            return value

        def retired(value):
            closed.append(value)
            return close(value)

        with (
            patch.object(module, "_api", return_value=api),
            patch.object(module, "WindowsSecurity", return_value=security),
            patch.object(api, "CreateNamedPipeW", interrupted),
            patch.object(api, "CloseHandle", retired),
            self.assertRaises(KeyboardInterrupt),
        ):
            module.MessagePipe()
        self.assertEqual(len(observed), 1)
        self.assertTrue(observed[0].closed)
        self.assertIsNone(observed[0]._acquisition_unknown)
        self.assertNotIn(observed[0], module._CREATION_OWNERS)
        self.assertEqual(closed, returned)

    def test_actual_known_invalid_creator_does_not_poison_or_invent_handle(self):
        api, security = module._api(), module.WindowsSecurity()
        create, observed = api.CreateNamedPipeW, []

        def invalid_name(*args):
            observed.append(next(iter(module._CREATION_OWNERS)))
            value = create("", *args[1:])  # Actual invalid Win32 name, no native object created.
            self.assertEqual(value, module.INVALID_HANDLE)
            return value

        with (
            patch.object(module, "_api", return_value=api),
            patch.object(module, "WindowsSecurity", return_value=security),
            patch.object(api, "CreateNamedPipeW", invalid_name),
            self.assertRaises(ClientError),
        ):
            module.MessagePipe()
        self.assertEqual(len(observed), 1)
        self.assertTrue(observed[0].closed)
        self.assertIsNone(observed[0]._server)
        self.assertIsNone(observed[0]._acquisition_unknown)
        self.assertNotIn(observed[0], module._CREATION_OWNERS)


if __name__ == "__main__":
    unittest.main()
