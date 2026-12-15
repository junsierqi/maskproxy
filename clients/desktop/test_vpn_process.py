"""Real owned processes; synthetic executables do not prove actual VPN safety."""

import ctypes
import hashlib
import os
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from unittest.mock import patch

import vpn_process_fixture as fixture
from maskproxy_device.errors import ClientError
from maskproxy_device.vpn_process import GuardedProcess


class Watch:
    """Pin the exact owned kernel process before killing its controller."""

    def __init__(self, pid):
        self.handle = None
        if os.name == "nt":
            self.api = ctypes.WinDLL("kernel32", use_last_error=True)
            self.api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            self.api.OpenProcess.restype = wintypes.HANDLE
            self.api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            self.api.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            self.api.CloseHandle.argtypes = [wintypes.HANDLE]
            self.handle = self.api.OpenProcess(0x100001, False, pid)
            if not self.handle:
                self.handle = None
                if ctypes.get_last_error() != 87:
                    raise OSError("Cannot pin owned fixture process")
        else:
            try:
                self.handle = os.pidfd_open(pid)
            except ProcessLookupError:
                pass

    def exited(self):
        if self.handle is None:
            return True
        if os.name == "nt":
            return self.api.WaitForSingleObject(self.handle, 0) == 0
        poller = select.poll()
        poller.register(self.handle, select.POLLIN)
        return bool(poller.poll(0))

    def wait(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not self.exited():
            time.sleep(0.01)
        return self.exited()

    def close(self):
        if self.handle is None:
            return
        if not self.exited():
            if os.name == "nt":
                self.api.TerminateProcess(self.handle, 99)
            else:
                signal.pidfd_send_signal(self.handle, signal.SIGKILL)
            self.wait()
        if os.name == "nt":
            self.api.CloseHandle(self.handle)
        else:
            os.close(self.handle)
        self.handle = None


class ProcessTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows pre-terminate normal Job receipt")
    def test_actual_zero_exit_and_preterminate_empty_job_have_normal_receipt(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        child = GuardedProcess([sys.executable, "-c", "import sys;sys.stdin.buffer.read()"])
        self.addCleanup(child.close)
        child.write_input(b"fixture")
        deadline = time.monotonic() + 5
        while child.poll() is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(child.process.exit_code, 0)
        self.assertFalse(normal_job_closed(child.process))  # Handles still owned.
        child.close()
        self.assertTrue(normal_job_closed(child.process))

    @unittest.skipUnless(os.name == "nt", "Windows forced exit is not a normal receipt")
    def test_forced_job_empty_after_close_never_becomes_normal_receipt(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        child = self.guarded("block")
        child.close()
        self.assertTrue(child.process.job_drained)
        self.assertFalse(child.process.job_empty_before_close)
        self.assertFalse(normal_job_closed(child.process))
        child.close()
        self.assertFalse(normal_job_closed(child.process))

    @unittest.skipUnless(os.name == "nt", "Windows normal leader with live helper")
    def test_exit_zero_with_active_helper_cannot_supply_normal_writer_receipt(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        child = GuardedProcess(
            [
                sys.executable,
                "-c",
                "import subprocess,sys;sys.stdin.buffer.read();"
                "subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'])",
            ]
        )
        self.addCleanup(child.close)
        child.write_input(b"fixture")
        deadline = time.monotonic() + 5
        while child.poll() is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(child.process.exit_code, 0)
        child.close()
        self.assertTrue(child.process.job_drained)
        self.assertFalse(child.process.job_empty_before_close)
        self.assertFalse(normal_job_closed(child.process))

    @unittest.skipUnless(os.name == "nt", "Windows bounded natural helper retirement")
    def test_zero_exit_waits_for_short_helper_before_any_job_termination(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        child = GuardedProcess(
            [
                sys.executable,
                "-c",
                "import subprocess,sys;sys.stdin.buffer.read();"
                "subprocess.Popen([sys.executable,'-c','import time;time.sleep(0.15)'])",
            ]
        )
        self.addCleanup(child.close)
        child.write_input(b"fixture")
        deadline = time.monotonic() + 5
        while child.poll() is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        before = time.monotonic()
        child.close()
        self.assertLess(time.monotonic() - before, 5)
        self.assertTrue(normal_job_closed(child.process))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-vpn-process-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name).resolve()

    @unittest.skipUnless(os.name == "nt", "Native captured worker stdout; core API stays narrow")
    def test_native_capture_owns_public_pipe_and_closes_after_exact_exit(self):
        from maskproxy_device.key_process import clean_environment
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        native = NativeWindowsProcess(
            fixture.command("capture", self.directory), clean_environment(), capture_output=True
        )
        self.addCleanup(native.close)
        watch = self.watch(native.pid)
        os.set_blocking(native.stdout.fileno(), False)
        output, eof = bytearray(), False
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                chunk = os.read(native.stdout.fileno(), 4096)
                output.extend(chunk)
                eof = not chunk
            except BlockingIOError:
                pass
            if eof and native.poll() is not None:
                break
            time.sleep(0.01)
        self.assertTrue(eof)
        self.assertEqual(bytes(output), b"public-version-fixture\n")
        native.close()
        self.assertTrue(native.closed)
        self.assertIsNone(native.stdout)
        self.assertTrue(watch.exited())

    @unittest.skipUnless(os.name == "nt", "Native captured pipe close failure retains owner")
    def test_native_capture_pipe_close_failure_retains_stream_until_exact_retry(self):
        from maskproxy_device.key_process import clean_environment
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        native = NativeWindowsProcess(
            fixture.command("block", self.directory), clean_environment(), capture_output=True
        )
        stream = native.stdout
        watch = self.watch(native.pid)

        class RefuseClose:
            closed = False

            def close(self):
                raise OSError("Injected captured pipe close refusal")

        try:
            native.stdout = RefuseClose()
            with self.assertRaises(OSError) as result:
                native.close()
            self.assertIs(result.exception.cleanup_owner, native)
            self.assertFalse(native.closed)
            self.assertFalse(stream.closed)
            self.assertTrue(watch.exited())
        finally:
            native.stdout = stream
            native.close()
        self.assertTrue(stream.closed)
        self.assertTrue(native.closed)

    @unittest.skipUnless(os.name == "nt", "Native output constructor failure owns every handle")
    def test_native_capture_output_descriptor_failure_closes_exact_child_and_descriptor(self):
        from maskproxy_device.key_process import clean_environment
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        owners, descriptors, watches = [], [], []
        fdopen, auxiliary = os.fdopen, NativeWindowsProcess._close_auxiliary

        def refuse(descriptor, mode, **kwargs):
            if mode == "rb":
                descriptors.append(descriptor)
                raise OSError("Injected output descriptor wrapper failure")
            return fdopen(descriptor, mode, **kwargs)

        def observe(native):
            if native.pid is not None and not owners:
                owners.append(native)
                watches.append(self.watch(native.pid))
            return auxiliary(native)

        with (
            patch("maskproxy_device.vpn_process_windows.os.fdopen", side_effect=refuse),
            patch.object(NativeWindowsProcess, "_close_auxiliary", observe),
            self.assertRaises(OSError),
        ):
            NativeWindowsProcess(
                fixture.command("block", self.directory), clean_environment(), capture_output=True
            )
        self.assertEqual(len(owners), 1)
        self.assertEqual(len(descriptors), 1)
        self.assertTrue(owners[0].closed)
        self.assertTrue(watches[0].exited())
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])

    @unittest.skipUnless(os.name == "nt", "Native output pipe fails before any child exists")
    def test_native_capture_second_pipe_failure_closes_first_pipe_before_any_spawn(self):
        from maskproxy_device.key_process import clean_environment
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        owners, handles = [], []
        environment = NativeWindowsProcess._environment
        spawned = []

        def refuse_output(native, values):
            result = environment(native, values)
            create = native.api.CreatePipe
            calls = 0

            def pipe(read, write, attributes, size):
                nonlocal calls
                calls += 1
                if calls == 2:
                    return 0
                created = create(read, write, attributes, size)
                handles.extend(
                    ctypes.cast(pointer, ctypes.POINTER(wintypes.HANDLE)).contents.value
                    for pointer in (read, write)
                )
                return created

            native.api.CreatePipe = pipe
            native.api.CreateProcessW = lambda *_args: spawned.append(True)
            owners.append(native)
            return result

        with (
            patch.object(NativeWindowsProcess, "_environment", refuse_output),
            self.assertRaises(OSError),
        ):
            NativeWindowsProcess(
                fixture.command("block", self.directory), clean_environment(), capture_output=True
            )
        self.assertEqual(spawned, [])
        self.assertEqual(len(handles), 2)
        self.assertTrue(owners[0].closed)
        api = owners[0].api
        api.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        api.GetHandleInformation.restype = wintypes.BOOL
        for handle in handles:
            self.assertFalse(api.GetHandleInformation(handle, ctypes.byref(wintypes.DWORD())))
            self.assertEqual(ctypes.get_last_error(), 6)

    def guarded(self, mode, *extra):
        process = GuardedProcess(fixture.command(mode, self.directory, *extra))
        self.addCleanup(process.close)
        return process

    def watch(self, pid):
        watcher = Watch(pid)
        self.addCleanup(watcher.close)
        return watcher

    @contextmanager
    def cleanup_fault(self, process):
        """Inject only the owned termination boundary; real kernel child stays live."""
        if os.name == "nt":
            native = process.process
            terminate = native.api.TerminateJobObject

            def refuse_job(handle, code):
                return 0 if handle == native.job else terminate(handle, code)

            with patch.object(native.api, "TerminateJobObject", side_effect=refuse_job):
                yield
        else:
            with patch("maskproxy_device.vpn_process.os.killpg", side_effect=PermissionError()):
                yield

    def test_failed_cleanup_retains_live_child_and_explicit_retry_then_closes(self):
        process = self.guarded("block")
        watcher = self.watch(process.pid)
        with self.cleanup_fault(process):
            with self.assertRaises(ClientError) as result:
                process.close()
            self.assertIs(result.exception.cleanup_owner, process)
            self.assertFalse(process.closed)
            self.assertTrue(process.closing)
            self.assertFalse(watcher.exited())
            if os.name == "nt":
                self.assertIsNotNone(process.process.job)
                self.assertIsNotNone(process.process.handle)
            for operation in (process.poll, process.__enter__, lambda: process.write_input(b"x")):
                with self.assertRaises(ClientError):
                    operation()
        process.close()
        self.assertTrue(watcher.wait())
        self.assertTrue(process.closed)
        self.assertTrue(process.exit_confirmed)
        process.close()

    def test_stdin_close_failure_keeps_only_owned_stream_for_explicit_retry(self):
        process = self.guarded("block")
        watcher = self.watch(process.pid)
        owner = process.process
        stream = owner.stdin

        class RefuseClose:
            @property
            def closed(self):
                return stream.closed

            def close(self):
                raise OSError("owned stream close fixture")

        owner.stdin = RefuseClose()
        try:
            with self.assertRaises(ClientError) as result:
                process.close()
            self.assertIs(result.exception.cleanup_owner, process)
            self.assertTrue(watcher.wait())
            self.assertTrue(process.exit_confirmed)
            self.assertFalse(process.closed)
            self.assertFalse(stream.closed)
        finally:
            owner.stdin = stream
        process.close()
        self.assertTrue(stream.closed)
        self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows native shared system directory")
    def test_caller_systemroot_and_windir_cannot_redirect_owned_child_environment(self):
        api = ctypes.WinDLL("kernel32.dll", winmode=0x800)
        api.GetSystemWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
        api.GetSystemWindowsDirectoryW.restype = wintypes.UINT
        buffer = ctypes.create_unicode_buffer(32768)
        size = api.GetSystemWindowsDirectoryW(buffer, len(buffer))
        self.assertGreater(size, 0)
        self.assertLess(size, len(buffer))
        with patch.dict(
            os.environ,
            {
                "SystemRoot": str(self.directory / "untrusted"),
                "WINDIR": str(self.directory / "other"),
            },
        ):
            process = self.guarded("block")
        value = fixture.wait_file(self.directory / "child.json")
        self.assertEqual(value["system_root"].casefold(), buffer.value.casefold())
        self.assertEqual(value["windows_directory"].casefold(), buffer.value.casefold())
        process.close()

    @unittest.skipUnless(os.name == "nt", "Windows strict native root return")
    def test_invalid_native_system_directory_fails_before_job_or_child_creation(self):
        from unittest.mock import Mock

        for value, result in (("", 0), ("relative", 8), ("C:\\Windows", 32768), ("C:\\Windows", 3)):
            api = Mock()

            def root(buffer, _size, value=value, result=result):
                buffer.value = value
                return result

            api.GetSystemWindowsDirectoryW.side_effect = root
            with (
                patch("maskproxy_device.vpn_process_windows.ctypes.WinDLL", return_value=api),
                self.assertRaises(ClientError),
            ):
                GuardedProcess(fixture.command("block", self.directory))
            api.CreateJobObjectW.assert_not_called()
            api.CreateProcessW.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows exact Job accounting")
    def test_job_query_failure_or_invalid_accounting_retains_handles_until_retry(self):
        from maskproxy_device.vpn_process_windows import JobAccounting

        for boundary in ("query", "length", "zero-total", "active-over-total"):
            with self.subTest(boundary=boundary):
                process = self.guarded("block")
                watch = self.watch(process.pid)
                native = process.process
                query = native.api.QueryInformationJobObject
                job = native.job

                def uncertain(handle, kind, data, size, length, boundary=boundary, query=query):
                    if boundary == "query":
                        return 0
                    result = query(handle, kind, data, size, length)
                    record = ctypes.cast(data, ctypes.POINTER(JobAccounting)).contents
                    if boundary == "length":
                        ctypes.cast(length, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
                    elif boundary == "zero-total":
                        record.total_processes = record.active_processes = 0
                    else:
                        record.active_processes = record.total_processes + 1
                    return result

                try:
                    with patch.object(
                        native.api, "QueryInformationJobObject", side_effect=uncertain
                    ):
                        with self.assertRaises(ClientError) as result:
                            process.close()
                    self.assertIs(result.exception.cleanup_owner, process)
                    self.assertFalse(process.closed)
                    self.assertEqual(native.job, job)
                    self.assertIsNotNone(native.handle)
                    self.assertTrue(watch.wait())  # Real termination, not Job-empty proof.
                finally:
                    process.close()
                self.assertTrue(native.job_drained)
                self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows bounded entire Job retirement")
    def test_nonempty_job_timeout_never_closes_job_or_leader_handles(self):
        from maskproxy_device.vpn_process_windows import JobAccounting

        process = self.guarded("block")
        native = process.process
        query = native.api.QueryInformationJobObject

        def active(handle, kind, data, size, length):
            result = query(handle, kind, data, size, length)
            ctypes.cast(data, ctypes.POINTER(JobAccounting)).contents.active_processes = 1
            return result

        with (
            patch.object(native.api, "QueryInformationJobObject", side_effect=active),
            patch("maskproxy_device.vpn_process_windows.time.monotonic", side_effect=[0, 6]),
            self.assertRaises(ClientError),
        ):
            process.close()
        self.assertIsNotNone(native.job)
        self.assertIsNotNone(native.handle)
        self.assertFalse(native.job_drained)
        process.close()
        self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows missing creation evidence remains unknown")
    def test_unmatched_job_creation_total_retains_job_port_and_exact_handles(self):
        from maskproxy_device.vpn_process_windows import JobAccounting

        process = self.guarded("block")
        native = process.process
        query = native.api.QueryInformationJobObject

        def unseen(handle, kind, data, size, length):
            result = query(handle, kind, data, size, length)
            ctypes.cast(data, ctypes.POINTER(JobAccounting)).contents.total_processes += 1
            return result

        with (
            patch.object(native.api, "QueryInformationJobObject", side_effect=unseen),
            patch("maskproxy_device.vpn_process_windows.time.monotonic", side_effect=[0, 6]),
            self.assertRaises(ClientError),
        ):
            process.close()
        self.assertIsNotNone(native.job)
        self.assertIsNotNone(native.port)
        self.assertIsNotNone(native.handle)
        self.assertFalse(native.job_drained)
        process.close()
        self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows completion error is never queue-empty proof")
    def test_completion_failure_retains_owned_port_and_job_until_actual_retry(self):
        process = self.guarded("block")
        native = process.process
        with (
            patch.object(native.api, "GetQueuedCompletionStatus", return_value=0),
            patch("maskproxy_device.vpn_process_windows.ctypes.get_last_error", return_value=5),
            self.assertRaises(ClientError),
        ):
            process.close()
        self.assertFalse(process.closed)
        self.assertIsNotNone(native.port)
        self.assertIsNotNone(native.job)
        process.close()
        self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows child wait must prove the exact pinned exit")
    def test_child_wait_failure_retains_member_handle_and_job_until_retry(self):
        process = self.guarded("tree")
        native = process.process
        pid = fixture.wait_file(self.directory / "grandchild.json")["pid"]
        process.poll()  # Consume the real child creation notification.
        self.assertIn(pid, native.members)
        member = native.members[pid]
        wait = native.api.WaitForSingleObject
        with (
            patch.object(
                native.api,
                "WaitForSingleObject",
                side_effect=lambda handle, timeout: (
                    0xFFFFFFFF if handle == member else wait(handle, timeout)
                ),
            ),
            self.assertRaises(ClientError),
        ):
            process.close()
        self.assertFalse(process.closed)
        self.assertEqual(native.members[pid], member)
        self.assertIsNotNone(native.job)
        process.close()
        self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows final Job handle failure after termination")
    def test_job_close_failure_keeps_drained_job_and_actual_descendant_death_proof(self):
        process = self.guarded("tree")
        leader = self.watch(process.pid)
        descendant = self.watch(fixture.wait_file(self.directory / "grandchild.json")["pid"])
        native, job = process.process, process.process.job
        close = native.api.CloseHandle
        with patch.object(
            native.api,
            "CloseHandle",
            side_effect=lambda handle: 0 if handle == job else close(handle),
        ):
            with self.assertRaises(ClientError):
                process.close()
        self.assertTrue(leader.wait())
        self.assertTrue(descendant.wait())
        self.assertTrue(native.job_drained)
        self.assertEqual(native.job, job)
        self.assertFalse(process.closed)
        process.close()
        self.assertTrue(process.closed)

    @unittest.skipUnless(os.name == "nt", "Windows whole Job before close returns")
    def test_close_confirms_leader_and_descendant_exited_before_return(self):
        process = self.guarded("tree")
        leader = self.watch(process.pid)
        descendant = self.watch(fixture.wait_file(self.directory / "grandchild.json")["pid"])
        self.assertFalse(leader.exited())
        self.assertFalse(descendant.exited())
        process.close()
        self.assertTrue(leader.exited())
        self.assertTrue(descendant.exited())
        self.assertTrue(process.process.job_drained)

    @unittest.skipIf(os.name == "nt", "Linux unreaped leader survives injected wait timeout")
    def test_wait_timeout_keeps_unreaped_owned_child_for_safe_retry(self):
        process = self.guarded("block")
        watcher = self.watch(process.pid)
        with patch.object(
            process.process, "wait", side_effect=subprocess.TimeoutExpired("fixture", 5)
        ):
            with self.assertRaises(ClientError) as result:
                process.close()
        self.assertIs(result.exception.cleanup_owner, process)
        self.assertFalse(process.closed)
        self.assertTrue(watcher.wait())
        process.close()
        self.assertTrue(process.closed)

    def test_context_preserves_original_failure_with_retryable_child_owner(self):
        process = self.guarded("block")
        watcher = self.watch(process.pid)
        original = RuntimeError("original operation fixture")
        with self.cleanup_fault(process), self.assertRaises(RuntimeError) as result:
            with process:
                raise original
        self.assertIs(result.exception, original)
        self.assertIs(original.cleanup_owner, process)
        self.assertFalse(watcher.exited())
        process.close()
        self.assertTrue(watcher.wait())

    def test_constructor_failure_carries_owned_child_when_cleanup_also_fails(self):
        with (
            patch("maskproxy_device.vpn_process.os.set_blocking", side_effect=OSError()),
            patch.object(GuardedProcess, "_close", side_effect=OSError()),
            self.assertRaises(ClientError) as result,
        ):
            GuardedProcess(fixture.command("block", self.directory))
        process = result.exception.cleanup_owner
        self.addCleanup(process.close)
        watcher = self.watch(process.process.pid)
        self.assertFalse(watcher.exited())
        process.close()
        self.assertTrue(watcher.wait())

    @unittest.skipUnless(os.name == "nt", "Windows constructor owns native Job before return")
    def test_native_constructor_failure_carries_unreturned_owned_job(self):
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        with (
            patch("maskproxy_device.vpn_process_windows.os.fdopen", side_effect=OSError()),
            patch.object(NativeWindowsProcess, "close", side_effect=OSError()),
            self.assertRaises(ClientError) as result,
        ):
            GuardedProcess(fixture.command("block", self.directory))
        process = result.exception.cleanup_owner
        self.addCleanup(process.close)
        self.assertIsInstance(process, GuardedProcess)
        watcher = self.watch(process.process.pid)
        self.assertFalse(watcher.exited())
        process.close()
        self.assertTrue(watcher.wait())

    @unittest.skipUnless(os.name == "nt", "Windows exact process handle retention")
    def test_wait_failure_and_process_handle_close_failure_allow_safe_retry(self):
        for boundary in ("wait", "handle"):
            with self.subTest(boundary=boundary):
                process = self.guarded("block")
                watcher = self.watch(process.pid)
                native = process.process
                handle = native.handle
                close, wait = native.api.CloseHandle, native.api.WaitForSingleObject
                with (
                    patch.object(
                        native.api,
                        "CloseHandle",
                        side_effect=lambda h, boundary=boundary, handle=handle, close=close: (
                            0 if boundary == "handle" and h == handle else close(h)
                        ),
                    ),
                    patch.object(
                        native.api,
                        "WaitForSingleObject",
                        side_effect=lambda h, t, boundary=boundary, handle=handle, wait=wait: (
                            258 if boundary == "wait" and h == handle else wait(h, t)
                        ),
                    ),
                ):
                    with self.assertRaises(ClientError):
                        process.close()
                self.assertFalse(process.closed)
                self.assertEqual(native.handle, handle)
                if boundary == "wait":
                    # Whole-tree proof now precedes releasing the Job handle.
                    self.assertIsNotNone(native.job)
                else:
                    self.assertIsNone(native.job)
                process.close()
                self.assertTrue(watcher.wait())
                self.assertTrue(process.closed)

    def test_sigint_after_successful_termination_cannot_lose_owned_cleanup(self):
        process = self.guarded("block")
        watcher = self.watch(process.pid)
        if os.name == "nt":
            native = process.process
            close = native.api.CloseHandle
            job = native.job

            def interrupt(handle):
                if handle == job:
                    signal.raise_signal(signal.SIGINT)
                return close(handle)

            fault = patch.object(native.api, "CloseHandle", side_effect=interrupt)
        else:
            kill = os.killpg

            def interrupt(pid, signum):
                signal.raise_signal(signal.SIGINT)
                return kill(pid, signum)

            fault = patch("maskproxy_device.vpn_process.os.killpg", side_effect=interrupt)
        with fault, self.assertRaises(KeyboardInterrupt):
            process.close()
        self.assertTrue(process.exit_confirmed)
        process.close()
        self.assertTrue(watcher.wait())
        self.assertTrue(process.closed)

    @unittest.skipIf(os.name == "nt", "Linux external reap destroys PID ownership")
    def test_external_reap_never_signals_numeric_pid_on_repeated_cleanup(self):
        process = GuardedProcess(fixture.command("exit", self.directory))
        process.process.wait(timeout=5)  # Deliberate ownership contract violation.
        try:
            with patch("maskproxy_device.vpn_process.os.killpg") as kill:
                for _ in range(2):
                    with self.assertRaises(ClientError):
                        process.close()
                kill.assert_not_called()
            self.assertTrue(process.ownership_lost)
            self.assertFalse(process.closed)
        finally:
            process.process.stdin.close()

    def test_eager_child_private_stdin_environment_and_no_extra_inherited_file(self):
        target = self.directory / "unrelated"
        descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.set_inheritable(descriptor, True)
            if os.name == "nt":
                import msvcrt

                handle = msvcrt.get_osfhandle(descriptor)
            else:
                handle = descriptor
            with patch.dict(
                os.environ,
                {
                    "PYTHONPATH": "private-fixture",
                    "HTTP_PROXY": "private-fixture",
                    "SSLKEYLOGFILE": str(self.directory / "keylog"),
                    "OPENSSL_CONF": "private-fixture",
                },
            ):
                process = self.guarded("eager", str(handle), str(target))
            ready = fixture.wait_file(self.directory / "child.json")
            self.assertEqual(ready["pid"], process.pid)
            self.assertEqual(
                Path(ready["cwd"]).resolve(), Path(sys._base_executable).parent.resolve()
            )
            self.assertFalse(ready["inherited"])
            self.assertFalse(ready["injected"])
            self.assertEqual(ready["crypto_config"], "NUL" if os.name == "nt" else "/dev/null")
            data = b"private-stdin-fixture\n" * 1000
            process.write_input(data)
            result = fixture.wait_file(self.directory / "input.json")
            self.assertEqual(result, dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))
            self.assertFalse((self.directory / "keylog").exists())
        finally:
            os.close(descriptor)

    def test_capture_requires_exact_bool_and_is_rejected_before_windows_spawn(self):
        for value in (None, 1, "yes"):
            with patch("maskproxy_device.vpn_process.subprocess.Popen") as spawn:
                with self.assertRaises(ClientError):
                    GuardedProcess(fixture.command("capture", self.directory), capture_output=value)
                spawn.assert_not_called()
        if os.name == "nt":
            with patch("maskproxy_device.vpn_process_windows.NativeWindowsProcess") as spawn:
                with self.assertRaises(ClientError):
                    GuardedProcess(fixture.command("capture", self.directory), capture_output=True)
                spawn.assert_not_called()

    @unittest.skipIf(os.name == "nt", "Linux bounded public version capture")
    def test_capture_requires_eof_and_exit0_then_closes_owned_resources(self):
        with GuardedProcess(
            fixture.command("capture", self.directory), capture_output=True
        ) as child:
            self.assertEqual(child.read_output(), b"public-version-fixture\n")
            self.assertTrue(child.closed)
            self.assertTrue(child.process.stdout.closed)

    @unittest.skipIf(os.name == "nt", "Linux bounded public version capture")
    def test_capture_flood_nonzero_and_eof_without_exit_fail_and_cleanup(self):
        for mode, code in (
            ("flood", "vpn_process_output"),
            ("exit", "vpn_process_output"),
            ("eof-wait", "vpn_process_timeout"),
        ):
            (self.directory / "child.json").unlink(missing_ok=True)
            with (
                self.subTest(mode=mode),
                GuardedProcess(fixture.command(mode, self.directory), capture_output=True) as child,
            ):
                watcher = self.watch(child.pid)
                # Deadline concerns output behavior, not fixture imports.
                self.assertEqual(fixture.wait_file(self.directory / "child.json")["pid"], child.pid)
                with self.assertRaises(ClientError) as result:
                    child.read_output(timeout=0.3)
                self.assertEqual(result.exception.code, code)
                self.assertTrue(watcher.wait())
                self.assertTrue(child.process.stdout.closed)

    @unittest.skipIf(os.name == "nt", "Linux bounded public version capture")
    def test_capture_cancellation_preserves_original_and_cleans_child(self):
        with GuardedProcess(fixture.command("block", self.directory), capture_output=True) as child:
            watcher = self.watch(child.pid)
            cancellation = KeyboardInterrupt()
            with patch("maskproxy_device.vpn_process.os.read", side_effect=cancellation):
                with self.assertRaises(KeyboardInterrupt) as result:
                    child.read_output()
            self.assertIs(result.exception, cancellation)
            self.assertTrue(watcher.wait())
            self.assertTrue(child.process.stdout.closed)

    def test_blocked_stdin_times_out_and_kills_owned_child(self):
        process = self.guarded("block")
        fixture.wait_file(self.directory / "child.json")
        watcher = self.watch(process.pid)
        started = time.monotonic()
        with self.assertRaises(ClientError) as result:
            process.write_input(b"x" * (256 * 1024), timeout=0.15)
        self.assertEqual(result.exception.code, "vpn_process_timeout")
        self.assertLess(time.monotonic() - started, 6)
        self.assertTrue(watcher.wait())

    def test_early_exit_has_safe_failure_and_idempotent_cleanup(self):
        process = self.guarded("exit")
        fixture.wait_file(self.directory / "child.json")
        watcher = self.watch(process.pid)
        self.assertTrue(watcher.wait())
        self.assertEqual(process.poll(), 7)
        with self.assertRaises(ClientError):
            process.write_input(b"private-test")
        process.close()
        process.close()

    def test_observed_leader_exit_does_not_abandon_owned_descendant_on_close(self):
        process = self.guarded("leave")
        grandchild = self.watch(fixture.wait_file(self.directory / "grandchild.json")["pid"])
        deadline = time.monotonic() + 5
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(process.poll(), 0)
        self.assertFalse(grandchild.exited())
        process.close()
        self.assertTrue(grandchild.wait())

    def test_controller_death_kills_eager_child_and_windows_job_descendant(self):
        parent = subprocess.Popen(
            fixture.command("parent", self.directory),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            data = fixture.wait_file(self.directory / "ready.json")
            watcher = self.watch(data["pid"])
            descendants = []
            if os.name == "nt":
                descendants.append(
                    self.watch(fixture.wait_file(self.directory / "grandchild.json")["pid"])
                )
            self.assertFalse(watcher.exited())
            parent.kill()
            parent.communicate(timeout=5)
            self.assertTrue(watcher.wait())
            self.assertTrue(all(item.wait() for item in descendants))
        finally:
            if parent.poll() is None:
                parent.kill()
            parent.communicate(timeout=5)

    def test_cancellation_during_process_creation_retains_ownership(self):
        parent = subprocess.Popen(
            fixture.command("cancel", self.directory),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            output, error = parent.communicate(timeout=12)
            self.assertEqual(parent.returncode, 0, error.decode(errors="replace"))
            self.assertEqual(output, b"")
            self.assertTrue(fixture.wait_file(self.directory / "cancel.json")["cancelled"])
            self.assertTrue(
                self.watch(fixture.wait_file(self.directory / "child.json")["pid"]).wait()
            )
        finally:
            if parent.poll() is None:
                parent.kill()
            parent.communicate(timeout=5)

    def test_invalid_command_and_input_are_bounded(self):
        for command in ([], ["relative"], [sys.executable, "x\0y"], [sys.executable] * 65):
            with self.subTest(command_length=len(command)), self.assertRaises(ClientError):
                GuardedProcess(command)
        process = self.guarded("block")
        for data in (b"", "private", b"x" * (256 * 1024 + 1)):
            with self.subTest(length=len(data)), self.assertRaises(ClientError):
                process.write_input(data)
        for timeout in (None, "1", True, float("nan"), float("inf"), 0, 11):
            with self.subTest(timeout_type=type(timeout).__name__), self.assertRaises(ClientError):
                process.write_input(b"private-test", timeout=timeout)

    @unittest.skipUnless(os.name == "nt", "Windows actual Job and handle flags")
    def test_child_belongs_to_exact_job_and_job_handle_is_not_inherited(self):
        process = self.guarded("block")
        fixture.wait_file(self.directory / "child.json")
        native = process.process
        native.api.IsProcessInJob.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.BOOL),
        ]
        native.api.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        member, flags = wintypes.BOOL(), wintypes.DWORD()
        self.assertTrue(native.api.IsProcessInJob(native.handle, native.job, ctypes.byref(member)))
        self.assertTrue(member.value)
        self.assertTrue(native.api.GetHandleInformation(native.job, ctypes.byref(flags)))
        self.assertEqual(flags.value & 1, 0)

    def test_non_main_thread_cannot_use_preexec_or_native_creation(self):
        results = []

        def attempt():
            try:
                GuardedProcess(fixture.command("eager", self.directory))
            except ClientError as error:
                results.append(error.code)

        worker = threading.Thread(target=attempt)
        worker.start()
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, ["invalid_vpn_process"])
        self.assertFalse((self.directory / "child.json").exists())

    @unittest.skipIf(os.name == "nt", "POSIX explicit SIGCHLD ownership")
    def test_sigchld_auto_reap_or_external_handler_is_rejected(self):
        previous = signal.getsignal(signal.SIGCHLD)
        try:
            for handler in (signal.SIG_IGN, lambda *_args: None):
                signal.signal(signal.SIGCHLD, handler)
                with self.assertRaises(ClientError) as result:
                    GuardedProcess(fixture.command("eager", self.directory))
                self.assertEqual(result.exception.code, "invalid_vpn_process")
        finally:
            signal.signal(signal.SIGCHLD, previous)

    @unittest.skipIf(os.name == "nt", "Linux native thread before preexec")
    def test_native_thread_not_registered_with_threading_still_prevents_preexec(self):
        libc = ctypes.CDLL(None)
        native_id = ctypes.c_ulong()
        libc.pthread_create.argtypes = [
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        libc.pthread_join.argtypes = [ctypes.c_ulong, ctypes.c_void_p]
        self.assertEqual(
            libc.pthread_create(
                ctypes.byref(native_id),
                None,
                ctypes.cast(libc.sleep, ctypes.c_void_p),
                ctypes.c_void_p(1),
            ),
            0,
        )
        process = None
        try:
            self.assertEqual(threading.active_count(), 1)
            with self.assertRaises(ClientError) as result:
                process = GuardedProcess(fixture.command("eager", self.directory))
            self.assertEqual(result.exception.code, "invalid_vpn_process")
        finally:
            if process is not None:
                process.close()
            self.assertEqual(libc.pthread_join(native_id, None), 0)

    @unittest.skipUnless(os.name == "nt", "Windows native Job attribute branch")
    def test_attribute_failure_has_no_unguarded_fallback_child(self):
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess

        with patch.object(NativeWindowsProcess, "_attribute", side_effect=OSError("fixture")):
            for _ in range(3):
                with self.assertRaises(ClientError):
                    GuardedProcess(fixture.command("eager", self.directory))
        self.assertFalse((self.directory / "child.json").exists())


if __name__ == "__main__":
    unittest.main()
