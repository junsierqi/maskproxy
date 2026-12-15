"""Bounded process fixtures by default; --hardware explicitly requires a real TPM."""

import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from maskproxy_device import key_process as worker_module
from maskproxy_device.errors import ClientError
from maskproxy_device.key_process import MAX_INPUT, clean_environment, run_bounded
from maskproxy_device.keys import PROOF_PREFIX, ProviderClient, validate_alias, validate_message
from maskproxy_device.tpm2 import TpmKey, validate_wrapped

HARDWARE = "--hardware" in sys.argv
if HARDWARE:
    sys.argv.remove("--hardware")
HERE = Path(__file__).resolve().parent
ALIAS = "maskproxy-device-v1-" + "ab" * 32
MESSAGE = PROOF_PREFIX + b"bounded-test-challenge:1:nonce"


def envelope_fixture(*, attributes=0x60072):
    """Schema-only envelope, deliberately not a loadable/signing TPM identity."""
    import base64

    def tlv(tag, body):
        return bytes((tag, len(body))) + body

    public = b"\x00\x0a\x00\x23\x00\x0b" + attributes.to_bytes(4, "big") + b"\x00\x00"
    der = tlv(
        0x30,
        tlv(6, b"\x67\x81\x05\x0a\x01\x03")
        + tlv(0xA0, b"\x01\x01\x01")
        + tlv(2, b"\x40\x00\x00\x01")
        + tlv(4, public)
        + tlv(4, b"\x00\x01x"),
    )
    return (
        b"-----BEGIN TSS2 PRIVATE KEY-----\n"
        + base64.b64encode(der)
        + b"\n-----END TSS2 PRIVATE KEY-----\n"
    )


def fixture(mode):
    return [sys.executable, str(HERE / "key_process_fixture.py"), mode, str(os.getpid())]


def alive(pid):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        api.OpenProcess.restype = wintypes.HANDLE
        api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = api.OpenProcess(0x100000, False, pid)
        if not handle:
            return False
        try:
            return api.WaitForSingleObject(handle, 0) == 258
        finally:
            api.CloseHandle(handle)
    path = Path(f"/proc/{pid}/stat")
    try:
        return path.read_text().rsplit(")", 1)[1].strip().split()[0] != "Z"
    except FileNotFoundError:
        return False


class ProcessTests(unittest.TestCase):
    def test_interrupted_or_unexpected_provider_failure_preserves_error_and_stops_reuse(self):
        for exception_type in (KeyboardInterrupt, SystemExit, RuntimeError):
            for operation in ("create", "public", "sign", "export-check", "delete"):
                with self.subTest(error=exception_type.__name__, operation=operation):
                    interruption = exception_type("test interruption")
                    client = ProviderClient()
                    arguments = {}
                    if operation in ("sign", "export-check", "delete"):
                        arguments["expected"] = "ab" * 32
                    if operation == "sign":
                        arguments["message"] = MESSAGE
                    with patch(
                        "maskproxy_device.keys.run_bounded", side_effect=interruption
                    ) as worker:
                        with self.assertRaises(exception_type) as result:
                            client.call(operation, ALIAS, **arguments)
                        self.assertIs(result.exception, interruption)
                        self.assertTrue(client.poisoned)
                        self.assertFalse(client.lock.locked())
                        self.error("key_client_unusable", lambda client=client: client.open(ALIAS))
                        self.assertEqual(worker.call_count, 1)

    def test_known_missing_or_exists_is_reusable_only_for_explicit_calls(self):
        for code, operation in (("device_key_missing", "public"), ("device_key_exists", "create")):
            client = ProviderClient()
            output = json.dumps({"v": 1, "ok": False, "code": code}).encode()
            with patch("maskproxy_device.keys.run_bounded", return_value=output) as worker:
                for _ in range(2):
                    self.error(
                        code,
                        lambda client=client, operation=operation: client.call(operation, ALIAS),
                    )
                    self.assertFalse(client.poisoned)
                    self.assertFalse(client.lock.locked())
                self.assertEqual(worker.call_count, 2)

    def test_envelope_requires_fixed_tpm_parent_and_sensitive_origin(self):
        validate_wrapped(envelope_fixture())
        for missing in (2, 0x10, 0x20):
            self.error(
                "key_not_protected",
                lambda missing=missing: validate_wrapped(
                    envelope_fixture(attributes=0x60072 & ~missing)
                ),
            )

    def error(self, code, action):
        with self.assertRaises(ClientError) as result:
            action()
        self.assertEqual(result.exception.code, code)
        self.assertNotIn("secret-sentinel", repr(result.exception))

    def test_private_pipe_roundtrip_and_larger_than_pipe_input(self):
        data = b"x" * MAX_INPUT
        self.assertEqual(run_bounded(fixture("echo"), data, timeout=3), data)

    def test_output_limit_kills_flood(self):
        self.error("key_operation_output", lambda: run_bounded(fixture("flood"), b"x", timeout=3))

    def test_hung_and_nonreading_worker_have_total_deadline(self):
        for mode in ("hang", "no-read"):
            start = time.monotonic()
            self.error(
                "key_operation_timeout",
                lambda mode=mode: run_bounded(fixture(mode), b"x" * MAX_INPUT, timeout=0.3),
            )
            self.assertLess(time.monotonic() - start, 2.5)

    def test_failed_child_does_not_expose_stderr(self):
        self.error("key_operation_failed", lambda: run_bounded(fixture("exit"), b"x", timeout=3))

    def test_bad_protocol_and_unknown_error_poison_client(self):
        for mode in ("bad-json", "bad-response", "unknown-error", "deep-response"):
            client = ProviderClient(_command=fixture(mode), timeout=3)
            self.error("invalid_key_response", lambda client=client: client.open(ALIAS))
            self.assertTrue(client.poisoned)
            self.error("key_client_unusable", lambda client=client: client.open(ALIAS))

    def test_timeout_and_flood_poison_client_no_new_workers(self):
        for mode, code in (("hang", "key_operation_timeout"), ("flood", "key_operation_output")):
            client = ProviderClient(_command=fixture(mode), timeout=0.3 if mode == "hang" else 3)
            self.error(code, lambda client=client: client.open(ALIAS))
            self.error("key_client_unusable", lambda client=client: client.open(ALIAS))

    def test_concurrent_client_request_is_refused(self):
        client = ProviderClient()
        client.lock.acquire()
        try:
            self.error("key_operation_busy", lambda client=client: client.open(ALIAS))
        finally:
            client.lock.release()

    def test_queued_caller_rechecks_poison_under_lock(self):
        client = ProviderClient()
        entered, resume = threading.Event(), threading.Event()
        real_lock = threading.Lock()
        errors = []

        class DelayedLock:
            def acquire(self, *, blocking):
                if threading.current_thread().name == "delayed-key-caller":
                    entered.set()
                    if not resume.wait(2):
                        raise AssertionError("Race boundary not released")
                return real_lock.acquire(blocking=blocking)

            def release(self):
                real_lock.release()

        client.lock = DelayedLock()

        def delayed_call():
            try:
                client.open(ALIAS)
            except ClientError as error:
                errors.append(error.code)

        with patch("maskproxy_device.keys.run_bounded", return_value=b"invalid-json") as worker:
            thread = threading.Thread(target=delayed_call, name="delayed-key-caller")
            thread.start()
            try:
                self.assertTrue(entered.wait(2))
                self.error("invalid_key_response", lambda: client.open(ALIAS))
            finally:
                resume.set()
                thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, ["key_client_unusable"])
            self.assertEqual(worker.call_count, 1)

    def test_invalid_alias_operation_and_message_never_spawn(self):
        for alias in (None, "", "maskproxy-device-v1-" + "A" * 64, "../" + ALIAS, ALIAS + "\n"):
            self.error("invalid_key_request", lambda alias=alias: validate_alias(alias))
        for message in (
            b"arbitrary",
            PROOF_PREFIX,
            PROOF_PREFIX + b"x\ny",
            PROOF_PREFIX + b"a" * 4097,
        ):
            self.error("invalid_key_request", lambda message=message: validate_message(message))
        validate_message(MESSAGE)
        self.error("invalid_key_request", lambda: ProviderClient().call("unknown", ALIAS))
        self.error(
            "invalid_key_request", lambda: run_bounded(fixture("echo"), b"a" * (MAX_INPUT + 1))
        )

    def test_environment_has_no_provider_or_python_injection(self):
        for name in ("PYTHONPATH", "LD_PRELOAD", "OPENSSL_MODULES", "TPM2OPENSSL_PARENT_AUTH"):
            old = os.environ.get(name)
            try:
                os.environ[name] = "secret-sentinel"
                self.assertNotIn(name, clean_environment())
            finally:
                if old is None:
                    del os.environ[name]
                else:
                    os.environ[name] = old

    def test_timeout_stops_worker_and_its_owned_grandchild(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pid"
            self.error(
                "key_operation_timeout",
                lambda: run_bounded(
                    fixture("spawn-wait"), json.dumps({"path": str(path)}).encode(), timeout=1
                ),
            )
            self.assertTrue(path.exists(), "Grandchild boundary was not reached")
            pid = int(path.read_text())
            deadline = time.monotonic() + 2
            while alive(pid) and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertFalse(alive(pid))

    def test_real_worker_eof_does_not_create_any_key(self):
        command = [
            sys.executable,
            "-I",
            str(HERE / "maskproxy_device/key_worker.py"),
            str(os.getpid()),
        ]
        self.error("key_operation_failed", lambda: run_bounded(command, b"", timeout=3))

    def test_single_tss2_envelope_rejects_software_key_and_extra_pem(self):
        key = ec.generate_private_key(ec.SECP256R1())
        software = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fake = b"-----BEGIN TSS2 PRIVATE KEY-----\nAA==\n-----END TSS2 PRIVATE KEY-----\n"
        for blob in (
            fake,
            fake + software,
            software.replace(b"PRIVATE KEY", b"TSS2 PRIVATE KEY"),
            software,
        ):
            self.error("key_not_protected", lambda blob=blob: validate_wrapped(blob))

    def test_parent_death_stops_owned_worker_without_python_finally(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pid"
            driver = subprocess.Popen(
                [sys.executable, str(HERE / "key_process_fixture.py"), "driver", str(path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=clean_environment(),
                close_fds=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not path.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(path.exists(), "Provider worker was not reached")
                pid = int(path.read_text())
                self.assertTrue(alive(pid))
                driver.kill()
                driver.wait(timeout=2)
                deadline = time.monotonic() + 2
                while alive(pid) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertFalse(alive(pid))
            finally:
                if driver.poll() is None:
                    driver.kill()
                    driver.wait(timeout=2)


class WorkerOwnershipTests(unittest.TestCase):
    def capture(self):
        owned = []
        start = worker_module.BoundedWorker.start

        def record(owner, *args, **kwargs):
            owned.append(owner)
            return start(owner, *args, **kwargs)

        return owned, patch.object(worker_module.BoundedWorker, "start", record)

    def test_success_returns_only_after_owned_process_and_pipes_close(self):
        owned, record = self.capture()
        with record:
            self.assertEqual(
                run_bounded(fixture("echo"), b"owned-output", timeout=3), b"owned-output"
            )
        self.assertEqual(len(owned), 1)
        self.assertTrue(owned[0].closed)
        self.assertTrue(owned[0].exit_confirmed)
        for name in ("stdin", "stdout"):
            stream = getattr(owned[0].process, name)
            self.assertTrue(stream is None or stream.closed)

    def test_close_failure_never_returns_buffered_success_and_keeps_retry_owner(self):
        owned, record = self.capture()
        try:
            with (
                record,
                patch.object(worker_module.BoundedWorker, "close", side_effect=OSError("refused")),
                self.assertRaises(ClientError) as result,
            ):
                run_bounded(fixture("echo"), b"must-not-return", timeout=3)
            self.assertEqual(result.exception.code, "key_operation_failed")
            self.assertIs(result.exception.cleanup_owner, owned[0])
            self.assertFalse(owned[0].closed)
        finally:
            for owner in owned:
                owner.close()
        self.assertTrue(owned[0].closed)

    def test_cancellation_identity_survives_cleanup_refusal_and_exact_retry(self):
        from test_vpn_process import Watch

        owned, record = self.capture()
        original = KeyboardInterrupt()
        watch = None
        try:
            with (
                record,
                patch.object(worker_module.BoundedWorker, "poll", side_effect=original),
                patch.object(worker_module.BoundedWorker, "close", side_effect=OSError("refused")),
                self.assertRaises(KeyboardInterrupt) as result,
            ):
                run_bounded(fixture("hang"), b"owned", timeout=3)
            self.assertIs(result.exception, original)
            self.assertIs(original.cleanup_owner, owned[0])
            watch = Watch(owned[0].process.pid)
            self.assertFalse(watch.exited())
            owned[0].close()
            self.assertTrue(watch.exited())
        finally:
            for owner in owned:
                owner.close()
            if watch is not None:
                watch.close()

    def test_close_return_without_confirmed_closed_state_is_not_success(self):
        owned, record = self.capture()
        try:
            with (
                record,
                patch.object(worker_module.BoundedWorker, "close", return_value=None),
                self.assertRaises(ClientError) as result,
            ):
                run_bounded(fixture("echo"), b"must-not-return", timeout=3)
            self.assertEqual(result.exception.code, "key_operation_failed")
            self.assertIs(result.exception.cleanup_owner, owned[0])
            self.assertFalse(owned[0].closed)
        finally:
            for owner in owned:
                owner.close()

    @unittest.skipUnless(os.name == "nt", "Actual native Windows Job close BOOL")
    def test_native_job_close_bool_failure_retains_actual_handle_and_refuses_success(self):
        import ctypes
        from ctypes import wintypes as w

        owned, record = self.capture()
        start = worker_module.BoundedWorker.start
        natives = []

        class Refusal:
            def __init__(self, native, handle):
                self.native, self.handle = native, handle

            def __getattr__(self, name):
                return getattr(self.native, name)

            def CloseHandle(self, handle):
                if handle == self.handle:
                    ctypes.set_last_error(5)
                    return 0
                return self.native.CloseHandle(handle)

        def refuse(owner, *args, **kwargs):
            start(owner, *args, **kwargs)
            owned.append(owner)
            native = owner.process.api
            natives.append(native)
            owner.process.api = Refusal(native, owner.process.job)

        try:
            with (
                patch.object(worker_module.BoundedWorker, "start", refuse),
                self.assertRaises(ClientError) as result,
            ):
                run_bounded(fixture("echo"), b"must-not-return", timeout=3)
            owner = owned[0]
            self.assertIs(result.exception.cleanup_owner, owner)
            self.assertFalse(owner.closed)
            self.assertIsNotNone(owner.process.job)
            natives[0].GetHandleInformation.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
            natives[0].GetHandleInformation.restype = w.BOOL
            self.assertTrue(
                natives[0].GetHandleInformation(owner.process.job, ctypes.byref(w.DWORD()))
            )
        finally:
            for owner, native in zip(owned, natives, strict=True):
                owner.process.api = native
                owner.close()
        self.assertTrue(owner.closed)

    @unittest.skipIf(os.name == "nt", "Actual POSIX group ownership")
    def test_kill_refusal_preserves_timeout_and_live_exact_child_until_retry(self):
        from test_vpn_process import Watch

        owned, record = self.capture()
        watch = None
        try:
            with (
                record,
                patch.object(worker_module.os, "killpg", side_effect=PermissionError("refused")),
                self.assertRaises(ClientError) as result,
            ):
                run_bounded(fixture("hang"), b"owned", timeout=0.3)
            self.assertEqual(result.exception.code, "key_operation_timeout")
            self.assertIs(result.exception.cleanup_owner, owned[0])
            watch = Watch(owned[0].process.pid)
            self.assertFalse(watch.exited())
            owned[0].close()
            self.assertTrue(watch.wait())
        finally:
            for owner in owned:
                owner.close()
            if watch is not None:
                watch.close()

    @unittest.skipIf(os.name == "nt", "Actual POSIX unreaped child wait")
    def test_wait_timeout_refuses_buffered_success_and_retains_pipes_for_retry(self):
        owned, record = self.capture()
        try:
            with (
                record,
                patch.object(
                    subprocess.Popen, "wait", side_effect=subprocess.TimeoutExpired("fixture", 2)
                ),
                self.assertRaises(ClientError) as result,
            ):
                run_bounded(fixture("echo"), b"must-not-return", timeout=3)
            self.assertIs(result.exception.cleanup_owner, owned[0])
            self.assertFalse(owned[0].exit_confirmed)
            self.assertFalse(owned[0].process.stdout.closed)
        finally:
            for owner in owned:
                owner.close()
        self.assertTrue(owned[0].closed)

    @unittest.skipIf(os.name == "nt", "Actual POSIX external reaper")
    def test_external_reaper_prevents_any_numeric_process_group_signal(self):
        owner = worker_module.BoundedWorker()
        owner.start(fixture("echo"), pass_fds=(), death_guard=False)
        owner.process.stdin.close()
        owner.process.wait(timeout=3)
        try:
            with patch.object(worker_module.os, "killpg") as kill:
                with self.assertRaises(OSError):
                    owner.poll()
                with self.assertRaises(OSError):
                    owner.close()
                kill.assert_not_called()
            self.assertTrue(owner.ownership_lost)
            self.assertFalse(owner.closed)
        finally:
            owner.process.stdout.close()  # Explicit fixture pipe cleanup after proven wait.

    def test_real_worker_roundtrip_on_background_preparation_thread(self):
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(run_bounded, fixture("echo"), b"threaded", timeout=3)
            self.assertEqual(result.result(timeout=8), b"threaded")

    def test_cancellation_at_successful_spawn_keeps_exact_owner_before_replay(self):
        import signal

        from test_vpn_process import Watch

        watches = []
        original = KeyboardInterrupt()
        previous = signal.getsignal(signal.SIGINT)

        def cancel(_signum, _frame):
            raise original

        signal.signal(signal.SIGINT, cancel)
        if os.name == "nt":
            from maskproxy_device.vpn_process_windows import NativeWindowsProcess

            class InterruptedSpawn(NativeWindowsProcess):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    watches.append(Watch(self.pid))
                    signal.raise_signal(signal.SIGINT)

            fault = patch(
                "maskproxy_device.vpn_process_windows.NativeWindowsProcess", InterruptedSpawn
            )
        else:
            popen = subprocess.Popen

            def spawn(*args, **kwargs):
                process = popen(*args, **kwargs)
                watches.append(Watch(process.pid))
                signal.raise_signal(signal.SIGINT)
                return process

            fault = patch.object(worker_module.subprocess, "Popen", side_effect=spawn)
        try:
            with fault, self.assertRaises(KeyboardInterrupt) as result:
                run_bounded(fixture("hang"), b"owned", timeout=3)
            self.assertIs(result.exception, original)
            self.assertEqual(len(watches), 1)
            self.assertTrue(watches[0].wait())
        finally:
            signal.signal(signal.SIGINT, previous)
            for watch in watches:
                watch.close()


@unittest.skipIf(os.name == "nt", "POSIX storage and file-capability fixtures, not hardware")
class StorageTests(unittest.TestCase):
    def test_file_capability_binary_rejected_before_provider_command(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            directory.chmod(0o700)
            with (
                patch("os.getxattr", return_value=b"file-capability"),
                patch.object(TpmKey, "command") as command,
            ):
                with self.assertRaises(ClientError) as result:
                    TpmKey(ALIAS, directory, create=True)
                self.assertEqual(result.exception.code, "key_provider_unavailable")
                command.assert_not_called()

    def test_symlink_permissive_key_and_lock_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            directory.chmod(0o700)
            path, target = directory / (ALIAS + ".tss2"), directory / "target"
            target.write_bytes(envelope_fixture())
            target.chmod(0o600)
            path.symlink_to(target)
            with self.assertRaises(OSError):
                TpmKey(ALIAS, directory)
            path.unlink()
            path.write_bytes(envelope_fixture())
            path.chmod(0o644)
            with self.assertRaises(ClientError):
                TpmKey(ALIAS, directory)
            path.chmod(0o600)
            (directory / (ALIAS + ".lock")).chmod(0o644)
            with self.assertRaises(ClientError):
                TpmKey(ALIAS, directory)
            self.assertEqual(target.read_bytes(), envelope_fixture())

    def test_delete_and_same_alias_recreate_cannot_remove_the_new_key(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            directory.chmod(0o700)
            path = directory / (ALIAS + ".tss2")
            path.write_bytes(envelope_fixture())
            path.chmod(0o600)
            old = TpmKey(ALIAS, directory)
            entered, resume, second_started, second_done = (threading.Event() for _ in range(4))
            errors, new_inodes = [], []
            original = Path.lstat

            def gated_lstat(value, *args, **kwargs):
                result = original(value, *args, **kwargs)
                if value == path and threading.current_thread().name == "old-key-delete":
                    entered.set()
                    if not resume.wait(3):
                        raise AssertionError("Delete boundary not released")
                return result

            def first():
                try:
                    old.delete()
                except BaseException as error:
                    errors.append(type(error).__name__)
                finally:
                    old.close()

            def second():
                second_started.set()
                key = None
                try:
                    try:
                        key = TpmKey(ALIAS, directory)
                        key.delete()
                        key.close()
                        key = None
                    except ClientError as error:
                        if error.code != "device_key_missing":
                            raise
                    key = TpmKey(ALIAS, directory, create=True)
                    new_inodes.append(path.stat().st_ino)
                except BaseException as error:
                    errors.append(type(error).__name__)
                finally:
                    if key is not None:
                        key.close()
                    second_done.set()

            with (
                patch.object(Path, "lstat", gated_lstat),
                patch.object(TpmKey, "command", return_value=envelope_fixture()) as command,
            ):
                a = threading.Thread(target=first, name="old-key-delete")
                b = threading.Thread(target=second, name="new-key-create")
                a.start()
                try:
                    self.assertTrue(entered.wait(2))
                    b.start()
                    self.assertTrue(second_started.wait(2))
                    self.assertFalse(second_done.wait(0.1))
                    command.assert_not_called()
                finally:
                    resume.set()
                    a.join(timeout=3)
                    if b.ident is not None:
                        b.join(timeout=3)
                self.assertFalse(a.is_alive() or b.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(len(new_inodes), 1)
                self.assertTrue(path.exists())
                self.assertEqual(path.stat().st_ino, new_inodes[0])
                self.assertEqual(path.read_bytes(), envelope_fixture())
                self.assertTrue((directory / (ALIAS + ".lock")).exists())


@unittest.skipUnless(os.name == "nt", "Windows kernel namespace boundary, not hardware")
class WindowsBoundaryTests(unittest.TestCase):
    def test_device_mutex_is_a_global_kernel_object_across_login_sessions(self):
        import ctypes
        from ctypes import wintypes

        from maskproxy_device.cng import CngMutex

        class UnicodeString(ctypes.Structure):
            _fields_ = [
                ("length", wintypes.USHORT),
                ("maximum", wintypes.USHORT),
                ("buffer", ctypes.c_void_p),
            ]

        alias = "maskproxy-device-v1-" + secrets.token_hex(32)
        mutex = CngMutex(alias)
        try:
            query = ctypes.WinDLL("ntdll").NtQueryObject
            query.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                ctypes.c_void_p,
                wintypes.ULONG,
                ctypes.POINTER(wintypes.ULONG),
            ]
            query.restype = ctypes.c_long
            buffer, size = ctypes.create_string_buffer(4096), wintypes.ULONG()
            self.assertEqual(query(mutex.handle, 1, buffer, len(buffer), ctypes.byref(size)), 0)
            value = ctypes.cast(buffer, ctypes.POINTER(UnicodeString)).contents
            self.assertLessEqual(size.value, len(buffer))
            self.assertGreaterEqual(value.buffer, ctypes.addressof(buffer))
            self.assertLessEqual(
                value.buffer + value.length, ctypes.addressof(buffer) + len(buffer)
            )
            name = ctypes.wstring_at(value.buffer, value.length // 2)
            self.assertTrue(name.startswith("\\BaseNamedObjects\\"))
            self.assertNotIn("\\Sessions\\", name)
            self.assertTrue(name.endswith(alias))
        finally:
            mutex.close()


@unittest.skipUnless(
    HARDWARE, "Pass --hardware to require actual TPM; not hardware coverage by default"
)
class HardwareTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name).resolve()
        if os.name != "nt":
            self.directory.chmod(0o700)
        self.alias = "maskproxy-device-v1-" + secrets.token_hex(32)
        self.client = ProviderClient(None if os.name == "nt" else self.directory)
        self.key = None
        self.attempted_create = False

    def tearDown(self):
        try:
            if self.attempted_create:
                # New worker even if a previous client was poisoned; exact alias
                # and expected public fingerprint identify only this test's key.
                try:
                    cleanup = ProviderClient(None if os.name == "nt" else self.directory).open(
                        self.alias
                    )
                except ClientError as error:
                    if error.code == "device_key_missing":
                        return
                    raise
                if self.key is not None:
                    self.assertEqual(cleanup.fingerprint, self.key.fingerprint)
                cleanup.delete()
        finally:
            self.temporary.cleanup()

    def test_actual_hardware_persistence_signature_and_private_export_rejected(self):
        self.attempted_create = True
        self.key = self.client.create(self.alias)
        self.assertEqual(
            self.key.key_protection, "windows-tpm" if os.name == "nt" else "linux-tpm2"
        )
        first = self.key.sign(MESSAGE)
        public = serialization.load_pem_public_key(self.key.public_key_pem.encode())
        public.verify(first, MESSAGE, ec.ECDSA(hashes.SHA256()))
        reopened = ProviderClient(None if os.name == "nt" else self.directory).open(self.alias)
        self.assertEqual(reopened.fingerprint, self.key.fingerprint)
        public.verify(
            reopened.sign(MESSAGE + b"-fresh"), MESSAGE + b"-fresh", ec.ECDSA(hashes.SHA256())
        )
        self.assertTrue(reopened.export_rejected())
        with self.assertRaises(ClientError) as result:
            self.client.create(self.alias)
        self.assertEqual(result.exception.code, "device_key_exists")
        self.assertEqual(self.client.open(self.alias).fingerprint, self.key.fingerprint)

    def test_lost_create_reply_requires_explicit_open_not_replacement(self):
        from maskproxy_device.key_process import run_bounded as actual_worker

        observed = []

        def lose_reply(*args, **kwargs):
            output = actual_worker(*args, **kwargs)
            observed.append(json.loads(output)["public_key"])
            return b""

        self.attempted_create = True
        with patch("maskproxy_device.keys.run_bounded", side_effect=lose_reply):
            with self.assertRaises(ClientError) as result:
                self.client.create(self.alias)
            self.assertEqual(result.exception.code, "invalid_key_response")
        self.assertTrue(self.client.poisoned)
        self.key = ProviderClient(None if os.name == "nt" else self.directory).open(self.alias)
        self.assertEqual(self.key.public_key_pem, observed[0])
        with self.assertRaises(ClientError) as result:
            self.client.create(self.alias)
        self.assertEqual(result.exception.code, "key_client_unusable")

    def test_actual_concurrent_create_has_one_winner_and_same_persisted_key(self):
        self.attempted_create = True

        def claim():
            client = ProviderClient(None if os.name == "nt" else self.directory)
            try:
                return client.create(self.alias)
            except ClientError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: claim(), range(2)))
        keys = [item for item in outcomes if not isinstance(item, str)]
        self.assertEqual(len(keys), 1)
        self.key = keys[0]
        self.assertEqual(
            [item for item in outcomes if isinstance(item, str)], ["device_key_exists"]
        )
        self.assertEqual(
            ProviderClient(None if os.name == "nt" else self.directory)
            .open(self.alias)
            .fingerprint,
            self.key.fingerprint,
        )

    def test_missing_key_does_not_generate_replacement(self):
        for _ in range(2):
            with self.assertRaises(ClientError) as result:
                self.client.open(self.alias)
            self.assertEqual(result.exception.code, "device_key_missing")
        if os.name != "nt":
            self.assertFalse((self.directory / (self.alias + ".tss2")).exists())

    @unittest.skipIf(os.name == "nt", "Linux wrapped-key storage boundary")
    def test_corrupt_software_or_permissive_wrapped_file_never_replaced(self):
        path = self.directory / (self.alias + ".tss2")
        for blob, mode in (
            (b"corrupt", 0o600),
            (b"-----BEGIN TSS2 PRIVATE KEY-----\nbroken", 0o600),
            (b"corrupt", 0o644),
        ):
            path.write_bytes(blob)
            path.chmod(mode)
            before = hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaises(ClientError):
                ProviderClient(self.directory).open(self.alias)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)
            with self.assertRaises(ClientError) as result:
                ProviderClient(self.directory).create(self.alias)
            self.assertEqual(result.exception.code, "device_key_exists")

    @unittest.skipIf(os.name == "nt", "Linux wrapped-key storage boundary")
    def test_software_key_after_false_tss2_cannot_be_opened_as_hardware(self):
        path = self.directory / (self.alias + ".tss2")
        software = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fake = b"-----BEGIN TSS2 PRIVATE KEY-----\nAA==\n-----END TSS2 PRIVATE KEY-----\n"
        for blob in (fake + software, software.replace(b"PRIVATE KEY", b"TSS2 PRIVATE KEY")):
            path.write_bytes(blob)
            path.chmod(0o600)
            before = path.read_bytes()
            with self.assertRaises(ClientError) as result:
                ProviderClient(self.directory).open(self.alias)
            self.assertEqual(result.exception.code, "key_not_protected")
            self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
