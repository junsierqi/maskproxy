"""Real cooperating process locks; owner exit is not VPN daemon death proof."""

import ctypes
import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.session_lock import SessionLock
from test_state import windows_environment_safe

IDENTITY = "ab" * 32
OTHER = "cd" * 32


class InputTests(unittest.TestCase):
    def test_invalid_identity_is_refused_before_directory_or_native_calls(self):
        with patch("maskproxy_device.session_lock.private_directory") as directory:
            for value in (None, 4, b"a" * 64, "a" * 63, "A" * 64, "../" + "a" * 64):
                with self.assertRaises(ClientError) as result:
                    SessionLock("unused", value)
                self.assertEqual(result.exception.code, "invalid_session_lock")
            directory.assert_not_called()

    def test_unsafe_missing_directory_is_not_created_or_repaired(self):
        with tempfile.TemporaryDirectory(prefix="maskproxy-no-lock-root-") as temp:
            target = Path(temp).resolve() / "missing"
            with self.assertRaises(ClientError) as result:
                SessionLock(target, IDENTITY)
            self.assertEqual(result.exception.code, "unsafe_session_lock")
            self.assertFalse(target.exists())


class LockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name == "nt" and not windows_environment_safe():
            raise unittest.SkipTest("Existing host profile/temp is unsafe; no ACL repair")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-session-lock-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.directory = private_directory(self.root / "private", create=True)
        self.path = self.directory / (IDENTITY + ".session.lock")
        self.children = []
        self.addCleanup(self.stop_children)

    def lock(self, identity=IDENTITY):
        result = SessionLock(self.directory, identity)
        self.addCleanup(result.close)
        return result

    def assert_code(self, code, action):
        with self.assertRaises(ClientError) as result:
            action()
        self.assertEqual(result.exception.code, code)

    def start_child(self, identity=IDENTITY):
        process = subprocess.Popen(
            [sys._base_executable, str(Path(__file__).with_name("session_lock_fixture.py"))],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.children.append(process)
        process.stdin.write(
            json.dumps(
                {
                    "directory": str(self.directory),
                    "identity": identity,
                    "go": str(self.root / "go"),
                    "release": str(self.root / "release"),
                }
            ).encode()
        )
        process.stdin.close()
        process.stdin = None
        os.set_blocking(process.stdout.fileno(), False)
        return process

    def status(self, process):
        output, deadline = bytearray(), time.monotonic() + 8
        while b"\n" not in output:
            if time.monotonic() >= deadline:
                self.fail("Owned fixture status deadline exceeded")
            try:
                chunk = os.read(process.stdout.fileno(), 256)
                if not chunk:
                    self.fail("Owned fixture exited before its status")
                output.extend(chunk)
                self.assertLessEqual(len(output), 256)
            except BlockingIOError:
                time.sleep(0.01)
        result = json.loads(output)
        self.assertEqual(result["pid"], process.pid)
        return result["status"]

    def stop_children(self):
        for process in self.children:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    def test_same_identity_busy_different_identity_and_closed_object_terminal(self):
        first = self.lock()
        started = time.monotonic()
        self.assert_code("session_busy", lambda: self.lock())
        self.assertLess(time.monotonic() - started, 2)
        with self.lock(OTHER):
            pass
        inode = self.path.stat().st_ino
        first.close()
        first.close()
        self.assert_code("unsafe_session_lock", first.__enter__)
        with self.lock():
            self.assertEqual(self.path.stat().st_ino, inode)
            self.assertEqual(self.path.stat().st_size, 0)

    def test_six_independent_contenders_have_exactly_one_winner(self):
        processes = [self.start_child() for _ in range(6)]
        (self.root / "go").touch()
        statuses = [self.status(process) for process in processes]
        self.assertEqual(statuses.count("acquired"), 1)
        self.assertEqual(statuses.count("session_busy"), 5)
        inode = self.path.stat().st_ino
        (self.root / "release").touch()
        for process in processes:
            self.assertEqual(process.wait(timeout=5), 0)
        with self.lock():
            self.assertEqual(self.path.stat().st_ino, inode)

    def test_different_identities_in_independent_children_do_not_block(self):
        processes = [self.start_child(identity) for identity in (IDENTITY, OTHER)]
        (self.root / "go").touch()
        self.assertEqual([self.status(process) for process in processes], ["acquired", "acquired"])
        (self.root / "release").touch()
        for process in processes:
            self.assertEqual(process.wait(timeout=5), 0)

    def test_owner_process_death_releases_lock_without_removing_file(self):
        process = self.start_child()
        (self.root / "go").touch()
        self.assertEqual(self.status(process), "acquired")
        inode = self.path.stat().st_ino
        self.assert_code("session_busy", lambda: self.lock())
        process.kill()
        process.wait(timeout=5)
        with self.lock():
            self.assertEqual(self.path.stat().st_ino, inode)
        # This fixture owns no VPN child: lock release alone proves only the lock.

    def test_nonempty_hardlinked_and_directory_files_refused_without_repair(self):
        with self.lock():
            pass
        self.path.write_bytes(b"untrusted-fixture")
        self.assert_code("unsafe_session_lock", lambda: self.lock())
        self.assertEqual(self.path.read_bytes(), b"untrusted-fixture")
        self.path.write_bytes(b"")  # Explicit test fixture reset, product never truncates.
        link = self.directory / "link"
        os.link(self.path, link)
        self.assert_code("unsafe_session_lock", lambda: self.lock())
        link.unlink()
        self.path.unlink()
        self.path.mkdir()
        self.assert_code("unsafe_session_lock", lambda: self.lock())

    @unittest.skipIf(os.name == "nt", "Linux file ownership/mode/nofollow policy")
    def test_posix_permissions_symlink_and_fifo_refused(self):
        with self.lock():
            pass
        self.path.chmod(0o644)
        self.assert_code("unsafe_session_lock", lambda: self.lock())
        self.path.chmod(0o600)
        target = self.directory / "target"
        self.path.rename(target)
        self.path.symlink_to(target)
        self.assert_code("unsafe_session_lock", lambda: self.lock())
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        self.assert_code("unsafe_session_lock", lambda: self.lock())
        self.assertEqual(target.stat().st_size, 0)

    @unittest.skipIf(os.name == "nt", "Linux acquisition/close signal boundaries")
    def test_posix_open_and_close_sigint_retire_exact_owned_descriptor(self):
        native_open, opened = os.open, []

        def interrupted_open(*args, **kwargs):
            descriptor = native_open(*args, **kwargs)
            opened.append(descriptor)
            signal.raise_signal(signal.SIGINT)
            return descriptor

        with patch("maskproxy_device.session_lock.os.open", side_effect=interrupted_open):
            with self.assertRaises(KeyboardInterrupt):
                self.lock()
        with self.assertRaises(OSError) as result:
            os.fstat(opened[0])
        self.assertEqual(result.exception.errno, errno.EBADF)
        lock = self.lock()
        descriptor, native_close = lock.fd, os.close

        def interrupted_close(value):
            native_close(value)
            signal.raise_signal(signal.SIGINT)

        with patch("maskproxy_device.session_lock.os.close", side_effect=interrupted_close):
            with self.assertRaises(KeyboardInterrupt):
                lock.close()
        self.assertTrue(lock.closed)
        self.assertIsNone(lock.fd)
        with self.assertRaises(OSError) as result:
            os.fstat(descriptor)
        self.assertEqual(result.exception.errno, errno.EBADF)
        self.assert_code("unsafe_session_lock", lock.__enter__)
        with self.lock():
            pass
        failed = self.lock()
        released, native_close = failed.fd, os.close

        def close_error(value):
            native_close(value)
            raise OSError(errno.EIO, "controlled close result")

        with patch("maskproxy_device.session_lock.os.close", side_effect=close_error):
            self.assert_code("unsafe_session_lock", failed.close)
        other = os.open(self.root / "other", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        try:
            self.assertEqual(other, released)
            failed.close()
            self.assertTrue(os.fstat(other))
        finally:
            native_close(other)

    @unittest.skipUnless(os.name == "nt", "Windows file DACL negative")
    def test_windows_foreign_file_read_ace_is_refused(self):
        with self.lock():
            pass
        executable = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        subprocess.run(
            [str(executable), str(self.path), "/grant", "*S-1-1-0:R"],
            check=True,
            capture_output=True,
            timeout=5,
        )
        self.assert_code("unsafe_session_lock", lambda: self.lock())

    @unittest.skipUnless(os.name == "nt", "Windows close failure and native SIGINT boundary")
    def test_windows_close_is_terminal_and_uses_correct_native_ownership(self):
        lock = self.lock()
        api, handle = lock.native.api, lock.native.handle
        with patch.object(api, "CloseHandle", return_value=False):
            self.assert_code("unsafe_session_lock", lock.close)
        self.assertFalse(lock.closed)
        self.assert_code("unsafe_session_lock", lock.__enter__)
        flags = ctypes.wintypes.DWORD()
        self.assertTrue(api.GetHandleInformation(handle, ctypes.byref(flags)))
        lock.close()
        self.assertTrue(lock.closed)
        lock = self.lock()
        api, close = lock.native.api, lock.native.api.CloseHandle

        def interrupted(handle):
            result = close(handle)
            signal.raise_signal(signal.SIGINT)
            return result

        with patch.object(api, "CloseHandle", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                lock.close()
        self.assertTrue(lock.closed)
        self.assertIsNone(lock.native)
        with self.lock():
            pass

    @unittest.skipUnless(os.name == "nt", "Windows native acquisition/registration SIGINT")
    def test_windows_native_acquisition_and_parent_registration_are_cancel_safe(self):
        from maskproxy_device import session_lock_windows as native_module

        probe = self.lock()
        api, create = probe.native.api, probe.native.api.CreateFileW
        probe.close()
        opened = []
        native_library = ctypes.WinDLL

        def library(name, *args, **kwargs):
            return api if name == "kernel32" else native_library(name, *args, **kwargs)

        def interrupted(*args):
            handle = create(*args)
            opened.append(handle)
            signal.raise_signal(signal.SIGINT)
            return handle

        with (
            patch.object(native_module.ctypes, "WinDLL", side_effect=library),
            patch.object(api, "CreateFileW", side_effect=interrupted),
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.lock()
        flags = ctypes.wintypes.DWORD()
        self.assertFalse(api.GetHandleInformation(opened[0], ctypes.byref(flags)))
        self.assertEqual(ctypes.get_last_error(), 6)
        original = native_module.NativeSessionLock

        def completed(*args):
            native = original(*args)
            signal.raise_signal(signal.SIGINT)
            return native

        with patch.object(native_module, "NativeSessionLock", side_effect=completed):
            with self.assertRaises(KeyboardInterrupt):
                self.lock()
        with self.lock():
            pass


if __name__ == "__main__":
    unittest.main()
