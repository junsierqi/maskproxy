import errno
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from maskproxy_manager import private_files
from maskproxy_manager import settings as defaults

ROOT = Path(__file__).resolve().parents[3]


class PrivateSecretTests(SimpleTestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="maskproxy-secret-")
        self.addCleanup(self.folder.cleanup)
        self.directory = Path(self.folder.name)
        self.path = self.directory / "control.secret-key"

    def test_complete_private_key_is_persistent_and_existing_key_never_rotates(self):
        key = private_files.load_or_create_secret(self.path)
        self.assertGreaterEqual(len(key), 32)
        self.assertEqual(private_files.load_or_create_secret(self.path), key)
        self.assertEqual(self.path.read_text(), key)
        self.assertEqual(list(self.directory.iterdir()), [self.path])
        if os.name != "nt":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        existing = "existing deployment identity must stay unchanged 123456"
        self.path.write_text(existing + "\n")
        self.assertEqual(private_files.load_or_create_secret(self.path), existing)
        self.assertEqual(self.path.read_text(), existing + "\n")

    def test_disk_write_sync_failure_publishes_nothing_and_recovery_retries(self):
        with patch.object(private_files.os, "fsync", side_effect=OSError(errno.ENOSPC, "test")):
            with self.assertRaises(OSError):
                private_files.load_or_create_secret(self.path)
        self.assertFalse(self.path.exists())
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertGreaterEqual(len(private_files.load_or_create_secret(self.path)), 32)

    def test_failed_atomic_publication_does_not_leave_final_or_temporary_key(self):
        with patch.object(private_files.os, "link", side_effect=PermissionError("test")):
            with self.assertRaises(PermissionError):
                private_files.load_or_create_secret(self.path)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertGreaterEqual(len(private_files.load_or_create_secret(self.path)), 32)

    def test_invalid_existing_bytes_are_rejected_without_overwrite(self):
        for raw in (b"", b"short", b"\xff" * 64, b"a" * 4097):
            with self.subTest(length=len(raw)):
                self.path.write_bytes(raw)
                with self.assertRaisesMessage(ValueError, "restore its private backup"):
                    private_files.load_or_create_secret(self.path)
                self.assertEqual(self.path.read_bytes(), raw)

    def test_directory_and_symlink_are_not_followed_or_replaced(self):
        self.path.mkdir()
        with self.assertRaises(ValueError):
            private_files.load_or_create_secret(self.path)
        self.path.rmdir()
        target = self.directory / "unrelated"
        target.write_text("unrelated file remains untouched")
        try:
            self.path.symlink_to(target)
        except OSError:
            self.skipTest("Symlink creation unavailable to this Windows test account")
        with self.assertRaises(ValueError):
            private_files.load_or_create_secret(self.path)
        self.assertEqual(target.read_text(), "unrelated file remains untouched")
        self.assertTrue(self.path.is_symlink())

    def test_concurrent_fresh_processes_observe_one_complete_winner(self):
        script = (
            "import hashlib,sys;sys.path.insert(0,sys.argv[1]);"
            "from maskproxy_manager.private_files import load_or_create_secret;"
            "key=load_or_create_secret(sys.argv[2]);"
            "assert len(key)>=32;print(hashlib.sha256(key.encode()).hexdigest())"
        )
        processes = []
        try:
            for _ in range(8):
                processes.append(
                    subprocess.Popen(
                        [sys.executable, "-c", script, str(ROOT / "manager"), str(self.path)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                )
            fingerprints = []
            for process in processes:
                output, error = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 0, error)
                fingerprints.append(output.strip())
            self.assertEqual(len(set(fingerprints)), 1)
            self.assertEqual(fingerprints[0], hashlib.sha256(self.path.read_bytes()).hexdigest())
            self.assertEqual(list(self.directory.iterdir()), [self.path])
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=5)

    def test_explicit_environment_override_does_not_touch_persistent_file(self):
        self.path.write_bytes(b"")
        with (
            patch.object(defaults, "DATA_DIR", self.directory),
            patch.dict(os.environ, {"MASKPROXY_SECRET_KEY": "explicit test environment override"}),
        ):
            self.assertEqual(defaults.load_secret_key(), "explicit test environment override")
        self.assertEqual(self.path.read_bytes(), b"")
