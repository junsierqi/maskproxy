"""Real Linux process/pidfd boundaries; spawned sleepers are explicit fixtures."""

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

if sys.platform == "linux":
    from lifecycle import parent_death_guard, process_identity, secure_binary, terminate_record


def helper():
    if len(sys.argv) < 2:
        return False
    if sys.argv[1] == "--sleeper":
        time.sleep(60)
    elif sys.argv[1] == "--guard-parent":
        parent = os.getpid()
        child = subprocess.Popen(
            [sys.executable, __file__, "--sleeper"],
            preexec_fn=lambda: parent_death_guard(parent),
        )
        # Publish PID to test observer before the simulated durable journal.
        Path(sys.argv[2]).write_text(str(child.pid))
        time.sleep(60)
    else:
        return False
    return True


@unittest.skipUnless(sys.platform == "linux", "Linux pidfd and parent-death protection required")
class LifecycleTests(unittest.TestCase):
    def child(self):
        child = subprocess.Popen([sys.executable, __file__, "--sleeper"])

        def cleanup():
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)

        self.addCleanup(cleanup)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            identity = process_identity(child.pid)
            if identity and "--sleeper" in identity["argv"]:
                return child, identity
            time.sleep(0.01)
        self.fail("Fixture did not exec")

    def test_same_pidfd_confirms_exit_of_stopped_owned_process(self):
        child, identity = self.child()
        child.send_signal(signal.SIGSTOP)
        terminate_record(identity)
        self.assertEqual(child.wait(timeout=2), -signal.SIGKILL)

    def test_pid_reuse_start_identity_mismatch_never_signals_replacement(self):
        child, identity = self.child()
        terminate_record(identity | {"start_ticks": str(int(identity["start_ticks"]) + 1)})
        self.assertIsNone(child.poll())

    def test_same_task_changed_ownership_or_argv_refuses_signal(self):
        child, identity = self.child()
        for change in (dict(uid=identity["uid"] + 1), dict(argv=["unrelated"])):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                terminate_record(identity | change)
            self.assertIsNone(child.poll())

    def test_already_exited_process_has_no_live_identity(self):
        child, identity = self.child()
        child.kill()
        child.wait(timeout=2)
        self.assertIsNone(process_identity(child.pid))
        terminate_record(identity)

    def test_parent_death_before_journal_still_kills_exec_child(self):
        with tempfile.TemporaryDirectory(prefix="maskproxy-parentdeath-") as folder:
            marker = Path(folder) / "pid"
            parent = subprocess.Popen([sys.executable, __file__, "--guard-parent", str(marker)])
            try:
                end = time.monotonic() + 3
                while not marker.exists() and time.monotonic() < end:
                    time.sleep(0.01)
                self.assertTrue(marker.exists())
                pid = int(marker.read_text())
                self.assertIsNotNone(process_identity(pid))
                parent.kill()
                parent.wait(timeout=2)
                end = time.monotonic() + 3
                while process_identity(pid) is not None and time.monotonic() < end:
                    time.sleep(0.01)
                self.assertIsNone(process_identity(pid))
            finally:
                if parent.poll() is None:
                    parent.kill()
                parent.wait(timeout=2)

    def test_prctl_failure_or_already_changed_parent_aborts_child(self):
        changed_parent = (
            "from lifecycle import parent_death_guard; parent_death_guard(-1); raise SystemExit(99)"
        )
        failed_prctl = (
            "import lifecycle,os; "
            "lifecycle._LIBC=type('FailureFixture',(),{'prctl':staticmethod(lambda *args:-1)})(); "
            "lifecycle.parent_death_guard(os.getppid()); raise SystemExit(99)"
        )
        for code in (changed_parent, failed_prctl):
            with self.subTest(code=code):
                result = subprocess.run(
                    [sys.executable, "-c", code], cwd=Path(__file__).parent, timeout=3
                )
                self.assertEqual(result.returncode, 126)

    def test_secure_openvpn_binary_and_file_capability_rejection(self):
        self.assertTrue(Path(secure_binary()).is_file())
        with patch("lifecycle.os.getxattr", return_value=b"capabilities"):
            with self.assertRaises(RuntimeError):
                secure_binary()


if __name__ == "__main__" and not helper():
    unittest.main(verbosity=2)
