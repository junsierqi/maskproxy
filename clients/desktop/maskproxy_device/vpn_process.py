"""Owned child lifecycle only; caller must verify executable and VPN arguments."""

import os
import signal
import subprocess
import threading
import time
from pathlib import Path

from .errors import ClientError
from .key_process import clean_environment, parent_death


def fail(code="vpn_process_failed"):
    messages = {
        "vpn_process_failed": "The protected client process could not continue.",
        "invalid_vpn_process": "Use a verified client executable and bounded private input.",
        "vpn_process_timeout": "The client process did not complete its operation in time.",
        "vpn_process_output": "The client process did not produce a valid bounded result.",
    }
    raise ClientError(code, messages[code]) from None


def single_threaded():
    if threading.current_thread() is not threading.main_thread() or threading.active_count() != 1:
        return False
    if os.name != "nt":
        try:
            # C libraries can create pthreads absent from threading._active;
            # preexec must not run merely because Python sees one thread.
            return len(tuple(Path("/proc/self/task").iterdir())) == 1
        except OSError:
            return False
    return True


class GuardedProcess:
    def __init__(self, command, *, capture_output=False):
        self.process, self.closed, self.closing = None, False, False
        self.pid, self.exit_confirmed, self.ownership_lost = None, False, False
        self.capture_output = capture_output
        self.lock = threading.Lock()
        if (
            type(capture_output) is not bool
            or (os.name == "nt" and capture_output)
            or not isinstance(command, (list, tuple))
            or not 1 <= len(command) <= 64
            or any(not isinstance(x, str) or not x or len(x) > 4096 or "\0" in x for x in command)
            or sum(len(x) for x in command) > 16384
            or not Path(command[0]).is_absolute()
            or not single_threaded()
            or (os.name != "nt" and signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL)
        ):
            fail("invalid_vpn_process")
        try:
            if os.name == "nt":
                from .vpn_process_windows import NativeWindowsProcess

                pending = []
                previous = signal.getsignal(signal.SIGINT)
                signal.signal(signal.SIGINT, lambda *_args: pending.append(True))
                try:
                    environment = clean_environment()
                    environment["OPENSSL_CONF"] = "NUL"
                    self.process = NativeWindowsProcess(command, environment)
                finally:
                    signal.signal(signal.SIGINT, previous)
                if pending:
                    if callable(previous):
                        previous(signal.SIGINT, None)
                    elif previous == signal.SIG_DFL:
                        signal.raise_signal(signal.SIGINT)
            else:
                parent = os.getpid()
                old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})

                def before_exec():
                    parent_death(parent)
                    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)

                try:
                    self.process = subprocess.Popen(
                        command,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE if capture_output else subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        close_fds=True,
                        bufsize=0,
                        env=clean_environment(),
                        cwd=str(Path(command[0]).parent),
                        start_new_session=True,
                        preexec_fn=before_exec,
                    )
                finally:
                    # Deliver cancellation only after ownership was stored;
                    # Popen otherwise can raise while losing its live child.
                    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
            self.pid = self.process.pid
            os.set_blocking(self.process.stdin.fileno(), False)
            if capture_output:
                os.set_blocking(self.process.stdout.fileno(), False)
        except BaseException as error:
            if os.name == "nt" and self.process is None:
                owner = getattr(error, "cleanup_owner", None)
                if owner is not None and isinstance(owner, NativeWindowsProcess):
                    self.process, self.pid = owner, owner.pid
            self._cleanup_error(error)
            raise self._error(error) from None

    def poll(self):
        with self.lock:
            if self.closed or self.closing:
                fail()
            return self._poll()

    def _poll(self):
        if os.name == "nt":
            return self.process.poll()
        # Preserve the leader until close can kill its original process group.
        # Popen.poll would reap it and permit numeric PID/group reuse.
        try:
            result = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            fail()  # an external reaper violated ownership; never signal the PID
        if result is None:
            return None
        return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status

    def write_input(self, data, *, timeout=5):
        if (
            not isinstance(data, bytes)
            or not 0 < len(data) <= 256 * 1024
            or type(timeout) not in (int, float)
            or not 0 < timeout <= 10
        ):
            fail("invalid_vpn_process")
        with self.lock:
            if self.closed or self.closing or self.process.stdin is None:
                fail()
            deadline, offset = time.monotonic() + timeout, 0
            try:
                while offset < len(data):
                    if time.monotonic() >= deadline:
                        fail("vpn_process_timeout")
                    if self._poll() is not None:
                        fail()
                    try:
                        count = os.write(self.process.stdin.fileno(), data[offset : offset + 512])
                        if count <= 0:
                            fail()
                        offset += count
                    except BlockingIOError:
                        time.sleep(0.01)
                self.process.stdin.close()
                self.process.stdin = None
            except BaseException as error:
                self._cleanup_error(error)
                raise self._error(error) from None

    def read_output(self, *, timeout=5):
        """Linux public version probe only; terminal EOF plus exit0, max16KiB."""
        if type(timeout) not in (int, float) or not 0 < timeout <= 5:
            fail("invalid_vpn_process")
        with self.lock:
            if self.closed or self.closing or not self.capture_output:
                fail("invalid_vpn_process")
            deadline, output, eof = time.monotonic() + timeout, bytearray(), False
            try:
                while True:
                    if time.monotonic() >= deadline:
                        fail("vpn_process_timeout")
                    if not eof:
                        try:
                            chunk = os.read(self.process.stdout.fileno(), 4096)
                            if chunk:
                                output.extend(chunk)
                                if len(output) > 16384:
                                    fail("vpn_process_output")
                            else:
                                eof = True
                        except BlockingIOError:
                            pass
                    result = self._poll()
                    if result is not None:
                        if result != 0:
                            fail("vpn_process_output")
                        if eof:
                            self._close()
                            return bytes(output)
                    time.sleep(0.005)
            except BaseException as error:
                self._cleanup_error(error)
                raise self._error(error, "vpn_process_output") from None

    def _error(self, error, code="vpn_process_failed"):
        if isinstance(error, (OSError, ValueError, subprocess.SubprocessError)):
            error = ClientError(code, "The protected client process could not continue.")
        if not self.closed:
            error.cleanup_owner = self
        return error

    def _cleanup_error(self, error):
        try:
            self._close()
        except BaseException:
            error.add_note("Protected client process cleanup could not be confirmed.")
        if not self.closed:
            error.cleanup_owner = self

    def _close(self):
        if self.closed:
            return
        self.closing = True
        if self.process is None:
            self.exit_confirmed = self.closed = True
            return
        if os.name == "nt":
            try:
                self.process.close()
            finally:
                self.exit_confirmed = self.process.exit_confirmed
                self.closed = self.process.closed
            return
        # Do not signal a PID after another reaper has destroyed our ownership.
        if self.ownership_lost:
            fail()
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        try:
            if not self.exit_confirmed:
                try:
                    os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    self.ownership_lost = True
                    fail()
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait(timeout=5)
                self.exit_confirmed = True
            first = None
            for name in ("stdin", "stdout"):
                stream = getattr(self.process, name)
                if stream is None or stream.closed:
                    continue
                try:
                    stream.close()
                except BaseException as error:
                    if first is None:
                        first = error
            self.closed = self.exit_confirmed and all(
                stream is None or stream.closed
                for stream in (self.process.stdin, self.process.stdout)
            )
            if first is not None:
                raise first
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def close(self):
        with self.lock:
            try:
                self._close()
            except BaseException as error:
                raise self._error(error) from None

    def __enter__(self):
        if self.closed or self.closing:
            fail()
        return self

    def __exit__(self, _kind, error, _traceback):
        if error is None:
            self.close()
        else:
            with self.lock:
                self._cleanup_error(error)
