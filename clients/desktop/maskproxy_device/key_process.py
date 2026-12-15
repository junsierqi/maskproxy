"""One bounded provider process, no background worker threads or shared key handles."""

import ctypes
import os
import signal
import subprocess
import threading
import time
from contextlib import contextmanager

from .errors import ClientError

MAX_INPUT = 8192
MAX_OUTPUT = 16384


@contextmanager
def defer_worker_interrupt():
    """Store ownership before replaying main-thread cancellation, without fork masks."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    pending, previous = [], {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, lambda received, _frame: pending.append(received))
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
        for signum in pending:
            handler = previous[signum]
            if callable(handler):
                handler(signum, None)
            elif handler == signal.SIG_DFL:
                signal.raise_signal(signum)


def parent_death(expected_parent):
    """Called by the single-threaded worker before input and by its exec child."""
    if os.name != "nt":
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != expected_parent:
            os._exit(194)


class BoundedWorker:
    """Exact worker owner; retain an unreaped POSIX leader or native Windows Job."""

    def __init__(self):
        self.process = None
        self.closed = self.exit_confirmed = self.ownership_lost = False

    def start(self, command, *, pass_fds, death_guard):
        if os.name == "nt":
            from .vpn_process_windows import NativeWindowsProcess

            try:
                with defer_worker_interrupt():
                    self.process = NativeWindowsProcess(
                        command, clean_environment(), capture_output=True
                    )
            except BaseException as error:
                pending = getattr(error, "cleanup_owner", None)
                if isinstance(pending, NativeWindowsProcess):
                    self.process = pending
                raise
            return
        parent = os.getpid()
        with defer_worker_interrupt():
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=clean_environment(),
                bufsize=0,
                close_fds=True,
                start_new_session=True,
                pass_fds=pass_fds,
                preexec_fn=(lambda: parent_death(parent)) if death_guard else None,
            )

    def poll(self):
        if self.closed or self.process is None:
            raise OSError("Worker ownership unavailable")
        if os.name == "nt":
            return self.process.poll()
        try:
            result = os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            self.ownership_lost = True
            raise OSError("Worker ownership lost") from None
        if result is None:
            return None
        return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status

    def close(self):
        if self.closed:
            return
        if self.process is None:
            self.closed = self.exit_confirmed = True
            return
        if os.name == "nt":
            with defer_worker_interrupt():
                try:
                    self.process.close()
                finally:
                    self.closed = self.process.closed
                    self.exit_confirmed = self.process.exit_confirmed
            return
        if self.ownership_lost:
            raise OSError("Worker ownership lost")
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        try:
            if not self.exit_confirmed:
                try:
                    os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    self.ownership_lost = True
                    raise OSError("Worker ownership lost") from None
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass  # Unreaped child still pins this process-group ID.
                self.process.wait(timeout=2)
                self.exit_confirmed = True
            first = None
            for stream in (self.process.stdin, self.process.stdout):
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


def clean_environment():
    if os.name == "nt":
        names = {"systemroot", "windir", "userprofile", "appdata", "localappdata", "temp", "tmp"}
        return {key: value for key, value in os.environ.items() if key.lower() in names}
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "OPENSSL_CONF": "/dev/null",
        "TPM2OPENSSL_TCTI": "device:/dev/tpmrm0",
    }


def run_bounded(
    command, data, *, timeout=15, pass_fds=(), death_guard=False, input_limit=MAX_INPUT
):
    """No secrets in command. Output bounded even if a child floods or never reads.

    A Windows command MUST implement the provider's EOF/request handshake.
    OpenSSL uses this on Linux only; its single-threaded caller supplies the
    parent-death guard so a killed worker cannot leave an executing grandchild.
    Operation timeout is unchanged; cleanup separately bounds native Windows
    Job closure to five seconds and the POSIX owned leader wait to two seconds.
    No output returns before cleanup; uncertain ownership stays on the error.
    """
    if (
        not isinstance(data, bytes)
        or type(input_limit) is not int
        or not 1 <= input_limit <= 65536
        or len(data) > input_limit
        or not 0 < timeout <= 30
    ):
        raise ClientError("invalid_key_request", "Invalid device key operation.")
    owner, failure = BoundedWorker(), None
    output = bytearray()
    deadline = time.monotonic() + timeout
    try:
        owner.start(command, pass_fds=pass_fds, death_guard=death_guard)
        process = owner.process
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        sent, eof = 0, False
        while True:
            if time.monotonic() >= deadline:
                raise ClientError(
                    "key_operation_timeout",
                    "Device key operation timed out; restart the tool before retrying.",
                )
            if not process.stdin.closed:
                try:
                    if sent < len(data):
                        sent += os.write(process.stdin.fileno(), data[sent : sent + 512])
                    else:
                        process.stdin.close()
                except BlockingIOError:
                    pass
                except BrokenPipeError:
                    process.stdin.close()
            try:
                chunk = os.read(process.stdout.fileno(), 4096)
                if chunk:
                    output.extend(chunk)
                    if len(output) > MAX_OUTPUT:
                        raise ClientError(
                            "key_operation_output",
                            "Device key operation exceeded its output limit.",
                        )
                elif chunk == b"":
                    eof = True
            except BlockingIOError:
                pass
            result = owner.poll()
            if result is not None and eof:
                if result != 0:
                    raise ClientError(
                        "key_operation_failed",
                        "Device key provider could not complete the operation.",
                    )
                break
            time.sleep(0.005)
    except BaseException as error:
        failure = error
    try:
        owner.close()
        if not owner.closed:
            raise OSError("Owned worker closure remains unconfirmed")
    except BaseException as error:
        if failure is None:
            failure = error
        else:
            failure.add_note("Owned worker cleanup could not be confirmed.")
    if failure is not None:
        if isinstance(failure, (OSError, ValueError, subprocess.SubprocessError)):
            failure = ClientError(
                "key_operation_failed", "Device key provider could not complete the operation."
            )
        if not owner.closed:
            failure.cleanup_owner = owner
        raise failure from None
    return bytes(output)
