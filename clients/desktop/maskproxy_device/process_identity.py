"""Pinned OS process identity, not a bare PID or process-name ownership claim."""

import os
import re
import select
import signal
import sys
from pathlib import Path

from .errors import ClientError


def fail():
    raise ClientError(
        "uncertain_process_identity", "The prior client process could not be verified or stopped."
    ) from None


def boot_identity():
    try:
        if os.name == "nt":
            from .process_identity_windows import boot_identity as native_boot

            return native_boot()
        if sys.platform != "linux":
            fail()
        value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", value):
            fail()
        return value.replace("-", "")
    except (OSError, ValueError, UnicodeError):
        fail()


def valid_boot(value):
    """Decode legacy state without granting it kernel-lifetime authority."""
    if type(value) is not str:
        return False
    if re.fullmatch(r"[a-f0-9]{32}", value):
        return True
    prefix = "win-system-v1:"
    return (
        value.startswith(prefix)
        and re.fullmatch(r"[1-9][0-9]{0,19}", value[len(prefix) :]) is not None
        and int(value[len(prefix) :]) < 2**64
    )


def boot_changed(previous, current):
    """Only comparable trusted epochs authorize skipping saved process IDs."""
    if not valid_boot(previous) or not valid_boot(current):
        fail()
    if os.name == "nt":
        if not all(value.startswith("win-system-v1:") for value in (previous, current)):
            fail()  # Even equal legacy BCD IDs cannot prove the same kernel boot.
    elif any(value.startswith("win-system-v1:") for value in (previous, current)):
        fail()
    return previous != current


def valid_record(value):
    return (
        isinstance(value, dict)
        and set(value) == {"pid", "boot", "start", "owner", "executable"}
        and type(value["pid"]) is int
        and 1 < value["pid"] < 2**31
        and valid_boot(value["boot"])
        and isinstance(value["start"], str)
        and re.fullmatch("[1-9][0-9]{0,19}", value["start"])
        and isinstance(value["owner"], str)
        and re.fullmatch(r"[A-Za-z0-9-]{1,128}", value["owner"])
        and isinstance(value["executable"], str)
        and 0 < len(value["executable"]) <= 4096
        and "\0" not in value["executable"]
        and Path(value["executable"]).is_absolute()
    )


class ProcessReference:
    """Open the kernel object before inspecting it; signal only that object."""

    def __init__(self, pid):
        self.fd, self.native, self.identity = None, None, None
        self.closed, self.closing = False, False
        if type(pid) is not int or not 1 < pid < 2**31:
            fail()
        try:
            if os.name == "nt":
                from .process_identity_windows import NativeReference

                self.native = NativeReference(pid)
                self.identity = self.native.identity
            elif sys.platform == "linux":
                try:
                    self.fd = os.pidfd_open(pid, 0)
                except ProcessLookupError:
                    return
                if self.exited():
                    return
                path = Path("/proc") / str(pid)
                try:
                    metadata = path.stat()
                    with (path / "stat").open("rb") as stream:
                        raw = stream.read(8193)
                    if len(raw) > 8192:
                        fail()
                    fields = raw.decode("ascii").rsplit(")", 1)[1].split()
                    executable = os.readlink(path / "exe")
                except (FileNotFoundError, ProcessLookupError):
                    if self.exited():
                        return
                    raise
                if metadata.st_uid != os.geteuid() or fields[0] in {"Z", "X", "x"}:
                    if self.exited():
                        return
                    fail()
                self.identity = dict(
                    pid=pid,
                    boot=boot_identity(),
                    start=fields[19],
                    owner=str(metadata.st_uid),
                    executable=executable,
                )
                # A reused pathname PID after pidfd_open must not authorize a signal.
                if self.exited():
                    self.identity = None
            else:
                fail()
            if self.identity is not None and not valid_record(self.identity):
                fail()
        except BaseException as error:
            if os.name == "nt" and self.native is None:
                owner = getattr(error, "reference_owner", None)
                if owner is not None and isinstance(owner, NativeReference):
                    self.native = owner
            try:
                self.close()
            except BaseException:
                error.add_note("Process identity handle cleanup needs investigation.")
            if isinstance(error, (OSError, ValueError, UnicodeError, IndexError)):
                error = ClientError(
                    "uncertain_process_identity",
                    "The prior client process could not be verified or stopped.",
                )
            if not self.closed:
                error.reference_owner = self
            raise error from None

    def exited(self):
        if self.closed or self.closing:
            fail()
        if os.name == "nt":
            return self.native is None or self.native.exited()
        if self.fd is None:
            return True
        return self._linux_exited(0)

    def _linux_exited(self, timeout):
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        events = poller.poll(timeout)
        for descriptor, flags in events:
            if descriptor != self.fd or flags & ~(select.POLLIN | select.POLLHUP):
                fail()
            if not flags & (select.POLLIN | select.POLLHUP):
                fail()
        return bool(events)

    def terminate(self, record):
        if self.closed or self.closing or not valid_record(record):
            fail()
        if os.name == "nt" and boot_changed(record["boot"], boot_identity()):
            return
        if self.identity is None:
            return
        if (self.identity["boot"], self.identity["start"]) != (record["boot"], record["start"]):
            return  # Original exited, replacement is never touched.
        if self.identity != record:
            fail()
        try:
            if os.name == "nt":
                self.native.terminate()
            else:
                try:
                    signal.pidfd_send_signal(self.fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if not self._linux_exited(5000):
                    fail()
        except OSError:
            fail()

    def close(self):
        if self.closed:
            return
        self.closing = True
        try:
            if self.native is not None:
                try:
                    self.native.close()
                finally:
                    if self.native.closed:
                        self.native = None
            if self.fd is not None:
                mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
                try:
                    descriptor, self.fd = self.fd, None
                    os.close(descriptor)
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        except BaseException as error:
            error.reference_owner = self
            raise
        finally:
            self.closed = self.native is None and self.fd is None

    def __enter__(self):
        if self.closed or self.closing:
            fail()
        return self

    def __exit__(self, _kind, error, _traceback):
        try:
            self.close()
        except BaseException:
            if error is None:
                raise
            error.add_note("Process identity reference cleanup needs investigation.")
            if not self.closed:
                error.reference_owner = self


def process_identity(pid):
    with ProcessReference(pid) as process:
        if process.identity is None:
            fail()
        return process.identity


def terminate_record(record):
    if not valid_record(record):
        fail()
    if os.name == "nt" and boot_changed(record["boot"], boot_identity()):
        return
    with ProcessReference(record["pid"]) as process:
        process.terminate(record)
