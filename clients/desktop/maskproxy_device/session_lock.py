"""Cooperating controllers in one shared private root; not VPN death proof."""

import os
import re
import signal
import stat
import sys

from .errors import ClientError
from .private_storage import private_directory


def fail(code="unsafe_session_lock"):
    messages = {
        "unsafe_session_lock": "Session coordination could not be verified.",
        "invalid_session_lock": "Use a valid saved device identity.",
        "session_busy": "This device identity already has a running local operation.",
    }
    raise ClientError(code, messages[code]) from None


class SessionLock:
    def __init__(self, directory, identity):
        self.fd, self.native, self.closed, self.closing = None, None, False, False
        try:
            if not isinstance(identity, str) or not re.fullmatch("[a-f0-9]{64}", identity):
                fail("invalid_session_lock")
            root = private_directory(directory)
            self.path = root / (identity + ".session.lock")
            if os.name == "nt":
                from .session_lock_windows import NativeSessionLock
                from .vpn_runtime_windows import defer_interrupt

                with defer_interrupt():
                    self.native = NativeSessionLock(self.path)
            elif sys.platform == "linux":
                self._linux()
            else:
                fail("invalid_session_lock")
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                error.add_note("Session lock cleanup could not be confirmed.")
            if isinstance(error, ClientError) and error.code in {
                "session_busy",
                "invalid_session_lock",
                "unsafe_session_lock",
            }:
                raise
            if isinstance(error, (OSError, ValueError, TypeError, ClientError)):
                fail()
            raise

    def _linux(self):
        import fcntl

        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        try:
            self.fd = os.open(
                self.path,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                0o600,
            )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        info = os.fstat(self.fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size != 0
            or os.get_inheritable(self.fd)
        ):
            fail()
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail("session_busy")
        current = self.path.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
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
                    if self.native.handle is None:
                        self.native = None
            if self.fd is not None:
                mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
                try:
                    descriptor, self.fd = self.fd, None
                    os.close(descriptor)  # Never retry a possibly released numeric FD.
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        except OSError:
            fail()
        finally:
            self.closed = self.fd is None and self.native is None

    def __enter__(self):
        if self.closed or self.closing:
            fail()
        return self

    def __exit__(self, *_error):
        self.close()
