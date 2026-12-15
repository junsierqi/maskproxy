"""Native read pins; not an installer, signature verifier or process launcher."""

import ctypes
import hashlib
import signal
import threading
from contextlib import contextmanager
from ctypes import wintypes

from .errors import ClientError


def invalid():
    raise ClientError(
        "unapproved_vpn_runtime", "Use an approved private OpenVPN runtime."
    ) from None


@contextmanager
def defer_interrupt():
    """Nestable ownership critical section; Python SIGINT runs on main only."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous, pending = signal.getsignal(signal.SIGINT), [False]

    def remember(*_args):
        pending[0] = True

    signal.signal(signal.SIGINT, remember)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)
        if pending[0]:
            if callable(previous):
                previous(signal.SIGINT, None)
            elif previous == signal.SIG_DFL:
                signal.raise_signal(signal.SIGINT)


class PinnedPath:
    def __init__(self, path, *, directory=False, size=None, sha256=None):
        self.handle = None
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        p, d, h = ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE

        class Information(ctypes.Structure):
            _fields_ = [
                ("attributes", d),
                ("created", wintypes.FILETIME),
                ("accessed", wintypes.FILETIME),
                ("written", wintypes.FILETIME),
                ("volume", d),
                ("size_high", d),
                ("size_low", d),
                ("links", d),
                ("index_high", d),
                ("index_low", d),
            ]

        self.api.CreateFileW.argtypes = [wintypes.LPCWSTR, d, d, p, d, d, h]
        self.api.CreateFileW.restype = h
        self.api.CloseHandle.argtypes = [h]
        self.api.GetFileType.argtypes = [h]
        self.api.GetFileType.restype = d
        self.api.GetFileInformationByHandle.argtypes = [h, ctypes.POINTER(Information)]
        self.api.ReadFile.argtypes = [h, p, d, ctypes.POINTER(d), p]
        try:
            # Share READ only: existing writers/deleters also cause refusal.
            with defer_interrupt():
                value = self.api.CreateFileW(
                    str(path),
                    0x80000000,
                    1,
                    None,
                    3,
                    0x00200000 | (0x02000000 if directory else 0),
                    None,
                )
                if value in (None, ctypes.c_void_p(-1).value):
                    invalid()
                self.handle = value
            info = Information()
            if (
                self.api.GetFileType(value) != 1
                or not self.api.GetFileInformationByHandle(value, ctypes.byref(info))
                or info.attributes & (0x400 | 0x40)
                or bool(info.attributes & 0x10) != directory
            ):
                invalid()
            if not directory:
                actual_size = (info.size_high << 32) | info.size_low
                if (
                    info.links != 1
                    or actual_size != size
                    or not 0 < actual_size <= 32 * 1024 * 1024
                ):
                    invalid()
                digest, total = hashlib.sha256(), 0
                buffer, count = ctypes.create_string_buffer(65536), d()
                while True:
                    if not self.api.ReadFile(value, buffer, len(buffer), ctypes.byref(count), None):
                        invalid()
                    if not count.value:
                        break
                    total += count.value
                    if total > actual_size:
                        invalid()
                    digest.update(buffer.raw[: count.value])
                if total != size or digest.hexdigest() != sha256:
                    invalid()
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                if self.handle is not None:
                    error.pin_owner = self
                    error.add_note("Native file pin cleanup remains uncertain.")
                else:
                    error.add_note("Native file pin cleanup raised after handle retirement.")
            raise

    def close(self):
        if self.handle is not None:
            # Defer Ctrl-C across kernel close + ownership update. Otherwise
            # cancellation can either leak a live handle or retry a reused one.
            with defer_interrupt():
                if not self.api.CloseHandle(self.handle):
                    invalid()
                self.handle = None
