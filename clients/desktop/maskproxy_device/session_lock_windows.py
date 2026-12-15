"""Synchronous exclusive byte0 LockFileEx, with noninherited no-reparse handle."""

import ctypes
from ctypes import wintypes

from .private_storage import private_file
from .session_lock import fail
from .vpn_runtime_windows import defer_interrupt


class NativeSessionLock:
    def __init__(self, path):
        self.handle = None
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        h, d, p = wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p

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

        class Overlapped(ctypes.Structure):
            _fields_ = [
                ("internal", ctypes.c_size_t),
                ("internal_high", ctypes.c_size_t),
                ("offset", d),
                ("offset_high", d),
                ("event", h),
            ]

        self.api.CreateFileW.argtypes = [wintypes.LPCWSTR, d, d, p, d, d, h]
        self.api.CreateFileW.restype = h
        self.api.GetFileType.argtypes = [h]
        self.api.GetFileType.restype = d
        self.api.GetFileInformationByHandle.argtypes = [h, ctypes.POINTER(Information)]
        self.api.GetHandleInformation.argtypes = [h, ctypes.POINTER(d)]
        self.api.LockFileEx.argtypes = [h, d, d, d, d, ctypes.POINTER(Overlapped)]
        self.api.LockFileEx.restype = wintypes.BOOL
        self.api.CloseHandle.argtypes = [h]
        try:
            with defer_interrupt():
                handle = self.api.CreateFileW(str(path), 0xC0000000, 3, None, 4, 0x00200080, None)
                if handle in (None, ctypes.c_void_p(-1).value):
                    fail()
                self.handle = handle
            info, flags = Information(), d()
            if (
                self.api.GetFileType(handle) != 1
                or not self.api.GetFileInformationByHandle(handle, ctypes.byref(info))
                or info.attributes & (0x400 | 0x40 | 0x10 | 1)
                or info.links != 1
                or info.size_high
                or info.size_low
                or not self.api.GetHandleInformation(handle, ctypes.byref(flags))
                or flags.value & 1  # HANDLE_FLAG_INHERIT
            ):
                fail()
            private_file(path)
            overlapped = Overlapped()  # Byte0, no event, synchronous handle.
            if not self.api.LockFileEx(handle, 3, 0, 1, 0, ctypes.byref(overlapped)):
                if ctypes.get_last_error() == 33:
                    fail("session_busy")
                fail()
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                error.add_note("Session lock cleanup could not be confirmed.")
            raise

    def close(self):
        if self.handle is not None:
            with defer_interrupt():
                if not self.api.CloseHandle(self.handle):
                    fail()
                self.handle = None
