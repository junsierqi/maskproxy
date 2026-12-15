"""Windows exact process handles and native boot identity; no API fallback."""

import ctypes
from ctypes import wintypes as w

from .private_storage import WindowsSecurity
from .vpn_runtime_windows import defer_interrupt


def boot_identity():
    """System process lifetime; BCD entry identity is not a kernel boot epoch."""
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    api.OpenProcess.restype = w.HANDLE
    api.GetProcessTimes.argtypes = [w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)]
    api.GetProcessTimes.restype = w.BOOL
    api.CloseHandle.argtypes = [w.HANDLE]
    api.CloseHandle.restype = w.BOOL
    handle, primary = None, None
    try:
        with defer_interrupt():
            handle = api.OpenProcess(0x1000, False, 4)  # QUERY_LIMITED_INFORMATION only
            if not handle:
                raise OSError("boot identity unavailable")
        created, ended, kernel, user = (w.FILETIME() for _ in range(4))
        if not api.GetProcessTimes(
            handle,
            ctypes.byref(created),
            ctypes.byref(ended),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            raise OSError("boot identity unavailable")
        value = (created.dwHighDateTime << 32) | created.dwLowDateTime
        if not 0 < value < 2**64:
            raise OSError("boot identity unavailable")
        return "win-system-v1:" + str(value)
    except BaseException as error:
        primary = error
        raise
    finally:
        with defer_interrupt():
            if handle and not api.CloseHandle(handle):
                if primary is None:
                    raise OSError("boot identity handle close uncertain")
                primary.add_note("Boot identity query handle closure could not be confirmed.")


class NativeReference:
    def __init__(self, pid):
        self.handle, self.identity = None, None
        self.tokens, self.closed = [], False
        self.api = api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        api.OpenProcess.restype = w.HANDLE
        api.GetProcessTimes.argtypes = [w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)]
        api.GetProcessTimes.restype = w.BOOL
        api.QueryFullProcessImageNameW.argtypes = [
            w.HANDLE,
            w.DWORD,
            w.LPWSTR,
            ctypes.POINTER(w.DWORD),
        ]
        api.QueryFullProcessImageNameW.restype = w.BOOL
        api.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
        api.WaitForSingleObject.restype = w.DWORD
        api.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
        api.TerminateProcess.restype = w.BOOL
        api.CloseHandle.argtypes = [w.HANDLE]
        api.CloseHandle.restype = w.BOOL
        try:
            with defer_interrupt():
                handle = api.OpenProcess(0x101001, False, pid)  # query, synchronize, terminate
                if not handle:
                    if ctypes.get_last_error() == 87:
                        return
                    raise OSError("process reference unavailable")
                self.handle = handle
            if self.exited():
                return
            created, ended, kernel, user = (w.FILETIME() for _ in range(4))
            if not api.GetProcessTimes(
                self.handle,
                ctypes.byref(created),
                ctypes.byref(ended),
                ctypes.byref(kernel),
                ctypes.byref(user),
            ):
                raise OSError("process creation unavailable")
            count, image = w.DWORD(4096), ctypes.create_unicode_buffer(4096)
            if not api.QueryFullProcessImageNameW(self.handle, 0, image, ctypes.byref(count)):
                raise OSError("process image unavailable")
            # Compare owner against current token, not an untrusted environment name.
            security = WindowsSecurity()
            token = w.HANDLE()
            if not security.api.OpenProcessToken(self.handle, 8, ctypes.byref(token)):
                raise OSError("process token unavailable")
            self.tokens.append(token.value)
            try:
                buffer, needed = ctypes.create_string_buffer(4096), w.DWORD()
                if not security.api.GetTokenInformation(
                    token, 1, buffer, len(buffer), ctypes.byref(needed)
                ):
                    raise OSError("process owner unavailable")
                owner = security.sid_text(
                    ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents
                )
                if owner != security.sid:
                    raise OSError("foreign process owner")
            finally:
                with defer_interrupt():
                    if not api.CloseHandle(token):
                        raise OSError("process token close")
                    self.tokens.remove(token.value)
            self.identity = dict(
                pid=pid,
                boot=boot_identity(),
                start=str((created.dwHighDateTime << 32) | created.dwLowDateTime),
                owner=owner,
                executable=image.value,
            )
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                error.add_note("Native identity reference cleanup could not be confirmed.")
            if not self.closed:
                error.reference_owner = self
            raise

    def exited(self):
        if self.closed:
            raise OSError("closed process reference")
        if self.handle is None:
            return True
        value = self.api.WaitForSingleObject(self.handle, 0)
        if value not in (0, 258):
            raise OSError("process wait unavailable")
        return value == 0

    def terminate(self):
        if not self.exited():
            if not self.api.TerminateProcess(self.handle, 99) and not self.exited():
                raise OSError("owned process termination")
            if self.api.WaitForSingleObject(self.handle, 5000) != 0:
                raise OSError("owned process exit unconfirmed")

    def close(self):
        first = None
        for token in tuple(self.tokens):
            try:
                with defer_interrupt():
                    if not self.api.CloseHandle(token):
                        raise OSError("owned process token close")
                    self.tokens.remove(token)
            except BaseException as error:
                if first is None:
                    first = error
        try:
            with defer_interrupt():
                if self.handle is not None:
                    if not self.api.CloseHandle(self.handle):
                        raise OSError("owned process reference close")
                    self.handle = None
        except BaseException as error:
            if first is None:
                first = error
        self.closed = self.handle is None and not self.tokens
        if first is not None:
            if not self.closed:
                first.reference_owner = self
            raise first
