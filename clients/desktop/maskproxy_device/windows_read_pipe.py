"""Borrow an exclusively retained byte-pipe stream; never authenticate by FD value."""

import ctypes
import os
from functools import lru_cache

from .errors import ClientError


def fail():
    raise ClientError("windows_read_pipe_unavailable", "The original byte pipe is unavailable.")


@lru_cache(maxsize=1)
def _api():
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        fail()
    try:
        api = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        api.GetFileType.argtypes = [ctypes.c_void_p]
        api.GetFileType.restype = ctypes.c_uint32
        api.PeekNamedPipe.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        api.PeekNamedPipe.restype = ctypes.c_int32
        return api
    except (OSError, AttributeError):
        fail()


class NativeReadPipe:
    """Caller must exclusively retain this stream/FD, without raw close/reuse/readers.

    Checks detect ordinary replacement. They neither exclude external raw-FD ABA
    nor authenticate a producer. No handle is adopted, duplicated or closed here.
    """

    def __init__(self, stream):
        if os.name != "nt":
            fail()
        import msvcrt

        self.stream = stream
        self.fd = stream.fileno()
        if type(self.fd) is not int or self.fd < 0 or stream.closed:
            fail()
        self.handle = msvcrt.get_osfhandle(self.fd)
        self.api = _api()
        if type(self.handle) is not int or self.handle in (0, -1):
            fail()
        kind = self.api.GetFileType(self.handle)
        if type(kind) is not int or kind != 3:
            fail()

    def read(self, limit):
        import msvcrt

        if (
            type(limit) is not int
            or not 0 < limit <= 4096
            or self.stream.closed
            or self.stream.fileno() != self.fd
            or msvcrt.get_osfhandle(self.fd) != self.handle
        ):
            fail()
        available = ctypes.c_uint32()
        ctypes.set_last_error(0)
        status = self.api.PeekNamedPipe(self.handle, None, 0, None, ctypes.byref(available), None)
        error = ctypes.get_last_error()
        if type(status) is not int or status not in (0, 1):
            fail()
        if not status:
            if error == 109 and available.value == 0:  # ERROR_BROKEN_PIPE only.
                return b""
            fail()
        if available.value == 0:
            return None
        count = min(limit, available.value)
        raw = os.read(self.fd, count)
        if type(raw) is not bytes or not 0 < len(raw) <= count:
            fail()
        return raw
