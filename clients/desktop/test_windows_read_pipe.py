"""Borrowed native pipe availability/error/identity models; no real handles."""

import ctypes
import gc
import sys
import unittest
import weakref
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_read_pipe as module
from maskproxy_device.errors import ClientError

REAL_API = module._api


class Models(unittest.TestCase):
    def setUp(self):
        self.available = 0
        self.api = SimpleNamespace(
            GetFileType=Mock(return_value=3), PeekNamedPipe=Mock(side_effect=self.peek)
        )
        self.stream = Mock()
        self.stream.closed = False
        self.stream.fileno.return_value = 17
        self.msvcrt = SimpleNamespace(get_osfhandle=Mock(return_value=321))
        for p in (
            patch.dict(sys.modules, {"msvcrt": self.msvcrt}),
            patch.object(module, "os", SimpleNamespace(name="nt", read=Mock(return_value=b"ab"))),
            patch.object(module, "_api", Mock(return_value=self.api)),
            patch.object(module.ctypes, "set_last_error", create=True),
            patch.object(module.ctypes, "get_last_error", return_value=0, create=True),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.error = module.ctypes.get_last_error

    def peek(self, handle, buffer, size, read, available, total):
        available._obj.value = self.available
        return 1

    def reader(self):
        return module.NativeReadPipe(self.stream)

    def test_01_system32_fixed_width_signatures(self):
        REAL_API.cache_clear()
        self.addCleanup(REAL_API.cache_clear)
        with patch.object(module.ctypes, "WinDLL", return_value=self.api, create=True) as load:
            self.assertIs(REAL_API(), self.api)
            load.assert_called_once_with("kernel32.dll", use_last_error=True, winmode=0x800)
        self.assertIs(self.api.GetFileType.restype, ctypes.c_uint32)
        self.assertEqual(self.api.PeekNamedPipe.argtypes[-2], ctypes.POINTER(ctypes.c_uint32))
        self.assertEqual(set(vars(self.api)), {"GetFileType", "PeekNamedPipe"})

    def test_02_platform_and_nonpipe_kind_refuse(self):
        module.os.name = "posix"
        with self.assertRaises(ClientError):
            self.reader()
        module.os.name = "nt"
        for kind in (0, 1, 2, True, None, 3.0):
            self.api.GetFileType.return_value = kind
            with self.subTest(kind=kind), self.assertRaises(ClientError):
                self.reader()

    def test_03_no_available_data_is_not_eof(self):
        self.assertIsNone(self.reader().read(4))
        module.os.read.assert_not_called()

    def test_04_only_observed_bounded_bytes_read(self):
        self.available = 5
        r = self.reader()
        self.assertEqual(r.read(2), b"ab")
        module.os.read.assert_called_once_with(17, 2)

    def test_05_only_broken_pipe_with_empty_output_is_eof(self):
        self.api.PeekNamedPipe.side_effect = None
        self.api.PeekNamedPipe.return_value = 0
        self.error.return_value = 109
        self.assertEqual(self.reader().read(4), b"")
        module.os.read.assert_not_called()

    def test_06_unknown_peek_or_contradictory_output_refuses(self):
        self.api.PeekNamedPipe.side_effect = None
        for status, error in ((0, 5), (0, 0), (True, 0), (None, 0)):
            self.api.PeekNamedPipe.return_value = status
            self.error.return_value = error
            with self.assertRaises(ClientError):
                self.reader().read(4)

        def broken(*args):
            args[4]._obj.value = 1
            return 0

        self.api.PeekNamedPipe.side_effect = broken
        self.error.return_value = 109
        with self.assertRaises(ClientError):
            self.reader().read(4)

    def test_07_invalid_read_limits_before_peek(self):
        r = self.reader()
        for limit in (0, -1, 4097, True, 1.0, None):
            with self.assertRaises(ClientError):
                r.read(limit)
        self.api.PeekNamedPipe.assert_not_called()

    def test_08_fd_handle_and_closed_stream_changes_refuse(self):
        r = self.reader()
        self.stream.fileno.return_value = 18
        with self.assertRaises(ClientError):
            r.read(4)
        self.stream.fileno.return_value = 17
        self.msvcrt.get_osfhandle.return_value = 322
        with self.assertRaises(ClientError):
            r.read(4)
        self.msvcrt.get_osfhandle.return_value = 321
        self.stream.closed = True
        with self.assertRaises(ClientError):
            r.read(4)
        self.api.PeekNamedPipe.assert_not_called()

    def test_09_inconsistent_read_empty_oversize_or_type_refuses(self):
        self.available = 2
        r = self.reader()
        for raw in (b"", b"abc", bytearray(b"a"), None):
            module.os.read.return_value = raw
            with self.assertRaises(ClientError):
                r.read(2)

    def test_10_original_stream_retained_but_never_closed_or_adopted(self):
        r = self.reader()
        reference = weakref.ref(self.stream)
        self.stream = None
        gc.collect()
        self.assertIs(reference(), r.stream)
        self.assertIsNone(r.read(1))
        r.stream.close.assert_not_called()
        self.assertFalse(hasattr(r, "close"))


if __name__ == "__main__":
    unittest.main()
