"""Explicit signed driver preinstallation only; no device installation or removal."""

import ctypes
import hashlib
import os
import platform
import re
import stat
import sys
from pathlib import Path

from .driver_stage_journal import available, validate_report
from .errors import ClientError
from .windows_adapter_native import DeviceInfo, NativeAdapters
from .windows_driver_package import FILES, ApprovedTapPackage


def fail():
    raise ClientError(
        "driver_preinstallation_failed", "The approved driver package could not be prepared."
    ) from None


def _short_path(path):
    try:
        value = str(path)
        if not value or "\0" in value or len(value.encode("utf-16-le")) // 2 >= 260:
            fail()
        return value
    except UnicodeError:
        fail()


class WindowsDriverStore:
    def __init__(self):
        if (
            os.name != "nt"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or platform.machine().lower() not in {"amd64", "x86_64"}
            or sys.getwindowsversion().major < 10
        ):
            fail()
        self.api = ctypes.WinDLL("setupapi.dll", use_last_error=True, winmode=0x800)
        self.kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        w, d, p = ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p
        self.api.SetupCopyOEMInfW.argtypes = [w, w, d, d, w, d, ctypes.POINTER(d), p]
        self.api.SetupCopyOEMInfW.restype = ctypes.c_int
        self.api.SetupGetInfDriverStoreLocationW.argtypes = [w, p, w, w, d, ctypes.POINTER(d)]
        self.api.SetupGetInfDriverStoreLocationW.restype = ctypes.c_int
        self.kernel.GetWindowsDirectoryW.argtypes = [w, d]
        self.kernel.GetWindowsDirectoryW.restype = d
        buffer = ctypes.create_unicode_buffer(32768)
        length = self.kernel.GetWindowsDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            fail()
        self.windows = Path(buffer.value)
        if not self.windows.is_absolute() or ".." in self.windows.parts:
            fail()

    @staticmethod
    def require_no_tap():
        # Do not preinstall into a machine with a present matching device.
        # Such a device must use the existing installed-driver path explicitly.
        native = NativeAdapters()
        handle = native.api.SetupDiGetClassDevsW(None, None, None, 6)
        if handle in (None, ctypes.c_void_p(-1).value):
            fail()
        try:
            for index in range(4097):
                info = DeviceInfo()
                info.size = ctypes.sizeof(info)
                if not native.api.SetupDiEnumDeviceInfo(handle, index, ctypes.byref(info)):
                    if ctypes.get_last_error() & 0xFFFFFFFF == 259:
                        return
                    fail()
                if index == 4096:
                    fail()
                hardware = native.property(handle, info, 1, optional=True)
                service = native.property(handle, info, 4, optional=True)
                values = hardware if isinstance(hardware, list) else [hardware]
                if (isinstance(service, str) and service.casefold() == "tap0901") or any(
                    isinstance(value, str) and value.casefold() in {"tap0901", r"root\tap0901"}
                    for value in values
                ):
                    fail()
        finally:
            if not native.api.SetupDiDestroyDeviceInfoList(handle):
                fail()

    def preflight(self, package):
        if type(package) is not ApprovedTapPackage:
            fail()
        _short_path(package.inf)
        self.require_no_tap()

    def _system_file(self, path):
        if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(self.windows):
            fail()
        for parent in reversed(path.parents):
            if parent == self.windows or parent.is_relative_to(self.windows):
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    fail()
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x400
            or not 0 < info.st_size <= 32 * 1024 * 1024
        ):
            fail()
        with path.open("rb") as stream:
            value = stream.read(info.st_size + 1)
        if len(value) != info.st_size:
            fail()
        return {"size": len(value), "sha256": hashlib.sha256(value).hexdigest()}

    def inspect(self, destination):
        """Read selected published/store files; no ownership or persistent pin."""
        path = Path(destination)
        if (
            path.parent != self.windows / "INF"
            or re.fullmatch(r"oem[0-9]{1,5}\.inf", path.name.casefold()) is None
        ):
            fail()
        facts = {name: None for name in ("published", *FILES)}
        facts["published"] = self._system_file(path)
        buffer = ctypes.create_unicode_buffer(260)
        required = ctypes.c_uint32()
        if not self.api.SetupGetInfDriverStoreLocationW(
            _short_path(path), None, None, buffer, len(buffer), ctypes.byref(required)
        ):
            fail()
        repository = Path(buffer.value)
        base = self.windows / "System32/DriverStore/FileRepository"
        if (
            not repository.is_relative_to(base)
            or len(repository.relative_to(base).parts) != 2
            or repository.name.casefold() != "oemvista.inf"
        ):
            fail()
        for name in FILES:
            facts[name] = self._system_file(repository.parent / name)
        return str(repository), facts

    def copy(self, package, journal, expected):
        """The journal's current bound worker must have committed calling first."""
        if type(package) is not ApprovedTapPackage or expected.revision != 2:
            fail()
        journal.assert_worker(expected)
        source = _short_path(package.inf)
        buffer = ctypes.create_unicode_buffer(260)
        required = ctypes.c_uint32()
        result = self.api.SetupCopyOEMInfW(
            source, None, 1, 8, buffer, len(buffer), ctypes.byref(required), None
        )
        error = 0 if result else ctypes.get_last_error() & 0xFFFFFFFF
        value = {
            "return": int(result),
            "error": error,
            "destination": buffer.value,
            "repository": None,
            "files": {name: None for name in ("published", *FILES)},
        }
        if result or error == 80:
            try:
                value["repository"], value["files"] = self.inspect(buffer.value)
            except (ClientError, OSError, ValueError, UnicodeError):
                pass  # Preserve the exact native result as unverified, never success.
        return validate_report(value)

    def verify(self, report):
        """Fresh availability check; a historical report cannot authorize use."""
        if not available(report):
            fail()
        repository, facts = self.inspect(report["destination"])
        current = dict(report, repository=repository, files=facts)
        if not available(current):
            fail()
        return current
