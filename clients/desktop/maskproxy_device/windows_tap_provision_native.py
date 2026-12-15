"""Exact new-device installation only; no update-all, removal or network setters."""

import ctypes
import sys
import threading
import time
import uuid
from pathlib import Path, PureWindowsPath

from .errors import ClientError
from .private_storage import present
from .vpn_runtime_windows import defer_interrupt
from .windows_adapter_native import (
    NET_CLASS,
    DeviceInfo,
    DriverDetail,
    DriverInfo,
    Guid,
    InstallParams,
    NativeAdapters,
    valid_device,
    valid_driver,
)
from .windows_driver_package import FILES
from .windows_driver_selection import ApprovedStagedDriver, _supported
from .windows_driver_store import WindowsDriverStore, _short_path


def fail(code="tap_native_unavailable"):
    raise ClientError(
        code,
        {
            "tap_native_unavailable": "The exact approved TAP device could not be prepared.",
            "tap_existing_resource": "An existing TAP or client resource requires explicit review.",
            "tap_administrator_required": "TAP preparation requires an elevated administrator.",
        }[code],
    ) from None


def require_elevated():
    if not _supported():
        fail()
    p, d = ctypes.c_void_p, ctypes.c_uint32
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    advapi = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    kernel.GetCurrentProcess.restype = p
    kernel.CloseHandle.argtypes = [p]
    kernel.CloseHandle.restype = ctypes.c_int
    advapi.OpenProcessToken.argtypes = [p, d, ctypes.POINTER(p)]
    advapi.OpenProcessToken.restype = ctypes.c_int
    advapi.GetTokenInformation.argtypes = [p, d, p, d, ctypes.POINTER(d)]
    advapi.GetTokenInformation.restype = ctypes.c_int
    token, elevation, required = p(), d(), d()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        fail("tap_administrator_required")
    try:
        if (
            not advapi.GetTokenInformation(
                token, 20, ctypes.byref(elevation), ctypes.sizeof(elevation), ctypes.byref(required)
            )
            or required.value != 4
            or elevation.value != 1
        ):
            fail("tap_administrator_required")
    finally:
        if not kernel.CloseHandle(token):
            fail()


class NativeTapApi:
    """Typed local APIs and existing readonly decoders, without global UI-mode changes."""

    property = NativeAdapters.property
    instance = NativeAdapters.instance
    driver_values = NativeAdapters.driver_values
    metadata = NativeAdapters.metadata
    hashes = NativeAdapters.hashes
    file_hash = staticmethod(NativeAdapters.file_hash)

    def __init__(self):
        self.inventory = None
        self._lock = threading.RLock()
        require_elevated()
        import winreg

        self.registry = winreg
        self.api = a = ctypes.WinDLL("setupapi.dll", use_last_error=True, winmode=0x800)
        self.newdev = ctypes.WinDLL("newdev.dll", use_last_error=True, winmode=0x800)
        self.cfg = ctypes.WinDLL("cfgmgr32.dll", use_last_error=True, winmode=0x800)
        p, d, w, ptr = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER
        functions = {
            "SetupDiCreateDeviceInfoList": ([ptr(Guid), p], p),
            "SetupDiGetClassDevsW": ([ptr(Guid), w, p, d], p),
            "SetupDiEnumDeviceInfo": ([p, d, ptr(DeviceInfo)], ctypes.c_int),
            "SetupDiCreateDeviceInfoW": ([p, w, ptr(Guid), w, p, d, ptr(DeviceInfo)], ctypes.c_int),
            "SetupDiGetDeviceInstanceIdW": ([p, ptr(DeviceInfo), w, d, ptr(d)], ctypes.c_int),
            "SetupDiGetDeviceRegistryPropertyW": (
                [p, ptr(DeviceInfo), d, ptr(d), p, d, ptr(d)],
                ctypes.c_int,
            ),
            "SetupDiSetDeviceRegistryPropertyW": ([p, ptr(DeviceInfo), d, p, d], ctypes.c_int),
            "SetupDiOpenDevRegKey": ([p, ptr(DeviceInfo), d, d, d, d], p),
            "SetupDiSetSelectedDevice": ([p, ptr(DeviceInfo)], ctypes.c_int),
            "SetupDiGetDeviceInstallParamsW": (
                [p, ptr(DeviceInfo), ptr(InstallParams)],
                ctypes.c_int,
            ),
            "SetupDiSetDeviceInstallParamsW": (
                [p, ptr(DeviceInfo), ptr(InstallParams)],
                ctypes.c_int,
            ),
            "SetupDiBuildDriverInfoList": ([p, ptr(DeviceInfo), d], ctypes.c_int),
            "SetupDiEnumDriverInfoW": ([p, ptr(DeviceInfo), d, d, ptr(DriverInfo)], ctypes.c_int),
            "SetupDiGetDriverInfoDetailW": (
                [p, ptr(DeviceInfo), ptr(DriverInfo), p, d, ptr(d)],
                ctypes.c_int,
            ),
            "SetupDiSetSelectedDriverW": ([p, ptr(DeviceInfo), ptr(DriverInfo)], ctypes.c_int),
            "SetupDiGetSelectedDriverW": ([p, ptr(DeviceInfo), ptr(DriverInfo)], ctypes.c_int),
            "SetupDiDestroyDriverInfoList": ([p, ptr(DeviceInfo), d], ctypes.c_int),
            "SetupDiCallClassInstaller": ([d, p, ptr(DeviceInfo)], ctypes.c_int),
            "SetupDiDestroyDeviceInfoList": ([p], ctypes.c_int),
        }
        for name, (arguments, result) in functions.items():
            function = getattr(a, name)
            function.argtypes, function.restype = arguments, result
        self.newdev.DiInstallDevice.argtypes = [
            p,
            p,
            ptr(DeviceInfo),
            ptr(DriverInfo),
            d,
            ptr(ctypes.c_int),
        ]
        self.newdev.DiInstallDevice.restype = ctypes.c_int
        self.cfg.CM_Get_DevNode_Status.argtypes = [ptr(d), ptr(d), d, d]
        self.cfg.CM_Get_DevNode_Status.restype = d
        self.net = Guid.from_buffer_copy(uuid.UUID(NET_CLASS).bytes_le)
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        kernel.GetWindowsDirectoryW.argtypes = [w, d]
        kernel.GetWindowsDirectoryW.restype = d
        buffer = ctypes.create_unicode_buffer(32768)
        count = kernel.GetWindowsDirectoryW(buffer, len(buffer))
        if not 0 < count < len(buffer):
            fail()
        self.windows = Path(buffer.value)
        if not self.windows.is_absolute() or ".." in self.windows.parts:
            fail()

    def ensure_clean(self, *, current=None):
        with self._lock:
            excluded = None
            if current is not None:
                if (
                    type(current) is not NativeTapCandidate
                    or current.api_owner is not self
                    or current.closed
                    or current.closing
                    or current.registration_started
                    or current.handle is None
                    or self.instance(current.handle, current.info) != current.instance
                ):
                    fail()
                excluded = current.instance
            # Include phantom and non-Net devices, never infer absence from PRESENT.
            if self.inventory is not None:
                fail()
            with defer_interrupt():
                handle = self.api.SetupDiGetClassDevsW(None, None, None, 4)
                if handle in (None, ctypes.c_void_p(-1).value):
                    fail()
                self.inventory = handle
            try:
                for index in range(4097):
                    info = DeviceInfo()
                    info.size = ctypes.sizeof(info)
                    if not self.api.SetupDiEnumDeviceInfo(handle, index, ctypes.byref(info)):
                        if ctypes.get_last_error() & 0xFFFFFFFF == 259:
                            break
                        fail()
                    if index == 4096:
                        fail()
                    instance = self.instance(handle, info)
                    if excluded is not None and instance == excluded:
                        continue  # Exact newly allocated in-process context only.
                    hardware = self.property(handle, info, 1, optional=True)
                    service = self.property(handle, info, 4, optional=True)
                    values = hardware if isinstance(hardware, list) else [hardware]
                    if (
                        instance.casefold().startswith("root\\maskproxytap\\")
                        or (isinstance(service, str) and service.casefold() == "tap0901")
                        or any(
                            isinstance(v, str) and v.casefold() in {"tap0901", r"root\tap0901"}
                            for v in values
                        )
                    ):
                        fail("tap_existing_resource")
                image = self.windows / "System32/drivers/tap0901.sys"
                if present(image):
                    fail("tap_existing_resource")
                try:
                    key = self.registry.OpenKey(
                        self.registry.HKEY_LOCAL_MACHINE,
                        r"SYSTEM\CurrentControlSet\Services\tap0901",
                    )
                except FileNotFoundError:
                    pass
                else:
                    key.Close()
                    fail("tap_existing_resource")
            finally:
                original = sys.exc_info()[1]
                try:
                    self.close()
                except BaseException:
                    if original is None:
                        raise
                    original.tap_native_owner = self
                    original.add_note("Original device inventory cleanup remains uncertain.")

    def close(self):
        with self._lock:
            if self.inventory is not None:
                with defer_interrupt():
                    if not self.api.SetupDiDestroyDeviceInfoList(self.inventory):
                        error = ClientError(
                            "tap_native_unavailable", "Device inventory is still owned."
                        )
                        error.tap_native_owner = self
                        raise error
                    self.inventory = None


class NativeTapCandidate:
    def __init__(self, api, approval, journal, expected):
        self._lock = threading.RLock()
        self.handle = self.selected = None
        self.driver_list = False
        self.closed = self.closing = False
        self.api_owner, self.approval = api, approval
        self.api = api.api
        self.registration_started = False
        if type(api) is not NativeTapApi or type(approval) is not ApprovedStagedDriver:
            fail()
        journal.assert_worker(expected, "allocating")
        value = expected.value()
        self.instance = value["instance"]
        self.info = DeviceInfo()
        self.info.size = ctypes.sizeof(self.info)
        with defer_interrupt():
            handle = self.api.SetupDiCreateDeviceInfoList(ctypes.byref(api.net), None)
            if handle in (None, ctypes.c_void_p(-1).value):
                fail()
            self.handle = handle
        if not self.api.SetupDiCreateDeviceInfoW(
            handle,
            self.instance,
            ctypes.byref(api.net),
            "MaskProxy installed TAP",
            None,
            0,
            ctypes.byref(self.info),
        ):
            fail()  # Never open/adopt an existing instance after collision.
        if api.instance(handle, self.info) != self.instance:
            fail()
        if not self.api.SetupDiSetSelectedDevice(handle, ctypes.byref(self.info)):
            fail()
        hardware = ctypes.create_unicode_buffer("tap0901\0")
        if not self.api.SetupDiSetDeviceRegistryPropertyW(
            handle, ctypes.byref(self.info), 1, hardware, ctypes.sizeof(hardware)
        ):
            fail()

    def _open(self):
        if self.closed or self.closing or self.handle is None:
            fail()

    def select(self):
        with self._lock:
            self._open()
            identity = self.approval.identity
            parameters = InstallParams()
            parameters.size = ctypes.sizeof(parameters)
            if not self.api.SetupDiGetDeviceInstallParamsW(
                self.handle, ctypes.byref(self.info), ctypes.byref(parameters)
            ):
                fail()
            parameters.flags |= 0x10000 | 0x800000  # ENUMSINGLEINF | QUIETINSTALL.
            parameters.driver_path = _short_path(identity.published_inf)
            if not self.api.SetupDiSetDeviceInstallParamsW(
                self.handle, ctypes.byref(self.info), ctypes.byref(parameters)
            ):
                fail()
            with defer_interrupt():
                if not self.api.SetupDiBuildDriverInfoList(self.handle, ctypes.byref(self.info), 2):
                    fail()
                self.driver_list = True
            allowed = {
                PureWindowsPath(identity.published_inf),
                PureWindowsPath(identity.repository_inf),
            }
            selected = []
            for index in range(129):
                item = DriverInfo()
                item.size = ctypes.sizeof(item)
                if not self.api.SetupDiEnumDriverInfoW(
                    self.handle, ctypes.byref(self.info), 2, index, ctypes.byref(item)
                ):
                    if ctypes.get_last_error() & 0xFFFFFFFF == 259:
                        break
                    fail()
                if index == 128:
                    fail()
                buffer, required = ctypes.create_string_buffer(65536), ctypes.c_uint32()
                detail = ctypes.cast(buffer, ctypes.POINTER(DriverDetail)).contents
                detail.size = ctypes.sizeof(DriverDetail)
                if not self.api.SetupDiGetDriverInfoDetailW(
                    self.handle,
                    ctypes.byref(self.info),
                    ctypes.byref(item),
                    buffer,
                    len(buffer),
                    ctypes.byref(required),
                ) or not DriverDetail.hardware.offset + 2 <= required.value <= len(buffer):
                    fail()
                version = ".".join(str((item.version >> n) & 65535) for n in (48, 32, 16, 0))
                if (
                    PureWindowsPath(detail.inf) in allowed
                    and item.provider == identity.provider
                    and version == identity.driver_ver.split(",")[1]
                ):
                    selected.append(item)
            if len(selected) != 1:
                fail()
            candidate = selected[0]
            if not self.api.SetupDiSetSelectedDriverW(
                self.handle, ctypes.byref(self.info), ctypes.byref(candidate)
            ):
                fail()
            actual = DriverInfo()
            actual.size = ctypes.sizeof(actual)
            if (
                not self.api.SetupDiGetSelectedDriverW(
                    self.handle, ctypes.byref(self.info), ctypes.byref(actual)
                )
                or actual.version != candidate.version
                or actual.provider != candidate.provider
                or actual.reserved != candidate.reserved
            ):
                fail()
            self.selected = candidate

    def _guard(self, journal, expected, phase):
        self._open()
        journal.assert_worker(expected, phase)
        value = expected.value()
        if self.selected is None or value["instance"] != self.instance:
            fail()
        if self.api_owner.instance(self.handle, self.info) != self.instance:
            fail()
        WindowsDriverStore().verify(value["package"])

    def register(self, journal, expected):
        with self._lock:
            self._guard(journal, expected, "register_calling")
            self.api_owner.ensure_clean(current=self)
            with defer_interrupt():
                self.registration_started = True
                result = self.api.SetupDiCallClassInstaller(
                    0x19, self.handle, ctypes.byref(self.info)
                )
                error = 0 if result else ctypes.get_last_error() & 0xFFFFFFFF
            return {"return": int(result), "error": error}

    def install(self, journal, expected):
        with self._lock:
            self._guard(journal, expected, "install_calling")
            if not self.registration_started:
                fail()
            reboot = ctypes.c_int()
            result = self.api_owner.newdev.DiInstallDevice(
                None,
                self.handle,
                ctypes.byref(self.info),
                ctypes.byref(self.selected),
                0,
                ctypes.byref(reboot),
            )
            error = 0 if result else ctypes.get_last_error() & 0xFFFFFFFF
            return {"return": int(result), "error": error, "reboot": reboot.value}

    def observe(self, *, timeout=15):
        with self._lock:
            self._open()
            if type(timeout) not in (int, float) or not 0 < timeout <= 15:
                fail()
            deadline = time.monotonic() + timeout
            status = None
            while True:
                flags, problem = ctypes.c_uint32(), ctypes.c_uint32()
                code = self.api_owner.cfg.CM_Get_DevNode_Status(
                    ctypes.byref(flags), ctypes.byref(problem), self.info.devinst, 0
                )
                status = {
                    "return": int(code),
                    "status": flags.value if code == 0 else None,
                    "problem": problem.value if code == 0 else None,
                }
                try:
                    device = self.api_owner.metadata(self.handle, self.info)
                    values = self.api_owner.driver_values(self.handle, self.info)
                    driver = {
                        "inf": values.get("InfPath", "").casefold(),
                        "version": values.get("DriverVersion"),
                        "provider": values.get("ProviderName", ""),
                    }
                    driver.update(self.api_owner.hashes(driver["inf"]))
                    identity = self.approval.identity
                    if (
                        valid_device(device, self.instance, complete=True)
                        and valid_driver(driver)
                        and driver["inf"] == PureWindowsPath(identity.published_inf).name.casefold()
                        and driver["provider"] == identity.provider
                        and driver["inf_sha256"] == FILES["OemVista.inf"][1]
                        and driver["image_sha256"] == FILES["tap0901.sys"][1]
                        and code == 0
                        and problem.value == 0
                        and flags.value & 8
                    ):
                        return device, driver, status
                except (ClientError, OSError, ValueError, TypeError, UnicodeError):
                    pass
                if time.monotonic() >= deadline:
                    return None, None, status
                time.sleep(0.1)

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closing = True
            try:
                if self.driver_list:
                    with defer_interrupt():
                        if not self.api.SetupDiDestroyDriverInfoList(
                            self.handle, ctypes.byref(self.info), 2
                        ):
                            fail()
                        self.driver_list = False
                        self.selected = None
                if self.handle is not None:
                    with defer_interrupt():
                        if not self.api.SetupDiDestroyDeviceInfoList(self.handle):
                            fail()
                        self.handle = None
            except BaseException as error:
                error.tap_native_owner = self
                raise
            self.closed = True
