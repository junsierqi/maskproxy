"""Exact Windows Net-class identities; no driver download or package update."""

import ctypes
import hashlib
import os
import re
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath

from .errors import ClientError

NET_CLASS = "4d36e972-e325-11ce-bfc1-08002be10318"
INSTANCE_PATTERN = r"ROOT\\MASKPROXYTAP\\[A-F0-9]{32}"
HARDWARE = frozenset({"tap0901", r"root\tap0901"})


def last_error():
    # SetupAPI application errors can arrive as signed c_int values. Compare
    # their documented DWORD representation without widening absence.
    return ctypes.get_last_error() & 0xFFFFFFFF


def fail(code="adapter_native_failed"):
    raise ClientError(
        code,
        {
            "adapter_native_failed": "Windows adapter setup could not finish safely.",
            "adapter_identity_changed": "The owned Windows adapter identity changed.",
            "adapter_driver_unavailable": "A supported existing TAP driver is required.",
            "adapter_reboot_required": "Windows adapter recovery requires a verified host restart.",
        }[code],
    ) from None


def valid_instance(value):
    return isinstance(value, str) and re.fullmatch(INSTANCE_PATTERN, value) is not None


def canonical_guid(value):
    if not isinstance(value, str) or len(value) != 38:
        fail("adapter_identity_changed")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        fail("adapter_identity_changed")
    result = "{" + str(parsed).upper() + "}"
    if not parsed.int or value != result:
        fail("adapter_identity_changed")
    return result


def valid_driver(value):
    return (
        isinstance(value, dict)
        and set(value) == {"inf", "version", "provider", "inf_sha256", "image_sha256"}
        and isinstance(value["inf"], str)
        and re.fullmatch(r"oem[0-9]{1,5}\.inf", value["inf"]) is not None
        and value["version"] == "9.27.0.0"
        and isinstance(value["provider"], str)
        and 0 < len(value["provider"]) < 256
        and "\0" not in value["provider"]
        and all(
            isinstance(value[key], str) and re.fullmatch("[a-f0-9]{64}", value[key])
            for key in ("inf_sha256", "image_sha256")
        )
    )


def valid_device(value, instance, *, complete=False):
    if (
        not isinstance(value, dict)
        or set(value) != {"instance", "guid", "hardware", "service"}
        or value["instance"] != instance
        or not valid_instance(instance)
        or not isinstance(value["hardware"], list)
        or not 1 <= len(value["hardware"]) <= 4
        or any(item not in HARDWARE for item in value["hardware"])
        or value["service"] not in ("", "tap0901")
    ):
        return False
    try:
        if value["guid"] is not None:
            canonical_guid(value["guid"])
    except ClientError:
        return False
    return not complete or (value["guid"] is not None and value["service"] == "tap0901")


D, H, W = ctypes.c_uint32, ctypes.c_void_p, ctypes.c_wchar


class Guid(ctypes.Structure):
    _fields_ = [("raw", ctypes.c_ubyte * 16)]


class DeviceInfo(ctypes.Structure):
    _fields_ = [("size", D), ("guid", Guid), ("devinst", D), ("reserved", ctypes.c_size_t)]


class DriverInfo(ctypes.Structure):
    _fields_ = [
        ("size", D),
        ("kind", D),
        ("reserved", ctypes.c_size_t),
        ("description", W * 256),
        ("manufacturer", W * 256),
        ("provider", W * 256),
        ("date", D * 2),
        ("version", ctypes.c_uint64),
    ]


class DriverDetail(ctypes.Structure):
    _fields_ = [
        ("size", D),
        ("date", D * 2),
        ("offset", D),
        ("length", D),
        ("reserved", ctypes.c_size_t),
        ("section", W * 256),
        ("inf", W * 260),
        ("description", W * 256),
        ("hardware", W * 1),
    ]


class InstallParams(ctypes.Structure):
    _fields_ = [
        ("size", D),
        ("flags", D),
        ("extra", D),
        ("window", H),
        ("handler", H),
        ("context", H),
        ("queue", H),
        ("class_reserved", ctypes.c_size_t),
        ("reserved", D),
        ("driver_path", W * 260),
    ]


class RemoveParams(ctypes.Structure):
    _fields_ = [("size", D), ("function", D), ("scope", D), ("profile", D)]


class NativeAdapters:
    def __init__(self):
        if os.name != "nt" or ctypes.sizeof(H) != 8:
            fail("adapter_driver_unavailable")
        import winreg

        self.registry = winreg
        self.api = a = ctypes.WinDLL("setupapi.dll", use_last_error=True, winmode=0x800)
        self.newdev = ctypes.WinDLL("newdev.dll", use_last_error=True, winmode=0x800)
        p = ctypes.POINTER
        functions = {
            "SetupDiCreateDeviceInfoList": ([p(Guid), H], H),
            "SetupDiGetClassDevsW": ([p(Guid), ctypes.c_wchar_p, H, D], H),
            "SetupDiEnumDeviceInfo": ([H, D, p(DeviceInfo)], ctypes.c_int),
            "SetupDiCreateDeviceInfoW": (
                [H, ctypes.c_wchar_p, p(Guid), ctypes.c_wchar_p, H, D, p(DeviceInfo)],
                ctypes.c_int,
            ),
            "SetupDiOpenDeviceInfoW": ([H, ctypes.c_wchar_p, H, D, p(DeviceInfo)], ctypes.c_int),
            "SetupDiGetDeviceInstanceIdW": (
                [H, p(DeviceInfo), ctypes.c_wchar_p, D, p(D)],
                ctypes.c_int,
            ),
            "SetupDiGetDeviceRegistryPropertyW": (
                [H, p(DeviceInfo), D, p(D), H, D, p(D)],
                ctypes.c_int,
            ),
            "SetupDiSetDeviceRegistryPropertyW": ([H, p(DeviceInfo), D, H, D], ctypes.c_int),
            "SetupDiOpenDevRegKey": ([H, p(DeviceInfo), D, D, D, D], H),
            "SetupDiSetSelectedDevice": ([H, p(DeviceInfo)], ctypes.c_int),
            "SetupDiBuildDriverInfoList": ([H, p(DeviceInfo), D], ctypes.c_int),
            "SetupDiEnumDriverInfoW": ([H, p(DeviceInfo), D, D, p(DriverInfo)], ctypes.c_int),
            "SetupDiGetDriverInfoDetailW": (
                [H, p(DeviceInfo), p(DriverInfo), H, D, p(D)],
                ctypes.c_int,
            ),
            "SetupDiSetSelectedDriverW": ([H, p(DeviceInfo), p(DriverInfo)], ctypes.c_int),
            "SetupDiDestroyDriverInfoList": ([H, p(DeviceInfo), D], ctypes.c_int),
            "SetupDiCallClassInstaller": ([D, H, p(DeviceInfo)], ctypes.c_int),
            "SetupDiSetClassInstallParamsW": ([H, p(DeviceInfo), H, D], ctypes.c_int),
            "SetupDiGetDeviceInstallParamsW": ([H, p(DeviceInfo), p(InstallParams)], ctypes.c_int),
            "SetupDiDestroyDeviceInfoList": ([H], ctypes.c_int),
            "SetupSetNonInteractiveMode": ([ctypes.c_int], ctypes.c_int),
        }
        for name, (arguments, result) in functions.items():
            function = getattr(a, name)
            function.argtypes, function.restype = arguments, result
        self.newdev.DiInstallDevice.argtypes = [
            H,
            H,
            p(DeviceInfo),
            p(DriverInfo),
            D,
            p(ctypes.c_int),
        ]
        self.newdev.DiInstallDevice.restype = ctypes.c_int
        a.SetupSetNonInteractiveMode(True)
        self.net = Guid()
        ctypes.memmove(ctypes.byref(self.net), uuid.UUID(NET_CLASS).bytes_le, 16)
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        kernel.GetWindowsDirectoryW.argtypes = [ctypes.c_wchar_p, D]
        buffer = ctypes.create_unicode_buffer(32768)
        length = kernel.GetWindowsDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            fail()
        self.windows = Path(buffer.value)

    @contextmanager
    def info_set(self, *, present=False):
        handle = (
            self.api.SetupDiGetClassDevsW(ctypes.byref(self.net), None, None, 2)
            if present
            else self.api.SetupDiCreateDeviceInfoList(ctypes.byref(self.net), None)
        )
        if handle in (None, ctypes.c_void_p(-1).value):
            fail()
        try:
            yield handle
        finally:
            if not self.api.SetupDiDestroyDeviceInfoList(handle):
                fail()

    def open_device(self, handle, instance):
        info = DeviceInfo()
        info.size = ctypes.sizeof(info)
        if not self.api.SetupDiOpenDeviceInfoW(handle, instance, None, 0, ctypes.byref(info)):
            if last_error() == 0xE000020B:  # SDK ERROR_NO_SUCH_DEVINST only.
                return None
            fail()
        return info

    def instance(self, handle, info):
        buffer, required = ctypes.create_unicode_buffer(512), D()
        if not self.api.SetupDiGetDeviceInstanceIdW(
            handle, ctypes.byref(info), buffer, len(buffer), ctypes.byref(required)
        ):
            fail()
        return buffer.value.upper()

    def property(self, handle, info, key, *, optional=False):
        buffer, kind, size = ctypes.create_string_buffer(65536), D(), D()
        if not self.api.SetupDiGetDeviceRegistryPropertyW(
            handle,
            ctypes.byref(info),
            key,
            ctypes.byref(kind),
            buffer,
            len(buffer),
            ctypes.byref(size),
        ):
            if optional and last_error() == 13:
                return None
            fail()
        if kind.value not in (1, 7) or not 2 <= size.value <= len(buffer) or size.value % 2:
            fail()
        value = buffer.raw[: size.value].decode("utf-16-le", errors="strict")
        if not value.endswith("\0"):
            fail()
        return value.rstrip("\0").split("\0") if kind.value == 7 else value[:-1]

    def driver_values(self, handle, info):
        value = self.api.SetupDiOpenDevRegKey(handle, ctypes.byref(info), 1, 0, 2, 0x20019)
        if value in (None, ctypes.c_void_p(-1).value):
            if last_error() in (2, 0xE0000204):
                return {}
            fail()
        result = {}
        try:
            for name in ("NetCfgInstanceId", "InfPath", "DriverVersion", "ProviderName"):
                try:
                    text, kind = self.registry.QueryValueEx(value, name)
                except FileNotFoundError:
                    continue
                if (
                    kind != self.registry.REG_SZ
                    or not isinstance(text, str)
                    or not 0 < len(text) <= 512
                    or "\0" in text
                ):
                    fail()
                result[name] = text
        finally:
            self.registry.CloseKey(value)
        return result

    def metadata(self, handle, info):
        values = self.driver_values(handle, info)
        guid = values.get("NetCfgInstanceId")
        return dict(
            instance=self.instance(handle, info),
            guid=canonical_guid(guid.upper()) if guid is not None else None,
            hardware=[item.casefold() for item in self.property(handle, info, 1)],
            service=(self.property(handle, info, 4, optional=True) or "").casefold(),
        )

    def query(self, instance):
        if not valid_instance(instance):
            fail("adapter_identity_changed")
        with self.info_set() as handle:
            info = self.open_device(handle, instance)
            if info is None:
                return None
            value = self.metadata(handle, info)
            if not valid_device(value, instance):
                fail("adapter_identity_changed")
            return value

    @staticmethod
    def file_hash(path, maximum):
        info = path.lstat()
        if (
            getattr(info, "st_file_attributes", 0) & 0x400
            or not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= maximum
        ):
            fail("adapter_driver_unavailable")
        with path.open("rb") as stream:
            raw = stream.read(maximum + 1)
        if len(raw) != info.st_size:
            fail("adapter_driver_unavailable")
        return hashlib.sha256(raw).hexdigest()

    def hashes(self, inf):
        if not isinstance(inf, str) or not re.fullmatch(r"oem[0-9]{1,5}\.inf", inf):
            fail("adapter_driver_unavailable")
        with self.registry.OpenKey(
            self.registry.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\tap0901",
        ) as key:
            image, kind = self.registry.QueryValueEx(key, "ImagePath")
            service_type, _ = self.registry.QueryValueEx(key, "Type")
        absolute = str(self.windows / "System32/drivers/tap0901.sys").casefold()
        allowed = {
            absolute,
            "\\??\\" + absolute,
            r"\systemroot\system32\drivers\tap0901.sys",
            r"system32\drivers\tap0901.sys",
            r"%systemroot%\system32\drivers\tap0901.sys",
        }
        if (
            kind not in (self.registry.REG_SZ, self.registry.REG_EXPAND_SZ)
            or not isinstance(image, str)
            or image.casefold() not in allowed
            or service_type != 1
        ):
            fail("adapter_driver_unavailable")
        return dict(
            inf_sha256=self.file_hash(self.windows / "INF" / inf, 4 * 1024 * 1024),
            image_sha256=self.file_hash(
                self.windows / "System32/drivers/tap0901.sys", 16 * 1024 * 1024
            ),
        )

    def discover_driver(self):
        found = []
        with self.info_set(present=True) as handle:
            for index in range(1025):
                info = DeviceInfo()
                info.size = ctypes.sizeof(info)
                if not self.api.SetupDiEnumDeviceInfo(handle, index, ctypes.byref(info)):
                    if last_error() == 259:
                        break
                    fail()
                if index == 1024:
                    fail()
                hardware = self.property(handle, info, 1, optional=True)
                service = self.property(handle, info, 4, optional=True)
                if (
                    not isinstance(hardware, list)
                    or not set(item.casefold() for item in hardware) <= HARDWARE
                    or not hardware
                    or (service or "").casefold() != "tap0901"
                ):
                    continue
                values = self.driver_values(handle, info)
                candidate = dict(
                    inf=values.get("InfPath", "").casefold(),
                    version=values.get("DriverVersion"),
                    provider=values.get("ProviderName", ""),
                )
                candidate.update(self.hashes(candidate["inf"]))
                if not valid_driver(candidate):
                    fail("adapter_driver_unavailable")
                if candidate not in found:
                    found.append(candidate)
            else:
                fail()
        if len(found) != 1:
            fail("adapter_driver_unavailable")
        return found[0]

    def install(self, handle, info, driver):
        if self.hashes(driver["inf"]) != {
            key: driver[key] for key in ("inf_sha256", "image_sha256")
        }:
            fail("adapter_driver_unavailable")
        if not self.api.SetupDiBuildDriverInfoList(handle, ctypes.byref(info), 2):
            fail()
        try:
            selected = []
            for index in range(129):
                item = DriverInfo()
                item.size = ctypes.sizeof(item)
                if not self.api.SetupDiEnumDriverInfoW(
                    handle, ctypes.byref(info), 2, index, ctypes.byref(item)
                ):
                    if last_error() == 259:
                        break
                    fail()
                if index == 128:
                    fail()
                buffer, required = ctypes.create_string_buffer(65536), D()
                detail = ctypes.cast(buffer, ctypes.POINTER(DriverDetail)).contents
                detail.size = ctypes.sizeof(DriverDetail)
                if not self.api.SetupDiGetDriverInfoDetailW(
                    handle,
                    ctypes.byref(info),
                    ctypes.byref(item),
                    buffer,
                    len(buffer),
                    ctypes.byref(required),
                ):
                    fail()
                version = ".".join(
                    str((item.version >> shift) & 65535) for shift in (48, 32, 16, 0)
                )
                if (
                    PureWindowsPath(detail.inf).name.casefold() == driver["inf"]
                    and version == driver["version"]
                    and item.provider == driver["provider"]
                ):
                    selected.append(item)
            if len(selected) != 1:
                fail("adapter_driver_unavailable")
            if not self.api.SetupDiSetSelectedDriverW(
                handle, ctypes.byref(info), ctypes.byref(selected[0])
            ):
                fail()
            reboot = ctypes.c_int()
            if not self.newdev.DiInstallDevice(
                None, handle, ctypes.byref(info), ctypes.byref(selected[0]), 2, ctypes.byref(reboot)
            ):
                fail()
            if reboot.value:
                fail("adapter_reboot_required")
        finally:
            if not self.api.SetupDiDestroyDriverInfoList(handle, ctypes.byref(info), 2):
                fail()

    def create(self, instance, driver):
        if not valid_instance(instance) or not valid_driver(driver):
            fail("adapter_identity_changed")
        with self.info_set() as handle:
            if self.open_device(handle, instance) is not None:
                fail("adapter_identity_changed")
            info = DeviceInfo()
            info.size = ctypes.sizeof(info)
            if not self.api.SetupDiCreateDeviceInfoW(
                handle,
                instance,
                ctypes.byref(self.net),
                "MaskProxy owned TAP",
                None,
                0,
                ctypes.byref(info),
            ):
                fail()
            if self.instance(handle, info) != instance:
                fail("adapter_identity_changed")
            if not self.api.SetupDiSetSelectedDevice(handle, ctypes.byref(info)):
                fail()
            hardware = ctypes.create_unicode_buffer("tap0901\0")
            if not self.api.SetupDiSetDeviceRegistryPropertyW(
                handle, ctypes.byref(info), 1, hardware, ctypes.sizeof(hardware)
            ):
                fail()
            if not self.api.SetupDiCallClassInstaller(0x19, handle, ctypes.byref(info)):
                fail()
            self.install(handle, info, driver)
            deadline = time.monotonic() + 10
            while True:
                value = self.metadata(handle, info)
                if valid_device(value, instance, complete=True):
                    return value
                if time.monotonic() >= deadline:
                    fail()
                time.sleep(0.1)

    def remove(self, instance, expected_guid):
        if not valid_instance(instance):
            fail("adapter_identity_changed")
        if expected_guid is not None:
            canonical_guid(expected_guid)
        with self.info_set() as handle:
            info = self.open_device(handle, instance)
            if info is None:
                return
            value = self.metadata(handle, info)
            if not valid_device(value, instance) or (
                expected_guid is not None and value["guid"] != expected_guid
            ):
                fail("adapter_identity_changed")
            parameters = RemoveParams(8, 5, 1, 0)
            if not self.api.SetupDiSetClassInstallParamsW(
                handle, ctypes.byref(info), ctypes.byref(parameters), ctypes.sizeof(parameters)
            ):
                fail()
            if not self.api.SetupDiCallClassInstaller(5, handle, ctypes.byref(info)):
                fail()
            installed = InstallParams()
            installed.size = ctypes.sizeof(installed)
            if not self.api.SetupDiGetDeviceInstallParamsW(
                handle, ctypes.byref(info), ctypes.byref(installed)
            ):
                fail()
            if installed.flags & 0x180:
                fail("adapter_reboot_required")
        if self.query(instance) is not None:
            fail()
