"""Inactive approved staged identity, never an installed driver or device grant."""

import ctypes
import os
import platform
import sys
import threading
import uuid
from dataclasses import dataclass

from .driver_stage_journal import available, validate_report
from .errors import ClientError
from .vpn_runtime_windows import defer_interrupt
from .windows_adapter_native import NET_CLASS, Guid
from .windows_driver_package import FILES, ApprovedTapPackage
from .windows_driver_store import WindowsDriverStore, _short_path

PROVIDER = "TAP-Windows Provider V9"
DRIVER_VER = "02/27/2024,9.27.0.0"
CATALOG = "tap0901.cat"


def fail():
    raise ClientError(
        "unapproved_staged_driver", "The approved staged driver could not be verified."
    ) from None


def _supported():
    return (
        os.name == "nt"
        and platform.machine().lower() in {"amd64", "x86_64"}
        and sys.maxsize > 2**32
        and ctypes.sizeof(ctypes.c_void_p) == 8
    )


def _public(error):
    if isinstance(error, (OSError, ValueError, TypeError, ClientError)):
        return ClientError(
            "unapproved_staged_driver", "The approved staged driver could not be verified."
        )
    return error


class InfInformation(ctypes.Structure):
    _fields_ = [
        ("style", ctypes.c_uint32),
        ("count", ctypes.c_uint32),
        ("data", ctypes.c_ubyte * 1),
    ]


class InfContext(ctypes.Structure):
    # Opaque API-owned values; only the documented layout is declared.
    _fields_ = [
        ("inf", ctypes.c_void_p),
        ("current_inf", ctypes.c_void_p),
        ("section", ctypes.c_uint32),
        ("line", ctypes.c_uint32),
    ]


def _text(value, required):
    if (
        not 1 < required.value <= len(value)
        or value[required.value - 1] != "\0"
        or len(value.value.encode("utf-16-le")) // 2 + 1 != required.value
    ):
        fail()
    return value.value


class _InfQuery:
    """One original SetupAPI HINF, closed before its caller releases source pins."""

    def __init__(self, package):
        self._lock = threading.RLock()
        self.hinf = None
        self.closed = self.closing = False
        if not _supported() or type(package) is not ApprovedTapPackage:
            fail()
        self.api = ctypes.WinDLL("setupapi.dll", use_last_error=True, winmode=0x800)
        p, d, w = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p
        self.api.SetupDiGetINFClassW.argtypes = [w, ctypes.POINTER(Guid), w, d, ctypes.POINTER(d)]
        self.api.SetupDiGetINFClassW.restype = ctypes.c_int
        self.api.SetupOpenInfFileW.argtypes = [w, w, d, ctypes.POINTER(d)]
        self.api.SetupOpenInfFileW.restype = p
        self.api.SetupCloseInfFile.argtypes = [p]
        self.api.SetupCloseInfFile.restype = None  # Documented VOID, never a BOOL status.
        self.api.SetupGetInfInformationW.argtypes = [p, d, p, d, ctypes.POINTER(d)]
        self.api.SetupGetInfInformationW.restype = ctypes.c_int
        self.api.SetupQueryInfVersionInformationW.argtypes = [p, d, w, w, d, ctypes.POINTER(d)]
        self.api.SetupQueryInfVersionInformationW.restype = ctypes.c_int
        self.api.SetupFindFirstLineW.argtypes = [p, w, w, ctypes.POINTER(InfContext)]
        self.api.SetupFindFirstLineW.restype = ctypes.c_int
        self.api.SetupGetFieldCount.argtypes = [ctypes.POINTER(InfContext)]
        self.api.SetupGetFieldCount.restype = d
        self.api.SetupGetStringFieldW.argtypes = [
            ctypes.POINTER(InfContext),
            d,
            w,
            d,
            ctypes.POINTER(d),
        ]
        self.api.SetupGetStringFieldW.restype = ctypes.c_int
        source = _short_path(package.inf)
        guid, name, required = Guid(), ctypes.create_unicode_buffer(32), d()
        if not self.api.SetupDiGetINFClassW(
            source, ctypes.byref(guid), name, len(name), ctypes.byref(required)
        ):
            fail()
        if (
            required.value != 4
            or name.value != "Net"
            or str(uuid.UUID(bytes_le=bytes(guid.raw))) != NET_CLASS
        ):
            fail()
        # WIN4 only, on the pinned private source outside the OS INF directory.
        # CACHE_DISABLE deletes cache. No append, search or cache flags belong here.
        with defer_interrupt():
            self.hinf = self.api.SetupOpenInfFileW(source, "Net", 2, None)
            if self.hinf in (None, 0, ctypes.c_void_p(-1).value):
                self.hinf = None
                fail()
        required = d()
        if (
            not self.api.SetupGetInfInformationW(self.hinf, 1, None, 0, ctypes.byref(required))
            or not ctypes.sizeof(InfInformation) <= required.value <= 65536
        ):
            fail()
        size = required.value
        buffer = ctypes.create_string_buffer(size)
        if (
            not self.api.SetupGetInfInformationW(self.hinf, 1, buffer, size, ctypes.byref(required))
            or required.value != size
        ):
            fail()
        header = ctypes.cast(buffer, ctypes.POINTER(InfInformation)).contents
        if header.style != 2 or header.count != 1:
            fail()
        metadata = {}
        for key in ("Provider", "DriverVer", "CatalogFile"):
            value, required = ctypes.create_unicode_buffer(256), d()
            if not self.api.SetupQueryInfVersionInformationW(
                buffer, 0, key, value, len(value), ctypes.byref(required)
            ):
                fail()
            metadata[key] = _text(value, required)
        # VersionInformation returns only DriverVer's first (date) field.
        # Read both native parsed fields instead of accepting a date as a version.
        context = InfContext()
        if (
            not self.api.SetupFindFirstLineW(
                self.hinf, "Version", "DriverVer", ctypes.byref(context)
            )
            or self.api.SetupGetFieldCount(ctypes.byref(context)) != 2
        ):
            fail()
        fields = []
        for index in (1, 2):
            value, required = ctypes.create_unicode_buffer(256), d()
            if not self.api.SetupGetStringFieldW(
                ctypes.byref(context), index, value, len(value), ctypes.byref(required)
            ):
                fail()
            fields.append(_text(value, required))
        if metadata["DriverVer"] != fields[0]:
            fail()
        metadata["DriverVer"] = ",".join(fields)
        if metadata != dict(Provider=PROVIDER, DriverVer=DRIVER_VER, CatalogFile=CATALOG):
            fail()
        self.metadata = metadata

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closing = True
            if self.hinf is not None:
                with defer_interrupt():
                    self.api.SetupCloseInfFile(self.hinf)
                    self.hinf = None
            self.closed = True


@dataclass(frozen=True, slots=True, repr=False)
class StagedDriverIdentity:
    published_inf: str
    repository_inf: str
    class_guid: str
    provider: str
    driver_ver: str
    catalog: str
    inf_sha256: str
    image_sha256: str
    catalog_sha256: str


class ApprovedStagedDriver:
    """Keep source pins and original INF handle; exported data remains a snapshot."""

    def __init__(self, source, report):
        self._lock = threading.RLock()
        self.package = self.query = None
        self.closed = self.closing = False
        try:
            if not _supported():
                fail()
            report = validate_report(report)
            if not available(report):
                fail()
            with defer_interrupt():
                self.package = ApprovedTapPackage.__new__(ApprovedTapPackage)
                ApprovedTapPackage.__init__(self.package, source)
            store = WindowsDriverStore()
            before = store.verify(report)
            # Register before initialization: a later fault cannot lose its HINF.
            self.query = _InfQuery.__new__(_InfQuery)
            _InfQuery.__init__(self.query, self.package)
            if store.verify(report) != before:
                fail()
            self._identity = StagedDriverIdentity(
                published_inf=before["destination"],
                repository_inf=before["repository"],
                class_guid=NET_CLASS,
                provider=self.query.metadata["Provider"],
                driver_ver=self.query.metadata["DriverVer"],
                catalog=self.query.metadata["CatalogFile"],
                inf_sha256=FILES["OemVista.inf"][1],
                image_sha256=FILES["tap0901.sys"][1],
                catalog_sha256=FILES["tap0901.cat"][1],
            )
        except BaseException as error:
            converted = _public(error)
            self._cleanup_error(converted)
            raise converted from None

    @property
    def identity(self):
        with self._lock:
            if self.closed or self.closing:
                fail()
            return self._identity

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closing = True
            try:
                if self.query is not None:
                    self.query.close()
                if self.package is not None:
                    self.package.close()
            except BaseException as error:
                converted = _public(error)
                converted.staged_driver_owner = self
                raise converted from None
            self.closed = True

    def _cleanup_error(self, error):
        try:
            self.close()
        except BaseException:
            error.add_note("Staged driver handle cleanup remains uncertain.")
        if not self.closed:
            error.staged_driver_owner = self

    def __enter__(self):
        with self._lock:
            if self.closed or self.closing:
                fail()
            return self

    def __exit__(self, _kind, error, _traceback):
        if error is None:
            self.close()
        else:
            self._cleanup_error(error)
