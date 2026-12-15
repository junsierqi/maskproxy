"""Declared native-API models plus explicitly enabled private Windows observations."""

import argparse
import copy
import ctypes
import signal
import sys
import threading
import unittest
import uuid
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import Mock, patch

from maskproxy_device import windows_driver_selection as selection
from maskproxy_device.errors import ClientError
from maskproxy_device.windows_driver_package import FILES

PACKAGE = REPORT = None


def fixture_report():
    facts = {n: dict(size=s, sha256=h) for n, (s, h) in FILES.items()}
    facts["published"] = facts["OemVista.inf"].copy()
    return dict(
        **{"return": 1, "error": 0},
        destination=r"C:\Windows\INF\oem6.inf",
        repository=r"C:\Windows\System32\DriverStore\FileRepository\fixture\OemVista.inf",
        files=facts,
    )


class FakePackage:
    events = []

    def __init__(self, source):
        self.inf = source / "OemVista.inf"
        self.closed = False

    def close(self):
        self.events.append("pins")
        self.closed = True


class FakeApi:
    """Only declared query/close functions; no device/store setters."""

    def __init__(self):
        self.events = FakePackage.events = []
        self.handle, self.size, self.style, self.count = 101, 32, 2, 1
        self.class_name, self.class_guid, self.class_size = "Net", selection.NET_CLASS, 4
        self.class_ok = self.info_ok = self.query_ok = True
        self.second_size = None
        self.required_override = None
        self.metadata = dict(
            Provider=selection.PROVIDER,
            DriverVer=selection.DRIVER_VER.split(",")[0],
            CatalogFile=selection.CATALOG,
        )
        self.fields = selection.DRIVER_VER.split(",")
        self.find_ok = self.field_ok = True
        self.field_count = 2
        self.field_required_override = None
        self.close_error = self.info_error = None
        for name, method in (
            ("SetupDiGetINFClassW", self.inf_class),
            ("SetupOpenInfFileW", self.open),
            ("SetupCloseInfFile", self.close),
            ("SetupGetInfInformationW", self.info),
            ("SetupQueryInfVersionInformationW", self.query),
            ("SetupFindFirstLineW", self.find),
            ("SetupGetFieldCount", lambda _context: self.field_count),
            ("SetupGetStringFieldW", self.field),
        ):
            setattr(self, name, Mock(side_effect=method))

    def inf_class(self, _path, guid, name, size, required):
        guid._obj.raw[:] = uuid.UUID(self.class_guid).bytes_le
        name.value = self.class_name
        required._obj.value = self.class_size
        return int(self.class_ok)

    def open(self, _source, kind, flags, error_line):
        if (kind, flags, error_line) != ("Net", 2, None):
            raise AssertionError("No append/search/cache flags permitted")
        self.events.append("open")
        return self.handle

    def close(self, handle):
        self.events.append(("close", handle))
        if self.close_error is not None:
            raise self.close_error
        return None  # Native API has no result, not a false success code.

    def info(self, handle, search, buffer, size, required):
        if handle != self.handle or search != 1:
            raise AssertionError("Exact original HINF required")
        if self.info_error is not None:
            raise self.info_error
        required._obj.value = (
            self.second_size if buffer is not None and self.second_size is not None else self.size
        )
        if buffer is not None:
            header = ctypes.cast(buffer, ctypes.POINTER(selection.InfInformation)).contents
            header.style, header.count = self.style, self.count
        return int(self.info_ok)

    def query(self, _buffer, index, key, value, size, required):
        if index != 0 or key not in self.metadata:
            raise AssertionError("Only one declared INF and three keys")
        value.value = self.metadata[key]
        required._obj.value = (
            self.required_override
            if self.required_override is not None
            else len(value.value.encode("utf-16-le", errors="surrogatepass")) // 2 + 1
        )
        return int(self.query_ok)

    def find(self, handle, section, key, _context):
        if (handle, section, key) != (self.handle, "Version", "DriverVer"):
            raise AssertionError("Exact original INF and DriverVer line required")
        return int(self.find_ok)

    def field(self, _context, index, value, size, required):
        if index not in (1, 2):
            raise AssertionError("Only native date and version fields")
        value.value = self.fields[index - 1]
        required._obj.value = (
            self.field_required_override
            if self.field_required_override is not None
            else len(value.value.encode("utf-16-le", errors="surrogatepass")) // 2 + 1
        )
        return int(self.field_ok)


@contextmanager
def model(api=None, store=None):
    api = api or FakeApi()
    store = store or Mock()
    store.verify.return_value = fixture_report()
    with (
        patch.object(selection, "_supported", return_value=True),
        patch.object(selection, "ApprovedTapPackage", FakePackage),
        patch.object(selection, "WindowsDriverStore", return_value=store),
        patch.object(selection.ctypes, "WinDLL", return_value=api, create=True),
    ):
        yield api, store


def create():
    return selection.ApprovedStagedDriver(Path(__file__).resolve().parent, fixture_report())


class QueryModels(unittest.TestCase):
    def test_real_sigint_after_source_initialization_closes_registered_package(self):
        with model() as (api, _store):
            original_init = FakePackage.__init__

            def interrupt_after(package, source):
                original_init(package, source)
                signal.raise_signal(signal.SIGINT)

            with (
                patch.object(FakePackage, "__init__", interrupt_after),
                self.assertRaises(KeyboardInterrupt),
            ):
                create()
            self.assertEqual(api.events, ["pins"])
            api.SetupOpenInfFileW.assert_not_called()

    def test_exact_query_metadata_immutable_snapshot_and_handle_before_pins(self):
        with model() as (api, store):
            owner = create()
            self.assertEqual(owner.identity.provider, selection.PROVIDER)
            self.assertEqual(store.verify.call_count, 2)
            with self.assertRaises(FrozenInstanceError):
                owner.identity.provider = "changed"
            self.assertIsNone(api.SetupCloseInfFile.restype)
            owner.close()
            owner.close()
            self.assertEqual(api.events, ["open", ("close", 101), "pins"])
            with self.assertRaises(ClientError):
                _ = owner.identity
            with self.assertRaises(ClientError):
                owner.__enter__()

    def test_unsupported_platform_refuses_before_package_or_native_call(self):
        for system, machine, maximum in (
            ("posix", "AMD64", 2**63 - 1),
            ("nt", "ARM64", 2**63 - 1),
            ("nt", "AMD64", 2**31 - 1),
        ):
            with (
                self.subTest(system=system, machine=machine),
                patch.object(selection.os, "name", system),
                patch.object(selection.platform, "machine", return_value=machine),
                patch.object(selection.sys, "maxsize", maximum),
                patch.object(selection, "ApprovedTapPackage") as package,
                patch.object(selection.ctypes, "WinDLL", create=True) as dll,
            ):
                with self.assertRaises(ClientError):
                    selection.ApprovedStagedDriver(object(), None)
                package.assert_not_called()
                dll.assert_not_called()

    def test_unavailable_or_malformed_report_refuses_before_package_or_native(self):
        reports = [None, dict(fixture_report(), **{"return": 0, "error": 0})]
        for report in reports:
            with (
                model(),
                patch.object(selection, "ApprovedTapPackage") as package,
                patch.object(selection.ctypes, "WinDLL", create=True) as dll,
                self.assertRaises(ClientError),
            ):
                selection.ApprovedStagedDriver(object(), report)
            package.assert_not_called()
            dll.assert_not_called()

    def test_wrong_class_or_native_class_status_never_opens_hinf(self):
        for key, value in (
            ("class_name", "Other"),
            ("class_guid", str(uuid.UUID(int=1))),
            ("class_size", 32),
            ("class_ok", False),
        ):
            api = FakeApi()
            setattr(api, key, value)
            with self.subTest(key=key), model(api), self.assertRaises(ClientError):
                create()
            api.SetupOpenInfFileW.assert_not_called()
            api.SetupCloseInfFile.assert_not_called()
            self.assertEqual(api.events, ["pins"])

    def test_invalid_open_handle_is_not_closed_as_if_owned(self):
        for handle in (None, 0, ctypes.c_void_p(-1).value):
            api = FakeApi()
            api.handle = handle
            with self.subTest(handle=handle), model(api), self.assertRaises(ClientError):
                create()
            api.SetupCloseInfFile.assert_not_called()
            self.assertEqual(api.events, ["open", "pins"])

    def test_failed_oversized_or_changed_info_header_closes_original_hinf(self):
        for key, value in (
            ("info_ok", False),
            ("size", 0),
            ("size", 11),
            ("size", 65537),
            ("second_size", 33),
            ("style", 1),
            ("count", 2),
        ):
            api = FakeApi()
            setattr(api, key, value)
            with self.subTest(key=key, value=value), model(api), self.assertRaises(ClientError):
                create()
            self.assertEqual(api.events, ["open", ("close", 101), "pins"])

    def test_wrong_metadata_status_lengths_or_utf16_refuse_without_fallback(self):
        cases = [
            ("Provider", "Other"),
            ("DriverVer", "02/27/2024,9.26.0.0"),
            ("CatalogFile", "other.cat"),
            ("Provider", "\ud800"),
            ("query_ok", False),
            ("required_override", 0),
            ("required_override", 257),
            ("required_override", 2),
        ]
        for key, value in cases:
            api = FakeApi()
            if key in api.metadata:
                api.metadata[key] = value
            else:
                setattr(api, key, value)
            with self.subTest(key=key), model(api), self.assertRaises(ClientError):
                create()
            self.assertEqual(api.events, ["open", ("close", 101), "pins"])

    def test_store_changed_after_native_query_refuses_and_closes_before_pins(self):
        with model() as (api, store):
            changed = fixture_report()
            changed["return"], changed["error"] = 0, 80
            store.verify.side_effect = [fixture_report(), changed]
            with self.assertRaises(ClientError):
                create()
            self.assertEqual(api.events, ["open", ("close", 101), "pins"])

    def test_driverver_requires_both_native_fields_and_date_query_agreement(self):
        for key, value in (
            ("find_ok", False),
            ("field_count", 0),
            ("field_count", 3),
            ("field_ok", False),
            ("fields", ["02/27/2024", "9.26.0.0"]),
            ("fields", ["02/26/2024", "9.27.0.0"]),
            ("fields", ["02/27/2024", "\ud800"]),
            ("field_required_override", 257),
            ("field_required_override", 1),
        ):
            api = FakeApi()
            setattr(api, key, value)
            with self.subTest(key=key), model(api), self.assertRaises(ClientError):
                create()
            self.assertEqual(api.events, ["open", ("close", 101), "pins"])

    def test_constructor_interrupt_retains_original_hinf_and_package_until_retry(self):
        api = FakeApi()
        original = KeyboardInterrupt("declared interruption")
        api.info_error, api.close_error = original, OSError("declared pre-close fault")
        with model(api):
            with self.assertRaises(KeyboardInterrupt) as result:
                create()
            self.assertIs(result.exception, original)
            owner = result.exception.staged_driver_owner
            self.assertEqual(owner.query.hinf, 101)
            self.assertFalse(owner.package.closed)
            api.close_error = None
            owner.close()
            self.assertTrue(owner.closed)
            self.assertEqual(api.events, ["open", ("close", 101), ("close", 101), "pins"])

    def test_close_fault_preserves_owner_original_hinf_and_refuses_access(self):
        with model() as (api, _store):
            owner = create()
            api.close_error = OSError("declared pre-close fault")
            with self.assertRaises(ClientError) as result:
                owner.close()
            self.assertIs(result.exception.staged_driver_owner, owner)
            self.assertEqual(owner.query.hinf, 101)
            self.assertFalse(owner.package.closed)
            with self.assertRaises(ClientError):
                _ = owner.identity
            api.close_error = None
            owner.close()
            self.assertTrue(owner.package.closed)

    def test_concurrent_close_serializes_actual_query_close_before_source(self):
        with model() as (api, _store):
            owner = create()
            entered, release = threading.Event(), threading.Event()
            errors = []

            def blocked(handle):
                entered.set()
                if not release.wait(5):
                    raise AssertionError("Missing fixture release")
                return api.close(handle)

            def close():
                try:
                    owner.close()
                except BaseException as error:
                    errors.append(error)

            api.SetupCloseInfFile.side_effect = blocked
            first, second = threading.Thread(target=close), threading.Thread(target=close)
            try:
                first.start()
                self.assertTrue(entered.wait(5))
                second.start()
                second.join(0.1)
                self.assertTrue(second.is_alive())
                self.assertFalse(owner.package.closed)
            finally:
                release.set()
                first.join(5)
                if second.ident is not None:
                    second.join(5)
            self.assertFalse(first.is_alive())
            self.assertFalse(second.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(api.SetupCloseInfFile.call_count, 1)
            self.assertEqual(api.events, ["open", ("close", 101), "pins"])

    def test_context_preserves_original_exception_and_pending_native_owner(self):
        with model() as (api, _store):
            original = KeyboardInterrupt("declared original failure")
            owner = create()
            api.close_error = OSError("declared pre-close fault")
            with self.assertRaises(KeyboardInterrupt) as result:
                with owner:
                    raise original
            self.assertIs(result.exception, original)
            self.assertIs(original.staged_driver_owner, owner)
            api.close_error = None
            owner.close()


class NativeSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if PACKAGE is None or REPORT is None:
            raise unittest.SkipTest("Explicit approved private source and staged receipt required")

    def test_actual_native_class_metadata_and_original_hinf_lifecycle(self):
        with selection.ApprovedStagedDriver(PACKAGE, REPORT) as owner:
            self.assertEqual(owner.identity.provider, selection.PROVIDER)
            self.assertEqual(owner.identity.driver_ver, selection.DRIVER_VER)
            self.assertEqual(owner.identity.catalog, selection.CATALOG)
            self.assertEqual(owner.identity.class_guid, selection.NET_CLASS)
            self.assertIsNotNone(owner.query.hinf)
            self.assertEqual({p.name for p in PACKAGE.iterdir()}, set(FILES))
        self.assertIsNone(owner.query.hinf)
        self.assertTrue(owner.package.closed)
        self.assertTrue(owner.closed)
        with self.assertRaises(ClientError):
            _ = owner.identity

    def test_actual_pins_deny_write_delete_access_until_native_context_closes(self):
        api = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        p, d, w = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p
        api.CreateFileW.argtypes = [w, d, d, p, d, d, p]
        api.CreateFileW.restype = p
        api.CloseHandle.argtypes = [p]
        api.CloseHandle.restype = ctypes.c_int

        def access(mode, allowed):
            handle = api.CreateFileW(
                str(PACKAGE / "OemVista.inf"), mode, 7, None, 3, 0x200000, None
            )
            opened = handle not in (None, ctypes.c_void_p(-1).value)
            if opened:
                self.assertTrue(api.CloseHandle(handle))
            self.assertEqual(opened, allowed)

        with selection.ApprovedStagedDriver(PACKAGE, REPORT):
            access(0x40000000, False)
            access(0x10000, False)
        access(0x40000000, True)
        access(0x10000, True)

    def test_actual_wrong_published_inf_refuses_without_pending_owner(self):
        report = copy.deepcopy(REPORT)
        report["destination"] = str(Path(report["destination"]).with_name("oem65000.inf"))
        with self.assertRaises(ClientError) as result:
            selection.ApprovedStagedDriver(PACKAGE, report)
        self.assertFalse(hasattr(result.exception, "staged_driver_owner"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path)
    parser.add_argument("--report-file", type=Path)
    args, remaining = parser.parse_known_args()
    if bool(args.package) != bool(args.report_file):
        parser.error("Provide both explicit approved source and public staged receipt")
    if args.package:
        import json

        PACKAGE, REPORT = args.package, json.loads(args.report_file.read_bytes())
    unittest.main(argv=[sys.argv[0], *remaining])
