"""Host-safe typed native-call fixtures; actual Windows API evidence is separate."""

import base64
import copy
import ctypes
import json
import unittest
import uuid
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_interface_ids as module
from maskproxy_device.errors import ClientError

GUID = "{12345678-1234-5678-9ABC-123456789ABC}"
LUID = 1688849877041152
NAMES = (
    "ConvertInterfaceGuidToLuid",
    "ConvertInterfaceLuidToGuid",
    "ConvertInterfaceLuidToIndex",
    "ConvertInterfaceIndexToLuid",
)

SCOPE_IDS = module.InterfaceIds(GUID, "14918723521478656", 7)


def scope_frame():
    sample = dict(
        guid=SCOPE_IDS.guid,
        luid=SCOPE_IDS.luid,
        index=SCOPE_IDS.index,
        interfaces=[
            dict(family=2, compartment=1, index=7, lowest_luid=SCOPE_IDS.luid),
            dict(family=23, compartment=1, index=7, lowest_luid=SCOPE_IDS.luid),
        ],
    )
    return dict(v=1, samples=[sample, copy.deepcopy(sample)])


def scope_bytes(value=None):
    return json.dumps(
        scope_frame() if value is None else value, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


class ScopeTests(unittest.TestCase):
    def test_exact_decimal64_immutable_families_and_order_independence(self):
        value = scope_frame()
        value["samples"][1]["interfaces"].reverse()
        scope = module._decode_scope(scope_bytes(value), SCOPE_IDS)
        self.assertEqual(scope.interface, SCOPE_IDS)
        self.assertEqual(scope.interface.luid, "14918723521478656")
        self.assertEqual(scope.families, ((2, 1), (23, 1)))
        with self.assertRaises(FrozenInstanceError):
            scope.families = ()
        self.assertNotIn(GUID, repr(scope))
        self.assertFalse(hasattr(scope, "write_allowed"))

    def test_missing_family_has_no_default_and_nondefault_values_are_only_data(self):
        value = scope_frame()
        for sample in value["samples"]:
            sample["interfaces"] = [
                dict(family=2, compartment=44, index=7, lowest_luid=SCOPE_IDS.luid)
            ]
        scope = module._decode_scope(scope_bytes(value), SCOPE_IDS)
        self.assertEqual(scope.compartment(2), 44)
        with self.assertRaises(ClientError):
            scope.compartment(23)
        for family in (True, None, 4, "2"):
            with self.subTest(family=family), self.assertRaises(ClientError):
                scope.compartment(family)

    def test_malformed_duplicate_nonfinite_oversized_and_deep_frames_refuse(self):
        malformed = [
            b"",
            b"\xff",
            b"{}",
            b"[]",
            b'{"v":1,"v":1,"samples":[]}',
            b'{"v":1,"samples":[NaN,NaN]}',
            b"x" * (module.MAX_OUTPUT + 1),
            b"[" * 2000 + b"0" + b"]" * 2000,
            scope_bytes().replace(b'"index":7', b'"index":7,"index":7', 1),
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:40]), self.assertRaises(ClientError):
                module._decode_scope(raw, SCOPE_IDS)
        for field, replacement in (("v", True), ("v", 2), ("extra", "PRIVATE"), ("samples", [])):
            value = scope_frame()
            value[field] = replacement
            with self.subTest(field=field), self.assertRaises(ClientError):
                module._decode_scope(scope_bytes(value), SCOPE_IDS)

    def test_adapter_mismatch_lossy_numeric_luid_and_extra_fields_refuse(self):
        for field, replacement in (
            ("guid", GUID.lower()),
            ("luid", int(SCOPE_IDS.luid)),
            ("luid", "0" + SCOPE_IDS.luid),
            ("luid", str(2**64)),
            ("index", True),
            ("index", 8),
            ("index", 0),
            ("extra", "PRIVATE"),
        ):
            value = scope_frame()
            value["samples"][0][field] = replacement
            with self.subTest(field=field, value=replacement), self.assertRaises(ClientError):
                module._decode_scope(scope_bytes(value), SCOPE_IDS)

    def test_row_types_duplicate_family_foreign_lowest_layer_and_cardinality_refuse(self):
        for field, replacement in (
            ("family", True),
            ("family", 4),
            ("family", "2"),
            ("family", []),
            ("compartment", True),
            ("compartment", 0),
            ("compartment", -1),
            ("compartment", 2**32),
            ("index", True),
            ("index", 8),
            ("lowest_luid", int(SCOPE_IDS.luid)),
            ("lowest_luid", "14918723521478657"),
            ("extra", "PRIVATE"),
        ):
            value = scope_frame()
            value["samples"][0]["interfaces"][0][field] = replacement
            with self.subTest(field=field, value=replacement), self.assertRaises(ClientError):
                module._decode_scope(scope_bytes(value), SCOPE_IDS)
        for count in (0, 3):
            value = scope_frame()
            value["samples"][0]["interfaces"] = [
                dict(family=2, compartment=1, index=7, lowest_luid=SCOPE_IDS.luid)
                for _ in range(count)
            ]
            with self.subTest(count=count), self.assertRaises(ClientError):
                module._decode_scope(scope_bytes(value), SCOPE_IDS)
        value = scope_frame()
        value["samples"][0]["interfaces"][1]["family"] = 2
        with self.assertRaises(ClientError):
            module._decode_scope(scope_bytes(value), SCOPE_IDS)

    def test_provider_sample_drift_is_not_adopted(self):
        value = scope_frame()
        value["samples"][1]["interfaces"][0]["compartment"] = 2
        with self.assertRaises(ClientError) as error:
            module._decode_scope(scope_bytes(value), SCOPE_IDS)
        self.assertEqual(error.exception.code, "windows_interface_ids_changed")

    def test_invalid_guid_or_expected_scope_refuses_before_native_or_child(self):
        invalid = [
            False,
            module.InterfaceScope(SCOPE_IDS, []),
            module.InterfaceScope(SCOPE_IDS, ((2, True),)),
            module.InterfaceScope(SCOPE_IDS, ((23, 1), (2, 1))),
            module.InterfaceScope(SCOPE_IDS, ((2, 1), (2, 1))),
        ]
        with (
            patch.object(module, "observe_interface") as native,
            patch.object(module, "_query_scope") as query,
        ):
            for expected in invalid:
                with self.subTest(expected=type(expected).__name__), self.assertRaises(ClientError):
                    module.observe_interface_scope(GUID, expected=expected)
            with self.assertRaises(ClientError):
                module.observe_interface_scope("PRIVATE; bad")
            native.assert_not_called()
            query.assert_not_called()

    def test_native_before_after_and_expected_scope_are_exact_comparisons(self):
        scope = module._decode_scope(scope_bytes(), SCOPE_IDS)
        with (
            patch.object(module, "_scope_supported", return_value=True),
            patch.object(module, "observe_interface", return_value=SCOPE_IDS) as native,
            patch.object(module, "_query_scope", return_value=scope),
        ):
            self.assertEqual(module.observe_interface_scope(GUID, expected=scope), scope)
        self.assertEqual(native.call_count, 2)
        self.assertEqual(native.call_args_list[0].kwargs, {"expected": SCOPE_IDS})
        for after, observed in (
            (replace(SCOPE_IDS, index=8), scope),
            (SCOPE_IDS, replace(scope, families=((2, 9), (23, 9)))),
        ):
            with (
                patch.object(module, "_scope_supported", return_value=True),
                patch.object(module, "observe_interface", side_effect=[SCOPE_IDS, after]),
                patch.object(module, "_query_scope", return_value=observed),
                self.assertRaises(ClientError),
            ):
                module.observe_interface_scope(GUID, expected=scope)

    def test_fixed_encoded_script_and_bounded_eof_selector_not_command_interpolation(self):
        executable = "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
        with (
            patch.object(module, "_scope_powershell", return_value=executable),
            patch.object(module, "run_bounded", return_value=scope_bytes()) as run,
        ):
            self.assertEqual(module._query_scope(SCOPE_IDS).interface, SCOPE_IDS)
        command, data = run.call_args.args
        self.assertEqual(command[0], executable)
        self.assertEqual(
            command[1:5], ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]
        )
        script = base64.b64decode(command[5]).decode("utf-16le")
        self.assertEqual(script, module._SCOPE_SCRIPT)
        self.assertNotIn(GUID, script)
        for forbidden in (
            "GetCurrentThreadCompartmentId",
            "SetCurrentThreadCompartmentId",
            "GetSessionCompartmentId",
            "Set-Net",
            "New-Net",
            "Remove-Net",
        ):
            self.assertNotIn(forbidden, script)
        self.assertEqual(json.loads(data), dict(v=1, guid=GUID, luid=SCOPE_IDS.luid, index=7))
        self.assertTrue(data.endswith(b"\n"))
        self.assertEqual(run.call_args.kwargs, {"timeout": 30})

    def test_uncertain_child_cleanup_retains_exact_original_owner(self):
        original = ClientError("key_operation_failed", "Declared cleanup failure")
        original.cleanup_owner = object()
        with (
            patch.object(module, "_scope_powershell", return_value="C:/Windows/powershell.exe"),
            patch.object(module, "run_bounded", side_effect=original),
            self.assertRaises(ClientError) as error,
        ):
            module._query_scope(SCOPE_IDS)
        self.assertIs(error.exception, original)
        self.assertIs(error.exception.cleanup_owner, original.cleanup_owner)

    def test_unsupported_scope_and_failed_system_lookup_do_not_probe_paths(self):
        with (
            patch.object(module, "_scope_supported", return_value=False),
            patch.object(module, "observe_interface") as native,
            patch.object(module, "_query_scope") as query,
            self.assertRaises(ClientError),
        ):
            module.observe_interface_scope(GUID)
        native.assert_not_called()
        query.assert_not_called()
        kernel = SimpleNamespace(GetSystemDirectoryW=Mock(return_value=0))
        with (
            patch.object(module, "_scope_supported", return_value=True),
            patch.object(module.ctypes, "WinDLL", return_value=kernel, create=True) as load,
            patch.object(module, "local_windows_path") as path,
            self.assertRaises(ClientError),
        ):
            module._scope_powershell()
        load.assert_called_once_with("kernel32.dll", use_last_error=True, winmode=0x800)
        path.assert_not_called()


class NativeFixture:
    def __init__(self):
        self.statuses = {}
        self.luid, self.index = LUID, 7
        self.reverse_guid, self.reverse_luid = None, None
        self.change_second = False
        self.round = 0
        for name in NAMES:
            setattr(self, name, Mock(side_effect=lambda *args, name=name: self.invoke(name, *args)))

    def invoke(self, name, value, output):
        status = self.statuses.get(name, 0)
        if type(status) is not int or status != 0:
            return status
        if name == NAMES[0]:
            self.round += 1
            assert (
                bytes(ctypes.cast(value, ctypes.POINTER(module.Guid)).contents)
                == uuid.UUID(GUID).bytes_le
            )
            result = self.luid + (1 << 24 if self.change_second and self.round >= 2 else 0)
            ctypes.cast(output, ctypes.POINTER(ctypes.c_uint64)).contents.value = result
        elif name == NAMES[1]:
            raw = uuid.UUID(self.reverse_guid or GUID).bytes_le
            ctypes.memmove(output, raw, len(raw))
        elif name == NAMES[2]:
            ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = self.index
        else:
            assert value == self.index
            result = self.reverse_luid if self.reverse_luid is not None else self.luid
            if self.change_second and self.round >= 2:
                result += 1 << 24
            ctypes.cast(output, ctypes.POINTER(ctypes.c_uint64)).contents.value = result
        return status


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.native = NativeFixture()
        self.loader = patch.object(module, "_api", return_value=self.native)
        self.load = self.loader.start()
        self.addCleanup(self.loader.stop)

    def assert_code(self, code, function):
        with self.assertRaises(ClientError) as error:
            function()
        self.assertEqual(error.exception.code, code)
        self.assertNotIn(GUID, str(error.exception))
        self.assertNotIn("PRIVATE", str(error.exception))

    def test_invalid_guid_refuses_before_loading_any_native_api(self):
        for value in (
            None,
            1,
            True,
            b"guid",
            "",
            GUID.lower(),
            GUID[1:-1],
            "{0}",
            "{00000000-0000-0000-0000-000000000000}",
        ):
            self.assert_code(
                "invalid_windows_interface_ids", lambda value=value: module.observe_interface(value)
            )
        self.load.assert_not_called()

    def test_invalid_expected_observation_refuses_before_loading_native_api(self):
        good = module.InterfaceIds(GUID, str(LUID), 7)
        values = [False, {}, object(), replace(good, guid=GUID.lower())]
        values += [replace(good, luid=v) for v in (0, True, "0", "01", str(2**64), "x" * 21)]
        values += [replace(good, index=v) for v in (True, 0, -1, 2**31, 1.0)]
        for value in values:
            self.assert_code(
                "invalid_windows_interface_ids",
                lambda value=value: module.observe_interface(GUID, expected=value),
            )
        self.load.assert_not_called()

    def test_guid_layout_endian_and_full_round_trips(self):
        self.assertEqual(ctypes.sizeof(module.Guid), 16)
        self.assertEqual(ctypes.alignment(module.Guid), 4)
        native = module.Guid.from_buffer_copy(uuid.UUID(GUID).bytes_le)
        self.assertEqual((native.data1, native.data2, native.data3), (0x12345678, 0x1234, 0x5678))
        result = module.observe_interface(GUID)
        self.assertEqual(result, module.InterfaceIds(GUID, str(LUID), 7))
        for name in NAMES:
            self.assertEqual(getattr(self.native, name).call_count, 2)

    def test_frozen_observation_has_no_data_in_repr_or_execution_authority(self):
        value = module.observe_interface(GUID)
        with self.assertRaises(FrozenInstanceError):
            value.index = 8
        self.assertNotIn(GUID, repr(value))
        self.assertNotIn(str(LUID), repr(value))
        self.assertEqual(set(value.__dataclass_fields__), {"guid", "luid", "index"})

    def test_every_native_status_failure_refuses_even_with_plausible_output(self):
        for name in NAMES:
            for status in (1, 5, 87, 1168, 2**32 - 1, False, "0"):
                self.native.statuses = {name: status}
                self.assert_code(
                    "windows_interface_ids_unavailable", lambda: module.observe_interface(GUID)
                )

    def test_zero_luid_and_out_of_wire_range_index_refuse(self):
        self.native.luid = 0
        self.assert_code(
            "windows_interface_ids_unavailable", lambda: module.observe_interface(GUID)
        )
        self.native.luid = LUID
        for index in (0, 2**31, 2**32 - 1):
            self.native.index = index
            self.assert_code(
                "windows_interface_ids_unavailable", lambda: module.observe_interface(GUID)
            )

    def test_reverse_guid_mismatch_or_reused_index_refuses(self):
        self.native.reverse_guid = "{22345678-1234-5678-9ABC-123456789ABC}"
        self.assert_code("windows_interface_ids_changed", lambda: module.observe_interface(GUID))
        self.native.reverse_guid = None
        self.native.reverse_luid = LUID + (1 << 24)
        self.assert_code("windows_interface_ids_changed", lambda: module.observe_interface(GUID))

    def test_two_consistent_round_trips_with_changed_mapping_still_refuse(self):
        self.native.change_second = True
        self.assert_code("windows_interface_ids_changed", lambda: module.observe_interface(GUID))
        self.assertEqual(self.native.round, 2)

    def test_expected_comparison_refuses_changed_ids_and_never_adopts_them(self):
        good = module.InterfaceIds(GUID, str(LUID), 7)
        self.assertEqual(module.observe_interface(GUID, expected=good), good)
        for expected in (replace(good, index=8), replace(good, luid=str(LUID + 1))):
            self.assert_code(
                "windows_interface_ids_changed",
                lambda expected=expected: module.observe_interface(GUID, expected=expected),
            )
        self.load.reset_mock()
        other = replace(good, guid="{22345678-1234-5678-9ABC-123456789ABC}")
        self.assert_code(
            "windows_interface_ids_changed", lambda: module.observe_interface(GUID, expected=other)
        )
        self.load.assert_not_called()

    def test_native_exception_has_safe_stable_error(self):
        for error in (
            OSError("PRIVATE"),
            AttributeError("PRIVATE"),
            ctypes.ArgumentError("PRIVATE"),
        ):
            self.native.ConvertInterfaceGuidToLuid.side_effect = error
            self.assert_code(
                "windows_interface_ids_unavailable", lambda: module.observe_interface(GUID)
            )


class LoadingTests(unittest.TestCase):
    def test_wrong_platform_or_bitness_refuses_without_dll_load(self):
        with patch.object(ctypes, "WinDLL", create=True) as load:
            with patch.object(module.os, "name", "posix"):
                with self.assertRaises(ClientError):
                    module._load_api()
            with (
                patch.object(module.os, "name", "nt"),
                patch.object(ctypes, "sizeof", return_value=4),
            ):
                with self.assertRaises(ClientError):
                    module._load_api()
            load.assert_not_called()

    def test_only_four_documented_system32_readonly_exports_are_loaded(self):
        native = SimpleNamespace(**{name: Mock() for name in NAMES})
        with (
            patch.object(module.os, "name", "nt"),
            patch.object(ctypes, "WinDLL", return_value=native, create=True) as load,
        ):
            self.assertIs(module._load_api(), native)
        load.assert_called_once_with("iphlpapi.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(set(vars(native)), set(NAMES))
        for name in NAMES:
            function = getattr(native, name)
            self.assertEqual(len(function.argtypes), 2)
            self.assertIs(function.restype, ctypes.c_uint32)
            function.assert_not_called()

    def test_unavailable_dll_or_export_refuses_without_fallback(self):
        with patch.object(module.os, "name", "nt"):
            for error in (OSError("PRIVATE"), AttributeError("PRIVATE")):
                with patch.object(ctypes, "WinDLL", side_effect=error, create=True) as load:
                    with self.assertRaises(ClientError) as result:
                        module._load_api()
                    self.assertEqual(result.exception.code, "windows_interface_ids_unavailable")
                    self.assertNotIn("PRIVATE", str(result.exception))
                    self.assertEqual(load.call_count, 1)


INSTANCE = "ROOT\\MASKPROXYTAP\\" + "A" * 32


def tap_frame():
    sample = dict(
        guid=SCOPE_IDS.guid,
        luid=SCOPE_IDS.luid,
        index=SCOPE_IDS.index,
        instance=INSTANCE,
        pnp_instance=INSTANCE,
        driver_instance=INSTANCE,
        class_guid="{" + module.NET_CLASS.upper() + "}",
        hardware=["tap0901"],
        service="tap0901",
        cm_error=0,
        version="9.27.0.0",
        driver_version="9.27.0.0",
        provider="TAP-Windows Provider V9",
        driver_provider="TAP-Windows Provider V9",
        component="tap0901",
        driver_class="NET",
        signed=True,
        inf="oem6.inf",
    )
    return dict(v=1, samples=[sample, copy.deepcopy(sample)])


def tap_bytes(value=None):
    return json.dumps(tap_frame() if value is None else value, allow_nan=False).encode()


class TapMetadataTests(unittest.TestCase):
    def test_exact_metadata_is_immutable_and_grants_no_authority(self):
        value = module._decode_tap(tap_bytes(), SCOPE_IDS, INSTANCE)
        self.assertEqual(value, module.TapMetadata(SCOPE_IDS, INSTANCE, "oem6.inf", ("tap0901",)))
        self.assertNotIn(INSTANCE, repr(value))
        with self.assertRaises(FrozenInstanceError):
            value.inf = "oem7.inf"
        for name in (
            "ready",
            "write_allowed",
            "may_use_device",
            "may_cleanup",
            "signature_verified",
        ):
            self.assertFalse(hasattr(value, name))

    def test_each_metadata_constraint_and_exact_join_is_required(self):
        replacements = dict(
            instance=INSTANCE + "0",
            pnp_instance=INSTANCE.lower(),
            driver_instance="tap0901",
            class_guid=GUID,
            hardware=["tap0901", "FOREIGN"],
            service="other",
            cm_error=1,
            version="9.28.0.0",
            driver_version="9.28.0.0",
            provider="OTHER",
            driver_provider="OTHER",
            component="OTHER",
            driver_class="OTHER",
            signed=False,
            inf="../oem6.inf",
            guid=GUID.lower(),
            luid=str(int(SCOPE_IDS.luid) + 1),
            index=8,
        )
        for field, replacement in replacements.items():
            for sample in (0, 1):
                value = tap_frame()
                value["samples"][sample][field] = replacement
                with self.subTest(field=field, sample=sample), self.assertRaises(ClientError):
                    module._decode_tap(tap_bytes(value), SCOPE_IDS, INSTANCE)

    def test_no_type_coercion_or_missing_extra_duplicate_fields(self):
        for field, replacement in (
            ("cm_error", False),
            ("signed", 1),
            ("index", True),
            ("luid", int(SCOPE_IDS.luid)),
            ("hardware", "tap0901"),
            ("hardware", []),
            ("hardware", ["tap0901"] * 2),
            ("hardware", [True]),
            ("inf", None),
            ("version", 9.27),
        ):
            value = tap_frame()
            value["samples"][0][field] = replacement
            with self.subTest(field=field, value=replacement), self.assertRaises(ClientError):
                module._decode_tap(tap_bytes(value), SCOPE_IDS, INSTANCE)
        for field in tap_frame()["samples"][0]:
            value = tap_frame()
            del value["samples"][0][field]
            with self.subTest(missing=field), self.assertRaises(ClientError):
                module._decode_tap(tap_bytes(value), SCOPE_IDS, INSTANCE)
        value = tap_frame()
        value["samples"][0]["extra"] = "PRIVATE"
        with self.assertRaises(ClientError):
            module._decode_tap(tap_bytes(value), SCOPE_IDS, INSTANCE)
        for raw in (
            b"",
            b"\xff",
            b"{}",
            b"[]",
            b'{"v":true,"samples":[]}',
            b'{"v":1,"v":1,"samples":[]}',
            b'{"v":1,"samples":[NaN,NaN]}',
            tap_bytes().replace(b'"signed": true', b'"signed": true,"signed": true', 1),
            b"x" * (module.MAX_OUTPUT + 1),
            b"[" * 2000 + b"0" + b"]" * 2000,
        ):
            with self.subTest(raw=raw[:30]), self.assertRaises(ClientError):
                module._decode_tap(raw, SCOPE_IDS, INSTANCE)

    def test_two_samples_must_match_even_when_both_oem_names_are_valid(self):
        value = tap_frame()
        value["samples"][1]["inf"] = "oem7.inf"
        with self.assertRaises(ClientError):
            module._decode_tap(tap_bytes(value), SCOPE_IDS, INSTANCE)
        for samples in ([], [value["samples"][0]], value["samples"] * 2):
            with self.assertRaises(ClientError):
                module._decode_tap(tap_bytes(dict(v=1, samples=samples)), SCOPE_IDS, INSTANCE)

    def test_invalid_expected_and_selectors_refuse_before_os_calls(self):
        valid = module._decode_tap(tap_bytes(), SCOPE_IDS, INSTANCE)
        with (
            patch.object(module, "_scope_supported") as platform,
            patch.object(module, "observe_interface") as observe,
        ):
            for instance, expected in (
                ("tap0901", None),
                (INSTANCE.lower(), None),
                (INSTANCE, {}),
                (INSTANCE, replace(valid, inf="BAD")),
                (INSTANCE, replace(valid, hardware=())),
                (INSTANCE, replace(valid, instance="ROOT\\MASKPROXYTAP\\" + "B" * 32)),
            ):
                with (
                    self.subTest(instance=instance, expected=expected),
                    self.assertRaises(ClientError),
                ):
                    module.observe_tap_metadata(GUID, instance, expected=expected)
            platform.assert_not_called()
            observe.assert_not_called()

    def test_native_before_after_and_expected_match_are_required(self):
        value = module._decode_tap(tap_bytes(), SCOPE_IDS, INSTANCE)
        with (
            patch.object(module, "_scope_supported", return_value=True),
            patch.object(module, "observe_interface", return_value=SCOPE_IDS) as observe,
            patch.object(module, "_query_tap", return_value=value) as query,
        ):
            self.assertEqual(module.observe_tap_metadata(GUID, INSTANCE, expected=value), value)
            self.assertEqual(observe.call_count, 2)
            query.assert_called_once_with(SCOPE_IDS, INSTANCE)
        for before, after, returned, expected in (
            (SCOPE_IDS, replace(SCOPE_IDS, index=8), value, None),
            (SCOPE_IDS, SCOPE_IDS, replace(value, interface=replace(SCOPE_IDS, index=8)), None),
            (SCOPE_IDS, SCOPE_IDS, value, replace(value, inf="oem7.inf")),
        ):
            with (
                patch.object(module, "_scope_supported", return_value=True),
                patch.object(module, "observe_interface", side_effect=[before, after]),
                patch.object(module, "_query_tap", return_value=returned),
                self.assertRaises(ClientError),
            ):
                module.observe_tap_metadata(GUID, INSTANCE, expected=expected)

    def test_fixed_os_script_and_eof_selector_without_mutator(self):
        with (
            patch.object(module, "_scope_powershell", return_value="APPROVED_OS"),
            patch.object(module, "run_bounded", return_value=tap_bytes()) as run,
        ):
            module._query_tap(SCOPE_IDS, INSTANCE)
        args, kwargs = run.call_args
        command, payload = args
        self.assertEqual(
            command[:5],
            ["APPROVED_OS", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"],
        )
        self.assertEqual(kwargs, {"timeout": 30})
        self.assertEqual(
            json.loads(payload),
            dict(v=1, guid=GUID, luid=SCOPE_IDS.luid, index=7, instance=INSTANCE),
        )
        self.assertTrue(payload.endswith(b"\n"))
        script = base64.b64decode(command[-1]).decode("utf-16le")
        self.assertEqual(script, module._TAP_SCRIPT)
        for required in (
            "$selectorCount=5",
            "'guid,index,instance,luid,v'",
            "StringArray",
            "Boolean",
            "Count-ne 1",
            "root/cimv2",
            "ReadBlock",
            "$PSModuleAutoLoadingPreference='None'",
        ):
            self.assertIn(required, script)
        for prohibited in ("Set-Net", "Remove-", "SetupDi", "GetCurrentThreadCompartmentId"):
            self.assertNotIn(prohibited, script)

    def test_original_cleanup_owner_and_cancellation_propagate(self):
        original = ClientError("test_cleanup", "PRIVATE")
        original.cleanup_owner = object()
        for error in (original, KeyboardInterrupt(), SystemExit(130)):
            with (
                patch.object(module, "_scope_powershell", return_value="OS"),
                patch.object(module, "run_bounded", side_effect=error),
                self.assertRaises(type(error)) as caught,
            ):
                module._query_tap(SCOPE_IDS, INSTANCE)
            self.assertIs(caught.exception, error)
        for error in (OSError("PRIVATE"), ClientError("OTHER", "PRIVATE")):
            with (
                patch.object(module, "_scope_powershell", return_value="OS"),
                patch.object(module, "run_bounded", side_effect=error),
                self.assertRaises(ClientError) as caught,
            ):
                module._query_tap(SCOPE_IDS, INSTANCE)
            self.assertNotIn("PRIVATE", str(caught.exception))
        with (
            patch.object(module, "_scope_supported", return_value=False),
            self.assertRaises(ClientError),
        ):
            module.observe_tap_metadata(GUID, INSTANCE)


if __name__ == "__main__":
    unittest.main()
