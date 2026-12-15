"""Complete native row data/negative models; explicit approved readonly native mode."""

import ctypes
import os
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_ip_interface as module
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")
NATIVE_GUID = None
GUID = "{12345678-1234-5678-9ABC-123456789ABC}"
IDENTITY = module.identifiers.InterfaceIds(GUID, "1234605616436508552", 24)


def fixture(family=23):
    row = module._IpInterfaceRow()
    values = dict(
        Family=family,
        InterfaceLuid=0x1122334455667788,
        InterfaceIndex=24,
        MaxReassemblySize=65535,
        InterfaceIdentifier=0xFEDCBA9876543210,
        MinRouterAdvertisementInterval=200,
        MaxRouterAdvertisementInterval=600,
        AdvertisingEnabled=1,
        ForwardingEnabled=0,
        WeakHostSend=0,
        WeakHostReceive=1,
        UseAutomaticMetric=1,
        UseNeighborUnreachabilityDetection=1,
        ManagedAddressConfigurationSupported=1,
        OtherStatefulConfigurationSupported=0,
        AdvertiseDefaultRoute=0,
        RouterDiscoveryBehavior=2,
        DadTransmits=1,
        BaseReachableTime=30000,
        RetransmitTime=1000,
        PathMtuDiscoveryTimeout=600000,
        LinkLocalAddressBehavior=2,
        LinkLocalAddressTimeout=43200,
        SitePrefixLength=48,
        Metric=25,
        NlMtu=1500,
        Connected=1,
        SupportsWakeUpPatterns=0,
        SupportsNeighborDiscovery=1,
        SupportsRouterDiscovery=1,
        ReachableTime=31000,
        TransmitOffload=0xA5,
        ReceiveOffload=0x5A,
        DisableDefaultRoutes=0,
    )
    for name, value in values.items():
        setattr(row, name, value)
    row.ZoneIndices[:] = tuple(range(100, 116))
    return row


def provider(rows=None, status=0):
    rows = [fixture(), fixture()] if rows is None else rows
    pending = iter(rows)

    def read(output):
        incoming = ctypes.cast(output, ctypes.POINTER(module._IpInterfaceRow)).contents
        assert incoming.Family in (2, 23)
        assert incoming.InterfaceLuid == int(IDENTITY.luid)
        assert incoming.InterfaceIndex == 0
        assert incoming.NlMtu == 0
        value = next(pending)
        ctypes.memmove(output, ctypes.byref(value), ctypes.sizeof(value))
        return status

    return SimpleNamespace(GetIpInterfaceEntry=Mock(side_effect=read))


class Models(unittest.TestCase):
    def run_provider(self, api, *, expected=None, family=23, ids=None):
        with (
            patch.object(module, "_api", return_value=api),
            patch.object(
                module.identifiers, "observe_interface", side_effect=ids, return_value=IDENTITY
            ) as observer,
        ):
            value = module.observe_ip_interface(GUID, family, expected=expected)
        return value, observer

    def test_complete_immutable_fields_and_defensive_json_safe_view(self):
        api = provider()
        value, observer = self.run_provider(api)
        self.assertEqual((value.mtu, value.metric), (1500, 25))
        self.assertEqual(len(value.fields), 32)
        self.assertEqual(dict(value.fields)["TransmitOffload"], 0xA5)
        self.assertEqual(dict(value.fields)["ReceiveOffload"], 0x5A)
        self.assertEqual(dict(value.fields)["ZoneIndices"], tuple(range(100, 116)))
        self.assertEqual(observer.call_count, 3)
        for call in observer.call_args_list[1:]:
            self.assertEqual(call.kwargs, dict(expected=IDENTITY))
        self.assertEqual(api.GetIpInterfaceEntry.call_count, 2)
        with self.assertRaises(FrozenInstanceError):
            value.family = 0
        data = value.value()
        self.assertEqual(data["fields"]["InterfaceIdentifier"], "18364758544493064720")
        data["fields"]["ZoneIndices"][0] = 0
        data["interface"]["index"] = 0
        self.assertEqual(value.value()["fields"]["ZoneIndices"][0], 100)
        self.assertEqual(value.interface, IDENTITY)
        self.assertNotIn(GUID, repr(value))

    def test_both_explicit_families_and_exact_expected_snapshot(self):
        for family in (2, 23):
            expected = module._row_snapshot(fixture(family), IDENTITY, family)
            value, _ = self.run_provider(
                provider([fixture(family), fixture(family)]), family=family, expected=expected
            )
            self.assertEqual(value, expected)

    def test_invalid_family_and_expected_refuse_before_loading_or_native_probe(self):
        expected = module._row_snapshot(fixture(), IDENTITY, 23)
        invalid = [
            None,
            {},
            True,
            replace(expected, family=True),
            replace(expected, fields=list(expected.fields)),
            replace(expected, fields=expected.fields[:-1]),
            replace(expected, interface=replace(IDENTITY, index=True)),
        ]
        with patch.object(module, "_api") as load:
            for family in (None, True, "2", 0, 10, -1, 2**16):
                with self.assertRaises(ClientError):
                    module.observe_ip_interface(GUID, family)
            for value in invalid:
                if value is None:
                    continue
                with self.assertRaises(ClientError):
                    module.observe_ip_interface(GUID, 23, expected=value)
            with self.assertRaises(ClientError):
                module.observe_ip_interface(GUID, 2, expected=expected)
            load.assert_not_called()

    def test_every_exposed_field_drift_is_refused(self):
        for name in module._NAMES:
            row = fixture()
            if name == "ZoneIndices":
                row.ZoneIndices[0] += 1
            elif name in module._BOOLS:
                setattr(row, name, 1 - getattr(row, name))
            elif name in module._ENUMS:
                setattr(row, name, (getattr(row, name) + 1) % 3)
            else:
                setattr(row, name, getattr(row, name) + 1)
            with self.subTest(field=name), self.assertRaises(ClientError) as caught:
                self.run_provider(provider([fixture(), row]))
            self.assertEqual(caught.exception.code, "windows_ip_interface_changed")

    def test_padding_bytes_are_not_semantic_identity(self):
        row = bytearray(bytes(fixture()))
        # Independent SDK padding, not a mask generated by the tested module.
        for offset in (*range(2, 8), *range(49, 52), 167):
            row[offset] = 0xCC
        value, _ = self.run_provider(
            provider([fixture(), module._IpInterfaceRow.from_buffer_copy(row)])
        )
        self.assertEqual(value, module._row_snapshot(fixture(), IDENTITY, 23))

    def test_wrong_native_family_luid_or_index_never_returns_partial_result(self):
        for name, value in (("Family", 2), ("InterfaceLuid", 1), ("InterfaceIndex", 1)):
            row = fixture()
            setattr(row, name, value)
            with self.subTest(field=name), self.assertRaises(ClientError):
                self.run_provider(provider([row]))

    def test_native_error_unknown_status_and_partial_success_are_refused(self):
        for status in (2, 5, 87, 1168, 0xFFFFFFFF, None, False, "0"):
            with self.assertRaises(ClientError) as caught:
                self.run_provider(provider([fixture()], status=status))
            self.assertEqual(caught.exception.code, "windows_ip_interface_unavailable")
        row = fixture()
        row.NlMtu = 0
        with self.assertRaises(ClientError):
            self.run_provider(provider([row]))

    def test_all_boolean_enum_and_zero_mtu_results_fail_closed(self):
        for name in module._BOOLS | frozenset(module._ENUMS) | {"NlMtu"}:
            row = fixture()
            setattr(row, name, 0 if name == "NlMtu" else 3)
            with self.subTest(field=name), self.assertRaises(ClientError):
                self.run_provider(provider([row]))

    def test_expected_scalar_types_widths_and_complete_field_shape_are_strict(self):
        value = module._row_snapshot(fixture(), IDENTITY, 23)
        for name, current in value.fields:
            bad = [True, None, "0", -2, 2**64]
            if name == "ZoneIndices":
                bad.extend([list(current), current[:-1], current + (0,), (True,) + current[1:]])
            for replacement in bad:
                fields = tuple((n, replacement if n == name else v) for n, v in value.fields)
                with self.subTest(field=name), self.assertRaises(ClientError):
                    module._validate(replace(value, fields=fields))
        for fields in (
            value.fields[::-1],
            value.fields + value.fields[:1],
            (list(value.fields[0]),) + value.fields[1:],
        ):
            with self.assertRaises(ClientError):
                module._validate(replace(value, fields=fields))

    def test_mapping_and_expected_snapshot_changes_are_refused(self):
        changed = replace(IDENTITY, index=25)
        for observations in (
            [IDENTITY, changed],
            [IDENTITY, IDENTITY, changed],
            [replace(IDENTITY, guid="{AAAAAAAA-1234-5678-9ABC-123456789ABC}")],
        ):
            with self.assertRaises(ClientError):
                self.run_provider(provider(), ids=observations)
        expected = module._row_snapshot(fixture(), IDENTITY, 23)
        fields = tuple((n, v + 1 if n == "Metric" else v) for n, v in expected.fields)
        with self.assertRaises(ClientError):
            self.run_provider(provider(), expected=replace(expected, fields=fields))

    def test_native_faults_and_supported_cancellation_propagate_without_success(self):
        for error in (
            OSError("PRIVATE"),
            AttributeError("PRIVATE"),
            ctypes.ArgumentError("PRIVATE"),
        ):
            api = SimpleNamespace(GetIpInterfaceEntry=Mock(side_effect=error))
            with self.assertRaises(ClientError) as caught:
                self.run_provider(api)
            self.assertNotIn("PRIVATE", str(caught.exception))
        for error in (KeyboardInterrupt(), SystemExit(130)):
            api = SimpleNamespace(GetIpInterfaceEntry=Mock(side_effect=error))
            with self.assertRaises(type(error)) as caught:
                self.run_provider(api)
            self.assertIs(caught.exception, error)

    def test_explicit_system32_loader_binds_only_readonly_native_api(self):
        api = SimpleNamespace(GetIpInterfaceEntry=Mock())
        with (
            patch.object(module.os, "name", "nt"),
            patch.object(ctypes, "WinDLL", return_value=api, create=True) as loader,
        ):
            self.assertIs(module._api.__wrapped__(), api)
        loader.assert_called_once_with("iphlpapi.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(api.GetIpInterfaceEntry.argtypes, [ctypes.POINTER(module._IpInterfaceRow)])
        self.assertIs(api.GetIpInterfaceEntry.restype, ctypes.c_uint32)

    def test_wrong_platform_is_refused_before_dll_load(self):
        with (
            patch.object(module.os, "name", "posix"),
            patch.object(ctypes, "WinDLL", create=True) as loader,
            self.assertRaises(ClientError),
        ):
            module._api.__wrapped__()
        loader.assert_not_called()

    def test_row_projection_and_validation_are_isolated_pure_operations(self):
        code = (
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from test_windows_ip_interface import fixture,IDENTITY;"
            "from maskproxy_device import windows_ip_interface as m;r=fixture();\n"
            "def deny(event,args):\n"
            " if event in {'open','socket.__new__','subprocess.Popen','ctypes.dlopen',"
            "'sqlite3.connect'} or event.startswith('winreg.'):"
            "raise AssertionError('Unexpected side effect')\n"
            "sys.addaudithook(deny);v=m._row_snapshot(r,IDENTITY,23);"
            "assert v.mtu==1500 and v.metric==25 and len(v.value()['fields'])==32"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code, str(Path(__file__).resolve().parent)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"")


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit approved --native context required")
class Native(unittest.TestCase):
    def test_actual_retained_interface_both_families_and_expected_repeats(self):
        if NATIVE_GUID is None:
            self.fail("Explicit approved native GUID context required")
        for family in (2, 23):
            first = module.observe_ip_interface(NATIVE_GUID, family)
            second = module.observe_ip_interface(NATIVE_GUID, family, expected=first)
            self.assertEqual(first, second)
            self.assertGreater(first.mtu, 0)
            self.assertEqual(len(first.fields), 32)

    def test_actual_stale_metric_expectation_is_refused_without_mutation(self):
        if NATIVE_GUID is None:
            self.fail("Explicit approved native GUID context required")
        first = module.observe_ip_interface(NATIVE_GUID, 2)
        fields = tuple(
            (name, (value + 1) % 2**32 if name == "Metric" else value)
            for name, value in first.fields
        )
        with self.assertRaises(ClientError) as caught:
            module.observe_ip_interface(NATIVE_GUID, 2, expected=replace(first, fields=fields))
        self.assertEqual(caught.exception.code, "windows_ip_interface_changed")


if __name__ == "__main__":
    unittest.main()
