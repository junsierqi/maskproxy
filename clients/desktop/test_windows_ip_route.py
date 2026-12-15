"""Readonly route models, independent fixed-offset fixture and opt-in native queries."""

import ctypes
import ipaddress
import os
import struct
import sys
import unittest
import uuid
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_ip_route as module
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")
IDENTITY = module.identifiers.InterfaceIds(
    "{12345678-1234-5678-9ABC-123456789ABC}", "1234605616436508552", 24
)


def request(family=23, *, index=24):
    return module.wire.RouteRequest(
        "add",
        7,
        family,
        "2001:db8::/64" if family == 23 else "192.0.2.0/24",
        "fe80::1" if family == 23 else "192.0.2.1",
        index,
        -1,
    )


def fixture(family=23):
    # Independent offsets, not the implementation's field writers or offsets.
    raw = bytearray(104)
    struct.pack_into("<QI", raw, 0, 0x1122334455667788, 24)
    struct.pack_into("<H", raw, 12, family)
    struct.pack_into("<H", raw, 44, family)
    if family == 23:
        struct.pack_into("<I", raw, 16, 0x10203040)
        raw[20:36] = ipaddress.ip_address("2001:db8::").packed
        raw[40], raw[72] = 64, 48
        struct.pack_into("<I", raw, 48, 0x55667788)
        raw[52:68] = ipaddress.ip_address("fe80::1").packed
        struct.pack_into("<I", raw, 68, 24)
    else:
        raw[16:20] = bytes((192, 0, 2, 0))
        raw[48:52] = bytes((192, 0, 2, 1))
        raw[40], raw[72] = 24, 24
    struct.pack_into("<IIIi", raw, 76, 0xFFFFFFFF, 0xFFFFFFFE, 25, 3)
    struct.pack_into("<BBBBIi", raw, 92, 0, 1, 0, 1, 12345, 0)
    return module._IpRouteRow.from_buffer_copy(raw)


class Models(unittest.TestCase):
    def setUp(self):
        self.api = SimpleNamespace(GetIpForwardEntry2=Mock(side_effect=self.fill))

    def fill(self, pointer):
        ctypes.memmove(pointer, bytes(fixture()), 104)
        return 0

    def observe(self, value=None, *, identities=None):
        with (
            patch.object(module, "_api", return_value=self.api),
            patch.object(
                module.identifiers,
                "observe_interface",
                side_effect=identities or [IDENTITY, IDENTITY],
            ),
        ):
            return module.observe_route(IDENTITY.guid, request() if value is None else value)

    def test_candidate_layout_all_fifteen_fields_and_nested_types(self):
        expected = dict(
            InterfaceLuid=(0, 8),
            InterfaceIndex=(8, 4),
            DestinationPrefix=(12, 32),
            NextHop=(44, 28),
            SitePrefixLength=(72, 1),
            ValidLifetime=(76, 4),
            PreferredLifetime=(80, 4),
            Metric=(84, 4),
            Protocol=(88, 4),
            Loopback=(92, 1),
            AutoconfigureAddress=(93, 1),
            Publish=(94, 1),
            Immortal=(95, 1),
            Age=(96, 4),
            Origin=(100, 4),
        )
        self.assertEqual(ctypes.sizeof(module._IpRouteRow), 104)
        self.assertEqual(ctypes.alignment(module._IpRouteRow), 8)
        self.assertEqual(
            {
                n: (getattr(module._IpRouteRow, n).offset, ctypes.sizeof(t))
                for n, t in module._IpRouteRow._fields_
            },
            expected,
        )
        self.assertEqual(
            [
                ctypes.sizeof(t)
                for t in (
                    module._Sockaddr4,
                    module._Sockaddr6,
                    module._SockaddrInet,
                    module._IpPrefix,
                )
            ],
            [16, 28, 28, 32],
        )
        self.assertEqual(
            [
                ctypes.alignment(t)
                for t in (
                    module._Sockaddr4,
                    module._Sockaddr6,
                    module._SockaddrInet,
                    module._IpPrefix,
                )
            ],
            [4, 4, 4, 4],
        )

    def test_ipv6_complete_projection_is_immutable_and_defensive(self):
        value = self.observe()
        self.assertEqual(value.prefix_metadata, (0x10203040, 0))
        self.assertEqual(value.gateway_metadata, (0x55667788, 24))
        self.assertEqual(
            dict(value.fields),
            dict(
                SitePrefixLength=48,
                ValidLifetime=0xFFFFFFFF,
                PreferredLifetime=0xFFFFFFFE,
                Metric=25,
                Protocol=3,
                Loopback=0,
                AutoconfigureAddress=1,
                Publish=0,
                Immortal=1,
                Age=12345,
                Origin=0,
            ),
        )
        copy = value.value()
        copy["fields"]["Metric"] = 0
        copy["gateway_metadata"]["scope_id"] = 99
        self.assertEqual(dict(value.fields)["Metric"], 25)
        self.assertEqual(value.gateway_metadata[1], 24)
        self.assertNotIn("2001:db8", repr(value))
        with self.assertRaises(FrozenInstanceError):
            value.fields = ()

    def test_ipv4_metadata_is_not_applicable_not_fabricated_ipv6_values(self):
        value = module._row_snapshot(fixture(2), IDENTITY, request(2))
        self.assertIsNone(value.prefix_metadata)
        self.assertIsNone(value.gateway_metadata)
        self.assertEqual(value.destination, "192.0.2.0/24")

    def test_invalid_request_and_guid_refuse_before_api(self):
        with (
            patch.object(module, "_api") as api,
            patch.object(module.identifiers, "observe_interface") as ids,
        ):
            for value in (
                None,
                {},
                replace(request(), interface_index=True),
                replace(request(), family=2),
                replace(request(), gateway="fe80::1%24"),
                replace(request(), destination="2001:db8::1/64"),
                replace(request(), metric=True),
            ):
                with self.assertRaises(ClientError):
                    module.observe_route(IDENTITY.guid, value)
            with self.assertRaises(ClientError):
                module.observe_route("invalid-guid", request())
            api.assert_not_called()
            ids.assert_not_called()

    def test_wrong_current_index_refuses_before_get(self):
        with self.assertRaises(ClientError):
            self.observe(replace(request(), interface_index=25))
        self.api.GetIpForwardEntry2.assert_not_called()

    def test_native_input_is_zeroed_key_with_luid_and_index_zero(self):
        def get(pointer):
            raw = bytes(ctypes.cast(pointer, ctypes.POINTER(module._IpRouteRow)).contents)
            expected = bytearray(104)
            struct.pack_into("<Q", expected, 0, int(IDENTITY.luid))
            struct.pack_into("<H", expected, 12, 23)
            expected[20:36] = ipaddress.ip_address("2001:db8::").packed
            expected[40] = 64
            struct.pack_into("<H", expected, 44, 23)
            expected[52:68] = ipaddress.ip_address("fe80::1").packed
            self.assertEqual(raw, bytes(expected))
            return self.fill(pointer)

        self.api.GetIpForwardEntry2.side_effect = get
        value = self.observe(replace(request(), metric=999))
        self.assertEqual(dict(value.fields)["Metric"], 25)

    def test_returned_wrong_key_identity_family_and_ports_refuse(self):
        for mutate in (
            lambda r: setattr(r, "InterfaceLuid", 1),
            lambda r: setattr(r, "InterfaceIndex", 25),
            lambda r: setattr(r.DestinationPrefix.Prefix, "Family", 2),
            lambda r: setattr(r.DestinationPrefix, "PrefixLength", 63),
            lambda r: r.NextHop.Ipv6.Address.__setitem__(15, 2),
        ):
            row = fixture()
            mutate(row)
            with self.assertRaises(ClientError):
                module._row_snapshot(row, IDENTITY, request())
        for selected in ("prefix", "gateway"):
            row = fixture()
            (row.DestinationPrefix.Prefix if selected == "prefix" else row.NextHop).Ipv6.Port = 1
            with self.assertRaises(ClientError):
                module._row_snapshot(row, IDENTITY, request())

    def test_only_exact_native_notfound_is_finite_absence(self):
        self.api.GetIpForwardEntry2.side_effect = None
        self.api.GetIpForwardEntry2.return_value = 1168
        self.assertIsNone(self.observe())
        for status in (False, None, 0.0, "0", 2, 50, 87, ctypes.c_uint32(0)):
            self.api.GetIpForwardEntry2.return_value = status
            with self.subTest(status=status), self.assertRaises(ClientError):
                self.observe()

    def test_post_identity_drift_refuses_present_and_absent(self):
        for status in (0, 1168):
            self.api.GetIpForwardEntry2.side_effect = self.fill if status == 0 else None
            self.api.GetIpForwardEntry2.return_value = status
            with self.assertRaises(ClientError):
                self.observe(identities=[IDENTITY, replace(IDENTITY, index=25)])

    def test_age_is_sampled_once_not_used_as_generation_or_equal_row_loop(self):
        value = self.observe()
        self.assertEqual(dict(value.fields)["Age"], 12345)
        self.api.GetIpForwardEntry2.assert_called_once()

    def test_forged_mutable_missing_or_wrong_scalar_snapshot_refuses(self):
        value = self.observe()
        for fields in (
            list(value.fields),
            value.fields[:-1],
            tuple(reversed(value.fields)),
            tuple((n, True if n == "Metric" else v) for n, v in value.fields),
            tuple((n, -1 if n == "Origin" else v) for n, v in value.fields),
        ):
            with self.assertRaises(ClientError):
                replace(value, fields=fields).value()

    def test_noncanonical_boolean_and_out_of_range_native_values_refuse(self):
        for name, value in (("Loopback", 2), ("Publish", 255), ("Protocol", -1), ("Origin", -1)):
            row = fixture()
            setattr(row, name, value)
            with self.assertRaises(ClientError):
                module._row_snapshot(row, IDENTITY, request())

    def test_system32_loader_has_one_typed_getter_and_no_table_free_or_setter(self):
        module._api.cache_clear()
        self.addCleanup(module._api.cache_clear)
        with (
            patch.object(module, "os", SimpleNamespace(name="nt")),
            patch.object(module.ctypes, "WinDLL", return_value=self.api, create=True) as load,
        ):
            self.assertIs(module._api(), self.api)
            load.assert_called_once_with("iphlpapi.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(self.api.GetIpForwardEntry2.argtypes, [ctypes.POINTER(module._IpRouteRow)])
        self.assertIs(self.api.GetIpForwardEntry2.restype, ctypes.c_uint32)
        self.assertEqual(set(vars(self.api)), {"GetIpForwardEntry2"})

    def test_ipv6_scope_and_metadata_are_exact_typed_observations(self):
        value = self.observe()
        for metadata in (None, [0, 24], (True, 24), (0, True), (0, 25), (0, 2**32)):
            with self.assertRaises(ClientError):
                replace(value, gateway_metadata=metadata).value()
        row = fixture()
        row.NextHop.Ipv6.ScopeId = 25
        with self.assertRaises(ClientError):
            module._row_snapshot(row, IDENTITY, request())


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class Native(unittest.TestCase):
    def setUp(self):
        api = module.identifiers._api()
        luid = ctypes.c_uint64()
        guid = module.identifiers.Guid()
        module.identifiers._ok(api.ConvertInterfaceIndexToLuid(1, ctypes.byref(luid)))
        module.identifiers._ok(
            api.ConvertInterfaceLuidToGuid(ctypes.byref(luid), ctypes.byref(guid))
        )
        self.guid = "{" + str(uuid.UUID(bytes_le=bytes(guid))).upper() + "}"
        self.identity = module.identifiers.observe_interface(self.guid)
        self.assertEqual(self.identity.index, 1)

    def test_actual_ipv4_loopback_complete_row(self):
        value = module.observe_route(
            self.guid, module.wire.RouteRequest("add", 0, 2, "127.0.0.0/8", "0.0.0.0", 1, -1)
        )
        self.assertIsNotNone(value)
        self.assertEqual(value.interface, self.identity)
        self.assertEqual(value.destination, "127.0.0.0/8")
        self.assertIsNone(value.gateway_metadata)
        self.assertEqual(len(value.fields), 11)
        self.assertEqual(value.value()["interface"]["index"], 1)

    def test_actual_ipv6_loopback_complete_row(self):
        value = module.observe_route(
            self.guid, module.wire.RouteRequest("delete", 0, 23, "::1/128", "::", 1, -1)
        )
        self.assertIsNotNone(value)
        self.assertEqual(value.interface, self.identity)
        self.assertEqual(value.destination, "::1/128")
        self.assertEqual(value.gateway_metadata, (0, 0))
        self.assertEqual(len(value.fields), 11)

    def test_actual_missing_route_is_readonly_finite_absence(self):
        value = module.observe_route(
            self.guid, module.wire.RouteRequest("add", 0, 2, "192.0.2.0/24", "192.0.2.1", 1, -1)
        )
        self.assertIsNone(value)
        self.assertEqual(module.identifiers.observe_interface(self.guid), self.identity)


if __name__ == "__main__":
    unittest.main()
