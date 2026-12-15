"""Independent unicast row fixtures and explicitly opted-in readonly native queries."""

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

from maskproxy_device import windows_ip_address as module
from maskproxy_device.errors import ClientError

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")
IDENTITY = module.identifiers.InterfaceIds(
    "{12345678-1234-5678-9ABC-123456789ABC}", "1234605616436508552", 24
)


def request(family=23):
    return module.wire.AddressRequest(
        "add", 7, family, "2001:db8::1" if family == 23 else "192.0.2.1", 12, 24
    )


def fixture(family=23):
    # Independent SDK offsets; do not use implementation writers/field descriptors.
    raw = bytearray(80)
    struct.pack_into("<H", raw, 0, family)
    if family == 23:
        struct.pack_into("<I", raw, 4, 0x10203040)
        raw[8:24] = ipaddress.ip_address("2001:db8::1").packed
        struct.pack_into("<I", raw, 24, 24)
    else:
        raw[4:8] = bytes((192, 0, 2, 1))
    struct.pack_into("<QIiiII", raw, 32, 0x1122334455667788, 24, 1, 5, 0xFFFFFFFF, 1234)
    struct.pack_into("<BB", raw, 60, 64 if family == 23 else 24, 1)
    struct.pack_into("<iIq", raw, 64, 4, 0xE0000018, 0x1122334455667788)
    return module._IpAddressRow.from_buffer_copy(raw)


class Models(unittest.TestCase):
    def setUp(self):
        self.api = SimpleNamespace(GetUnicastIpAddressEntry=Mock(side_effect=self.fill))

    def fill(self, pointer):
        ctypes.memmove(pointer, bytes(fixture()), 80)
        return 0

    def observe(self, value=None, identities=None):
        with (
            patch.object(module, "_api", return_value=self.api),
            patch.object(
                module.identifiers,
                "observe_interface",
                side_effect=identities or [IDENTITY, IDENTITY],
            ),
        ):
            return module.observe_address(IDENTITY.guid, request() if value is None else value)

    def test_layout_all_twelve_members(self):
        expected = dict(
            Address=(0, 28),
            InterfaceLuid=(32, 8),
            InterfaceIndex=(40, 4),
            PrefixOrigin=(44, 4),
            SuffixOrigin=(48, 4),
            ValidLifetime=(52, 4),
            PreferredLifetime=(56, 4),
            OnLinkPrefixLength=(60, 1),
            SkipAsSource=(61, 1),
            DadState=(64, 4),
            ScopeId=(68, 4),
            CreationTimeStamp=(72, 8),
        )
        self.assertEqual(ctypes.sizeof(module._IpAddressRow), 80)
        self.assertEqual(ctypes.alignment(module._IpAddressRow), 8)
        self.assertEqual(
            {
                n: (getattr(module._IpAddressRow, n).offset, ctypes.sizeof(t))
                for n, t in module._IpAddressRow._fields_
            },
            expected,
        )

    def test_complete_immutable_projection_and_scope_bits(self):
        value = self.observe()
        self.assertEqual(value.address_metadata, (0x10203040, 24))
        self.assertEqual(
            dict(value.fields),
            dict(
                PrefixOrigin=1,
                SuffixOrigin=5,
                ValidLifetime=0xFFFFFFFF,
                PreferredLifetime=1234,
                OnLinkPrefixLength=64,
                SkipAsSource=1,
                DadState=4,
                ScopeId=0xE0000018,
                CreationTimeStamp=0x1122334455667788,
            ),
        )
        copy = value.value()
        copy["fields"]["DadState"] = 0
        copy["interface"]["index"] = 99
        self.assertEqual(dict(value.fields)["DadState"], 4)
        self.assertEqual(value.interface.index, 24)
        with self.assertRaises(FrozenInstanceError):
            value.address = "::1"

    def test_ipv4_and_request_prefix_are_not_lookup_mutation(self):
        self.api.GetUnicastIpAddressEntry.side_effect = lambda pointer: (
            ctypes.memmove(pointer, bytes(fixture(2)), 80) and 0
        )
        value = self.observe(request(2))
        self.assertIsNone(value.address_metadata)
        self.assertEqual(dict(value.fields)["OnLinkPrefixLength"], 24)
        self.assertNotEqual(request(2).prefix_length, 24)

    def test_only_luid_and_address_are_initialized(self):
        def fill(pointer):
            row = pointer._obj
            self.assertEqual(row.InterfaceLuid, int(IDENTITY.luid))
            self.assertEqual(row.InterfaceIndex, 0)
            self.assertEqual(row.OnLinkPrefixLength, 0)
            self.assertEqual(row.Address.Ipv6.ScopeId, 0)
            self.assertEqual(bytes(row)[28:32], bytes(4))
            return self.fill(pointer)

        self.api.GetUnicastIpAddressEntry.side_effect = fill
        self.observe()

    def test_notfound_is_finite_and_checks_identity_afterward(self):
        self.api.GetUnicastIpAddressEntry.side_effect = None
        self.api.GetUnicastIpAddressEntry.return_value = 1168
        self.assertIsNone(self.observe())
        with self.assertRaises(ClientError):
            self.observe(identities=[IDENTITY, replace(IDENTITY, luid="9")])

    def test_unknown_or_interface_notfound_or_typed_status_refuses(self):
        self.api.GetUnicastIpAddressEntry.side_effect = None
        for status in (2, 50, 87, 5, 1, True, None, "0", 0.0, -1):
            self.api.GetUnicastIpAddressEntry.return_value = status
            with self.subTest(status=status), self.assertRaises(ClientError):
                self.observe()

    def test_changed_selector_and_post_identity_refuses(self):
        for field, value in (("InterfaceLuid", 9), ("InterfaceIndex", 25)):
            row = fixture()
            setattr(row, field, value)
            with self.assertRaises(ClientError):
                module._row_snapshot(row, IDENTITY, request())
        for identity in (
            replace(IDENTITY, index=25),
            replace(IDENTITY, guid="{FFFFFFFF-1234-5678-9ABC-123456789ABC}"),
        ):
            with self.assertRaises(ClientError):
                self.observe(identities=[identity])
        with self.assertRaises(ClientError):
            self.observe(identities=[IDENTITY, replace(IDENTITY, index=25)])

    def test_partial_wrong_family_port_or_address_refuses(self):
        for change in ("empty", "family", "port", "address"):
            row = fixture()
            if change == "empty":
                row = module._IpAddressRow()
            elif change == "family":
                row.Address.Family = 2
            elif change == "port":
                row.Address.Ipv6.Port = 10
            else:
                row.Address.Ipv6.Address[15] = 2
            with self.subTest(change=change), self.assertRaises(ClientError):
                module._row_snapshot(row, IDENTITY, request())

    def test_malformed_fields_and_prefix_boolean_widths_refuse(self):
        value = self.observe()
        for name, scalar in (
            ("SkipAsSource", 2),
            ("OnLinkPrefixLength", 129),
            ("DadState", -1),
            ("ValidLifetime", 2**32),
            ("ScopeId", True),
            ("CreationTimeStamp", 2**63),
        ):
            fields = tuple((key, scalar if key == name else old) for key, old in value.fields)
            with self.subTest(name=name), self.assertRaises(ClientError):
                replace(value, fields=fields).value()
        for fields in (
            (),
            list(value.fields),
            value.fields[::-1],
            value.fields[:-1] + (value.fields[0],),
        ):
            with self.assertRaises(ClientError):
                replace(value, fields=fields).value()

    def test_ipv6_metadata_strict_types_and_signed_timestamp(self):
        value = self.observe()
        for metadata in (None, [0, 24], (0,), (True, 24), (0, 2**32)):
            with self.assertRaises(ClientError):
                replace(value, address_metadata=metadata).value()
        fields = tuple(
            (key, -(2**63) if key == "CreationTimeStamp" else old) for key, old in value.fields
        )
        self.assertEqual(
            dict(replace(value, fields=fields).value()["fields"])["CreationTimeStamp"], -(2**63)
        )

    def test_invalid_request_before_native_access(self):
        for value in (
            object(),
            replace(request(), family=True),
            replace(request(), address="2001:0db8::1"),
            replace(request(), interface_index=True),
        ):
            with self.assertRaises(ClientError):
                self.observe(value)
        self.api.GetUnicastIpAddressEntry.assert_not_called()

    def test_api_exception_refuses(self):
        self.api.GetUnicastIpAddressEntry.side_effect = OSError("private fixture")
        with self.assertRaises(ClientError):
            self.observe()

    def test_system32_typed_single_getter_only(self):
        module._api.cache_clear()
        self.addCleanup(module._api.cache_clear)
        with (
            patch.object(module, "os", SimpleNamespace(name="nt")),
            patch.object(module.ctypes, "WinDLL", return_value=self.api, create=True) as load,
        ):
            self.assertIs(module._api(), self.api)
            load.assert_called_once_with("iphlpapi.dll", use_last_error=True, winmode=0x800)
        self.assertEqual(
            self.api.GetUnicastIpAddressEntry.argtypes, [ctypes.POINTER(module._IpAddressRow)]
        )
        self.assertIs(self.api.GetUnicastIpAddressEntry.restype, ctypes.c_uint32)
        self.assertEqual(set(vars(self.api)), {"GetUnicastIpAddressEntry"})


@unittest.skipUnless(
    NATIVE and os.name == "nt", "Explicit approved native --native context required"
)
class Native(unittest.TestCase):
    def setUp(self):
        api = module.identifiers._api()
        luid, guid = ctypes.c_uint64(), module.identifiers.Guid()
        module.identifiers._ok(api.ConvertInterfaceIndexToLuid(1, ctypes.byref(luid)))
        module.identifiers._ok(
            api.ConvertInterfaceLuidToGuid(ctypes.byref(luid), ctypes.byref(guid))
        )
        self.guid = "{" + str(uuid.UUID(bytes_le=bytes(guid))).upper() + "}"
        self.identity = module.identifiers.observe_interface(self.guid)

    def query(self, family, address):
        return module.observe_address(
            self.guid, module.wire.AddressRequest("delete", 0, family, address, 0, 1)
        )

    def test_actual_ipv4_loopback_complete(self):
        value = self.query(2, "127.0.0.1")
        self.assertIsNotNone(value)
        self.assertEqual(value.interface, self.identity)
        self.assertIsNone(value.address_metadata)
        self.assertEqual(len(value.fields), 9)
        self.assertEqual(value.value()["address"], "127.0.0.1")

    def test_actual_ipv6_loopback_complete(self):
        value = self.query(23, "::1")
        self.assertIsNotNone(value)
        self.assertEqual(value.interface, self.identity)
        self.assertEqual(value.address_metadata, (0, 0))
        self.assertEqual(len(value.fields), 9)

    def test_actual_finite_missing_address(self):
        self.assertIsNone(self.query(2, "192.0.2.239"))
        self.assertEqual(module.identifiers.observe_interface(self.guid), self.identity)


if __name__ == "__main__":
    unittest.main()
