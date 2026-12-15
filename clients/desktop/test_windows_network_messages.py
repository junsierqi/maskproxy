"""Safe wire counterexamples; compiled upstream-header ABI oracle is explicit."""

import ipaddress
import struct
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

from maskproxy_device import windows_network_messages as module
from maskproxy_device.errors import ClientError


def wire(*, kind=3, family=2, destination="192.0.2.0", prefix=24, gateway="192.0.2.1"):
    # Independent fixed offsets, not the decoder's Struct or layout constants.
    value = bytearray(328)
    struct.pack_into("<I", value, 0, kind)
    struct.pack_into("<Q", value, 8, 328)
    struct.pack_into("<i", value, 16, 0x01020304)
    struct.pack_into("<H", value, 24, family)
    address, next_hop = (
        ipaddress.ip_address(destination).packed,
        ipaddress.ip_address(gateway).packed,
    )
    value[28 : 28 + len(address)] = address
    struct.pack_into("<i", value, 44, prefix)
    value[48 : 48 + len(next_hop)] = next_hop
    struct.pack_into("<i", value, 64, 123)
    struct.pack_into("<i", value, 324, -1)
    return bytes(value)


class MessageTests(unittest.TestCase):
    def assert_invalid(self, value):
        with self.assertRaises(ClientError) as error:
            module.decode_route(value)
        self.assertEqual(error.exception.code, "invalid_windows_network_message")
        self.assertNotIn("192.0.2", str(error.exception))
        self.assertNotIn("PRIVATE", str(error.exception))

    def test_ipv4_and_ipv6_add_delete_are_normalized_immutable_data(self):
        for kind, action in ((3, "add"), (4, "delete")):
            for family, address, length, gateway, expected in (
                (2, "192.0.2.0", 24, "192.0.2.1", "192.0.2.0/24"),
                (23, "2001:db8::", 64, "fe80::1", "2001:db8::/64"),
            ):
                with self.subTest(kind=kind, family=family):
                    result = module.decode_route(
                        wire(
                            kind=kind,
                            family=family,
                            destination=address,
                            prefix=length,
                            gateway=gateway,
                        )
                    )
                    self.assertEqual(
                        result,
                        module.RouteRequest(action, 0x01020304, family, expected, gateway, 123, -1),
                    )
                    with self.assertRaises(FrozenInstanceError):
                        result.metric = 1
                    self.assertNotIn(address, repr(result))
                    self.assertNotIn(gateway, repr(result))

    def test_wrong_mutable_or_bounded_frames_refuse_before_unpacking(self):
        raw = wire()
        for value in (
            None,
            "PRIVATE",
            bytearray(raw),
            memoryview(raw),
            b"",
            raw[:-1],
            raw + b"x",
            bytes(24),
            bytes(312),
            bytes(1048576),
        ):
            with self.subTest(kind=type(value), length=len(value) if value is not None else None):
                self.assert_invalid(value)

    def test_unknown_or_nonroute_opcodes_never_become_route_requests(self):
        for kind in (*range(3), *range(5, 22), 0xFFFFFFFF):
            self.assert_invalid(wire(kind=kind))

    def test_declared_size_wrong_endian_and_other_abi_refuse(self):
        for size in (0, 24, 312, 327, 329, 2**64 - 1):
            raw = bytearray(wire())
            struct.pack_into("<Q", raw, 8, size)
            self.assert_invalid(bytes(raw))
        raw = bytearray(wire())
        struct.pack_into(">I", raw, 0, 3)
        self.assert_invalid(bytes(raw))
        raw = bytearray(wire())
        struct.pack_into("<IiI", raw, 0, 3, 328, 0x01020304)  # x86 header interpretation
        self.assert_invalid(bytes(raw))

    def test_invalid_family_prefix_and_host_bits_refuse(self):
        for family in (0, 1, 10, 65535):
            self.assert_invalid(wire(family=family))
        for family, address, gateway, limits in (
            (2, "192.0.2.0", "192.0.2.1", (-1, 33, 2**31 - 1)),
            (23, "2001:db8::", "fe80::1", (-1, 129, 2**31 - 1)),
        ):
            for length in limits:
                self.assert_invalid(
                    wire(family=family, destination=address, gateway=gateway, prefix=length)
                )
        self.assert_invalid(wire(destination="192.0.2.1"))
        self.assert_invalid(
            wire(family=23, destination="2001:db8::1", prefix=64, gateway="fe80::1")
        )

    def test_onlink_and_prefix_boundary_requests_are_supported_without_auth_claim(self):
        for family, address, gateway, length in (
            (2, "0.0.0.0", "0.0.0.0", 0),
            (2, "192.0.2.1", "0.0.0.0", 32),
            (23, "::", "::", 0),
            (23, "2001:db8::1", "::", 128),
        ):
            result = module.decode_route(
                wire(family=family, destination=address, gateway=gateway, prefix=length)
            )
            self.assertEqual(result.destination, f"{address}/{length}")
            self.assertEqual(result.gateway, gateway)

    def test_interface_and_metric_bounds_alias_and_multicast_gateway_refuse(self):
        for offset, values in ((64, (-1, 0, -(2**31))), (324, (-2, -(2**31))), (16, (-1,))):
            for value in values:
                raw = bytearray(wire())
                struct.pack_into("<i", raw, offset, value)
                self.assert_invalid(bytes(raw))
        raw = bytearray(wire())
        raw[68:75] = b"PRIVATE"
        self.assert_invalid(bytes(raw))
        self.assert_invalid(wire(gateway="224.0.0.1"))
        self.assert_invalid(wire(family=23, destination="2001:db8::", prefix=64, gateway="ff02::1"))
        raw = bytearray(wire())
        struct.pack_into("<i", raw, 64, 2**31 - 1)
        struct.pack_into("<i", raw, 324, 2**31 - 1)
        self.assertEqual(module.decode_route(bytes(raw)).interface_index, 2**31 - 1)

    def test_padding_and_unused_union_bytes_cannot_create_false_semantic_identity(self):
        raw = bytearray(wire())
        for start, end in ((4, 8), (20, 24), (26, 28), (32, 44), (52, 64), (69, 324)):
            raw[start:end] = b"\xa5" * (end - start)
        self.assertEqual(module.decode_route(bytes(raw)), module.decode_route(wire()))
        ipv6 = wire(family=23, destination="2001:db8::", prefix=64, gateway="fe80::1")
        changed = bytearray(ipv6)
        changed[63] = 2
        self.assertNotEqual(module.decode_route(ipv6), module.decode_route(bytes(changed)))

    def test_ack_is_exact_native_width_pairs_id_and_preserves_error_status(self):
        request = module.decode_route(wire())
        for error in (0, 5, 5010, 2**32 - 1):
            raw = module.encode_ack(request, error)
            self.assertEqual(len(raw), 32)
            self.assertEqual(struct.unpack_from("<I", raw, 0)[0], 0)
            self.assertEqual(struct.unpack_from("<Q", raw, 8)[0], 32)
            self.assertEqual(struct.unpack_from("<i", raw, 16)[0], request.message_id)
            self.assertEqual(struct.unpack_from("<I", raw, 24)[0], error)
            self.assertEqual(raw[4:8] + raw[20:24] + raw[28:32], bytes(12))

    def test_ack_revalidates_forged_typed_requests_and_rejects_boolean_status(self):
        request = module.decode_route(wire())
        variants = [None, {}, b"PRIVATE"]
        for field, value in (
            ("action", []),
            ("message_id", True),
            ("family", True),
            ("family", 10),
            ("interface_index", False),
            ("metric", True),
            ("destination", "192.0.2.1/24"),
            ("destination", "2001:db8::/64"),
            ("gateway", "::1"),
            ("gateway", "fe80::1%7"),
        ):
            variants.append(replace(request, **{field: value}))
        for value in variants:
            with self.assertRaises(ClientError):
                module.encode_ack(value, 0)
        for error in (True, False, -1, 2**32, 0.0, "PRIVATE", None):
            with self.assertRaises(ClientError):
                module.encode_ack(request, error)

    def test_duplicate_request_is_data_only_without_hidden_execution_or_ack(self):
        first, second = module.decode_route(wire()), module.decode_route(wire())
        self.assertEqual(first, second)
        self.assertIsNot(first, second)
        self.assertEqual(module.encode_ack(first, 5010), module.encode_ack(second, 5010))

    def test_decode_and_ack_have_no_filesystem_socket_process_or_native_effects(self):
        script = (
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from maskproxy_device import windows_network_messages as m;"
            "raw=bytes.fromhex(sys.argv[2]);\n"
            "def deny(event,args):\n"
            " if event in {'open','socket.__new__','subprocess.Popen','ctypes.dlopen'}:"
            "raise AssertionError('Unexpected operation')\n"
            "sys.addaudithook(deny);r=m.decode_route(raw);"
            "assert len(m.encode_ack(r,5))==32\n"
        )
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                script,
                str(Path(__file__).resolve().parent),
                wire().hex(),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"")


def address_wire(*, kind=1, family=2, address="192.0.2.7", prefix=24):
    value = bytearray(312)
    struct.pack_into("<I", value, 0, kind)
    struct.pack_into("<Q", value, 8, 312)
    struct.pack_into("<i", value, 16, 0x01020304)
    struct.pack_into("<H", value, 24, family)
    packed = ipaddress.ip_address(address).packed
    value[28 : 28 + len(packed)] = packed
    struct.pack_into("<i", value, 44, prefix)
    struct.pack_into("<i", value, 48, 123)
    return bytes(value)


def mtu_wire(*, family=2, mtu=1500):
    value = bytearray(296)
    struct.pack_into("<I", value, 0, 17)
    struct.pack_into("<Q", value, 8, 296)
    struct.pack_into("<i", value, 16, 0x01020304)
    struct.pack_into("<i", value, 24, 123)
    struct.pack_into("<H", value, 284, family)
    struct.pack_into("<i", value, 288, mtu)
    return bytes(value)


class AddressMtuTests(unittest.TestCase):
    def test_address_preserves_host_bits_and_add_delete_family_boundaries(self):
        for kind, action in ((1, "add"), (2, "delete")):
            for family, address, prefix in (
                (2, "192.0.2.7", 0),
                (2, "192.0.2.7", 32),
                (23, "2001:db8::1234", 0),
                (23, "2001:db8::1234", 128),
            ):
                value = module.decode_address(
                    address_wire(kind=kind, family=family, address=address, prefix=prefix)
                )
                self.assertEqual(
                    value, module.AddressRequest(action, 0x01020304, family, address, prefix, 123)
                )
                with self.assertRaises(FrozenInstanceError):
                    value.address = "PRIVATE"
                self.assertNotIn(address, repr(value))

    def test_mtu_is_wire_data_not_platform_policy(self):
        for family in (2, 23):
            for mtu in (1, 1280, 1500, 2**31 - 1):
                value = module.decode_mtu(mtu_wire(family=family, mtu=mtu))
                self.assertEqual(value, module.MtuRequest(0x01020304, family, 123, mtu))
                with self.assertRaises(FrozenInstanceError):
                    value.mtu = 1
                self.assertFalse(hasattr(value, "may_execute"))

    def test_exact_bytes_header_size_kind_id_and_unknown_frames_refuse(self):
        for decode, raw in (
            (module.decode_address, address_wire()),
            (module.decode_mtu, mtu_wire()),
        ):
            for invalid in (bytearray(raw), memoryview(raw), None, raw[:-1], raw + b"x"):
                with self.subTest(decode=decode.__name__), self.assertRaises(ClientError):
                    decode(invalid)
            for offset, format_, invalid in (
                (0, "<I", 0),
                (0, "<I", 3),
                (0, "<I", 20),
                (8, "<Q", len(raw) - 1),
                (8, "<Q", 2**64 - 1),
                (16, "<i", -1),
            ):
                changed = bytearray(raw)
                struct.pack_into(format_, changed, offset, invalid)
                with self.subTest(offset=offset, invalid=invalid), self.assertRaises(ClientError):
                    decode(bytes(changed))
        with self.assertRaises(ClientError):
            module.decode_route(address_wire())
        with self.assertRaises(ClientError):
            module.decode_address(mtu_wire())

    def test_family_prefix_address_and_numeric_interface_negatives(self):
        for raw in (
            address_wire(family=10),
            address_wire(prefix=-1),
            address_wire(prefix=33),
            address_wire(family=23, address="2001:db8::1", prefix=129),
            address_wire(address="0.0.0.0"),
            address_wire(address="224.0.0.1"),
            address_wire(family=23, address="::", prefix=64),
            address_wire(family=23, address="ff02::1", prefix=64),
        ):
            with self.assertRaises(ClientError):
                module.decode_address(raw)
        for family in (0, 4, 10, 65535):
            with self.assertRaises(ClientError):
                module.decode_mtu(mtu_wire(family=family))
        for mtu in (-1, 0, -(2**31)):
            with self.assertRaises(ClientError):
                module.decode_mtu(mtu_wire(mtu=mtu))
        for decode, raw, offset in (
            (module.decode_address, address_wire(), 48),
            (module.decode_mtu, mtu_wire(), 24),
        ):
            for index in (0, -1, -(2**31)):
                changed = bytearray(raw)
                struct.pack_into("<i", changed, offset, index)
                with self.assertRaises(ClientError):
                    decode(bytes(changed))
            changed = bytearray(raw)
            changed[offset + 4 : offset + 11] = b"PRIVATE"
            with self.assertRaises(ClientError) as caught:
                decode(bytes(changed))
            self.assertNotIn("PRIVATE", str(caught.exception))

    def test_padding_and_union_slack_are_not_semantic_identity(self):
        raw = bytearray(address_wire())
        for start, end in ((4, 8), (20, 24), (26, 28), (32, 44), (53, 312)):
            raw[start:end] = b"\xa5" * (end - start)
        self.assertEqual(module.decode_address(bytes(raw)), module.decode_address(address_wire()))
        raw = bytearray(mtu_wire())
        for start, end in ((4, 8), (20, 24), (29, 284), (286, 288), (292, 296)):
            raw[start:end] = b"\xa5" * (end - start)
        self.assertEqual(module.decode_mtu(bytes(raw)), module.decode_mtu(mtu_wire()))

    def test_ack_revalidates_all_typed_values_and_exact_status(self):
        address, mtu = module.decode_address(address_wire()), module.decode_mtu(mtu_wire())
        for request in (address, mtu):
            for error in (0, 5, 2**32 - 1):
                expected = bytearray(32)
                struct.pack_into("<I", expected, 0, 0)
                struct.pack_into("<Q", expected, 8, 32)
                struct.pack_into("<i", expected, 16, 0x01020304)
                struct.pack_into("<I", expected, 24, error)
                self.assertEqual(module.encode_ack(request, error), bytes(expected))
            for field, value in (
                ("message_id", True),
                ("message_id", -1),
                ("family", True),
                ("family", 10),
                ("interface_index", False),
                ("interface_index", 0),
            ):
                with self.assertRaises(ClientError):
                    module.encode_ack(replace(request, **{field: value}), 0)
        for field, value in (
            ("action", []),
            ("address", "192.0.2.007"),
            ("address", "2001:DB8::1"),
            ("address", "fe80::1%7"),
            ("address", "::1"),
            ("prefix_length", True),
            ("prefix_length", 33),
            ("prefix_length", -1),
            ("address", []),
        ):
            with self.assertRaises(ClientError):
                module.encode_ack(replace(address, **{field: value}), 0)
        for value in (True, False, 0, -1, 2**31, "1500", None):
            with self.assertRaises(ClientError):
                module.encode_ack(replace(mtu, mtu=value), 0)
        for value in (None, {}, object(), address_wire()):
            with self.assertRaises(ClientError):
                module.validate_service_request(value)

    def test_decode_ack_are_isolated_pure_operations(self):
        script = (
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from maskproxy_device import windows_network_messages as m;\n"
            "def deny(event,args):\n"
            " if event in {'open','socket.__new__','subprocess.Popen','ctypes.dlopen'}:"
            "raise AssertionError('Unexpected operation')\n"
            "sys.addaudithook(deny)\n"
            "for decoder,raw in [(m.decode_address,sys.argv[2]),(m.decode_mtu,sys.argv[3])]:\n"
            " r=decoder(bytes.fromhex(raw));assert len(m.encode_ack(r,5))==32\n"
        )
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                script,
                str(Path(__file__).resolve().parent),
                address_wire().hex(),
                mtu_wire().hex(),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"")


def _put_string(raw, offset, width, text):
    encoded = text.encode("utf-8")
    if len(encoded) >= width:
        raise ValueError("Fixture field exceeds bound")
    raw[offset : offset + width] = encoded + bytes(width - len(encoded))


def dns_wire(*, kind=5, family=2, addresses=None, domains=(), alias="MaskProxy TAP"):
    raw = bytearray(872)
    struct.pack_into("<I", raw, 0, kind)
    struct.pack_into("<Q", raw, 8, 872)
    struct.pack_into("<i", raw, 16, 0x01020304)
    struct.pack_into("<i", raw, 24, 123)
    _put_string(raw, 28, 256, alias)
    _put_string(raw, 284, 512, ",".join(domains))
    struct.pack_into("<H", raw, 796, family)
    if addresses is None:
        addresses = (("192.0.2.53" if family == 2 else "2001:db8::53"),) if kind == 5 else ()
    struct.pack_into("<i", raw, 800, len(addresses))
    for index, address in enumerate(addresses):
        packed = ipaddress.ip_address(address).packed
        raw[804 + 16 * index : 804 + 16 * index + len(packed)] = packed
    return bytes(raw)


def nrpt_wire(
    *,
    kind=7,
    addresses=("192.0.2.53", "2001:db8::53"),
    resolve=(".example.test", ".corp.test"),
    search=("corp.test", "lab.test"),
    flags=1,
    alias="MaskProxy TAP",
):
    raw = bytearray(1696)
    struct.pack_into("<I", raw, 0, kind)
    struct.pack_into("<Q", raw, 8, 1696)
    struct.pack_into("<i", raw, 16, 0x01020304)
    struct.pack_into("<i", raw, 24, 123)
    _put_string(raw, 28, 256, alias)
    for index, address in enumerate(addresses):
        _put_string(raw, 284 + 48 * index, 48, address)
    _put_string(raw, 668, 512, ",".join(resolve))
    _put_string(raw, 1180, 512, ",".join(search))
    struct.pack_into("<I", raw, 1692, flags)
    return bytes(raw)


class DnsMessages(unittest.TestCase):
    def test_legacy_families_add_delete_zero_addresses_and_domain_only(self):
        for family in (2, 23):
            for kind, action in ((5, "add"), (6, "delete")):
                result = module.decode_dns(dns_wire(kind=kind, family=family))
                self.assertEqual(result.action, action)
                self.assertEqual(result.family, family)
                self.assertEqual(len(result.addresses), 1 if kind == 5 else 0)
                self.assertEqual(result.interface_alias, "MaskProxy TAP")
        result = module.decode_dns(dns_wire(addresses=(), domains=("corp.test", "lab.test")))
        self.assertEqual(result.addresses, ())
        self.assertEqual(result.domains, ("corp.test", "lab.test"))

    def test_nrpt_actual_comma_sender_mixed_addresses_flags_and_immutable_data(self):
        for kind in (7, 8):
            for flags in (0, 1):
                result = module.decode_nrpt(nrpt_wire(kind=kind, flags=flags))
                self.assertEqual(result.action, "add" if kind == 7 else "delete")
                self.assertEqual(result.flags, flags)
                self.assertEqual(result.addresses, ("192.0.2.53", "2001:db8::53"))
                self.assertEqual(result.resolve_domains, (".example.test", ".corp.test"))
                self.assertEqual(result.search_domains, ("corp.test", "lab.test"))
                with self.assertRaises(FrozenInstanceError):
                    result.flags = 0
                self.assertNotIn("example", repr(result))

    def test_exact_type_size_header_and_message_id_before_fields(self):
        for decode, factory in ((module.decode_dns, dns_wire), (module.decode_nrpt, nrpt_wire)):
            wire = factory()
            for value in (bytearray(wire), memoryview(wire), wire[:-1], wire + b"\0", None):
                with self.assertRaises(ClientError):
                    decode(value)
            for offset, fmt, value in ((0, "<I", 0), (8, "<Q", len(wire) - 1), (16, "<i", -1)):
                raw = bytearray(wire)
                struct.pack_into(fmt, raw, offset, value)
                with self.assertRaises(ClientError):
                    decode(bytes(raw))

    def test_legacy_count_family_unused_slots_and_union_tail_refuse(self):
        for offset, fmt, value in ((796, "<H", 10), (800, "<i", -1), (800, "<i", 5)):
            raw = bytearray(dns_wire())
            struct.pack_into(fmt, raw, offset, value)
            with self.assertRaises(ClientError):
                module.decode_dns(bytes(raw))
        for offset in (808, 820):
            raw = bytearray(dns_wire())
            raw[offset] = 1
            with self.assertRaises(ClientError):
                module.decode_dns(bytes(raw))

    def test_nrpt_gaps_empty_duplicate_noncanonical_and_bad_addresses_refuse(self):
        for values in (
            (),
            ("192.0.2.53", "192.0.2.53"),
            ("2001:DB8::53",),
            ("fe80::1%7",),
            ("0.0.0.0",),
            ("224.0.0.1",),
            ("255.255.255.255",),
        ):
            with self.assertRaises(ClientError):
                module.decode_nrpt(nrpt_wire(addresses=values))
        raw = bytearray(nrpt_wire())
        raw[284:332] = bytes(48)
        with self.assertRaises(ClientError):
            module.decode_nrpt(bytes(raw))

    def test_c_strings_utf8_controls_alias_empty_and_nonzero_tails_refuse(self):
        for decode, factory in ((module.decode_dns, dns_wire), (module.decode_nrpt, nrpt_wire)):
            for alias in ("", "bad\nalias", "bad\x7falias"):
                with self.assertRaises(ClientError):
                    decode(factory(alias=alias))
            self.assertEqual(
                decode(factory(alias="MaskProxy 测试")).interface_alias, "MaskProxy 测试"
            )
            for data in (b"x" * 256, b"\xff\0" + bytes(254), b"x\0y" + bytes(253)):
                raw = bytearray(factory())
                raw[28:284] = data
                with self.assertRaises(ClientError):
                    decode(bytes(raw))
        raw = bytearray(nrpt_wire())
        raw[284:332] = b"x" * 48
        with self.assertRaises(ClientError):
            module.decode_nrpt(bytes(raw))

    def test_domain_grammar_count_bound_and_actual_list_not_multisz(self):
        for domains in (
            ("corp.test", "CORP.test"),
            ("a..test",),
            ("-bad.test",),
            ("bad_.test",),
            ("*.test",),
            ("trailing.test.",),
            ("测试.test",),
            ("a" * 64 + ".test",),
        ):
            with self.assertRaises(ClientError):
                module.decode_dns(dns_wire(domains=domains))
        with self.assertRaises(ClientError):
            module.decode_nrpt(nrpt_wire(resolve=("example.test",)))
        raw = bytearray(nrpt_wire())
        raw[668:1180] = b".one.test\0.two.test\0" + bytes(492)
        with self.assertRaises(ClientError):
            module.decode_nrpt(bytes(raw))
        self.assertEqual(
            module.decode_nrpt(nrpt_wire(resolve=(".",), search=())).resolve_domains, (".",)
        )
        domains = tuple(f"d{i}.test" for i in range(33))
        with self.assertRaises(ClientError):
            module.decode_dns(dns_wire(domains=domains))
        request = module.decode_dns(dns_wire())
        with self.assertRaises(ClientError):
            module.encode_ack(
                replace(
                    request,
                    domains=tuple(
                        "a" * 63 + "." + "b" * 63 + "." + "c" * 62 + str(i) for i in range(3)
                    ),
                ),
                0,
            )

    def test_ack_revalidates_exact_typed_data_and_known_flags(self):
        for request in (module.decode_dns(dns_wire()), module.decode_nrpt(nrpt_wire())):
            self.assertEqual(
                struct.unpack_from("<I", module.encode_ack(request, 0xFFFFFFFF), 24)[0], 0xFFFFFFFF
            )
            for key, value in (
                ("message_id", True),
                ("interface_index", True),
                ("interface_alias", "\ud800"),
                ("action", []),
                ("addresses", list(request.addresses)),
            ):
                with self.assertRaises(ClientError):
                    module.encode_ack(replace(request, **{key: value}), 0)
        request = module.decode_nrpt(nrpt_wire())
        for flags in (True, -1, 2, 0xFFFFFFFF):
            with self.assertRaises(ClientError):
                module.encode_ack(replace(request, flags=flags), 0)

    def test_address_cardinality_and_alias_byte_bounds(self):
        dns = tuple(f"192.0.2.{i}" for i in range(1, 5))
        nrpt = tuple(f"2001:db8::{i}" for i in range(1, 9))
        self.assertEqual(module.decode_dns(dns_wire(addresses=dns)).addresses, dns)
        self.assertEqual(module.decode_nrpt(nrpt_wire(addresses=nrpt)).addresses, nrpt)
        request = module.decode_nrpt(nrpt_wire(alias="x" * 255))
        self.assertEqual(len(request.interface_alias), 255)
        for alias in ("x" * 256, "测" * 86):
            with self.assertRaises(ClientError):
                module.encode_ack(replace(request, interface_alias=alias), 0)
        with self.assertRaises(ClientError):
            module.encode_ack(replace(request, addresses=nrpt + ("2001:db8::9",)), 0)

    def test_dns_decode_and_ack_are_audited_pure_data_operations(self):
        script = (
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from maskproxy_device import windows_network_messages as m;"
            "a=bytes.fromhex(sys.argv[2]);b=bytes.fromhex(sys.argv[3]);\n"
            "def deny(event,args):\n"
            " if event in {'open','socket.__new__','subprocess.Popen','ctypes.dlopen',"
            "'sqlite3.connect'}:raise AssertionError('Unexpected operation')\n"
            "sys.addaudithook(deny)\n"
            "for request in (m.decode_dns(a),m.decode_nrpt(b)):\n"
            " assert len(m.encode_ack(request,5))==32\n"
        )
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                script,
                str(Path(__file__).resolve().parent),
                dns_wire().hex(),
                nrpt_wire().hex(),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"")


def scope_wire(*, kind=11, family=2, flags=1, index=123, message_id=0x01020304):
    value = bytearray(288)
    struct.pack_into("<I", value, 0, kind)
    struct.pack_into("<Q", value, 8, 288)
    struct.pack_into("<i", value, 16, message_id)
    if kind == 11:
        struct.pack_into("<H", value, 24, family)
    else:
        struct.pack_into("<I", value, 24, flags)
    struct.pack_into("<i", value, 28, index)
    return bytes(value)


class ScopedMessageTests(unittest.TestCase):
    def decoders(self):
        return (
            (module.decode_flush_neighbors, scope_wire()),
            (module.decode_wfp_block, scope_wire(kind=12)),
        )

    def test_sender_forms_are_immutable_and_ack_preserves_identifier(self):
        for family in (2, 23):
            value = module.decode_flush_neighbors(scope_wire(family=family))
            self.assertEqual(value, module.FlushNeighborsRequest(0x01020304, family, 123))
            with self.assertRaises(FrozenInstanceError):
                value.family = 0
        for kind, action in ((12, "add"), (13, "delete")):
            for flags in (1, 2):
                value = module.decode_wfp_block(scope_wire(kind=kind, flags=flags))
                self.assertEqual(value, module.WfpBlockRequest(action, 0x01020304, 123, flags))
                with self.assertRaises(FrozenInstanceError):
                    value.flags = 0
                self.assertNotIn(action, repr(value))
                ack = module.encode_ack(value, 0xFFFFFFFF)
                self.assertEqual(struct.unpack_from("<i", ack, 16)[0], 0x01020304)
                self.assertEqual(struct.unpack_from("<I", ack, 24)[0], 0xFFFFFFFF)
        for decoder, raw in self.decoders():
            value = decoder(
                scope_wire(
                    kind=struct.unpack_from("<I", raw)[0], index=2**31 - 1, message_id=2**31 - 1
                )
            )
            self.assertEqual(value.interface_index, 2**31 - 1)
            self.assertEqual(value.message_id, 2**31 - 1)
            self.assertEqual(len(module.encode_ack(value, 0)), 32)

    def test_bounded_exact_immutable_frames_required(self):
        for decoder, raw in self.decoders():
            for bad in (
                None,
                288,
                "PRIVATE",
                bytearray(raw),
                memoryview(raw),
                raw[:-1],
                raw + b"\0",
                b"\0" * 1048576,
            ):
                with self.assertRaises(ClientError) as error:
                    decoder(bad)
                self.assertNotIn("PRIVATE", str(error.exception))

    def test_header_type_size_identity_and_reserved_bytes_are_strict(self):
        for decoder, raw in self.decoders():
            for offset, fmt, values in (
                (0, "<I", (0, 1, 20, 0xFFFFFFFF)),
                (8, "<Q", (0, 287, 289, 2**64 - 1)),
                (16, "<i", (-1, -(2**31))),
            ):
                for value in values:
                    bad = bytearray(raw)
                    struct.pack_into(fmt, bad, offset, value)
                    with self.assertRaises(ClientError):
                        decoder(bytes(bad))
            for offset in (*range(4, 8), *range(20, 24)):
                bad = bytearray(raw)
                bad[offset] = 1
                with self.assertRaises(ClientError):
                    decoder(bytes(bad))
        with self.assertRaises(ClientError):
            module.decode_flush_neighbors(scope_wire(kind=12))
        with self.assertRaises(ClientError):
            module.decode_wfp_block(scope_wire())

    def test_numeric_index_and_entire_empty_alias_required(self):
        for decoder, raw in self.decoders():
            kind = struct.unpack_from("<I", raw)[0]
            for index in (0, -1, -(2**31)):
                with self.assertRaises(ClientError):
                    decoder(scope_wire(kind=kind, index=index))
            for offset in range(32, 288):
                bad = bytearray(raw)
                bad[offset] = 1
                with self.assertRaises(ClientError):
                    decoder(bytes(bad))

    def test_flush_rejects_unspecified_or_unknown_family_and_padding(self):
        for family in (0, 1, 10, 24, 0xFFFF):
            with self.assertRaises(ClientError):
                module.decode_flush_neighbors(scope_wire(family=family))
        for offset in (26, 27):
            raw = bytearray(scope_wire())
            raw[offset] = 1
            with self.assertRaises(ClientError):
                module.decode_flush_neighbors(bytes(raw))

    def test_wfp_rejects_combined_zero_or_unknown_flags_for_add_and_delete(self):
        for kind in (12, 13):
            for flags in (0, 3, 4, 0x80000000, 0xFFFFFFFF):
                with self.assertRaises(ClientError):
                    module.decode_wfp_block(scope_wire(kind=kind, flags=flags))

    def test_ack_rejects_forged_types_fields_and_flags(self):
        for decoder, raw in self.decoders():
            request = decoder(raw)
            for key in ("message_id", "interface_index"):
                for bad in (True, None, "123", -1, 2**31):
                    with self.assertRaises(ClientError):
                        module.encode_ack(replace(request, **{key: bad}), 0)
            for error in (True, -1, 2**32, "0"):
                with self.assertRaises(ClientError):
                    module.encode_ack(request, error)
            with self.assertRaises(ClientError):
                module.encode_ack(dict(message_id=request.message_id), 0)
        flush = module.decode_flush_neighbors(scope_wire())
        for family in (True, "2", 0, 10):
            with self.assertRaises(ClientError):
                module.encode_ack(replace(flush, family=family), 0)
        wfp = module.decode_wfp_block(scope_wire(kind=12))
        for key, bad in (
            ("flags", True),
            ("flags", 3),
            ("flags", []),
            ("action", []),
            ("action", "flush"),
            ("action", True),
        ):
            with self.assertRaises(ClientError):
                module.encode_ack(replace(wfp, **{key: bad}), 0)

        class Derived(module.WfpBlockRequest):
            pass

        with self.assertRaises(ClientError):
            module.encode_ack(Derived("add", 0, 123, 1), 0)

    def test_scope_decode_and_ack_are_audited_without_io_or_native_effects(self):
        code = (
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from maskproxy_device import windows_network_messages as m;"
            "a=bytes.fromhex(sys.argv[2]);b=bytes.fromhex(sys.argv[3]);\n"
            "def deny(event,args):\n"
            " if event in {'open','socket.__new__','subprocess.Popen','ctypes.dlopen',"
            "'sqlite3.connect'} or event.startswith('winreg.'):"
            "raise AssertionError('Unexpected side effect')\n"
            "sys.addaudithook(deny)\n"
            "for request in (m.decode_flush_neighbors(a),m.decode_wfp_block(b)):\n"
            " assert len(m.encode_ack(request,5))==32\n"
        )
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                code,
                str(Path(__file__).resolve().parent),
                scope_wire().hex(),
                scope_wire(kind=12).hex(),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
