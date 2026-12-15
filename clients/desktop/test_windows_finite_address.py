"""Pure candidate boundaries; these tests never create an operating-system row."""

import ctypes
import json
import unittest
from dataclasses import FrozenInstanceError, replace
from unittest.mock import patch

from maskproxy_device.errors import ClientError
from maskproxy_device.windows_finite_address import MAX_INTENT, FiniteIpv4Address
from maskproxy_device.windows_interface_ids import InterfaceIds

IDENTITY = InterfaceIds("{12345678-1234-5678-9ABC-123456789ABC}", "1234605616436508552", 24)


def candidate(**changes):
    return FiniteIpv4Address(
        **(
            dict(interface=IDENTITY, address="192.0.2.17", valid_seconds=60, preferred_seconds=50)
            | changes
        )
    )


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


class Models(unittest.TestCase):
    def test_exact_candidate_data_and_canonical_replay(self):
        value = candidate()
        expected = dict(
            v=1,
            kind="finite-ipv4-create-candidate",
            interface=dict(guid=IDENTITY.guid, luid=IDENTITY.luid, index=24),
            address="192.0.2.17",
            valid_lifetime=60,
            preferred_lifetime=50,
            prefix_length=32,
            prefix_origin=1,
            suffix_origin=1,
            skip_as_source=True,
        )
        self.assertEqual(value.value(), expected)
        self.assertEqual(value.intent, canonical(expected))
        self.assertLessEqual(len(value.intent), MAX_INTENT)
        self.assertEqual(FiniteIpv4Address.from_intent(value.intent), value)

    def test_positive_finite_boundaries_and_tunnel_addresses(self):
        for address in ("10.78.0.2", "172.16.0.1", "192.168.1.255", "192.0.2.17"):
            for valid, preferred in ((1, 1), (5, 4), (60, 60)):
                with self.subTest(address=address, valid=valid, preferred=preferred):
                    value = candidate(
                        address=address, valid_seconds=valid, preferred_seconds=preferred
                    )
                    self.assertEqual(FiniteIpv4Address.from_intent(value.intent), value)

    def test_numeric_aliases_nonfinite_and_invalid_lifetimes_refuse(self):
        for key in ("valid_seconds", "preferred_seconds"):
            for invalid in (True, False, 1.0, "5", None, -1, 0, 61, 2**32 - 1):
                with self.subTest(key=key, invalid=invalid), self.assertRaises(ClientError):
                    candidate(**{key: invalid})
        with self.assertRaises(ClientError):
            candidate(valid_seconds=4, preferred_seconds=5)

    def test_non_unicast_and_noncanonical_addresses_refuse(self):
        for address in (
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.2",
            "169.254.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::ffff:192.0.2.17",
            "192.0.2.017",
            "192.0.2.17/32",
            "192.0.2.17 ",
            "3221226001",
            b"192.0.2.17",
            1,
            None,
        ):
            with self.subTest(address=address), self.assertRaises(ClientError):
                candidate(address=address)

    def test_exact_interface_type_and_selectors_refuse_before_native_calls(self):
        invalid = [None, dict(guid=IDENTITY.guid, luid=IDENTITY.luid, index=24)]
        for key, values in (
            ("guid", (IDENTITY.guid.lower(), "{00000000-0000-0000-0000-000000000000}", None)),
            ("luid", ("0", "01", str(2**64), 1, True)),
            ("index", (0, -1, 2**31, True, 24.0, "24")),
        ):
            invalid.extend(replace(IDENTITY, **{key: value}) for value in values)
        for interface in invalid:
            with self.subTest(interface=interface), self.assertRaises(ClientError):
                candidate(interface=interface)

    def test_no_native_or_resource_acquisition_on_encode_decode(self):
        with (
            patch.object(ctypes, "WinDLL", create=True, side_effect=AssertionError("DLL load")),
            patch("builtins.open", side_effect=AssertionError("file open")),
            patch("subprocess.Popen", side_effect=AssertionError("process launch")),
        ):
            value = candidate()
            self.assertEqual(FiniteIpv4Address.from_intent(value.intent), value)

    def test_frozen_values_and_detached_dictionary_aliases(self):
        value = candidate()
        original = value.intent
        with self.assertRaises(FrozenInstanceError):
            value.valid_seconds = 61
        exposed = value.value()
        exposed["interface"]["index"] = 1
        exposed["valid_lifetime"] = 999
        self.assertEqual(value.intent, original)
        object.__setattr__(value, "valid_seconds", True)
        with self.assertRaises(ClientError):
            value.value()
        with self.assertRaises(ClientError):
            _ = value.intent

    def test_exact_schema_constants_and_unknown_authority_fields_refuse(self):
        expected = candidate().value()
        for key, invalid in (
            ("v", True),
            ("v", 2),
            ("kind", "renew"),
            ("prefix_length", 24),
            ("prefix_origin", True),
            ("suffix_origin", 16),
            ("skip_as_source", 1),
            ("skip_as_source", False),
            ("valid_lifetime", 0),
            ("preferred_lifetime", 61),
            ("created", 1234),
            ("action", "delete"),
            ("ownership", True),
            ("dad", 4),
        ):
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ClientError):
                FiniteIpv4Address.from_intent(canonical(expected | {key: invalid}))
        for key in expected:
            value = dict(expected)
            del value[key]
            with self.subTest(missing=key), self.assertRaises(ClientError):
                FiniteIpv4Address.from_intent(canonical(value))

    def test_duplicate_whitespace_and_alternate_encodings_refuse(self):
        raw = candidate().intent
        for invalid in (
            raw + b"\n",
            b" " + raw,
            b'{"v":1,' + raw[1:],
            raw.replace(b'"address"', b'"\\u0061ddress"'),
            json.dumps(candidate().value()).encode(),
            b"[]",
            b"null",
            b"{}",
            b"\xff",
            b"[" * 500 + b"]" * 500,
        ):
            with self.subTest(invalid=invalid[:40]), self.assertRaises(ClientError):
                FiniteIpv4Address.from_intent(invalid)

    def test_input_size_types_nested_unknown_and_subclasses_refuse(self):
        for raw in (b"", b" " * (MAX_INTENT + 1), "{}", bytearray(b"{}"), None):
            with self.subTest(raw_type=type(raw)), self.assertRaises(ClientError):
                FiniteIpv4Address.from_intent(raw)
        for interface in ([], None, candidate().value()["interface"] | {"pin": True}):
            with self.assertRaises(ClientError):
                FiniteIpv4Address.from_intent(
                    canonical(candidate().value() | {"interface": interface})
                )

        class Subclass(FiniteIpv4Address):
            pass

        with self.assertRaises(ClientError):
            Subclass(IDENTITY, "192.0.2.17", 5, 4)
        with self.assertRaises(ClientError):
            Subclass.from_intent(candidate().intent)


if __name__ == "__main__":
    unittest.main()
