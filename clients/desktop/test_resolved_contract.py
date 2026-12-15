"""Project-native strict service-view tests; no host service or network effects."""

import copy
import json
import unittest

from maskproxy_device import resolved_contract as module
from maskproxy_device.errors import ClientError


def variant(signature, data):
    return {"type": signature, "data": data}


def wire_fields(kind):
    fields = {
        "LLMNR": variant("s", "no"),
        "MulticastDNS": variant("s", "no"),
        "DNSOverTLS": variant("s", "no"),
        "DNSSEC": variant("s", "no"),
        "DNSSECSupported": variant("b", False),
        "DNSSECNegativeTrustAnchors": variant("as", ["test"]),
    }
    if kind == "manager":
        fields.update(
            {
                "LLMNRHostname": variant("s", "synthetic"),
                "DNS": variant("a(iiay)", [[2, 2, [198, 18, 0, 2]]]),
                "DNSEx": variant("a(iiayqs)", [[2, 2, [198, 18, 0, 2], 53, ""]]),
                "FallbackDNS": variant("a(iiay)", []),
                "FallbackDNSEx": variant("a(iiayqs)", []),
                "CurrentDNSServer": variant("(iiay)", [0, 0, []]),
                "CurrentDNSServerEx": variant("(iiayqs)", [0, 0, [], 0, ""]),
                "Domains": variant("a(isb)", [[2, ".", True]]),
                "TransactionStatistics": variant("(tt)", [0, 2**64 - 1]),
                "CacheStatistics": variant("(ttt)", [0, 1, 2]),
                "DNSSECStatistics": variant("(tttt)", [0, 1, 2, 3]),
                "DNSStubListener": variant("s", "yes"),
                "ResolvConfMode": variant("s", "stub"),
            }
        )
    else:
        fields.update(
            {
                "ScopesMask": variant("t", 2**64 - 1),
                "DNS": variant("a(iay)", [[2, [198, 18, 0, 2]]]),
                "DNSEx": variant("a(iayqs)", [[2, [198, 18, 0, 2], 53, ""]]),
                "CurrentDNSServer": variant("(iay)", [0, []]),
                "CurrentDNSServerEx": variant("(iayqs)", [0, [], 0, ""]),
                "Domains": variant("a(sb)", [[".", True]]),
                "DefaultRoute": variant("b", True),
            }
        )
    return fields


def raw(fields):
    return json.dumps(dict(type="a{sv}", data=[fields]), ensure_ascii=True).encode("ascii")


def view():
    return module.configured_view(
        module.configured_properties(raw(wire_fields("manager")), "manager"),
        {
            module.OBJECT + "/link/_32": module.configured_properties(
                raw(wire_fields("link")), "link"
            )
        },
        dict(sha256="a" * 64, uid=991, gid=991, mode=0o644),
    )


class ContractTests(unittest.TestCase):
    def test_view_link_text_and_canonical_byte_limits_are_enforced(self):
        value = view()
        fields = next(iter(value["links"].values()))
        value["links"] = {
            module.OBJECT + "/link/_" + format(ord(str(index)[0]), "02x") + str(index)[1:]: fields
            for index in range(1, 65)
        }
        self.assertEqual(module.decode_view(module.encode_view(value)), value)
        value["links"][module.OBJECT + "/link/_365"] = fields
        self.rejected(module.encode_view, value)
        for text in ("x" * 520, "\x01" * 100):
            value = view()
            value["manager"]["DNSSECNegativeTrustAnchors"]["data"] = [text] * 256
            self.rejected(module.encode_view, value)
        value = view()
        value["manager"]["DNSSECNegativeTrustAnchors"]["data"] = ["x"] * 256
        self.assertEqual(module.decode_view(module.encode_view(value)), value)

    def test_fixed_wire_integer_extremes_are_preserved_without_float_conversion(self):
        for integer in (-(2**31), 2**31 - 1):
            fields = wire_fields("link")
            fields["DNSEx"]["data"] = [[integer, [0, 255], 65535, ""]]
            result = module.configured_properties(raw(fields), "link")
            self.assertEqual(result["DNSEx"], fields["DNSEx"])

    def rejected(self, operation, *args):
        with self.assertRaises(ClientError) as caught:
            operation(*args)
        self.assertEqual(caught.exception.code, "invalid_resolved_state")
        self.assertNotIn("synthetic", str(caught.exception))

    def test_complete_actual_schema_shape_preserves_every_nonvolatile_variant(self):
        for kind, count in (("manager", 19), ("link", 13)):
            fields = wire_fields(kind)
            self.assertEqual(len(fields), count)
            actual = module.configured_properties(raw(fields), kind)
            self.assertEqual(actual, {k: v for k, v in fields.items() if k not in module.VOLATILE})

    def test_unsigned64_precision_survives_wire_and_versioned_roundtrip(self):
        value = view()
        for n in (0, 2**53 + 1, 2**63, 2**64 - 1):
            value["links"][module.OBJECT + "/link/_32"]["ScopesMask"]["data"] = n
            decoded = module.decode_view(module.encode_view(value))
            self.assertEqual(decoded, value)
            self.assertIs(
                type(decoded["links"][module.OBJECT + "/link/_32"]["ScopesMask"]["data"]), int
            )

    def test_missing_unknown_or_mistyped_variants_never_silently_disappear(self):
        for kind in ("manager", "link"):
            original = wire_fields(kind)
            for name in original:
                for replacement in (
                    None,
                    dict(type="s", data="synthetic"),
                    dict(type=original[name]["type"], data=None),
                ):
                    changed = copy.deepcopy(original)
                    if replacement is None:
                        del changed[name]
                    else:
                        changed[name] = replacement
                    # Existing string signatures need a genuinely wrong signature.
                    if (
                        replacement is not None
                        and replacement.get("type") == original[name]["type"]
                        and replacement.get("data") == "synthetic"
                    ):
                        changed[name]["type"] = "as"
                    self.rejected(module.configured_properties, raw(changed), kind)
            self.rejected(
                module.configured_properties,
                raw(dict(original, Unknown=variant("s", "synthetic"))),
                kind,
            )

    def test_volatile_values_are_validated_before_being_excluded(self):
        for name, invalid in (
            ("TransactionStatistics", [0, -1]),
            ("CacheStatistics", [0, 1, 2**64]),
            ("CurrentDNSServer", [0, 0, [256]]),
        ):
            fields = wire_fields("manager")
            fields[name]["data"] = invalid
            self.rejected(module.configured_properties, raw(fields), "manager")

    def test_boolean_integer_signed_byte_and_port_boundaries_remain_distinct(self):
        cases = [
            ("ScopesMask", True),
            ("ScopesMask", -1),
            ("ScopesMask", 2**64),
            ("DefaultRoute", 0),
            ("DNS", [[2**31, [1]]]),
            ("DNS", [[2, [-1]]]),
            ("DNS", [[2, [256]]]),
            ("DNSEx", [[2, [1], 2**16, ""]]),
            ("Domains", [[".", 1]]),
            ("DNS", [[2, [1]], "extra"]),
        ]
        for name, data in cases:
            fields = wire_fields("link")
            fields[name]["data"] = data
            self.rejected(module.configured_properties, raw(fields), "link")

    def test_duplicate_invalid_encoding_constants_excess_depth_and_size_are_rejected(self):
        for data in (
            b'{"type":"x","type":"a{sv}","data":[]}',
            b'{"type":"a{sv}","data":[{"a":1,"a":2}]}',
            b"\xff",
            b'{"x":NaN}',
            b'{"x":Infinity}',
            b'{"x":' + b"9" * 100 + b"}",
            b"[" * 2000 + b"]" * 2000,
            b" " * (module.MAX_WIRE + 1),
            b"",
        ):
            self.rejected(module.configured_properties, data, "manager")

    def test_strings_arrays_and_total_work_are_bounded(self):
        for text in ("bad\0text", "\ud800", "x" * 4097, "中" * 1400):
            fields = wire_fields("link")
            fields["LLMNR"]["data"] = text
            self.rejected(module.configured_properties, raw(fields), "link")
        fields = wire_fields("link")
        fields["DNSSECNegativeTrustAnchors"]["data"] = ["test"] * 257
        self.rejected(module.configured_properties, raw(fields), "link")
        value = view()
        link = value["links"][module.OBJECT + "/link/_32"]
        link["DNS"]["data"] = [[2, [1] * 256] for _ in range(256)]
        self.rejected(module.encode_view, value)

    def test_array_order_unicode_duplicates_and_mutations_are_lossless(self):
        value = view()
        anchors = ["中文.example", "b", "a", "a"]
        value["manager"]["DNSSECNegativeTrustAnchors"]["data"] = anchors
        decoded = module.decode_view(module.encode_view(value))
        self.assertEqual(decoded["manager"]["DNSSECNegativeTrustAnchors"]["data"], anchors)
        decoded["manager"]["DNSSECNegativeTrustAnchors"]["data"].append("changed")
        self.assertEqual(value["manager"]["DNSSECNegativeTrustAnchors"]["data"], anchors)

    def test_view_metadata_link_inventory_and_stub_are_strict(self):
        original = view()
        for field, data in (("v", True), ("v", 2), ("kind", "network-clean"), ("links", {})):
            changed = copy.deepcopy(original)
            changed[field] = data
            self.rejected(module.encode_view, changed)
        self.rejected(module.encode_view, dict(original, service_owner="invented"))
        for path in (
            module.OBJECT + "/link/_2",
            module.OBJECT + "/link/_30",
            module.OBJECT + "/link/_32147483648",
            "/foreign",
        ):
            changed = copy.deepcopy(original)
            changed["links"] = {path: next(iter(changed["links"].values()))}
            self.rejected(module.encode_view, changed)
        for key, data in (
            ("uid", 0),
            ("uid", True),
            ("gid", -1),
            ("mode", 0o666),
            ("mode", 0o755),
            ("mode", 0),
            ("sha256", "A" * 64),
        ):
            changed = copy.deepcopy(original)
            changed["stub"][key] = data
            self.rejected(module.encode_view, changed)


if __name__ == "__main__":
    unittest.main()
