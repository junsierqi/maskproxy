"""Safe schema/policy models only; no host network changes or DNS queries."""

import copy
import unittest
from unittest.mock import Mock, patch

import desktop_windows_network as module

GUID = "{01234567-89AB-4CDE-8123-456789ABCDEF}"


def view():
    return dict(
        v=1,
        compartments=[1],
        adapters=[dict(index=9, guid=GUID, name="owned", description="TAP", status="Up")],
        routes=[
            dict(index=9, prefix=prefix, next_hop="10.78.0.1", metric=256, protocol=3)
            for prefix in ("0.0.0.0/1", "128.0.0.0/1")
        ],
        dns=[dict(index=9, family=2, servers=["198.18.0.2"])],
    )


class NetworkViewTests(unittest.TestCase):
    def test_empty_hidden_adapter_description_is_retained_without_weakening_identity(self):
        value = view()
        value["adapters"][0]["description"] = ""
        self.assertEqual(module.validate(value)["adapters"][0]["description"], "")
        for key in ("name", "status"):
            invalid = copy.deepcopy(value)
            invalid["adapters"][0][key] = ""
            with self.assertRaises(ValueError):
                module.validate(invalid)

    def test_canonical_order_keeps_original_values_and_detaches_mutable_input(self):
        value = view()
        value["routes"].reverse()
        result = module.validate(value)
        self.assertEqual(result, module.validate(view()))
        self.assertEqual(result["routes"][0]["metric"], 256)
        value["dns"][0]["servers"].append("1.1.1.1")
        self.assertEqual(result["dns"][0]["servers"], ["198.18.0.2"])

    def test_unknown_missing_wrong_type_and_oversized_views_refuse(self):
        models = [
            {**view(), "v": True},
            {**view(), "compartments": [True]},
            {**view(), "compartments": [1, 2]},
            {**view(), "extra": 0},
            {**view(), "dns": []},
            {**view(), "adapters": [view()["adapters"][0]] * 257},
        ]
        for kind, key, invalid in (
            ("adapters", "name", "x" * 1025),
            ("adapters", "index", False),
            ("routes", "prefix", "10.1.2.3/24"),
            ("routes", "next_hop", "::1"),
            ("routes", "metric", 2**32),
            ("routes", "protocol", 0),
            ("dns", "family", 4),
            ("dns", "servers", ["::1"]),
            ("dns", "servers", "198.18.0.2"),
        ):
            value = view()
            value[kind][0][key] = invalid
            models.append(value)
        missing = view()
        del missing["routes"][0]["metric"]
        models.append(missing)
        for value in models:
            with self.subTest(value=value), self.assertRaises(ValueError):
                module.validate(value)

    def test_duplicate_interface_route_or_dns_identity_cannot_hide_ambiguity(self):
        for kind in ("adapters", "routes", "dns"):
            value = view()
            value[kind].append(copy.deepcopy(value[kind][0]))
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                module.validate(value)
        value = view()
        value["adapters"].append(
            {**value["adapters"][0], "guid": "{11234567-89AB-4CDE-8123-456789ABCDEF}"}
        )
        with self.assertRaises(ValueError):
            module.validate(value)

    def test_full_routes_and_dns_must_belong_to_exact_live_owned_guid(self):
        self.assertEqual(
            module.connected(view(), GUID),
            dict(index=9, full_ipv4_routes=True, pushed_dns=True),
        )
        for kind, key, invalid in (
            ("adapters", "status", "Disconnected"),
            ("routes", "index", 10),
            ("routes", "prefix", "198.18.0.2/32"),
            ("dns", "index", 10),
            ("dns", "servers", ["1.1.1.1"]),
            ("dns", "servers", ["198.18.0.2", "1.1.1.1"]),
        ):
            value = view()
            value[kind][0][key] = invalid
            with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                module.connected(value, GUID)
        with self.assertRaises(ValueError):
            module.connected(view(), "{11234567-89AB-4CDE-8123-456789ABCDEF}")

    def test_capture_uses_owned_bounded_worker_and_preserves_uncertain_cleanup(self):
        raw = module.canonical(view()).encode()
        with (
            patch.object(module, "powershell", return_value="C:/Windows/fixed.exe"),
            patch.object(module, "run_bounded", return_value=raw) as worker,
        ):
            self.assertEqual(module.capture(), module.validate(view()))
            self.assertEqual(worker.call_args.kwargs, dict(timeout=30))
            self.assertEqual(worker.call_args.args[1], b"")
        failure = RuntimeError("owned cleanup uncertain")
        failure.cleanup_owner = Mock()
        with (
            patch.object(module, "powershell", return_value="C:/Windows/fixed.exe"),
            patch.object(module, "run_bounded", side_effect=failure),
        ):
            with self.assertRaises(RuntimeError) as caught:
                module.capture()
            self.assertIs(caught.exception, failure)
            self.assertIs(caught.exception.cleanup_owner, failure.cleanup_owner)

    def test_decoder_rejects_duplicate_json_keys_before_a_view_is_accepted(self):
        with (
            patch.object(module, "powershell", return_value="C:/Windows/fixed.exe"),
            patch.object(module, "run_bounded", return_value=b'{"v":1,"v":1}'),
        ):
            with self.assertRaises(ValueError):
                module.capture()

    def test_os_resolver_uses_exact_absolute_fixture_name_and_checks_actual_answer(self):
        name = "routed-0123456789abcdef.maskproxy.test"
        with patch.object(
            module.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("203.0.113.77", 0))]
        ) as lookup:
            self.assertTrue(module.resolve(name)["os_resolver"])
            self.assertEqual(lookup.call_args.args[0], name + ".")
        with patch.object(
            module.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("1.1.1.1", 0))]
        ):
            with self.assertRaises(ValueError):
                module.resolve(name)
        for name in ("example.com", "routed-0123456789abcdef.maskproxy.test.evil", "", None):
            with patch.object(module.socket, "getaddrinfo") as lookup:
                with self.assertRaises(ValueError):
                    module.resolve(name)
                lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
