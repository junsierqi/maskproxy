"""Safe lossless Windows CIM contracts; actual source audit is separate."""

import copy
import json
import unittest
from contextlib import ExitStack, contextmanager
from unittest.mock import patch

from maskproxy_device import windows_network_state as module
from maskproxy_device.errors import ClientError
from test_windows_dns_observer import observation as dns_observation


def record(kind, family=2):
    result = {}
    for field, (data_type, nullable) in module.SCHEMAS[kind].items():
        if nullable:
            result[field] = None
        elif data_type == "String":
            result[field] = "fixture"
        elif data_type.endswith("Array"):
            result[field] = []
        elif data_type == "Boolean":
            result[field] = False
        elif data_type == "DateTime":
            result[field] = dict(kind="TimeSpan", ticks="9223372036854775807")
        elif data_type == "UInt64":
            result[field] = "1688849860263936"
        else:
            result[field] = 0
    result.update(
        AddressFamily=family, CompartmentId=1, InterfaceIndex=7, InterfaceAlias="Ethernet", Store=1
    )
    if kind == "routes":
        result.update(
            DestinationPrefix="0.0.0.0/0" if family == 2 else "::/0",
            NextHop="192.0.2.254" if family == 2 else "::",
            RouteMetric=25,
            Protocol=3,
            InstanceID="fixture-route",
        )
    return result


def packed(kind, records):
    columns = [[name, module.SCHEMAS[kind][name][0]] for name in sorted(module.SCHEMAS[kind])]
    return dict(columns=columns, rows=[[row[name] for name, _ in columns] for row in records])


def observation():
    return dict(
        v=1,
        backend="windows-standardcimv2",
        boot="a" * 32,
        compartment=1,
        dns=dns_observation(),
        routes=packed("routes", [record("routes")]),
        interfaces=packed("interfaces", [record("interfaces"), record("interfaces", 23)]),
    )


def change(value, kind, field, item, *, row=0):
    index = [c[0] for c in value[kind]["columns"]].index(field)
    value[kind]["rows"][row][index] = item


@contextmanager
def modeled_capture(*, views=None, boots=None, supported=True):
    with ExitStack() as stack:
        stack.enter_context(patch.object(module, "single_threaded", return_value=supported))
        path = stack.enter_context(
            patch.object(module.dns, "_powershell", return_value="C:/fixed/powershell.exe")
        )
        boot = stack.enter_context(
            patch.object(module, "boot_identity", side_effect=boots or ["a" * 32] * 2)
        )
        once = stack.enter_context(
            patch.object(module, "_once", side_effect=views or [observation(), observation()])
        )
        yield path, boot, once


class SafeTests(unittest.TestCase):
    def test_verified_new_boot_replaces_only_boot_metadata_and_preserves_all_configuration(self):
        saved, fresh = observation(), observation()
        fresh["boot"] = fresh["dns"]["boot"] = "b" * 32
        with patch.object(module, "capture", return_value=fresh):
            with self.assertRaises(ClientError):
                module.verify(saved)
            module.verify(saved, allow_new_boot=True)
        self.assertEqual(saved["boot"], "a" * 32)
        change(fresh, "routes", "RouteMetric", 30)
        with patch.object(module, "capture", return_value=fresh), self.assertRaises(ClientError):
            module.verify(saved, allow_new_boot=True)
        with patch.object(module, "capture") as capture, self.assertRaises(ClientError):
            module.verify(saved, allow_new_boot=1)
        capture.assert_not_called()

    def assert_invalid(self, value):
        with self.assertRaises(ClientError) as error:
            module.validate(value)
        self.assertEqual(error.exception.code, "invalid_windows_network_baseline")

    def test_lossless_valid_snapshot_independent_copy_and_known_complete_columns(self):
        value = observation()
        decoded = module.validate(value)
        self.assertEqual(len(decoded["routes"]["columns"]), 22)
        self.assertEqual(len(decoded["interfaces"]["columns"]), 69)
        self.assertEqual(decoded["routes"], value["routes"])
        self.assertEqual(decoded["dns"], module.dns.validate(value["dns"]))
        change(decoded, "routes", "RouteMetric", 100)
        self.assertNotEqual(decoded["routes"], value["routes"])

    def test_top_shape_version_boot_and_compartment_exact(self):
        for value in (None, [], {}, {**observation(), "extra": 1}):
            self.assert_invalid(value)
        for field, items in {
            "v": [True, "1", 2],
            "backend": ["windows", None],
            "boot": ["b" * 32, "A" * 32, None],
            "compartment": [True, 0, 2],
        }.items():
            for item in items:
                self.assert_invalid({**observation(), field: item})

    def test_missing_extra_reordered_or_wrong_typed_columns_refuse(self):
        for kind in ("routes", "interfaces"):
            for mutation in (
                lambda v: v.pop(),
                lambda v: v.append(["Unknown", "String"]),
                lambda v: v.reverse(),
                lambda v: v[0].__setitem__(1, "String"),
            ):
                value = observation()
                mutation(value[kind]["columns"])
                self.assert_invalid(value)
            for data in ({}, [], None, {"columns": [], "rows": [], "extra": None}):
                self.assert_invalid({**observation(), kind: data})

    def test_row_width_type_missing_required_null_and_duplicate_identities_refuse(self):
        for kind in ("routes", "interfaces"):
            for row in ({}, [], None):
                value = observation()
                value[kind]["rows"] = [row]
                self.assert_invalid(value)
            value = observation()
            change(value, kind, "InterfaceIndex", None)
            self.assert_invalid(value)
            value = observation()
            value[kind]["rows"].append(copy.deepcopy(value[kind]["rows"][0]))
            self.assert_invalid(value)

    def test_nullable_inherited_data_is_preserved_not_zero(self):
        value = observation()
        null_view = module.validate(value)
        change(value, "routes", "IsStatic", False)
        change(value, "routes", "AdminDistance", 0)
        self.assertNotEqual(module.validate(value), null_view)
        for field, item in (("IsStatic", 0), ("AdminDistance", False)):
            value = observation()
            change(value, "routes", field, item)
            self.assert_invalid(value)

    def test_integer_width_boolean_and_string_array_types_refuse(self):
        for field, items in {
            "RouteMetric": [True, -1, 65536, "25", 25.0],
            "InterfaceAlias": [False, "", "\n", "\ud800", "x" * 1025],
        }.items():
            for item in items:
                value = observation()
                change(value, "routes", field, item)
                self.assert_invalid(value)
        for item in ("", [False], [None], ["x"] * 17):
            value = observation()
            change(value, "interfaces", "AliasAddresses", item)
            self.assert_invalid(value)
        for item in ([True], [-1], [65536], [0.0], "1"):
            value = observation()
            change(value, "interfaces", "OperationalStatus", item)
            self.assert_invalid(value)

    def test_uint64_decimal_is_lossless_and_never_a_json_number(self):
        value = observation()
        change(value, "interfaces", "LowestIfNetLuid", "18446744073709551615")
        decoded = module.validate(value)
        index = [c[0] for c in decoded["interfaces"]["columns"]].index("LowestIfNetLuid")
        self.assertEqual(decoded["interfaces"]["rows"][0][index], "18446744073709551615")
        for item in (True, 9007199254740993, "01", "-1", "18446744073709551616", "1e16"):
            value = observation()
            change(value, "interfaces", "LowestIfNetLuid", item)
            self.assert_invalid(value)

    def test_interval_ticks_and_absolute_time_kind_have_distinct_exact_schemas(self):
        for item in (
            None,
            {"kind": "DateTime", "ticks": "1", "datetime_kind": 0},
            {"kind": "TimeSpan", "ticks": "01"},
            {"kind": "TimeSpan", "ticks": "9223372036854775808"},
            {"kind": "TimeSpan", "ticks": 10},
        ):
            value = observation()
            change(value, "routes", "ValidLifetime", item)
            self.assert_invalid(value)
        value = observation()
        change(value, "routes", "ValidLifetime", dict(kind="TimeSpan", ticks="863980000000"))
        self.assertNotEqual(module.validate(value), module.validate(observation()))
        for item in (
            {"kind": "DateTime", "ticks": "3155378975999999999", "datetime_kind": 2},
            {"kind": "DateTime", "ticks": "0", "datetime_kind": 0},
        ):
            value = observation()
            change(value, "interfaces", "InstallDate", item)
            module.validate(value)
        for item in (
            {"kind": "TimeSpan", "ticks": "0"},
            {"kind": "DateTime", "ticks": "0", "datetime_kind": True},
            {"kind": "DateTime", "ticks": "3155378976000000000", "datetime_kind": 0},
        ):
            value = observation()
            change(value, "interfaces", "InstallDate", item)
            self.assert_invalid(value)

    def test_foreign_interface_alias_family_compartment_and_store_refuse(self):
        for kind in ("routes", "interfaces"):
            for field, item in (
                ("InterfaceIndex", 8),
                ("InterfaceAlias", "foreign"),
                ("CompartmentId", 2),
                ("Store", 0),
                ("AddressFamily", 10),
            ):
                value = observation()
                change(value, kind, field, item)
                self.assert_invalid(value)
        value = observation()
        value["interfaces"]["rows"].pop(0)
        self.assert_invalid(value)

    def test_route_prefix_next_hop_family_and_scope_are_not_coerced(self):
        for field, item in (
            ("DestinationPrefix", "192.0.2.1/24"),
            ("DestinationPrefix", "::/0"),
            ("NextHop", "::1"),
            ("NextHop", "not-ip"),
        ):
            value = observation()
            change(value, "routes", field, item)
            self.assert_invalid(value)
        value = observation()
        value["routes"] = packed("routes", [record("routes", 23)])
        change(value, "routes", "NextHop", "fe80::1%8")
        self.assert_invalid(value)
        change(value, "routes", "NextHop", "fe80::1%7")
        module.validate(value)

    def test_row_and_per_table_byte_limits_remain_bounded(self):
        value = observation()
        value["routes"]["rows"] *= 257
        self.assert_invalid(value)
        value = observation()
        value["routes"] = packed("routes", [record("routes") for _ in range(70)])
        for n in range(70):
            change(value, "routes", "DestinationPrefix", f"192.0.2.{n}/32", row=n)
            change(value, "routes", "InstanceID", "x" * 1024, row=n)
        self.assert_invalid(value)
        self.assertEqual(module.MAX_OUTPUT, 16384)
        self.assertEqual(module.MAX_BASELINE, 65536)

    def test_unordered_rows_sort_but_array_order_is_significant(self):
        value = observation()
        value["interfaces"]["rows"].reverse()
        self.assertEqual(module.validate(value), module.validate(observation()))
        value = observation()
        change(value, "interfaces", "AliasAddresses", ["first", "second"])
        other = copy.deepcopy(value)
        change(other, "interfaces", "AliasAddresses", ["second", "first"])
        self.assertNotEqual(module.validate(value), module.validate(other))

    def test_capture_uses_two_full_sweeps_and_unchanged_boot(self):
        with modeled_capture() as (_path, boot, once):
            self.assertEqual(module.capture(), observation())
        self.assertEqual(once.call_count, 2)
        self.assertEqual(boot.call_count, 2)

    def test_finite_lifetime_and_operational_drift_are_not_ignored(self):
        for kind, field, item in (
            ("routes", "ValidLifetime", dict(kind="TimeSpan", ticks="863980000000")),
            ("interfaces", "ReachableTime", 1),
        ):
            value = observation()
            change(value, kind, field, item)
            with (
                modeled_capture(views=[observation(), value]),
                self.assertRaises(ClientError) as error,
            ):
                module.capture()
            self.assertEqual(error.exception.code, "windows_network_changed")
        with modeled_capture(boots=["a" * 32, "b" * 32]), self.assertRaises(ClientError):
            module.capture()

    def test_unsupported_thread_refuses_before_any_os_work(self):
        with modeled_capture(supported=False) as (path, boot, once):
            with self.assertRaises(ClientError):
                module.capture()
            path.assert_not_called()
            boot.assert_not_called()
            once.assert_not_called()

    def test_saved_invalid_view_does_not_query_and_fresh_drift_is_refused(self):
        with patch.object(module, "capture") as capture, self.assertRaises(ClientError):
            module.verify({})
        capture.assert_not_called()
        changed = observation()
        change(changed, "routes", "RouteMetric", 30)
        with patch.object(module, "capture", return_value=changed), self.assertRaises(ClientError):
            module.verify(observation())

    def test_fixed_table_queries_handshake_and_worker_errors_preserve_owner(self):
        for kind in ("routes", "interfaces"):
            value = observation()[kind]
            with (
                patch.object(module.dns, "_powershell", return_value="C:/fixed/powershell.exe"),
                patch.object(module, "run_bounded", return_value=json.dumps(value).encode()) as run,
            ):
                self.assertEqual(module._observe_table(kind), module._table(value, kind)[0])
            args, kwargs = run.call_args
            self.assertEqual(args[0][0], "C:/fixed/powershell.exe")
            self.assertEqual(args[1], b"")
            self.assertEqual(kwargs, {"timeout": 30})
            self.assertIn(module.QUERIES[kind], args[0][-1])
            self.assertLess(args[0][-1].index("ReadToEnd"), args[0][-1].index("Import-Module"))
        error = ClientError("key_operation_timeout", "Safe error.")
        error.cleanup_owner = object()
        with (
            patch.object(module.dns, "_powershell", return_value="fixed"),
            patch.object(module, "run_bounded", side_effect=error),
            self.assertRaises(ClientError) as caught,
        ):
            module._observe_table("routes")
        self.assertIs(caught.exception, error)
        self.assertIs(caught.exception.cleanup_owner, error.cleanup_owner)
        with patch.object(module, "run_bounded") as run, self.assertRaises(ClientError):
            module._observe_table("arbitrary")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
