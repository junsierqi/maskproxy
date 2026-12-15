"""Safe schema/failure fixtures; actual OS observations are a separate audit."""

import copy
import json
import threading
import unittest
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from maskproxy_device import windows_dns_observer as module
from maskproxy_device.errors import ClientError


def observation():
    return {
        "v": 1,
        "backend": "windows-dnsclient-empty-nrpt",
        "boot": "a" * 32,
        "compartment": 1,
        "loopbacks": [],
        "nrpt_rules": 0,
        "nrpt_policy": 0,
        "interfaces": [
            {
                "index": 7,
                "guid": "{12345678-1234-1234-1234-123456789ABC}",
                "name": "Ethernet",
                "description": "",
            }
        ],
        "clients": [
            {
                "InterfaceIndex": 7,
                "InterfaceAlias": "Ethernet",
                "Hostname": "qa",
                "ConnectionSpecificSuffix": "",
                "ConnectionSpecificSuffixSearchList": [],
                "RegisterThisConnectionsAddress": True,
                "UseSuffixWhenRegistering": False,
            }
        ],
        "servers": [
            {
                "InterfaceIndex": 7,
                "InterfaceAlias": "Ethernet",
                "AddressFamily": 2,
                "ServerAddresses": ["192.0.2.1", "192.0.2.2"],
            },
            {
                "InterfaceIndex": 7,
                "InterfaceAlias": "Ethernet",
                "AddressFamily": 23,
                "ServerAddresses": [],
            },
        ],
        "global": {
            "AppendParentSuffixes": True,
            "AppendPrimarySuffixes": True,
            "DNSSuffixesToAppend": [],
            "DevolutionLevel": 2,
            "SuffixSearchList": ["first.test", "second.test"],
            "UseDevolution": True,
            "UseSuffixSearchList": True,
        },
        "nrpt_global": {
            "EnableDAForAllNetworks": "Disable",
            "QueryPolicy": "Disable",
            "SecureNameQueryFallback": "Disable",
        },
        "doh": [
            {
                "AllowFallbackToUdp": False,
                "AutoUpgrade": True,
                "DohTemplate": "https://resolver.test/dns-query",
                "ServerAddress": "192.0.2.1",
            }
        ],
    }


def raw(value):
    return {k: v for k, v in value.items() if k not in {"v", "backend", "boot", "compartment"}}


def wire(value):
    return {k: v for k, v in raw(value).items() if k != "loopbacks"}


@contextmanager
def modeled_capture(*, views=None, boots=None):
    with ExitStack() as stack:
        stack.enter_context(patch.object(module, "single_threaded"))
        stack.enter_context(
            patch.object(module, "_powershell", return_value="C:/fixed/powershell.exe")
        )
        stack.enter_context(
            patch.object(module, "boot_identity", side_effect=boots or ["a" * 32] * 2)
        )
        observer = stack.enter_context(
            patch.object(
                module, "_observe", side_effect=views or [raw(observation()), raw(observation())]
            )
        )
        yield observer


class SafeTests(unittest.TestCase):
    def test_false_thread_predicate_refuses_before_any_os_access(self):
        with (
            patch.object(module, "single_threaded", return_value=False),
            patch.object(module, "_powershell") as path,
            patch.object(module, "boot_identity") as boot,
            patch.object(module, "_observe") as observe,
        ):
            with self.assertRaises(ClientError) as error:
                module.capture()
            self.assertEqual(error.exception.code, "windows_dns_unavailable")
            path.assert_not_called()
            boot.assert_not_called()
            observe.assert_not_called()

    def test_actual_worker_thread_refuses_before_any_os_access(self):
        outcomes = []

        def caller():
            try:
                module.capture()
            except BaseException as error:
                outcomes.append(error)

        with (
            patch.object(module, "_powershell", side_effect=AssertionError("OS access")) as path,
            patch.object(module, "boot_identity") as boot,
            patch.object(module, "_observe") as observe,
        ):
            worker = threading.Thread(target=caller)
            try:
                worker.start()
            finally:
                if worker.ident is not None:
                    worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len(outcomes), 1)
            self.assertIsInstance(outcomes[0], ClientError)
            self.assertEqual(outcomes[0].code, "windows_dns_unavailable")
            path.assert_not_called()
            boot.assert_not_called()
            observe.assert_not_called()

    def test_main_thread_with_another_live_python_thread_refuses_before_os_access(self):
        started, stop = threading.Event(), threading.Event()

        def hold():
            started.set()
            stop.wait(timeout=5)

        worker = threading.Thread(target=hold)
        with (
            patch.object(module, "_powershell", side_effect=AssertionError("OS access")) as path,
            patch.object(module, "boot_identity") as boot,
            patch.object(module, "_observe") as observe,
        ):
            try:
                worker.start()
                self.assertTrue(started.wait(timeout=1))
                self.assertTrue(worker.is_alive())
                with self.assertRaises(ClientError) as error:
                    module.capture()
                self.assertEqual(error.exception.code, "windows_dns_unavailable")
            finally:
                stop.set()
                if worker.ident is not None:
                    worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            path.assert_not_called()
            boot.assert_not_called()
            observe.assert_not_called()

    def test_kernel_loopback_inventory_is_required_and_alias_must_match(self):
        value = observation()
        loop = dict(
            index=1,
            name="Loopback",
            luid=str(24 << 48),
            guid="{22345678-1234-1234-1234-123456789ABC}",
        )
        value["loopbacks"] = [loop]
        value["clients"].append(
            {**value["clients"][0], "InterfaceIndex": 1, "InterfaceAlias": "Loopback"}
        )
        value["servers"].extend(
            {**row, "InterfaceIndex": 1, "InterfaceAlias": "Loopback", "ServerAddresses": []}
            for row in observation()["servers"]
        )
        self.assertEqual(module.validate(value)["loopbacks"], [loop])
        for field, invalid in (
            ("luid", str(6 << 48)),
            ("luid", "0"),
            ("luid", str((24 << 48) | 1)),
            ("luid", "01"),
            ("index", 7),
            ("name", "foreign"),
        ):
            candidate = copy.deepcopy(value)
            candidate["loopbacks"][0][field] = invalid
            self.assert_invalid(candidate)
        candidate = copy.deepcopy(value)
        candidate["loopbacks"] = []
        self.assert_invalid(candidate)
        candidate = observation()
        candidate["loopbacks"] = [loop]
        self.assert_invalid(candidate)

    def test_missing_nonloopback_interface_and_failed_kernel_lookup_refuse(self):
        for result, luid in ((1, 0), (0, (6 << 48) | (1 << 24))):
            api = SimpleNamespace(
                ConvertInterfaceIndexToLuid=MagicMock(),
                ConvertInterfaceLuidToGuid=MagicMock(),
                ConvertInterfaceLuidToAlias=MagicMock(),
            )

            def convert(_index, output, saved_luid=luid, saved_result=result):
                output._obj.value = saved_luid
                return saved_result

            api.ConvertInterfaceIndexToLuid.side_effect = convert
            with (
                patch.object(module, "os", SimpleNamespace(name="nt")),
                patch.object(module.ctypes, "WinDLL", return_value=api, create=True),
                self.assertRaises(ClientError),
            ):
                module._loopback(1)
            api.ConvertInterfaceLuidToGuid.assert_not_called()

    def assert_invalid(self, candidate):
        with self.assertRaises(ClientError) as error:
            module.validate(candidate)
        self.assertEqual(error.exception.code, "invalid_windows_dns_observation")

    def test_valid_roundtrip_is_independent_and_preserves_order_and_empty_values(self):
        value = observation()
        actual = module.validate(value)
        self.assertEqual(actual["servers"][0]["ServerAddresses"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(actual["global"]["SuffixSearchList"], ["first.test", "second.test"])
        actual["global"]["SuffixSearchList"].clear()
        self.assertEqual(len(value["global"]["SuffixSearchList"]), 2)
        self.assertEqual(actual["interfaces"][0]["description"], "")
        self.assertEqual(actual["clients"][0]["ConnectionSpecificSuffixSearchList"], [])

    def test_version_boot_backend_compartment_and_policy_are_exact(self):
        for candidate in (None, [], {}, {**observation(), "extra": False}):
            self.assert_invalid(candidate)
        for field, bad in {
            "v": [True, 2, "1"],
            "boot": ["A" * 32, "a" * 31, None],
            "backend": ["windows", None],
            "compartment": [True, 0, 2],
            "nrpt_rules": [False, None, 1],
            "nrpt_policy": [False, None, 1],
        }.items():
            for item in bad:
                self.assert_invalid({**observation(), field: item})

    def test_selected_properties_cannot_be_missing_unknown_null_or_coerced(self):
        for kind in ("global", "nrpt_global", "clients", "servers", "doh", "interfaces"):
            value = observation()
            target = value[kind][0] if type(value[kind]) is list else value[kind]
            for field in tuple(target):
                for replacement in (None, {"nested": "x"}):
                    damaged = copy.deepcopy(value)
                    row = damaged[kind][0] if type(damaged[kind]) is list else damaged[kind]
                    row[field] = replacement
                    self.assert_invalid(damaged)
                damaged = copy.deepcopy(value)
                row = damaged[kind][0] if type(damaged[kind]) is list else damaged[kind]
                del row[field]
                self.assert_invalid(damaged)
            target["unknown"] = "x"
            self.assert_invalid(value)

    def test_boolean_integer_string_and_string_array_types_are_not_interchangeable(self):
        for kind, field, replacements in (
            ("global", "UseDevolution", [0, 1, "false"]),
            ("global", "DevolutionLevel", [True, -1, 2**32, "2", 2.0]),
            ("global", "SuffixSearchList", [None, "", [None], [True], [""], ["x"] * 17]),
            ("nrpt_global", "QueryPolicy", [True, 0, "\x00", "\ud800", "x" * 1025]),
        ):
            for item in replacements:
                value = observation()
                value[kind][field] = item
                self.assert_invalid(value)

    def test_inventory_guid_index_name_and_duplicates_refuse(self):
        for field, replacements in {
            "guid": [
                "{00000000-0000-0000-0000-000000000000}",
                "not-guid",
                "{12345678-1234-1234-1234-123456789abc}",
            ],
            "index": [0, True, -1, 2**32],
            "name": ["", "a\n"],
        }.items():
            for item in replacements:
                value = observation()
                value["interfaces"][0][field] = item
                self.assert_invalid(value)
        for kind in ("interfaces", "clients", "servers", "doh"):
            value = observation()
            value[kind].append(copy.deepcopy(value[kind][0]))
            self.assert_invalid(value)

    def test_same_guid_on_different_indices_refuses(self):
        value = observation()
        value["interfaces"].append({**value["interfaces"][0], "index": 8})
        self.assert_invalid(value)

    def test_foreign_alias_index_missing_family_or_client_refuses(self):
        for kind in ("clients", "servers"):
            for field, item in (("InterfaceIndex", 8), ("InterfaceAlias", "foreign")):
                value = observation()
                value[kind][0][field] = item
                self.assert_invalid(value)
        value = observation()
        value["servers"].pop()
        self.assert_invalid(value)
        value = observation()
        value["clients"] = []
        self.assert_invalid(value)

    def test_dns_address_family_invalid_address_and_doh_address_refuse(self):
        for address in ("::1", "not-ip", "192.0.2.1/24", "192.0.2.256"):
            value = observation()
            value["servers"][0]["ServerAddresses"] = [address]
            self.assert_invalid(value)
        value = observation()
        value["servers"][0]["AddressFamily"] = True
        self.assert_invalid(value)
        value = observation()
        value["doh"][0]["ServerAddress"] = "not-ip"
        self.assert_invalid(value)

    def test_row_and_total_byte_limits_refuse_without_shared_limit_increase(self):
        value = observation()
        value["interfaces"] *= 65
        self.assert_invalid(value)
        value = observation()
        value["global"]["SuffixSearchList"] = ["x" * 1024] * 16
        self.assert_invalid(value)
        self.assertEqual(module.MAX_VIEW, 16384)

    def test_unordered_rows_sort_but_ordered_dns_arrays_do_not(self):
        value = observation()
        value["servers"].reverse()
        self.assertEqual(module.validate(value), module.validate(observation()))
        value = observation()
        value["servers"][0]["ServerAddresses"].reverse()
        self.assertNotEqual(module.validate(value), module.validate(observation()))

    def test_equal_capture_uses_two_complete_views(self):
        with modeled_capture() as observer:
            self.assertEqual(module.capture(), module.validate(observation()))
        self.assertEqual(observer.call_count, 2)

    def test_order_suffix_doh_or_inventory_drift_refuses(self):
        variants = []
        for kind, field, item in (
            ("global", "SuffixSearchList", ["second.test", "first.test"]),
            ("clients", "UseSuffixWhenRegistering", True),
            ("doh", "AllowFallbackToUdp", True),
            ("interfaces", "description", "changed"),
        ):
            value = observation()
            row = value[kind][0] if type(value[kind]) is list else value[kind]
            row[field] = item
            variants.append(value)
        for value in variants:
            with (
                modeled_capture(views=[raw(observation()), raw(value)]),
                self.assertRaises(ClientError) as error,
            ):
                module.capture()
            self.assertEqual(error.exception.code, "windows_dns_changed")

    def test_changed_boot_refuses_even_if_configuration_matches(self):
        with modeled_capture(boots=["a" * 32, "b" * 32]), self.assertRaises(ClientError) as error:
            module.capture()
        self.assertEqual(error.exception.code, "windows_dns_changed")

    def test_invalid_saved_view_cannot_start_a_worker(self):
        with patch.object(module, "capture") as capture:
            with self.assertRaises(ClientError):
                module.verify({})
            capture.assert_not_called()

    def test_verify_drift_does_not_return_success(self):
        value = observation()
        value["servers"][0]["ServerAddresses"].reverse()
        with patch.object(module, "capture", return_value=module.validate(value)):
            with self.assertRaises(ClientError) as error:
                module.verify(observation())
        self.assertEqual(error.exception.code, "windows_dns_changed")

    def test_fixed_command_empty_handshake_bound_and_raw_schema(self):
        with (
            patch.object(module, "_powershell", return_value="C:/fixed/powershell.exe"),
            patch.object(
                module, "run_bounded", return_value=json.dumps(wire(observation())).encode()
            ) as run,
        ):
            self.assertEqual(module._observe(), raw(observation()))
        args, kwargs = run.call_args
        self.assertEqual(
            args[0],
            ["C:/fixed/powershell.exe", "-NoProfile", "-NonInteractive", "-Command", module.SCRIPT],
        )
        self.assertEqual(args[1], b"")
        self.assertEqual(kwargs, {"timeout": 30})
        self.assertLess(module.SCRIPT.index("ReadToEnd"), module.SCRIPT.index("Import-Module"))
        for data in (
            b'{"x":1,"x":2}',
            b"{}",
            b"[]",
            b"NaN",
            b"x" * 16385,
            json.dumps({**wire(observation()), "boot": "a" * 32}).encode(),
        ):
            with (
                patch.object(module, "_powershell", return_value="fixed"),
                patch.object(module, "run_bounded", return_value=data),
                self.assertRaises(ClientError),
            ):
                module._observe()

    def test_worker_failure_and_uncertain_cleanup_owner_are_preserved(self):
        for code in ("key_operation_timeout", "key_operation_output", "key_operation_failed"):
            error = ClientError(code, "Safe worker failure.")
            owner = object()
            error.cleanup_owner = owner
            with (
                patch.object(module, "_powershell", return_value="fixed"),
                patch.object(module, "run_bounded", side_effect=error),
                self.assertRaises(ClientError) as caught,
            ):
                module._observe()
            self.assertIs(caught.exception, error)
            self.assertIs(caught.exception.cleanup_owner, owner)


if __name__ == "__main__":
    unittest.main()
