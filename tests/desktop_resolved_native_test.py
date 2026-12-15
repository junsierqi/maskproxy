"""Safe project-native ownership models; actual root VPN is an explicit suite."""

import copy
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import desktop_resolved_native as module
import desktop_routed_vpn_test as routed


def context():
    return dict(
        directory="/owned/private",
        client=dict(
            pid=100,
            owner="0",
            boot="b" * 32,
            start="123",
            executable=str(Path(sys.executable).resolve()),
        ),
        parent=dict(mnt=[5, 100], net=[5, 101]),
        expected=dict(mnt=[5, 200], net=[5, 201]),
        token="a" * 32,
        uid=991,
        gid=991,
    )


class OwnershipTests(unittest.TestCase):
    def test_strict_context_rejects_arbitrary_effect_inputs_before_os_operations(self):
        self.assertEqual(module.validate(context()), context())
        variants = [None, {}, dict(context(), command=["/bin/sh"])]
        for key, values in {
            "token": [None, [], "a" * 31, "A" * 32],
            "client": [{}, dict(context()["client"], owner="1")],
            "expected": [context()["parent"], {}, dict(mnt=[5, True], net=[5, 3])],
            "uid": [0, True, -1, 2**32],
            "directory": ["relative", "/a/../b", "/a//b"],
        }.items():
            variants.extend(dict(context(), **{key: value}) for value in values)
        with patch.object(module.routed, "pin_namespaces") as pin:
            for value in variants:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    module.validate(value)
            pin.assert_not_called()

    def test_init_ack_requires_new_pid_mount_same_exact_client_network_and_token(self):
        value = context()
        ready = dict(
            token=value["token"],
            namespaces=dict(mnt=[5, 300], net=[5, 201], pid=[5, 400]),
            pid=1,
            uid=0,
        )
        with patch.object(
            module.service, "identities", return_value=dict(mnt=[5, 200], net=[5, 201], pid=[5, 10])
        ):
            module.ready_check(value, ready)
            for key, bad in (("mnt", [5, 200]), ("net", [5, 101]), ("pid", [5, 10])):
                other = copy.deepcopy(ready)
                other["namespaces"][key] = bad
                with self.assertRaises(ValueError):
                    module.ready_check(value, other)
            for key, bad in (("token", "b" * 32), ("pid", True), ("uid", False)):
                with self.assertRaises(ValueError):
                    module.ready_check(value, dict(ready, **{key: bad}))

    def test_bootstrap_permits_only_exact_fixed_worker_entry(self):
        # Start from the existing strict bootstrap contract, no dynamic shell.
        from test_desktop_routed_vpn import context as bootstrap

        value = bootstrap()
        value["namespace"] = value["namespace_identity"] = None
        value["arguments"] = [
            "/usr/bin/python3",
            str(module.routed.ROOT / "tests/desktop_resolved_native.py"),
            "--worker",
        ]
        routed.validate_bootstrap(value)
        for arguments in (
            value["arguments"] + ["--arbitrary"],
            ["/usr/bin/python3", value["arguments"][1], "--init"],
            ["/usr/bin/python3", "/owned/other.py", "--worker"],
        ):
            with self.assertRaises(ValueError):
                routed.validate_bootstrap(dict(value, arguments=arguments))

    def test_crash_restore_requires_all_three_contexts_without_reinterpreting_pids(self):
        import desktop_crash_test as crash

        value = dict(v=2, namespaces=dict(mnt=[5, 200], net=[5, 201], pid=[5, 400]))
        crash.require_baseline_context(value, value, context()["expected"], [5, 400])
        for name in ("mnt", "net", "pid"):
            changed = copy.deepcopy(value)
            changed["namespaces"][name] = [5, 999]
            with self.assertRaises(ValueError):
                crash.require_baseline_context(value, changed, context()["expected"], [5, 400])
        with self.assertRaises(ValueError):
            crash.require_baseline_context(value, value, context()["expected"], [5, 999])
        with self.assertRaises(ValueError):
            crash.require_baseline_context(dict(value, v=1), value, context()["expected"], [5, 400])

    def test_service_snapshot_requires_full_tun_dns_domain_default_route(self):
        from test_resolved_observer import observation

        value = observation()
        value["interfaces"][module.service.OBJECT + "/link/_32"] = "tun0"
        for field, bad in ((None, None), ("DNS", []), ("Domains", []), ("DefaultRoute", False)):
            other = copy.deepcopy(value)
            if field is not None:
                configured = json.loads(other["configured"])
                configured["links"][module.service.OBJECT + "/link/_32"][field]["data"] = bad
                other["configured"] = json.dumps(configured)
            with patch.object(module, "observe", return_value=other):
                actual, applied = module.configured_snapshot()
            self.assertEqual(actual, other)
            self.assertEqual(applied, field is None)


if __name__ == "__main__":
    unittest.main()
