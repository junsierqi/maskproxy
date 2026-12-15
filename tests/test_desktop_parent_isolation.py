"""Safe parent-isolation contract tests; actual root setup is explicit."""

import hashlib
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import desktop_parent_isolation as module


def context():
    return dict(
        directory="/owned/parent",
        runtime="/owned/runtime/sbin/openvpn",
        parent=dict(mnt=[1, 2], net=[1, 3]),
        action="healthy",
        token="a" * 32,
    )


class ContextTests(unittest.TestCase):
    def test_strict_schema_actions_and_paths_before_any_os_effect(self):
        self.assertEqual(module.validate(context()), context())
        variants = [None, {}, {**context(), "command": ["/bin/sh"]}]
        for name, values in {
            "directory": ["relative", "/a/../b", "/a//b", "/a\n", None],
            "runtime": ["relative", "/a\\b", "/a/./b", False],
            "action": ["arbitrary", [], None, False],
            "token": ["a" * 31, "A" * 32, "a" * 33, None],
            "parent": [{}, {"mnt": [1, 2], "net": [1, True]}, None],
        }.items():
            variants.extend({**context(), name: value} for value in values)
        with patch.object(module.sandbox, "NativeIsolation") as native:
            for value in variants:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    module.validate(value)
            native.assert_not_called()

    def test_fixed_native_command_preserves_original_target_and_both_fault_flags(self):
        healthy = module.native_arguments(context())
        self.assertEqual(healthy[1], str(module.ROOT / "tests/desktop_routed_vpn_test.py"))
        self.assertNotIn("--dns-write-denied", healthy)
        denied = module.native_arguments({**context(), "action": "rejection"})
        self.assertEqual(denied, healthy + ["--dns-write-denied", "--expect-dns-rejection"])
        crash = module.native_arguments({**context(), "action": "crash-diagnostic"})
        self.assertEqual(crash[1], str(module.ROOT / "tests/desktop_crash_test.py"))
        self.assertEqual(crash[2:], healthy[2:])
        state = module.native_arguments({**context(), "action": "network-self-test"})
        self.assertEqual(state[1], str(module.ROOT / "clients/desktop/test_network_state.py"))
        self.assertEqual(state[2:], ["--owned-context", context()["directory"], "-v"])
        recovering = module.native_arguments({**context(), "action": "crash-recovery"})
        self.assertEqual(recovering, crash + ["--expect-network-pending"])
        component = module.native_arguments({**context(), "action": "controller-self-test"})
        self.assertEqual(component[1], str(module.ROOT / "clients/desktop/test_controller.py"))
        self.assertEqual(component[2:], ["--hardware", "--runtime", context()["runtime"], "-v"])
        with self.assertRaises(ValueError):
            module.native_arguments({**context(), "action": "self-test"})

    def test_ack_binds_exact_token_and_both_namespaces(self):
        actual = dict(mnt=[1, 4], net=[1, 5])
        good = dict(token=context()["token"], namespaces=actual)
        module.require_ack(context(), actual, good)
        bad = [None, {}, {**good, "token": "b" * 32}, {**good, "extra": 1}]
        changed = deepcopy(good)
        changed["namespaces"]["net"] = [1, 9]
        bad.append(changed)
        for value in bad:
            with self.assertRaises(ValueError):
                module.require_ack(context(), actual, value)

    def test_installed_opt_in_preserves_source_commands_and_exact_supported_actions(self):
        root = "/owned/install"
        value = {**context(), "installed_root": root}
        self.assertEqual(module.validate(value), value)
        self.assertEqual(
            module.native_arguments(value),
            module.native_arguments(context()) + ["--installed-root", root],
        )
        service = module.native_arguments({**value, "action": "resolved-healthy"})
        self.assertEqual(service.count("--installed-root"), 1)
        self.assertIn("--resolved-backend", service)
        for action in ("crash-recovery", "resolved-crash"):
            command = module.native_arguments({**value, "action": action})
            self.assertEqual(command.count("--installed-root"), 1)
            self.assertIn("--expect-network-pending", command)
            self.assertTrue(command[1].endswith("desktop_crash_test.py"))
        for action in module.ACTIONS - {
            "healthy",
            "resolved-healthy",
            "crash-recovery",
            "resolved-crash",
        }:
            with self.subTest(action=action), self.assertRaises(ValueError):
                module.validate({**value, "action": action})
            with self.subTest(action=action), self.assertRaises(ValueError):
                module.native_arguments({**value, "action": action})
        with self.assertRaises(ValueError):
            module.validate({**value, "action": []})

    def test_invalid_installed_context_cannot_start_native_isolation(self):
        with (
            patch.object(module.sys, "platform", "linux"),
            patch.object(module.os, "geteuid", return_value=0, create=True),
            patch.object(module.sandbox, "identities", return_value=context()["parent"]),
            patch.object(module.sandbox, "trusted", return_value=Path("/owned/parent")),
            patch.object(
                module.installed_client, "client_arguments", side_effect=ValueError("manifest")
            ),
            patch.object(module.sandbox, "NativeIsolation") as native,
        ):
            with self.assertRaises(ValueError):
                module.run(
                    "/owned/parent", "/owned/core", "healthy", installed_root="/owned/install"
                )
            native.assert_not_called()

    def test_both_namespace_identities_must_change(self):
        for actual in (
            context()["parent"],
            dict(mnt=[1, 4], net=[1, 3]),
            dict(mnt=[1, 2], net=[1, 5]),
            dict(mnt=[1, 4]),
        ):
            with self.assertRaises(ValueError):
                module.check_isolated(context()["parent"], actual)


class OrderingTests(unittest.TestCase):
    def test_raw_mount_evidence_keeps_original_hash_assertion_and_refuses_racy_observation(self):
        raw = b"1 0 0:1 / / ro - tmpfs tmpfs ro\n"
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            observed = dict(mountinfo=hashlib.sha256(raw).hexdigest())
            with (
                patch.object(module, "mountinfo_bytes", return_value=raw),
                patch.object(module.routed, "host_snapshot", return_value=observed),
            ):
                self.assertEqual(module.parent_snapshot(directory, "before"), observed)
            self.assertEqual((directory / "mountinfo-before.txt").read_bytes(), raw)
            with (
                patch.object(module, "mountinfo_bytes", return_value=raw),
                patch.object(
                    module.routed, "host_snapshot", return_value=dict(mountinfo="changed")
                ),
                self.assertRaises(ValueError),
            ):
                module.parent_snapshot(directory, "after")
            self.assertEqual((directory / "mountinfo-after.txt").read_bytes(), raw)

    def native(self, actual=None):
        native = Mock()
        isolated = actual or dict(mnt=[1, 4], net=[1, 5])
        native.identities.side_effect = [context()["parent"], isolated, isolated]
        return native

    def test_private_proof_and_receipt_precede_first_bind_keep_admin_visible(self):
        native = self.native()
        with patch.object(module.routed, "private_json") as save:
            manager = Mock()
            manager.attach_mock(native, "native")
            manager.attach_mock(save, "save")
            actual = module.enter(Path("/owned/parent"), context()["parent"], native)
        names = [call[0] for call in manager.mock_calls]
        self.assertLess(names.index("native.private"), names.index("save"))
        self.assertLess(names.index("save"), names.index("native.bind"))
        self.assertEqual(native.bind.call_count, 2)
        self.assertEqual(native.bind.call_args_list[0].args, (Path("/owned/parent/etc"), "/etc"))
        self.assertEqual(actual, dict(mnt=[1, 4], net=[1, 5]))

    def test_unshare_private_proof_or_receipt_failure_never_binds(self):
        for failing in ("unshare", "private", "receipt"):
            native = self.native()
            with patch.object(module.routed, "private_json") as save:
                target = save if failing == "receipt" else getattr(native, failing)
                target.side_effect = OSError("fixture failure")
                with self.assertRaises(OSError):
                    module.enter(Path("/owned/parent"), context()["parent"], native)
            native.bind.assert_not_called()

    def test_component_admin_masks_follow_private_proof_before_any_native_execution(self):
        native = self.native()
        native.admin = ["/usr/sbin"]
        with patch.object(module.routed, "private_json"):
            module.enter(Path("/owned/parent"), context()["parent"], native, hide_admin=True)
        self.assertEqual(native.bind.call_count, 3)
        self.assertEqual(native.bind.call_args.args, (Path("/owned/parent/admin"), "/usr/sbin"))

    def test_owned_coordination_overlay_uses_canonical_target_after_private_proof(self):
        native = self.native()
        target = Path("/owned/home/.maskproxy-device/coordination")
        with patch.object(module.routed, "private_json"):
            module.enter(Path("/owned/parent"), context()["parent"], native, coordination=target)
        self.assertEqual(native.bind.call_count, 3)
        self.assertEqual(
            native.bind.call_args.args, (Path("/owned/parent/coordination"), str(target))
        )

    def test_parent_identity_mismatch_never_unshares_or_binds(self):
        native = Mock()
        native.identities.return_value = dict(mnt=[1, 8], net=[1, 3])
        with self.assertRaises(ValueError):
            module.enter(Path("/owned/parent"), context()["parent"], native)
        native.unshare.assert_not_called()
        native.bind.assert_not_called()

    def test_unchanged_namespace_prevents_private_and_bind(self):
        native = self.native(dict(mnt=[1, 2], net=[1, 5]))
        with self.assertRaises(ValueError):
            module.enter(Path("/owned/parent"), context()["parent"], native)
        native.private.assert_not_called()
        native.bind.assert_not_called()

    def test_pins_release_only_after_confirmed_owner_and_empty_namespaces(self):
        owner = SimpleNamespace(close=Mock(), closed=True)
        pins = [8, 9]
        manager = Mock()
        manager.attach_mock(owner.close, "close")
        with (
            patch.object(module, "namespace_empty") as empty,
            patch.object(module.os, "close") as close,
        ):
            manager.attach_mock(empty, "empty")
            manager.attach_mock(close, "fd_close")
            module.retire(owner, pins, [[1, 4], [1, 5]])
        self.assertEqual(
            [c[0] for c in manager.mock_calls], ["close", "empty", "fd_close", "fd_close"]
        )
        self.assertEqual(pins, [])

    def test_close_or_namespace_uncertainty_retains_all_pins(self):
        for failing in ("close", "unconfirmed", "namespace"):
            owner = SimpleNamespace(close=Mock(), closed=failing != "unconfirmed")
            pins = [8, 9]
            with (
                patch.object(module, "namespace_empty") as empty,
                patch.object(module.os, "close") as close,
            ):
                if failing == "close":
                    owner.close.side_effect = OSError("close failed")
                elif failing == "namespace":
                    empty.side_effect = PermissionError("unknown procfs")
                with self.assertRaises((ValueError, OSError)):
                    module.retire(owner, pins, [[1, 4]])
                close.assert_not_called()
                self.assertEqual(pins, [8, 9])

    def test_proc_permission_error_is_not_absence(self):
        with (
            patch.object(module.Path, "iterdir", return_value=[Path("/proc/123")]),
            patch.object(module.Path, "stat", side_effect=PermissionError("unknown")),
            self.assertRaises(PermissionError),
        ):
            module.namespace_empty([[1, 4]])

    def test_actual_root_path_is_never_implicit_in_safe_suite(self):
        with (
            patch.object(module.sys, "platform", "win32"),
            patch.object(module.Path, "lstat") as probe,
        ):
            with self.assertRaises(ValueError):
                module.worker(context())
            probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
