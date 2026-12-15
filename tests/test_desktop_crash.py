"""Safe active-core diagnostic identity/order/negative tests."""

import json
import unittest
from copy import deepcopy
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest.mock import Mock, patch

import desktop_crash_test as module


def record(pid=101, executable="/owned/python"):
    return dict(pid=pid, boot="a" * 32, start="123", owner="0", executable=executable)


def inputs():
    source = record()
    return dict(
        intent=SimpleNamespace(controller=source, child=record(102, "/owned/openvpn")),
        controller=source,
        runtime="/owned/openvpn",
        isolated=dict(mnt=[1, 4], net=[1, 5]),
        outer=dict(mnt=[1, 2], net=[1, 3]),
        observed=dict(dns_expected=True, namespaces=dict(mnt=[1, 4], net=[1, 5])),
    )


class FaultTests(unittest.TestCase):
    def setUp(self):
        # Explicit Linux path model for this Linux-only fault on Windows too.
        self.path = patch.object(
            module.Path, "resolve", return_value=PurePosixPath("/owned/openvpn")
        )
        self.path.start()
        self.addCleanup(self.path.stop)
        identity_path = patch("maskproxy_device.process_identity.Path", PurePosixPath)
        identity_path.start()
        self.addCleanup(identity_path.stop)

    def test_exact_records_private_namespaces_and_applied_dns_are_required(self):
        module.validate_fault(**inputs())
        variants = []
        for field, value in (
            ("pid", 101),
            ("executable", "/other/core"),
            ("boot", "b" * 32),
            ("owner", "1"),
        ):
            changed = deepcopy(inputs())
            changed["intent"].child[field] = value
            variants.append(changed)
        changed = deepcopy(inputs())
        changed["intent"].controller = record(109)
        variants.append(changed)
        variants += [
            {**inputs(), "intent": None},
            {**inputs(), "controller": {}},
            {**inputs(), "isolated": inputs()["outer"]},
            {**inputs(), "observed": dict(dns_expected=False)},
            {**inputs(), "observed": dict(dns_expected=1, namespaces=inputs()["isolated"])},
        ]
        with patch.object(module, "ProcessReference") as reference:
            for value in variants:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    module.kill_recorded(**value, receipt=Path("/owned/receipt"))
            reference.assert_not_called()

    def references(self):
        source, core = Mock(), Mock()
        source.identity, core.identity = record(), record(102, "/owned/openvpn")
        source.exited.return_value = False
        core.exited.side_effect = [False, True]
        source.__enter__ = Mock(return_value=source)
        source.__exit__ = Mock(return_value=False)
        core.__enter__ = Mock(return_value=core)
        core.__exit__ = Mock(return_value=False)
        return source, core

    def test_durable_receipt_precedes_exact_identity_termination(self):
        source, core = self.references()
        manager = Mock()
        manager.attach_mock(core.terminate, "kill")
        with (
            patch.object(module, "ProcessReference", side_effect=[source, core]),
            patch.object(module, "process_namespaces", return_value=inputs()["isolated"]),
            patch.object(module.routed, "private_json") as save,
        ):
            manager.attach_mock(save, "receipt")
            module.kill_recorded(**inputs(), receipt=Path("/owned/receipt"))
        self.assertEqual([c[0] for c in manager.mock_calls], ["receipt", "kill"])
        core.terminate.assert_called_once_with(inputs()["intent"].child)

    def test_live_reference_mismatch_or_changed_namespace_never_signals(self):
        for failing in ("source", "core", "namespace", "exited"):
            source, core = self.references()
            if failing == "source":
                source.identity = record(109)
            if failing == "core":
                core.identity = record(110, "/owned/openvpn")
            if failing == "exited":
                source.exited.return_value = True
            actual = inputs()["outer"] if failing == "namespace" else inputs()["isolated"]
            with (
                patch.object(module, "ProcessReference", side_effect=[source, core]),
                patch.object(module, "process_namespaces", return_value=actual),
                patch.object(module.routed, "private_json") as save,
            ):
                with self.assertRaises(ValueError):
                    module.kill_recorded(**inputs(), receipt=Path("/owned/receipt"))
                save.assert_not_called()
                core.terminate.assert_not_called()

    def test_receipt_failure_never_signals(self):
        source, core = self.references()
        with (
            patch.object(module, "ProcessReference", side_effect=[source, core]),
            patch.object(module, "process_namespaces", return_value=inputs()["isolated"]),
            patch.object(module.routed, "private_json", side_effect=OSError("fixture failure")),
        ):
            with self.assertRaises(OSError):
                module.kill_recorded(**inputs(), receipt=Path("/owned/receipt"))
        core.terminate.assert_not_called()

    def test_only_exact_original_native_assertion_is_expected_diagnostic_failure(self):
        text = "self.assertEqual(client.returncode, 130)\nAssertionError: 1 != 130\n"
        good = SimpleNamespace(testsRun=1, errors=[], failures=[(None, text)])
        module.expected_native_failure(good)
        for value in (
            SimpleNamespace(testsRun=0, errors=[], failures=[(None, text)]),
            SimpleNamespace(testsRun=1, errors=[(None, "error")], failures=[(None, text)]),
            SimpleNamespace(testsRun=1, errors=[], failures=[]),
            SimpleNamespace(testsRun=1, errors=[], failures=[(None, "unrelated failure")]),
            SimpleNamespace(testsRun=1, errors=[], failures=[(None, text), (None, text)]),
        ):
            with self.assertRaises(ValueError):
                module.expected_native_failure(value)

    def test_only_exact_isolated_client_entry_is_selected_once(self):
        injection = module.Injection()
        value = dict(
            arguments=["/owned/python", "/foreign/script.py", "--isolated-client"], private_input={}
        )
        injection.observe_start(Mock(), value)
        self.assertIsNone(injection.source)
        value["arguments"][1] = str(Path(module.routed.__file__).resolve())
        process = Mock()
        injection.observe_start(process, value)
        self.assertIs(injection.source, process)
        with self.assertRaises(ValueError):
            injection.observe_start(Mock(), value)

    def test_non_source_termination_is_unchanged_and_duplicate_source_fault_refuses(self):
        injection, process, original = module.Injection(), Mock(), Mock()
        injection.terminate(process, original)
        original.assert_called_once_with(process)
        injection.source, injection.injected = process, True
        with self.assertRaises(ValueError):
            injection.terminate(process, original)
        original.assert_called_once()

    def test_installed_injection_selects_only_sealed_fixed_command_and_payload(self):
        command = ["/owned/install/venv/bin/python", "-I", "/owned/entry.py", "--isolated-client"]
        with patch.object(module.parent.installed_client, "client_arguments", return_value=command):
            injection = module.Injection(recover=True, installed_root="/owned/install")
        for bad in (
            command[:-1] + ["--other"],
            ["/other/python", *command[1:]],
            [command[0], "/source/entry.py", "--isolated-client"],
        ):
            value = dict(arguments=bad, private_input=dict(installed_root="/owned/install"))
            if bad[-1] == "--isolated-client":
                with self.assertRaises(ValueError):
                    injection.observe_start(Mock(), value)
            else:
                injection.observe_start(Mock(), value)
            self.assertIsNone(injection.source)
        with self.assertRaises(ValueError):
            injection.observe_start(Mock(), dict(arguments=command, private_input={}))
        process = Mock()
        injection.observe_start(
            process, dict(arguments=command, private_input=dict(installed_root="/owned/install"))
        )
        self.assertIs(injection.source, process)

    def test_nonboolean_namespace_mode_refuses_before_recovery_io(self):
        with patch.object(module.routed.sandbox, "identities") as identities:
            for flag in (0, 1, None, "false"):
                with self.assertRaises(ValueError):
                    module.recovery_worker(self.recovery(), enter_namespace=flag)
            identities.assert_not_called()

    def test_installed_recover_command_passes_pinned_fds_and_restore_stays_fixture(self):
        value = self.recovery()
        context = dict(
            state=value["state"],
            identity=value["identity"],
            directory=value["directory"],
            installed_root="/owned/install",
        )
        command = ["/owned/install/venv/bin/python", "-I", "/owned/entry", "--recovery-worker"]
        with (
            patch.object(module.routed.sandbox, "identities", return_value=value["parent"]),
            patch.object(module.parent.installed_client, "client_arguments", return_value=command),
            patch(
                "maskproxy_device.key_process.run_bounded",
                return_value=b'{"recovery_required":true}',
            ) as run,
        ):
            module.recovery_call(
                value["fds"], value["expected"], context, "recover", enter_namespace=False
            )
            arguments, raw = run.call_args.args
            self.assertEqual(arguments, command)
            payload = json.loads(raw)
            self.assertEqual(payload["recovery"], value)
            self.assertFalse(payload["enter_namespace"])
            self.assertEqual(run.call_args.kwargs["pass_fds"], (7, 8))
            module.recovery_call(value["fds"], value["expected"], context, "restore-owned")
            arguments, raw = run.call_args.args
            self.assertNotIn("-I", arguments)
            self.assertNotIn("installed_root", json.loads(raw))
            with self.assertRaises(ValueError):
                module.recovery_call(
                    value["fds"], value["expected"], context, "restore-owned", enter_namespace=False
                )

    def recovery(self):
        return dict(
            fds=[7, 8],
            expected=dict(mnt=[1, 4], net=[1, 5]),
            parent=dict(mnt=[1, 2], net=[1, 3]),
            action="recover",
            directory="/owned/build/maskproxy-openvpn-abcdef01/routed-private-view",
            state="/owned/build/maskproxy-openvpn-abcdef01/routed-state",
            identity="a" * 64,
        )

    def test_recovery_context_never_accepts_arbitrary_paths_commands_or_same_namespace(self):
        value = self.recovery()
        self.assertEqual(module.validate_recovery(value), value)
        candidates = [
            None,
            {},
            {**value, "extra": 1},
            {**value, "action": "shell"},
            {**value, "state": "/other/profile"},
            {**value, "directory": "/etc"},
            {**value, "identity": "private-value"},
            {**value, "fds": [7, 7]},
            {**value, "fds": [7, True]},
            {**value, "fds": [[7], 8]},
            {**value, "expected": value["parent"]},
        ]
        with patch.object(module.routed, "setns") as enter:
            for candidate in candidates:
                with self.assertRaises(ValueError):
                    module.validate_recovery(candidate)
            enter.assert_not_called()

    def test_both_recovery_fd_identities_are_checked_before_any_namespace_entry(self):
        value = self.recovery()
        with (
            patch.object(module.sys, "platform", "linux"),
            patch.object(module.os, "geteuid", return_value=0, create=True),
            patch.object(module.routed.sandbox, "identities", return_value=value["parent"]),
            patch.object(module.routed.sandbox, "trusted", return_value=Path(value["directory"])),
            patch.object(
                module.Path, "read_bytes", return_value=json.dumps(value["expected"]).encode()
            ),
            patch.object(
                module.os,
                "fstat",
                side_effect=[
                    SimpleNamespace(st_dev=1, st_ino=4),
                    SimpleNamespace(st_dev=1, st_ino=99),
                ],
            ),
            patch.object(module.routed, "setns") as enter,
        ):
            with self.assertRaises(ValueError):
                module.recovery_worker(value)
            enter.assert_not_called()

    def test_wrong_context_backend_or_state_refusal_must_preserve_exact_pending_row(self):
        before = dict(revision=2, token="owned", armed=True)
        for code in ("network_state_changed", "unsupported_network_backend"):
            module.require_wrong_context_refusal(code, before, before.copy(), True)
        for code, after, pending in (
            ("invalid_device_state", before, True),
            ("network_state_changed", None, True),
            ("network_state_changed", {**before, "revision": 3}, True),
            ("network_state_changed", before, False),
            ("unsupported_network_backend", before, 1),
        ):
            with self.assertRaises(ValueError):
                module.require_wrong_context_refusal(code, before, after, pending)


if __name__ == "__main__":
    unittest.main()
