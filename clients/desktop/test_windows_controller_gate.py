"""Pure public-entrypoint policy tests; no real state, sockets or native providers."""

import contextlib
import io
import json
import os
import signal
import unittest
from unittest.mock import Mock, patch

from maskproxy_device import controller as module
from maskproxy_device.errors import ClientError

IDENTITY = "a" * 64
CODE = "windows_network_policy_unavailable"


class WindowsNetworkPolicyTests(unittest.TestCase):
    def invoke(self, args):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            result = module.main(args)
        return result, output.getvalue(), error.getvalue()

    def test_sdk_connect_refuses_before_any_uninitialized_attribute_or_lock(self):
        client = module.Controller.__new__(module.Controller)
        with patch.object(module.os, "name", "nt"), self.assertRaises(ClientError) as caught:
            client.connect(IDENTITY, "private-runtime-sentinel")
        self.assertEqual(caught.exception.code, CODE)
        self.assertNotIn("private-runtime-sentinel", str(caught.exception))

    def test_sdk_recover_refuses_before_record_read_or_lock(self):
        client = module.Controller.__new__(module.Controller)
        with patch.object(module.os, "name", "nt"), self.assertRaises(ClientError) as caught:
            client.recover("private-identity-sentinel")
        self.assertEqual(caught.exception.code, CODE)
        self.assertNotIn("private-identity-sentinel", str(caught.exception))

    def test_cli_connect_refuses_before_controller_constructor(self):
        with (
            patch.object(module.os, "name", "nt"),
            patch.object(module, "Controller") as constructor,
        ):
            result, output, error = self.invoke(
                ["connect", IDENTITY, "--runtime", "private-runtime-sentinel"]
            )
        self.assertEqual((result, output), (1, ""))
        self.assertEqual(json.loads(error)["error"], CODE)
        self.assertNotIn("private-runtime-sentinel", error)
        constructor.assert_not_called()

    def test_cli_recover_private_state_path_is_not_opened_or_echoed(self):
        with (
            patch.object(module.os, "name", "nt"),
            patch.object(module, "Controller") as constructor,
        ):
            result, output, error = self.invoke(
                ["--state-dir", "//untrusted/private-sentinel", "recover", IDENTITY]
            )
        self.assertEqual((result, output), (1, ""))
        self.assertEqual(json.loads(error)["error"], CODE)
        self.assertNotIn("untrusted", error)
        self.assertNotIn("private-sentinel", error)
        constructor.assert_not_called()

    def test_environment_does_not_supply_network_readiness(self):
        with (
            patch.object(module.os, "name", "nt"),
            patch.dict(
                os.environ,
                {
                    "MASKPROXY_ALLOW_UNSAFE_WINDOWS_NETWORK": "1",
                    "MASKPROXY_WINDOWS_NETWORK_READY": "1",
                },
            ),
            self.assertRaises(ClientError) as caught,
        ):
            module.require_network_policy()
        self.assertEqual(caught.exception.code, CODE)

    def test_gate_rejection_restores_original_signal_handler(self):
        previous = signal.getsignal(signal.SIGTERM)
        with patch.object(module.os, "name", "nt"):
            self.invoke(["recover", IDENTITY])
        self.assertIs(signal.getsignal(signal.SIGTERM), previous)

    def test_windows_nonnetwork_commands_retain_dispatch(self):
        for operation in ("status", "enroll", "open-key"):
            client = Mock()
            method = getattr(client, operation.replace("-", "_"))
            method.return_value = {"fixture": operation}
            with (
                self.subTest(operation=operation),
                patch.object(module.os, "name", "nt"),
                patch.object(module, "Controller", return_value=client) as constructor,
            ):
                result, output, error = self.invoke([operation, IDENTITY])
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(output), {"fixture": operation})
            self.assertEqual(error, "")
            constructor.assert_called_once_with(None, initialize=False)
            method.assert_called_once()

    def test_linux_gate_is_noop_and_network_commands_dispatch_to_fake_owner(self):
        for operation in ("connect", "recover"):
            client = Mock()
            client.recover.return_value = {"fixture": "recover"}
            args = [operation, IDENTITY] + (
                ["--runtime", "fixture-runtime"] if operation == "connect" else []
            )
            with (
                self.subTest(operation=operation),
                patch.object(module.os, "name", "posix"),
                patch.object(module, "Controller", return_value=client),
            ):
                self.assertIsNone(module.require_network_policy())
                result, output, error = self.invoke(args)
            self.assertEqual((result, error), (0, ""))
            self.assertEqual(
                json.loads(output),
                {"event": "stopped"} if operation == "connect" else {"fixture": "recover"},
            )
            getattr(client, operation).assert_called_once()

    def test_help_does_not_construct_controller_or_require_network_readiness(self):
        with (
            patch.object(module.os, "name", "nt"),
            patch.object(module, "Controller") as constructor,
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            module.main(["--help"])
        self.assertEqual(caught.exception.code, 0)
        constructor.assert_not_called()

    def test_tap_status_stays_readonly_and_outside_normal_controller(self):
        with (
            patch.object(module.os, "name", "nt"),
            patch.object(module, "Controller") as constructor,
            patch.object(
                module, "inspect_tap_status", return_value={"fixture": "readonly"}
            ) as inspect,
        ):
            result, output, error = self.invoke(["tap-status"])
        self.assertEqual((result, error), (0, ""))
        self.assertEqual(json.loads(output), {"fixture": "readonly"})
        constructor.assert_not_called()
        inspect.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
