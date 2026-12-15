"""Controller composition: real disk/processes; software/provider/protocol fixtures explicit."""

import contextlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_profiles as profile_fixture
import test_state as state_fixture
import test_vpn_process as process_fixture
import vpn_process_fixture as child_fixture
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from maskproxy_device import controller as module
from maskproxy_device.authorization import Binding
from maskproxy_device.controller import Controller
from maskproxy_device.errors import ClientError
from maskproxy_device.keys import fingerprint
from maskproxy_device.private_storage import private_directory
from maskproxy_device.session_lock import SessionLock
from maskproxy_device.state import PROTECTION
from maskproxy_device.vpn_management import Event
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.vpn_runtime import ApprovedRuntime
from maskproxy_device.windows_adapter import WindowsAdapter
from test_network_state import baseline as network_baseline
from test_windows_network_state import observation as windows_baseline


class TapStatusDispatchTests(unittest.TestCase):
    def test_tap_status_never_constructs_normal_controller_or_initializes_state(self):
        result = {"state": "pending", "may_use_device": False}
        output = io.StringIO()
        with (
            patch.object(module, "Controller") as controller,
            patch.object(module, "inspect_tap_status", return_value=result) as inspect,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(module.main(["tap-status"]), 0)
        self.assertEqual(json.loads(output.getvalue()), result)
        inspect.assert_called_once_with()
        controller.assert_not_called()

    def test_tap_status_rejects_state_directory_before_any_profile_or_controller(self):
        error = io.StringIO()
        with (
            patch.object(module, "Controller") as controller,
            patch.object(module, "inspect_tap_status") as inspect,
            contextlib.redirect_stderr(error),
        ):
            self.assertEqual(module.main(["--state-dir", "arbitrary", "tap-status"]), 1)
        self.assertEqual(json.loads(error.getvalue())["error"], "invalid_tap_status")
        controller.assert_not_called()
        inspect.assert_not_called()

    def test_tap_status_preserves_safe_inspection_error(self):
        error = io.StringIO()
        with (
            patch.object(module, "Controller") as controller,
            patch.object(
                module,
                "inspect_tap_status",
                side_effect=ClientError("tap_provision_pending", "Inspect existing operation."),
            ),
            contextlib.redirect_stderr(error),
        ):
            self.assertEqual(module.main(["tap-status"]), 1)
        self.assertEqual(json.loads(error.getvalue())["error"], "tap_provision_pending")
        controller.assert_not_called()


class CoreStopTests(unittest.TestCase):
    """Actual owned OS children; control calls and deadlines are explicit fixtures."""

    def child(self, source="import sys; sys.stdin.buffer.read()"):
        child = GuardedProcess([sys._base_executable, "-c", source])
        self.addCleanup(child.close)
        return child

    def test_failed_service_peer_still_allows_bounded_normal_eof_exit_without_receipt(self):
        child, stream = self.child(), Mock()
        original = ClientError("vpn_management_failed", "fixture invalid peer")
        stream.failed = True
        stream.final_exit = None
        stream.request_stop.side_effect = original
        stream.close.side_effect = lambda: child.write_input(b"fixture already terminal EOF")
        close = child.close

        def retire():
            self.assertEqual(child.poll(), 0)
            close()

        with (
            patch.object(child, "close", side_effect=retire),
            self.assertRaises(ClientError) as result,
        ):
            Controller.stop_core(child, stream, require_receipt=True)
        self.assertIs(result.exception, original)
        self.assertTrue(child.closed)
        self.assertIsNone(stream.final_exit)
        stream.begin_shutdown.assert_not_called()
        stream.drain_shutdown.assert_not_called()

    def test_receipt_drain_precedes_actual_normal_exit_and_exact_owner_retirement(self):
        child, stream, order = self.child(), Mock(), []
        stream.final_exit = None
        stream.begin_shutdown.side_effect = lambda **_kw: child.write_input(b"fixture EOF")
        stream.drain_shutdown.side_effect = lambda _deadline: order.append("drained")
        close = child.close

        def retire():
            self.assertEqual(child.poll(), 0)
            self.assertEqual(stream.final_exit, 0)
            order.append("retired")
            close()

        with patch.object(child, "close", side_effect=retire):
            Controller.stop_core(child, stream, require_receipt=True)
        self.assertEqual(order, ["drained", "retired"])
        stream.begin_shutdown.assert_called_once_with(send_signal=True)
        stream.request_stop.assert_not_called()
        self.assertTrue(child.closed)

    def test_receipt_drain_failure_keeps_first_error_retires_owner_and_never_sets_exit(self):
        child, stream = self.child(), Mock()
        original = KeyboardInterrupt()
        stream.final_exit = None
        stream.drain_shutdown.side_effect = original
        with self.assertRaises(KeyboardInterrupt) as result:
            Controller.stop_core(child, stream, require_receipt=True)
        self.assertIs(result.exception, original)
        self.assertTrue(child.closed)
        self.assertIsNone(stream.final_exit)
        stream.request_stop.assert_not_called()

    def test_actual_normal_exit_precedes_exact_owner_close(self):
        child, stream, order = self.child(), Mock(), []

        def request():
            self.assertFalse(child.closed)
            order.append("request")
            child.write_input(b"fixture EOF")

        close = child.close

        def retire():
            self.assertEqual(child.poll(), 0)
            self.assertFalse(child.closed)
            order.append("close")
            close()

        stream.request_stop.side_effect = request
        with patch.object(child, "close", side_effect=retire):
            Controller.stop_core(child, stream)
        self.assertEqual(order, ["request", "close"])
        self.assertTrue(child.closed)

    def test_timeout_cannot_turn_successful_send_into_exit_or_bypass_hard_close(self):
        child, stream = self.child(), Mock()
        with patch.object(module, "time", wraps=time) as clock:
            clock.monotonic.side_effect = [0, 6]
            with self.assertRaises(ClientError) as result:
                Controller.stop_core(child, stream)
        self.assertEqual(result.exception.code, "vpn_shutdown_timeout")
        self.assertTrue(child.closed)
        stream.request_stop.assert_called_once_with()

    def test_send_refusal_or_cancellation_always_retires_actual_child(self):
        for original in (ClientError("vpn_management_failed", "Fixture"), KeyboardInterrupt()):
            with self.subTest(kind=type(original).__name__):
                child, stream = self.child(), Mock()
                stream.request_stop.side_effect = original
                with (
                    patch.object(module, "time", wraps=time) as clock,
                    self.assertRaises(BaseException) as result,
                ):
                    clock.monotonic.side_effect = [0, 6]
                    Controller.stop_core(child, stream)
                self.assertIs(result.exception, original)
                self.assertTrue(child.closed)
                stream.close.assert_called_once_with()
                self.assertIn("Normal VPN exit observation failed.", original.__notes__)

    def test_failed_stop_closes_channel_and_observes_actual_eof_exit_before_force(self):
        child, stream = self.child(), Mock()
        original = ClientError("vpn_management_failed", "Fixture")
        stream.request_stop.side_effect = original
        stream.close.side_effect = lambda: child.write_input(b"fixture terminal EOF")
        close = child.close

        def retire():
            self.assertEqual(child.poll(), 0)
            self.assertFalse(child.closed)
            close()

        with (
            patch.object(child, "close", side_effect=retire),
            self.assertRaises(ClientError) as result,
        ):
            Controller.stop_core(child, stream)
        self.assertIs(result.exception, original)
        stream.close.assert_called_once_with()
        self.assertTrue(child.closed)

    def test_failed_channel_close_still_observes_exit_and_preserves_stop_error(self):
        child, stream, original = self.child(), Mock(), KeyboardInterrupt()
        stream.request_stop.side_effect = original

        def close_channel():
            child.write_input(b"fixture EOF before close failure")
            raise OSError("fixture channel close")

        stream.close.side_effect = close_channel
        close = child.close

        def retire():
            self.assertEqual(child.poll(), 0)
            close()

        with (
            patch.object(child, "close", side_effect=retire),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            Controller.stop_core(child, stream)
        self.assertIs(result.exception, original)
        self.assertIn("Owned VPN management channel closure failed.", original.__notes__)
        self.assertTrue(child.closed)

    def test_failed_stop_and_wait_cancellation_preserve_first_error_and_close(self):
        child, stream = self.child(), Mock()
        original = ClientError("vpn_management_failed", "Fixture")
        stream.request_stop.side_effect = original
        with (
            patch.object(module, "time", wraps=time) as clock,
            self.assertRaises(ClientError) as result,
        ):
            clock.sleep.side_effect = KeyboardInterrupt()
            Controller.stop_core(child, stream)
        self.assertIs(result.exception, original)
        self.assertTrue(child.closed)
        stream.close.assert_called_once_with()

    def test_cancel_during_exit_observation_still_closes_exact_owner(self):
        child, stream, original = self.child(), Mock(), KeyboardInterrupt()
        with patch.object(module, "time", wraps=time) as clock:
            clock.sleep.side_effect = original
            with self.assertRaises(KeyboardInterrupt) as result:
                Controller.stop_core(child, stream)
        self.assertIs(result.exception, original)
        self.assertTrue(child.closed)

    def test_first_stop_error_and_pending_owner_survive_close_refusal(self):
        child, stream, original = self.child(), Mock(), KeyboardInterrupt()
        stream.request_stop.side_effect = original
        with (
            patch.object(child, "close", side_effect=OSError("close fixture")),
            patch.object(module, "time", wraps=time) as clock,
        ):
            clock.monotonic.side_effect = [0, 6]
            with self.assertRaises(KeyboardInterrupt) as result:
                Controller.stop_core(child, stream)
        self.assertIs(result.exception, original)
        self.assertIs(original.cleanup_owner, child)
        self.assertFalse(child.closed)
        self.assertIsNone(child.poll())
        child.close()
        self.assertTrue(child.closed)

    def test_already_exited_child_still_closes_owner_without_sending(self):
        child, stream = self.child("pass"), Mock()
        deadline = time.monotonic() + 5
        while child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(child.poll(), 0)
        Controller.stop_core(child, stream)
        stream.request_stop.assert_not_called()
        self.assertTrue(child.closed)

    def test_missing_stream_uses_immediate_exact_close(self):
        child = self.child()
        with patch.object(module, "time") as clock:
            Controller.stop_core(child, None)
        clock.monotonic.assert_not_called()
        clock.sleep.assert_not_called()
        self.assertTrue(child.closed)

    def test_unknown_poll_still_attempts_exact_close_and_preserves_first_error(self):
        child, stream, original = self.child(), Mock(), ClientError("fixture_poll", "Fixture")
        with patch.object(child, "poll", side_effect=original):
            with self.assertRaises(ClientError) as result:
                Controller.stop_core(child, stream)
        self.assertIs(result.exception, original)
        self.assertTrue(child.closed)
        stream.request_stop.assert_not_called()


class FixtureKey:
    """Software test key with an explicit provider-metadata fixture; never TPM proof."""

    key_protection = PROTECTION

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public_key_pem = (
            self.key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode()
        )

    def sign(self, message):
        return self.key.sign(message, ec.ECDSA(hashes.SHA256()))


class LoopTests(unittest.TestCase):
    def test_command_uses_only_platform_builtin_level_without_user_script_permission(self):
        command = Controller.command(
            SimpleNamespace(executable="approved"), SimpleNamespace(arguments=[])
        )
        self.assertEqual(command.count("--script-security"), 1)
        self.assertEqual(command[command.index("--script-security") + 1], "1")
        if os.name == "nt":
            self.assertNotIn("--dns-updown", command)
        else:
            self.assertEqual(command.count("--dns-updown"), 1)
            self.assertEqual(command[command.index("--dns-updown") + 1], "force")
        self.assertNotIn("--up", command)
        self.assertNotIn("--down", command)
        self.assertNotIn("--plugin", command)

    def test_pending_auth_keeps_polling_until_a_once_prepared_ticket_is_ready(self):
        child, stream, tickets = Mock(), Mock(), Mock()
        child.poll.return_value = None
        stream.receive.side_effect = [
            [Event("auth")],
            [],
            [],
            [Event("connected")],
            KeyboardInterrupt(),
        ]
        prepared = object()
        tickets.take.side_effect = [None, None, prepared]
        with self.assertRaises(KeyboardInterrupt):
            Controller.connection_loop(child, stream, tickets, lambda _event: None)
        stream.credentials.assert_called_once_with(prepared)
        self.assertGreaterEqual(tickets.poll.call_count, 4)

    def test_unready_reauth_has_a_bounded_deadline_even_while_previously_connected(self):
        child, stream, tickets = Mock(), Mock(), Mock()
        child.poll.return_value = None
        stream.receive.side_effect = [[Event("auth")], [Event("connected")], [Event("auth")], []]
        tickets.take.side_effect = [object(), None]
        with patch("maskproxy_device.controller.time.monotonic", side_effect=[0, 0, 1, 2, 33]):
            with self.assertRaises(ClientError) as result:
                Controller.connection_loop(child, stream, tickets, lambda _event: None)
        self.assertEqual(result.exception.code, "vpn_startup_timeout")
        self.assertEqual(stream.credentials.call_count, 1)

    def test_reconnect_requests_only_new_tickets_and_never_enrolls(self):
        child, stream, authorization, emit = Mock(), Mock(), Mock(), Mock()
        child.poll.return_value = None
        stream.receive.side_effect = [
            [Event("hold")],
            [Event("auth")],
            [Event("connected")],
            [Event("reconnecting")],
            [Event("hold")],
            [Event("auth")],
            [Event("connected")],
            KeyboardInterrupt(),
        ]
        with self.assertRaises(KeyboardInterrupt):
            Controller.connection_loop(child, stream, authorization, emit)
        self.assertEqual(authorization.take.call_count, 2)
        authorization.enroll.assert_not_called()
        self.assertEqual(stream.credentials.call_count, 2)
        self.assertEqual(stream.hold_release.call_count, 2)
        self.assertEqual(
            [call.args[0] for call in emit.call_args_list],
            ["connected", "reconnecting", "connected"],
        )

    def test_connected_without_fresh_auth_after_reconnect_is_terminal(self):
        for events in (
            [[Event("connected")]],
            [[Event("auth")], [Event("connected")], [Event("reconnecting")], [Event("connected")]],
        ):
            child, stream, authorization = Mock(), Mock(), Mock()
            child.poll.return_value = None
            stream.receive.side_effect = events
            with self.assertRaises(ClientError) as result:
                Controller.connection_loop(child, stream, authorization, lambda _event: None)
            self.assertEqual(result.exception.code, "unexpected_vpn_state")
            authorization.enroll.assert_not_called()

    def test_ticket_business_failure_and_cancellation_are_never_replayed(self):
        for original in (ClientError("device_unbound", "fixture refusal"), KeyboardInterrupt()):
            child, stream, authorization = Mock(), Mock(), Mock()
            child.poll.return_value = None
            stream.receive.return_value = [Event("auth")]
            authorization.take.side_effect = original
            with self.assertRaises(type(original)) as result:
                Controller.connection_loop(child, stream, authorization, lambda _event: None)
            self.assertIs(result.exception, original)
            self.assertEqual(authorization.take.call_count, 1)
            authorization.enroll.assert_not_called()
            stream.credentials.assert_not_called()

    def test_hold_delay_does_not_extend_startup_deadline(self):
        child, stream, authorization = Mock(), Mock(), Mock()
        child.poll.return_value = None
        stream.receive.return_value = [Event("hold", 3600)]
        with patch("maskproxy_device.controller.time.monotonic", side_effect=[0, 0, 0, 31]):
            with self.assertRaises(ClientError) as result:
                Controller.connection_loop(child, stream, authorization, lambda _event: None)
        self.assertEqual(result.exception.code, "vpn_startup_timeout")
        stream.hold_release.assert_not_called()
        authorization.take.assert_not_called()

    def test_repeated_reconnecting_does_not_renew_an_unestablished_deadline(self):
        child, stream, authorization = Mock(), Mock(), Mock()
        child.poll.return_value = None
        stream.receive.return_value = [Event("reconnecting")]
        with patch("maskproxy_device.controller.time.monotonic", side_effect=[0, 0, 10, 20, 31]):
            with self.assertRaises(ClientError) as result:
                Controller.connection_loop(child, stream, authorization, lambda _event: None)
        self.assertEqual(result.exception.code, "vpn_startup_timeout")
        authorization.take.assert_not_called()

    def test_bounded_stdin_import_does_not_probe_a_filename(self):
        with patch.object(Path, "open", side_effect=AssertionError("stdin became a filename")):
            with patch(
                "maskproxy_device.controller.sys.stdin", SimpleNamespace(buffer=io.BytesIO(b"abc"))
            ):
                self.assertEqual(module.read_bounded("-", 3, stdin=True), b"abc")
            with patch(
                "maskproxy_device.controller.sys.stdin", SimpleNamespace(buffer=io.BytesIO(b"abcd"))
            ):
                with self.assertRaises(ClientError):
                    module.read_bounded("-", 3, stdin=True)

    def test_canonical_root_ignores_environment_home_without_touching_files(self):
        with patch("maskproxy_device.controller.ensure_directory", side_effect=lambda path: path):
            before = module.canonical_root()
            with patch.dict(os.environ, {"HOME": "invalid", "USERPROFILE": "invalid"}):
                after = module.canonical_root()
        self.assertEqual(before, after)
        self.assertEqual(after.name, ".maskproxy-device")
        self.assertTrue(after.is_absolute())

    def test_cli_help_is_an_actual_source_entry_without_initializing_state(self):
        result = subprocess.run(
            [sys.executable, str(Path(module.__file__).parent), "--help"],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"open-key", result.stdout)
        self.assertIn(b"recover", result.stdout)
        self.assertNotIn(b"PRIVATE KEY", result.stdout + result.stderr)


class ControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        profile_fixture.ProfileTests.setUpClass()
        cls.configuration = profile_fixture.ProfileTests.data

    def setUp(self):
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            self.skipTest("Unsafe host fixture ancestors; no permission repair")
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-controller-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name).resolve() / "private", create=True)
        self.patch_root = patch(
            "maskproxy_device.controller.canonical_root", return_value=self.root
        )
        self.patch_root.start()
        self.addCleanup(self.patch_root.stop)
        self.key = FixtureKey()
        self.provider = Mock()
        self.provider.create.return_value = self.provider.open.return_value = self.key
        self.patch_provider = patch(
            "maskproxy_device.controller.ProviderClient", return_value=self.provider
        )
        self.patch_provider.start()
        self.addCleanup(self.patch_provider.stop)
        # Process/provider models never assert actual host network state.
        # The separate approved CLI/native targets exercise the real verifier.
        observer = module.windows_network_state if os.name == "nt" else module.network_state
        baseline = windows_baseline() if os.name == "nt" else network_baseline()
        if os.name == "nt":
            from maskproxy_device.process_identity import boot_identity

            baseline["boot"] = baseline["dns"]["boot"] = boot_identity()
        capture = patch.object(observer, "capture", return_value=baseline)
        self.network_capture = capture.start()
        self.addCleanup(capture.stop)
        verify = patch.object(observer, "verify")
        self.network_verify = verify.start()
        self.addCleanup(verify.stop)
        self.client = Controller(initialize=True)
        # Defaults never provision a physical adapter. Composition tests below
        # explicitly substitute the disk-model worker; --hardware uses native.
        self.client.adapters = None

    def adapter_model(self, identity):
        model = self.client.coordination / "fixture-device.json"
        self.client.adapters = WindowsAdapter.open_journal(self.client.coordination)

        def factory(_identity):
            self.assertEqual(_identity, identity)
            return WindowsAdapter(
                self.client.coordination,
                identity,
                _worker_command=lambda _request: [
                    sys.executable,
                    str(Path(__file__).with_name("windows_adapter_fixture.py")),
                    "--model-worker",
                    "normal",
                    str(model),
                ],
            )

        return model, factory

    def complete_fixture_cleanup(self, intent, child=None):
        # Explicit test-owner retry after provider/TAP/runtime resources above
        # have actually closed; this is not automatic journal forgiveness.
        if (
            os.name != "nt"
            and child is not None
            and intent.network_guard is not None
            and intent.network_guard["armed"]
            and intent.network_guard["retirement"] is None
        ):
            self.assertTrue(child.closed)
            intent = self.client.journal.retire_network(intent, child)
        return self.client.journal.complete(intent, child)

    def initialized(self):
        return self.client.initialize(self.configuration, "https://portal.example.com")

    def bound(self):
        value = self.initialized()
        state = self.client.store.load(value["identity"])
        binding = Binding(
            secrets.token_hex(16),
            state.profile.device_id,
            state.profile.serial,
            0,
            fingerprint(self.key.public_key_pem),
            "Desktop",
            "windows" if os.name == "nt" else "linux",
            PROTECTION,
        )
        self.client.store.update(state, binding=binding)
        return value["identity"]

    def runtime_fixture(self):
        runtime = ApprovedRuntime.__new__(ApprovedRuntime)
        runtime.closed, runtime.closing = False, False
        runtime.pins, runtime.descriptor = [(self.root / "pin").open("wb")], None
        runtime._executable = Path(sys._base_executable)
        # This is a synthetic process fixture, never an approved network core.
        runtime.require_network_support = Mock()
        return runtime

    @unittest.skipIf(os.name == "nt", "Linux file-network coordination")
    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_network_lock_serializes_different_profiles_and_recovery_before_any_capture(self):
        identity = self.bound()
        with self.client._network_lock():
            for operation in (
                lambda: self.client.connect("b2" * 32, "fixture"),
                lambda: self.client.recover(identity),
            ):
                with self.assertRaises(ClientError) as error:
                    operation()
                self.assertEqual(error.exception.code, "network_session_busy")
        self.network_capture.assert_not_called()

    @unittest.skipIf(os.name == "nt", "Linux file-network coordination")
    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_pending_network_record_blocks_other_profile_before_provider_or_runtime(self):
        identity = self.bound()
        intent = self.client.journal.begin("b2" * 32, network_baseline=network_baseline())
        self.assertTrue(self.client.status(identity)["network_recovery_required"])
        with (
            patch.object(module, "ApprovedRuntime") as runtime,
            self.assertRaises(ClientError) as error,
        ):
            self.client.connect(identity, "fixture")
        self.assertEqual(error.exception.code, "network_recovery_required")
        runtime.assert_not_called()
        self.network_capture.assert_not_called()
        self.complete_fixture_cleanup(intent)  # This model never spawned/input a core.

    @unittest.skipIf(os.name == "nt", "Linux file-network coordination")
    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_durable_arm_precedes_configuration_eof_and_verification_follows_owned_close(self):
        identity = self.bound()
        runtime = self.runtime_fixture()
        original = KeyboardInterrupt()
        children, armed = [], []
        write_input = GuardedProcess.write_input

        def inspect_input(child, data):
            current = self.client.journal.load(identity)
            self.assertEqual(current.child["pid"], child.pid)
            self.assertTrue(current.network_guard["armed"])
            self.assertEqual(current.network_guard["baseline"], network_baseline())
            armed.append(current)
            children.append(child)
            return write_input(child, data)

        def verified(_baseline, **options):
            self.assertTrue(children[0].closed)
            self.assertEqual(options, dict(allow_new_namespace=False))

        self.network_verify.side_effect = verified
        with (
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch.object(
                module, "PreparedTickets", return_value=Mock(closed=True, uncertain=False)
            ),
            patch.object(Controller, "connection_loop", side_effect=original),
            patch.object(Controller, "stop_core", side_effect=lambda child, stream: child.close()),
            patch.object(GuardedProcess, "write_input", inspect_input),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.client.connect(identity, "fixture")
        self.assertEqual(len(armed), 1)
        self.assertIsNone(self.client.journal.load(identity))

    @unittest.skipIf(os.name == "nt", "Linux file-network coordination")
    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_failed_arm_never_delivers_profile_input(self):
        identity = self.bound()
        runtime = self.runtime_fixture()
        with (
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(
                self.client.journal,
                "arm",
                side_effect=ClientError("invalid_session_journal", "fixture"),
            ),
            patch.object(GuardedProcess, "write_input") as write,
            patch.object(Controller, "stop_core", side_effect=lambda child, stream: child.close()),
            self.assertRaises(ClientError),
        ):
            self.client.connect(identity, "fixture")
        write.assert_not_called()
        self.assertIsNone(
            self.client.journal.load(identity)
        )  # Never armed or sent any configuration.

    @unittest.skipIf(os.name == "nt", "Linux file-network coordination")
    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_network_verify_failure_keeps_intent_and_exact_helper_owner_on_original_error(self):
        identity = self.bound()
        runtime = self.runtime_fixture()
        original = KeyboardInterrupt()
        failure = ClientError("key_operation_timeout", "fixed verification fixture")
        owner = object()
        failure.cleanup_owner = owner
        self.network_verify.side_effect = failure
        children = []

        def close(child, stream):
            children.append(child)
            child.close()

        with (
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch.object(
                module, "PreparedTickets", return_value=Mock(closed=True, uncertain=False)
            ),
            patch.object(Controller, "connection_loop", side_effect=original),
            patch.object(Controller, "stop_core", side_effect=close),
            self.assertRaises(KeyboardInterrupt) as error,
        ):
            self.client.connect(identity, "fixture")
        self.assertIs(error.exception, original)
        self.assertIs(original.network_cleanup_owner, owner)
        intent = self.client.journal.load(identity)
        self.assertIsNotNone(intent)
        self.assertTrue(intent.network_guard["armed"])
        self.network_verify.side_effect = None
        self.complete_fixture_cleanup(
            intent, children[0]
        )  # Explicit successful model verification retry.

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_network_runtime_rejection_precedes_adapter_listener_intent_and_core(self):
        identity = self.bound()
        runtime = self.runtime_fixture()
        original = ClientError("unapproved_vpn_runtime", "Fixture")
        runtime.require_network_support.side_effect = original
        with (
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(self.client, "_new_adapter") as adapter,
            patch.object(module, "ManagementListener") as listener,
            patch.object(self.client.journal, "begin") as intent,
            patch.object(module, "GuardedProcess") as core,
            self.assertRaises(ClientError) as result,
        ):
            self.client.connect(identity, "fixture")
        self.assertIs(result.exception, original)
        self.assertTrue(runtime.closed)
        for effect in (adapter, listener, intent, core):
            effect.assert_not_called()

    def test_fresh_init_creates_once_and_repeat_status_never_runs_network_or_recreates(self):
        first = self.initialized()
        repeated = self.initialized()
        self.assertEqual(first, repeated)
        self.assertEqual(self.provider.create.call_count, 1)
        self.provider.open.assert_not_called()
        output = json.dumps(self.client.status(first["identity"]))
        self.assertNotIn("PRIVATE KEY", output)
        self.assertNotIn("portal.example.com", output)
        self.assertIn(first["fingerprint"], output)
        self.assertIsNone(first["binding_id"])
        self.assertFalse(first["hardware_attestation_verified"])

    def test_interrupted_key_create_keeps_pending_alias_and_only_explicit_open_recovers(self):
        self.provider.create.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.initialized()
        pending = self.initialized()
        self.assertIsNone(pending["fingerprint"])
        self.assertEqual(self.provider.create.call_count, 1)
        recovered = self.client.open_key(pending["identity"])
        self.assertEqual(recovered["fingerprint"], fingerprint(self.key.public_key_pem))
        self.assertEqual(self.provider.create.call_count, 1)

    def test_open_missing_or_changed_key_never_creates_or_replaces_saved_key(self):
        value = self.initialized()
        self.provider.open.side_effect = ClientError("device_key_missing", "fixture missing")
        with self.assertRaises(ClientError):
            self.client.open_key(value["identity"])
        self.provider.open.side_effect = None
        self.provider.open.return_value = FixtureKey()
        with self.assertRaises(ClientError):
            self.client.open_key(value["identity"])
        self.assertEqual(self.client.status(value["identity"])["fingerprint"], value["fingerprint"])
        self.assertEqual(self.provider.create.call_count, 1)

    def test_copied_state_directory_uses_same_coordination_and_pending_session_blocks_both(self):
        value = self.initialized()
        other = private_directory(self.root / "other", create=True)
        shutil.copyfile(self.client.store.path, other / self.client.store.filename)
        if os.name != "nt":
            (other / self.client.store.filename).chmod(0o600)
        peer = Controller(other)
        self.assertEqual(peer.coordination, self.client.coordination)
        with SessionLock(self.client.coordination, value["identity"]):
            with self.assertRaises(ClientError) as result:
                peer.enroll(value["identity"])
            self.assertEqual(result.exception.code, "session_busy")
        intent = self.client.journal.begin(value["identity"])
        with self.assertRaises(ClientError) as result:
            peer.connect(value["identity"], "unused")
        self.assertEqual(result.exception.code, "session_recovery_required")
        self.complete_fixture_cleanup(intent)

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_connect_requires_saved_binding_before_runtime_or_provider(self):
        value = self.initialized()
        with patch("maskproxy_device.controller.ApprovedRuntime") as runtime:
            with self.assertRaises(ClientError) as result:
                self.client.connect(value["identity"], "unused")
            self.assertEqual(result.exception.code, "explicit_enrollment_required")
            runtime.assert_not_called()
        self.provider.open.assert_not_called()

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_actual_child_cleanup_precedes_fixture_runtime_pin_release_on_original_error(self):
        identity = self.bound()
        runtime = self.runtime_fixture()
        pin = runtime.pins[0]
        original = KeyboardInterrupt()
        stream, order = Mock(), []
        stream.enable_dns_results.side_effect = lambda: order.append("dns")

        def preparation(*_args):
            order.append("tickets")
            return Mock(closed=True, uncertain=False)

        with (
            patch("maskproxy_device.controller.ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=stream),
            patch(
                "maskproxy_device.controller.PreparedTickets",
                side_effect=preparation,
            ),
            patch.object(Controller, "connection_loop", side_effect=original),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            self.client.connect(identity, "fixture")
        self.assertIs(result.exception, original)
        self.assertTrue(runtime.closed)
        self.assertTrue(pin.closed)
        if os.name == "nt":
            # The synthetic engine was forcibly stopped. Resource exit/pin
            # release is valid, but it is not normal network-writer proof.
            self.assertIsNotNone(self.client.journal.load(identity))
            self.assertTrue(self.client.windows_networks.pending())
            self.assertTrue(self.client.status(identity)["network_recovery_required"])
            self.network_verify.assert_not_called()
        else:
            self.assertIsNone(self.client.journal.load(identity))
        self.assertEqual(order, ["tickets"] if os.name == "nt" else ["dns", "tickets"])

    @unittest.skipIf(os.name == "nt", "Windows does not subscribe to Linux DNS results")
    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_dns_subscription_failure_precedes_tickets_and_retains_original_cleanup(self):
        identity = self.bound()
        runtime, stream = self.runtime_fixture(), Mock()
        original = ClientError("vpn_management_failed", "Fixture")
        stream.enable_dns_results.side_effect = original
        with (
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=stream),
            patch.object(module, "PreparedTickets") as tickets,
            patch.object(module, "time", wraps=time) as clock,
            self.assertRaises(ClientError) as result,
        ):
            clock.monotonic.side_effect = [0, 6]
            self.client.connect(identity, "fixture")
        self.assertIs(result.exception, original)
        tickets.assert_not_called()
        self.assertTrue(runtime.closed)
        self.assertIsNone(self.client.journal.load(identity))

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_cleanup_failure_retains_actual_child_runtime_and_durable_intent(self):
        identity = self.bound()
        runtime = self.runtime_fixture()
        pin = runtime.pins[0]
        original = RuntimeError("operation fixture")
        with (
            patch("maskproxy_device.controller.ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch(
                "maskproxy_device.controller.PreparedTickets",
                return_value=Mock(closed=True, uncertain=False),
            ),
            patch.object(Controller, "connection_loop", side_effect=original),
            patch.object(GuardedProcess, "_close", side_effect=OSError("cleanup fixture")),
            self.assertRaises(RuntimeError) as result,
        ):
            self.client.connect(identity, "fixture")
        child = original.cleanup_owner
        watch = process_fixture.Watch(child.pid)
        try:
            self.assertIs(result.exception, original)
            self.assertIs(original.runtime_owner, runtime)
            self.assertFalse(watch.exited())
            self.assertFalse(pin.closed)
            intent = self.client.journal.load(identity)
            self.assertIsNotNone(intent)
            child.close()
            runtime.close()
            self.assertTrue(watch.wait())
            self.complete_fixture_cleanup(intent, child)
        finally:
            child.close()
            runtime.close()
            watch.close()

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_worker_cleanup_failure_closes_actual_core_but_retains_pins_intent_and_owner(self):
        identity = self.bound()
        model, factory = self.adapter_model(identity)
        adapter = factory(identity)
        runtime = self.runtime_fixture()
        pin = runtime.pins[0]
        original = KeyboardInterrupt()
        tickets = Mock(closed=False, uncertain=False)
        captured = []

        def interrupt(child, _stream, _tickets, _emit):
            watch = process_fixture.Watch(child.pid)
            captured.extend((child, watch))
            self.assertFalse(watch.exited())
            raise original

        def refuse_cleanup():
            self.assertTrue(captured[1].exited())
            self.assertFalse(pin.closed)
            raise ClientError("ticket_buffer_cleanup", "fixture owned worker still active")

        tickets.close.side_effect = refuse_cleanup
        with (
            patch.object(self.client, "_new_adapter", return_value=adapter),
            patch("maskproxy_device.controller.ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch("maskproxy_device.controller.PreparedTickets", return_value=tickets),
            patch.object(Controller, "connection_loop", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            self.client.connect(identity, "fixture")
        try:
            self.assertIs(result.exception, original)
            self.assertIs(original.ticket_owner, tickets)
            self.assertIs(original.runtime_owner, runtime)
            self.assertIs(original.adapter_owner, adapter)
            self.assertFalse(adapter.closed)
            self.assertTrue(model.exists())
            self.assertFalse(pin.closed)
            intent = self.client.journal.load(identity)
            self.assertIsNotNone(intent)
            tickets.close.side_effect = None
            tickets.closed = True
            tickets.close()
            adapter.close()
            runtime.close()
            self.complete_fixture_cleanup(intent, captured[0])
        finally:
            tickets.close.side_effect = None
            tickets.closed = True
            adapter.close()
            runtime.close()
            captured[1].close()

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_dead_ticket_thread_with_live_helper_retains_actual_core_cleanup_resources(self):
        import time

        from key_process_fixture import pending_failure
        from maskproxy_device.ticket_buffer import PreparedTickets

        identity = self.bound()
        model, factory = self.adapter_model(identity)
        adapter, runtime = factory(identity), self.runtime_fixture()
        helper, failure = pending_failure()
        helper_watch = process_fixture.Watch(helper.process.pid)
        tickets = PreparedTickets(Mock(ticket=Mock(side_effect=failure)))
        original = KeyboardInterrupt()
        captured = []

        def interrupt(child, _stream, _tickets, _emit):
            captured.append(child)
            deadline = time.monotonic() + 3
            with tickets.condition:
                while tickets.failure is None:
                    remaining = deadline - time.monotonic()
                    self.assertGreater(remaining, 0)
                    tickets.condition.wait(remaining)
            with self.assertRaises(ClientError) as result:
                tickets.poll()
            self.assertIs(result.exception, failure)
            raise original

        try:
            with (
                patch.object(self.client, "_new_adapter", return_value=adapter),
                patch("maskproxy_device.controller.ApprovedRuntime", return_value=runtime),
                patch.object(
                    Controller, "command", return_value=child_fixture.command("block", self.root)
                ),
                patch.object(module.ManagementListener, "accept", return_value=Mock()),
                patch("maskproxy_device.controller.PreparedTickets", return_value=tickets),
                patch.object(Controller, "connection_loop", side_effect=interrupt),
                patch.object(helper, "close", side_effect=OSError("Injected exact helper refusal")),
                self.assertRaises(KeyboardInterrupt) as result,
            ):
                self.client.connect(identity, "fixture")
            self.assertIs(result.exception, original)
            self.assertTrue(captured[0].closed)
            self.assertFalse(tickets.thread.is_alive())
            self.assertFalse(helper_watch.exited())
            self.assertFalse(tickets.closed)
            self.assertIs(original.ticket_owner, tickets)
            self.assertIs(original.runtime_owner, runtime)
            self.assertIs(original.adapter_owner, adapter)
            self.assertFalse(adapter.closed)
            self.assertTrue(model.exists())
            self.assertFalse(runtime.pins[0].closed)
            self.assertIsNotNone(self.client.journal.load(identity))
            tickets.close()
            self.assertTrue(helper.closed)
            self.assertTrue(helper_watch.wait())
            adapter.close()
            runtime.close()
            # This isolated EOF fixture never made a real mutating request;
            # all exact owners are now closed before the creating test clears.
            self.complete_fixture_cleanup(self.client.journal.load(identity), captured[0])
        finally:
            helper.close()
            tickets.close()
            adapter.close()
            runtime.close()
            helper_watch.close()

    def test_bounded_input_rejects_unsafe_source_before_open(self):
        with patch.object(Path, "open", side_effect=AssertionError("unsafe source opened")):
            with self.assertRaises(ClientError):
                module.read_bounded("relative-input", 128)
        path = self.root / "profile"
        path.write_bytes(b"x" * 129)
        if os.name != "nt":
            path.chmod(0o600)
        with self.assertRaises(ClientError):
            module.read_bounded(path, 128)
        self.assertEqual(module.read_bounded(path, 129), b"x" * 129)

    def test_owned_guid_command_is_explicit_and_linux_command_remains_unchanged(self):
        runtime, listener = SimpleNamespace(executable="approved"), SimpleNamespace(arguments=[])
        base = Controller.command(runtime, listener)
        guid = "{12345678-1234-1234-1234-123456789ABC}"
        selected = Controller.command(runtime, listener, SimpleNamespace(guid=guid))
        self.assertNotIn("--dev-node", base)
        self.assertEqual(selected, [*base, "--dev-node", guid])
        self.assertIn("--disable-dco", selected)

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_adapter_composition_closes_actual_core_before_device_and_runtime_pins(self):
        identity = self.bound()
        model, factory = self.adapter_model(identity)
        runtime, original, captured = self.runtime_fixture(), KeyboardInterrupt(), []
        adapter = factory(identity)
        close_adapter = adapter.close

        def observe(child, _stream, _tickets, _emit):
            captured.append(child)
            self.assertTrue(model.exists())
            raise original

        def retire():
            self.assertTrue(captured[0].closed)
            self.assertFalse(runtime.closed)
            close_adapter()

        with (
            patch.object(self.client, "_new_adapter", return_value=adapter),
            patch.object(adapter, "close", side_effect=retire),
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch.object(
                module, "PreparedTickets", return_value=Mock(closed=True, uncertain=False)
            ),
            patch.object(Controller, "connection_loop", side_effect=observe),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            self.client.connect(identity, "fixture")
        self.assertIs(result.exception, original)
        self.assertTrue(adapter.closed)
        self.assertTrue(runtime.closed)
        self.assertFalse(model.exists())
        if os.name == "nt":
            self.assertIsNotNone(self.client.journal.load(identity))
            self.assertTrue(self.client.windows_networks.pending())
            self.network_verify.assert_not_called()
        else:
            self.assertIsNone(self.client.journal.load(identity))
        self.assertIsNone(self.client.adapters.load(identity))

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_uncertain_core_retains_adapter_runtime_and_session_until_exact_retry(self):
        identity = self.bound()
        model, factory = self.adapter_model(identity)
        runtime, original = self.runtime_fixture(), KeyboardInterrupt()
        adapter = factory(identity)

        # Inject only after adapter.create's real helper has closed.
        def interrupt(child, _stream, _tickets, _emit):
            child._close = Mock(side_effect=OSError("Injected core cleanup refusal"))
            raise original

        with (
            patch.object(self.client, "_new_adapter", return_value=adapter),
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch.object(
                module, "PreparedTickets", return_value=Mock(closed=True, uncertain=False)
            ),
            patch.object(Controller, "connection_loop", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            self.client.connect(identity, "fixture")
        child = original.cleanup_owner
        try:
            self.assertIs(result.exception, original)
            self.assertIs(original.adapter_owner, adapter)
            self.assertIs(original.runtime_owner, runtime)
            self.assertFalse(child.closed)
            self.assertFalse(adapter.closed)
            self.assertFalse(runtime.closed)
            self.assertTrue(model.exists())
            self.assertIsNotNone(self.client.journal.load(identity))
        finally:
            del child._close
            child.close()
            adapter.close()
            runtime.close()
            self.complete_fixture_cleanup(self.client.journal.load(identity), child)

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_adapter_close_failure_retains_intent_and_pins_after_actual_core_exit(self):
        identity = self.bound()
        model, factory = self.adapter_model(identity)
        runtime, original, captured = self.runtime_fixture(), KeyboardInterrupt(), []
        adapter = factory(identity)

        def interrupt(child, *_args):
            captured.append(child)
            raise original

        with (
            patch.object(self.client, "_new_adapter", return_value=adapter),
            patch.object(adapter, "close", side_effect=OSError("Injected adapter close refusal")),
            patch.object(module, "ApprovedRuntime", return_value=runtime),
            patch.object(
                Controller, "command", return_value=child_fixture.command("block", self.root)
            ),
            patch.object(module.ManagementListener, "accept", return_value=Mock()),
            patch.object(
                module, "PreparedTickets", return_value=Mock(closed=True, uncertain=False)
            ),
            patch.object(Controller, "connection_loop", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            self.client.connect(identity, "fixture")
        try:
            self.assertIs(result.exception, original)
            self.assertTrue(captured[0].closed)
            self.assertIs(original.adapter_owner, adapter)
            self.assertIs(original.runtime_owner, runtime)
            self.assertFalse(runtime.closed)
            self.assertTrue(model.exists())
            self.assertTrue(self.client.status(identity)["adapter_recovery_required"])
            self.assertIsNotNone(self.client.journal.load(identity))
        finally:
            adapter.close()
            runtime.close()
            self.complete_fixture_cleanup(self.client.journal.load(identity), captured[0])

    def test_adapter_only_pending_blocks_copied_state_mutation_and_live_recovery(self):
        identity = self.bound()
        _model, factory = self.adapter_model(identity)
        adapter = factory(identity)
        adapter.create()
        try:
            other = private_directory(self.root / "copied", create=True)
            shutil.copyfile(self.client.store.path, other / self.client.store.filename)
            if os.name != "nt":
                (other / self.client.store.filename).chmod(0o600)
            peer = Controller(other)
            peer.adapters = self.client.adapters
            self.assertEqual(peer.coordination, self.client.coordination)
            self.assertTrue(peer.status(identity)["recovery_required"])
            for action in (
                lambda: peer.initialize(self.configuration, "https://portal.example.com"),
                lambda: peer.open_key(identity),
                lambda: peer.enroll(identity),
                lambda: peer.connect(identity, "unused"),
            ):
                with self.assertRaises(ClientError) as result:
                    action()
                self.assertEqual(result.exception.code, "adapter_recovery_required")
            with patch.object(peer, "_new_adapter", side_effect=factory):
                with self.assertRaises(ClientError):
                    peer.recover(identity)  # Existing live component lease/owner refuses.
            self.assertIsNotNone(self.client.adapters.load(identity))
        finally:
            adapter.close()

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_core_recovery_failure_never_starts_adapter_recovery(self):
        identity = self.bound()
        original = ClientError("session_spawn_uncertain", "Explicit fixture uncertainty")
        with (
            patch.object(
                self.client.windows_networks if os.name == "nt" else self.client.journal,
                "recover",
                side_effect=original,
            ),
            patch.object(self.client, "_new_adapter") as factory,
            self.assertRaises(ClientError) as result,
        ):
            self.client.recover(identity)
        self.assertIs(result.exception, original)
        factory.assert_not_called()

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_adapter_helper_cleanup_owner_is_never_adopted_as_the_vpn_core(self):
        identity = self.bound()
        helper = GuardedProcess(child_fixture.command("block", self.root))
        runtime = self.runtime_fixture()
        original = KeyboardInterrupt()
        original.cleanup_owner = helper
        if os.name == "nt":
            _model, factory = self.adapter_model(identity)
            adapter = factory(identity)
        else:
            adapter = Mock(closed=False)
        try:
            with (
                patch.object(adapter, "create", side_effect=original),
                patch.object(
                    adapter,
                    "close",
                    side_effect=OSError("Injected adapter helper ownership uncertainty"),
                ),
                patch.object(self.client, "_new_adapter", return_value=adapter),
                patch.object(module, "ApprovedRuntime", return_value=runtime),
                patch.object(Controller, "command") as command,
                self.assertRaises(KeyboardInterrupt) as result,
            ):
                self.client.connect(identity, "fixture")
            self.assertIs(result.exception, original)
            self.assertIs(original.adapter_owner, adapter)
            self.assertIs(original.runtime_owner, runtime)
            self.assertFalse(helper.closed)
            self.assertFalse(runtime.closed)
            if os.name == "nt":
                self.assertIsNotNone(self.client.journal.load(identity))
                self.assertIsNone(self.client.journal.load(identity).child)
                self.assertTrue(self.client.windows_networks.pending())
            else:
                self.assertIsNone(self.client.journal.load(identity))
            command.assert_not_called()
        finally:
            helper.close()
            if isinstance(adapter, WindowsAdapter):
                adapter.close()
            runtime.close()

    @unittest.skipIf(
        os.name == "nt",
        "Windows network policy is gated; historical composition remains Linux-only",
    )
    def test_adapter_only_dead_creator_recovery_retires_exact_model_device(self):
        import test_windows_adapter as adapter_tests

        identity = self.bound()
        model, factory = self.adapter_model(identity)
        child = GuardedProcess(
            [
                sys.executable,
                str(Path(__file__).with_name("windows_adapter_fixture.py")),
                "--creator",
                str(self.client.coordination),
                identity,
                "model-created",
            ]
        )
        try:
            adapter_tests.wait_ready(self.client.coordination / "fixture-ready.json", child)
            child.close()
            self.assertTrue(model.exists())
            if os.name == "nt":
                # This legacy standalone resource has no network baseline.
                # Product recovery must preserve it, before device operations.
                saved = self.client.adapters.load(identity)
                with (
                    patch.object(self.client, "_new_adapter") as attempted,
                    self.assertRaises(ClientError) as error,
                ):
                    self.client.recover(identity)
                self.assertEqual(error.exception.code, "windows_network_baseline_missing")
                attempted.assert_not_called()
                self.assertEqual(self.client.adapters.load(identity), saved)
                self.assertTrue(model.exists())
                self.network_verify.assert_not_called()
                # Explicit fixture-owner teardown of a disk-model resource;
                # this is not product network recovery or journal forgiveness.
                owned = factory(identity)
                owned.recover()
            else:
                with patch.object(self.client, "_new_adapter", side_effect=factory):
                    result = self.client.recover(identity)
                self.assertFalse(result["recovery_required"])
                self.assertFalse(result["adapter_recovery_required"])
            self.assertFalse(model.exists())
        finally:
            child.close()

    def test_cli_fixed_error_output_preserves_no_private_details(self):
        output = io.StringIO()
        with patch(
            "maskproxy_device.controller.Controller", side_effect=OSError("private sentinel")
        ):
            with contextlib.redirect_stderr(output):
                status = module.main(["status", "a" * 64])
        self.assertEqual(status, 1)
        self.assertNotIn("private sentinel", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["error"], "client_operation_failed")


class ManagerControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name == "nt" and not state_fixture.windows_environment_safe():
            raise unittest.SkipTest("Unsafe host fixture ancestors; no permission repair")
        from authorization_fixture import ManagerFixture

        cls.fixture_type = ManagerFixture
        ManagerFixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.fixture_type.stop()

    def test_real_http_enroll_owner_approval_and_revoke_keep_usage_and_key(self):
        fixture = self.fixture_type()
        with tempfile.TemporaryDirectory(prefix="mp-controller-http-") as temp:
            root = private_directory(Path(temp).resolve() / "private", create=True)
            key = FixtureKey()
            provider = Mock()
            provider.create.return_value = provider.open.return_value = key
            with (
                patch("maskproxy_device.controller.canonical_root", return_value=root),
                patch("maskproxy_device.controller.ProviderClient", return_value=provider),
                patch(
                    "maskproxy_device.controller.ControlClient",
                    side_effect=lambda *_a, **_k: fixture.control(),
                ),
            ):
                controller = Controller(initialize=True)
                value = controller.initialize(fixture.configuration, fixture.control().origin)
                identity = value["identity"]
                controller.enroll(identity)
                binding = controller.store.load(identity).binding
                self.assertIsNotNone(binding)
                fixture.unbind(binding)
                fixture.apply_fence_fixture()
                with self.assertRaises(ClientError) as result:
                    controller.enroll(identity)
                self.assertEqual(result.exception.code, "device_owner_approval_required")
                fixture.approve(value["fingerprint"])
                rebound = controller.enroll(identity)
                self.assertGreater(rebound["generation"], binding.generation)
                self.assertEqual(provider.create.call_count, 1)
                self.assertEqual(fixture.account(), fixture.before)
                fixture.revoke()
                with self.assertRaises(ClientError) as result:
                    controller.enroll(identity)
                self.assertEqual(result.exception.code, "certificate_revoked")

    def test_actual_cli_protected_init_open_enroll_and_optional_approved_hold(self):
        if not HARDWARE:
            self.skipTest("Supply --hardware for actual protected CLI; no software fallback")
        from maskproxy_device.keys import ProviderClient
        from maskproxy_device.state import identity_for

        fixture = self.fixture_type()
        with tempfile.TemporaryDirectory(prefix="mp-cli-hardware-") as temp:
            private = private_directory(Path(temp).resolve() / "private", create=True)
            profile = private / "shared.ovpn"
            profile.write_bytes(fixture.configuration)
            if os.name != "nt":
                profile.chmod(0o600)
            directory = private / "profiles"
            origin = fixture.control().origin
            _, identity = identity_for(origin, fixture.profile.device_id)
            entry = str(Path(module.__file__).parent)

            def cli(*args):
                fixture.ready()  # Synthetic trusted node readiness, no real tunnel.
                result = subprocess.run(
                    [sys.executable, entry, "--state-dir", str(directory), *args],
                    capture_output=True,
                    timeout=45,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                self.assertNotIn(b"PRIVATE KEY", result.stdout + result.stderr)
                return json.loads(result.stdout)

            alias = "maskproxy-device-v1-" + identity
            try:
                created = cli("init", "--profile", str(profile), "--origin", origin.value)
                self.assertEqual(created["identity"], identity)
                cli("open-key", identity)
                enrolled = cli("enroll", identity)
                self.assertIsNotNone(enrolled["binding_id"])
                self.assertEqual(cli("status", identity)["fingerprint"], created["fingerprint"])
                key = ProviderClient(None if os.name == "nt" else directory / "keys").open(alias)
                self.assertEqual(key.fingerprint, created["fingerprint"])
                self.assertTrue(key.export_rejected())
                self.assertEqual(fixture.account(), fixture.before)
                if ACTUAL_RUNTIME:
                    data = json.dumps(
                        dict(directory=str(directory), identity=identity, runtime=ACTUAL_RUNTIME)
                    ).encode()
                    result = subprocess.run(
                        [sys.executable, str(Path(__file__).resolve()), "--held-controller"],
                        input=data,
                        capture_output=True,
                        timeout=150,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                    self.assertEqual(
                        json.loads(result.stdout), dict(held=True, intent_cleared=True)
                    )
            finally:
                # Exact random alias only. Do not remove shared coordination locks.
                original = sys.exception()
                try:
                    key = ProviderClient(None if os.name == "nt" else directory / "keys").open(
                        alias
                    )
                except ClientError as error:
                    if error.code != "device_key_missing":
                        if original is None:
                            raise
                        original.add_note("Owned hardware test alias cleanup is pending: " + alias)
                else:
                    key.delete()


HARDWARE = False
ACTUAL_RUNTIME = None


def held_controller_fixture():
    """Actual approved child/peer; observation-only injected loop, no HOLD release."""
    from maskproxy_device.transport import decode_json

    data = decode_json(sys.stdin.buffer.read(8193), limit=8192)
    controller = Controller(data["directory"])
    held = False
    baseline = None
    if os.name == "nt":
        from test_windows_adapter import foreign_snapshot

        baseline = foreign_snapshot()

    def observe(_child, stream, _authorization, _emit):
        nonlocal held
        import time

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            for event in stream.receive():
                if event.kind == "hold":
                    if controller.adapters is not None:
                        from maskproxy_device.windows_adapter_native import NativeAdapters

                        record = controller.adapters.load(data["identity"])
                        if record is None or record.phase != "created":
                            raise AssertionError("HOLD has no durable owned adapter")
                        if NativeAdapters().query(record.instance)["guid"] != record.guid:
                            raise AssertionError("HOLD owned adapter identity differs")
                    held = True
                    raise KeyboardInterrupt
        raise AssertionError("Approved HOLD was not observed")

    with patch.object(Controller, "connection_loop", side_effect=observe):
        try:
            controller.connect(data["identity"], data["runtime"])
        except KeyboardInterrupt:
            pass
    if controller.status(data["identity"])["recovery_required"]:
        raise AssertionError("HOLD cleanup left pending resource ownership")
    if baseline is not None:
        if foreign_snapshot() != baseline:
            raise AssertionError("HOLD foreign adapter/route/DNS snapshot changed")
    print(
        json.dumps(
            dict(held=held, intent_cleared=controller.journal.load(data["identity"]) is None)
        )
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--held-controller"]:
        held_controller_fixture()
    else:
        import argparse

        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--hardware", action="store_true")
        parser.add_argument("--runtime")
        options, remaining = parser.parse_known_args()
        HARDWARE, ACTUAL_RUNTIME = options.hardware, options.runtime
        unittest.main(argv=[sys.argv[0], *remaining])
