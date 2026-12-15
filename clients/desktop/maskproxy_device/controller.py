"""Explicit foreground controller. No automatic enrollment, key recovery or redial."""

import argparse
import hashlib
import json
import os
import signal
import sys
import time
from pathlib import Path

from . import network_state, windows_network_state
from .authorization import AuthorizationSession
from .errors import ClientError
from .keys import ProviderClient, fingerprint
from .private_storage import WindowsSecurity, present, private_directory, private_file
from .profiles import MAX_PROFILE_BYTES, parse_profile
from .session_journal import SessionJournal
from .session_lock import SessionLock
from .state import StateStore
from .ticket_buffer import PreparedTickets
from .transport import ControlClient
from .vpn_management import ManagementListener
from .vpn_process import GuardedProcess
from .vpn_runtime import ApprovedRuntime
from .windows_adapter import WindowsAdapter
from .windows_network_journal import WindowsNetworkJournal
from .windows_tap_status import inspect_status as inspect_tap_status

NETWORK_LOCK_ID = hashlib.sha256(b"maskproxy-v1-linux-file-network-context").hexdigest()
WINDOWS_NETWORK_LOCK_ID = hashlib.sha256(b"maskproxy-v1-windows-network-context").hexdigest()


def fail(code="client_operation_failed"):
    messages = {
        "client_operation_failed": (
            "The client operation failed; inspect saved status before retrying."
        ),
        "key_recovery_required": (
            "Open the existing device key explicitly; it will not be recreated."
        ),
        "explicit_enrollment_required": "Enroll this device explicitly before connecting.",
        "vpn_startup_timeout": "The VPN did not establish an authorized connection in time.",
        "vpn_shutdown_timeout": "The VPN did not finish its normal shutdown in time.",
        "vpn_connection_ended": "The VPN connection ended; reconnect explicitly.",
        "unexpected_vpn_state": "The VPN reported an unexpected authorization state.",
        "network_session_busy": "Another protected VPN operation is using this network context.",
        "windows_network_policy_unavailable": (
            "The Windows VPN network path cannot satisfy the required recovery policy. "
            "Existing records are preserved."
        ),
    }
    raise ClientError(code, messages[code]) from None


def ensure_directory(path):
    return private_directory(path, create=not present(path))


def canonical_root():
    if os.name == "nt":
        home = WindowsSecurity(with_profile=True).profile
    elif sys.platform == "linux":
        import pwd

        home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    else:
        fail()
    if not home.is_absolute():
        fail()
    return ensure_directory(home / ".maskproxy-device")


def read_bounded(value, limit, *, stdin=False):
    try:
        if stdin and value == "-":
            data = sys.stdin.buffer.read(limit + 1)
            if not 0 < len(data) <= limit:
                fail()
            return data
        path = Path(value)
        private_directory(path.parent)
        private_file(path)
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if not 0 < len(data) <= limit:
            fail()
        return data
    except (OSError, ValueError, TypeError):
        fail()


def public_status(state):
    return dict(
        identity=state.identity,
        revision=state.revision,
        device_id=state.profile.device_id,
        fingerprint=fingerprint(state.public_key_pem) if state.public_key_pem else None,
        key_protection=state.key_protection or None,
        binding_id=state.binding.id if state.binding else None,
        generation=state.binding.generation if state.binding else None,
        hardware_attestation_verified=False,
    )


def require_network_policy():
    """No caller-controlled switch may activate the unintegrated Windows path."""
    if os.name == "nt":
        fail("windows_network_policy_unavailable")


class Controller:
    def __init__(self, directory=None, *, initialize=False):
        root = canonical_root()
        self.coordination = ensure_directory(root / "coordination")
        directory = Path(directory) if directory is not None else root / "profiles"
        self.directory = ensure_directory(directory) if initialize else private_directory(directory)
        self.keys = ensure_directory(self.directory / "keys")
        state_exists = present(self.directory / StateStore.filename)
        self.store = StateStore(self.directory, initialize=initialize and not state_exists)
        journal_exists = present(self.coordination / SessionJournal.filename)
        self.journal = SessionJournal(self.coordination, initialize=not journal_exists)
        self.adapters = WindowsAdapter.open_journal(self.coordination) if os.name == "nt" else None
        self.windows_networks = (
            WindowsNetworkJournal.open(self.coordination, self.journal, self.adapters)
            if os.name == "nt"
            else None
        )

    def _require_clear(self, identity):
        self.journal.require_clear(identity)
        if self.adapters is not None and self.adapters.load(identity) is not None:
            raise ClientError(
                "adapter_recovery_required",
                "A prior owned Windows adapter needs explicit recovery.",
            )

    def _network_lock(self):
        try:
            return SessionLock(
                self.coordination, WINDOWS_NETWORK_LOCK_ID if os.name == "nt" else NETWORK_LOCK_ID
            )
        except ClientError as error:
            if error.code == "session_busy":
                fail("network_session_busy")
            raise

    def _new_adapter(self, identity):
        return WindowsAdapter(self.coordination, identity) if self.adapters is not None else None

    def _provider(self):
        # CNG keys live in the current-user provider, never in a key directory.
        return ProviderClient(None if os.name == "nt" else self.keys)

    def _key(self, state):
        key = self._provider().open(state.alias)
        if not state.public_key_pem:
            fail("key_recovery_required")
        if fingerprint(key.public_key_pem) != fingerprint(state.public_key_pem):
            raise ClientError(
                "device_key_changed", "Device key changed; authorization was stopped."
            )
        return key

    def initialize(self, configuration, origin, *, ca_pem=None):
        profile = parse_profile(configuration)
        from .state import identity_for

        _, identity = identity_for(origin, profile.device_id)
        with SessionLock(self.coordination, identity):
            self._require_clear(identity)
            state = self.store.import_profile(profile, origin, ca_pem=ca_pem)
            if not state.fresh:
                return public_status(state)  # Never create again after a lost result.
            key = self._provider().create(state.alias)
            state = self.store.update(state, public_key_pem=key.public_key_pem)
            return public_status(state)

    def open_key(self, identity):
        with SessionLock(self.coordination, identity):
            self._require_clear(identity)
            state = self.store.load(identity)
            key = self._provider().open(state.alias)
            state = self.store.update(state, public_key_pem=key.public_key_pem)
            return public_status(state)

    def status(self, identity):
        result = public_status(self.store.load(identity))
        result["adapter_recovery_required"] = (
            self.adapters is not None and self.adapters.load(identity) is not None
        )
        result["network_recovery_required"] = (
            self.windows_networks.pending()
            or self.journal.any_pending()
            or self.windows_networks.adapters.any_pending()
            if self.windows_networks is not None
            else self.journal.network_pending()
        )
        result["recovery_required"] = (
            self.journal.load(identity) is not None
            or result["adapter_recovery_required"]
            or result["network_recovery_required"]
        )
        return result

    def enroll(self, identity, *, label="Desktop"):
        with SessionLock(self.coordination, identity):
            self._require_clear(identity)
            state = self.store.load(identity)
            key = self._key(state)
            control = ControlClient(state.origin, ca_pem=state.ca_pem)
            authorization = AuthorizationSession(state.profile, key, control, label=label)
            binding = authorization.enroll()
            state = self.store.update(state, binding=binding)
            return public_status(state)

    def recover(self, identity):
        require_network_policy()
        with self._network_lock(), SessionLock(self.coordination, identity):
            if self.windows_networks is not None:
                self.windows_networks.recover(identity, self._new_adapter)
                return self.status(identity)
            self.journal.recover(identity)
            adapter = self._new_adapter(identity)
            if adapter is not None:
                adapter.recover()
            return self.status(identity)

    @staticmethod
    def command(runtime, listener, adapter=None):
        return [
            str(runtime.executable),
            "--config",
            "stdin",
            "--disable-dco",
            "--script-security",
            "1",
            *(["--dns-updown", "force"] if os.name != "nt" else []),
            "--auth-user-pass",
            "--auth-nocache",
            *(["--dev-node", adapter.guid] if adapter is not None else []),
            *listener.arguments,
        ]

    @staticmethod
    def connection_loop(child, stream, tickets, emit):
        deadline = time.monotonic() + 30
        connected, authenticated, hold_due = False, False, None
        auth_requested = False
        auth_deadline = None
        while True:
            if child.poll() is not None:
                fail("vpn_connection_ended")
            now = time.monotonic()
            tickets.poll()
            if not connected and now >= deadline:
                fail("vpn_startup_timeout")
            if auth_requested and now >= auth_deadline:
                fail("vpn_startup_timeout")
            if hold_due is not None and now >= hold_due:
                stream.hold_release()
                hold_due = None
            for event in stream.receive(timeout=0.1):
                if event.kind == "hold":
                    hold_due = time.monotonic() + event.delay
                elif event.kind == "auth":
                    authenticated = False
                    auth_requested = True
                    auth_deadline = min(deadline, now + 30) if not connected else now + 30
                elif event.kind == "connected":
                    if not authenticated:
                        fail("unexpected_vpn_state")
                    if not connected:
                        emit("connected")
                    connected = True
                elif event.kind == "reconnecting":
                    if connected:
                        deadline = time.monotonic() + 30
                        emit("reconnecting")
                    connected, authenticated = False, False
                    auth_requested = False
                    tickets.invalidate()
                elif event.kind == "exiting":
                    fail("vpn_connection_ended")
                else:
                    fail("unexpected_vpn_state")
            if auth_requested:
                ticket = tickets.take()
                if ticket is not None:
                    stream.credentials(ticket)
                    authenticated, auth_requested = True, False

    @staticmethod
    def stop_core(child, stream, *, require_receipt=False):
        """Offer bounded engine teardown, then retire the exact whole owner."""
        error = None
        try:
            if require_receipt and stream is not None and stream.failed is not True:
                deadline = time.monotonic() + 5
                stream.begin_shutdown(send_signal=child.poll() is None)
                stream.drain_shutdown(deadline)
                while child.poll() is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        fail("vpn_shutdown_timeout")
                    time.sleep(min(0.01, remaining))
                stream.final_exit = child.poll()
            elif stream is not None and child.poll() is None:
                try:
                    stream.request_stop()
                except BaseException as failure:
                    error = failure
                    # Management-client EOF also requests normal engine teardown.
                    # A terminal channel must never resume authorization commands.
                    try:
                        stream.close()
                    except BaseException:
                        error.add_note("Owned VPN management channel closure failed.")
                deadline = time.monotonic() + 5
                while child.poll() is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        fail("vpn_shutdown_timeout")
                    time.sleep(min(0.01, remaining))
        except BaseException as failure:
            if error is None:
                error = failure
            else:
                error.add_note("Normal VPN exit observation failed.")
        # Even normal leader exit does not prove a Windows Job has no members.
        try:
            child.close()
        except BaseException as failure:
            if error is None:
                error = failure
            else:
                error.add_note("Owned VPN cleanup remains uncertain.")
        if error is not None:
            if not child.closed:
                error.cleanup_owner = child
            raise error

    def connect(self, identity, runtime_path, *, emit=lambda _event: None):
        require_network_policy()
        with self._network_lock(), SessionLock(self.coordination, identity):
            self._require_clear(identity)
            if self.windows_networks is not None:
                self.windows_networks.require_clear()
            else:
                self.journal.require_network_clear()
            state = self.store.load(identity)
            if state.binding is None:
                fail("explicit_enrollment_required")
            key = self._key(state)
            authorization = AuthorizationSession(
                state.profile,
                key,
                ControlClient(state.origin, ca_pem=state.ca_pem),
                label=state.binding.label,
                binding=state.binding,
            )
            runtime = listener = child = stream = intent = tickets = adapter = None
            windows_intent = None
            service_backend = False
            error = None
            try:
                runtime = ApprovedRuntime(runtime_path)
                capability = runtime.require_network_support()
                if os.name == "nt":
                    baseline = windows_network_state.capture()
                    windows_intent = self.windows_networks.begin(identity, baseline)
                    intent = self.journal.begin(identity, helper_descendants=True)
                    windows_intent = self.windows_networks.bind_session(windows_intent, intent)
                elif capability == "systemd-resolved":
                    baseline = network_state.capture(allow_resolved=True)
                else:
                    baseline = network_state.capture()
                service_backend = (
                    baseline is not None and baseline["backend"] == "linux-systemd-resolved"
                )
                adapter = self._new_adapter(identity)
                if adapter is not None:
                    if windows_intent is not None:
                        self.windows_networks.remember_adapter(windows_intent, adapter)

                        def before_mutation(prepared):
                            nonlocal windows_intent
                            windows_intent = self.windows_networks.bind_adapter(
                                windows_intent, adapter, prepared
                            )

                        adapter.create(before_mutation=before_mutation)
                    else:
                        adapter.create()
                listener = ManagementListener(self.coordination, binding=state.binding)
                if windows_intent is None:
                    intent = self.journal.begin(identity, network_baseline=baseline)
                try:
                    child = GuardedProcess(self.command(runtime, listener, adapter))
                except BaseException as failure:
                    # Only this constructor can supply a pending VPN core.
                    # Adapter/runtime helper owners have independent lifetimes.
                    owner = getattr(failure, "cleanup_owner", None)
                    if owner is not None and isinstance(owner, GuardedProcess):
                        child = owner
                        if windows_intent is not None:
                            try:
                                self.windows_networks.remember_child(windows_intent, child)
                            except BaseException:
                                failure.add_note(
                                    "Owned Windows core affiliation remains uncertain."
                                )
                    raise
                if windows_intent is not None:
                    self.windows_networks.remember_child(windows_intent, child)
                intent = self.journal.attach(intent, child)
                if os.name != "nt":
                    intent = self.journal.arm(intent)
                child.write_input(state.profile.configuration().encode("ascii"))
                stream = listener.accept(child)
                if os.name != "nt":
                    stream.enable_dns_results()
                    stream.retirement_required = service_backend
                tickets = PreparedTickets(authorization)
                tickets.start()
                emit("starting")
                self.connection_loop(child, stream, tickets, emit)
            except BaseException as failure:
                error = failure
                if adapter is None:
                    adapter = getattr(error, "adapter_owner", None)
                retained_runtime = getattr(error, "runtime_owner", None)
                if (
                    runtime is None
                    and retained_runtime is not None
                    and isinstance(retained_runtime, ApprovedRuntime)
                ):
                    runtime = retained_runtime
            # Preserve the first failure while attempting every safe owned cleanup.
            if child is not None:
                try:
                    if service_backend:
                        self.stop_core(child, stream, require_receipt=True)
                    else:
                        self.stop_core(child, stream)
                except BaseException as failure:
                    if error is None:
                        error = failure
                    else:
                        error.add_note("Normal or forced VPN shutdown raised an error.")
                    if not child.closed:
                        error.cleanup_owner = child
            if tickets is not None:
                try:
                    tickets.close()
                except BaseException as failure:
                    if error is None:
                        error = failure
                    elif error is not failure:
                        error.add_note("Device authorization preparation cleanup raised an error.")
                    if not tickets.closed or tickets.uncertain:
                        error.ticket_owner = tickets
                if tickets.uncertain and error is not None:
                    error.ticket_owner = tickets
            for resource in (stream, listener):
                if resource is not None:
                    try:
                        resource.close()
                    except BaseException as failure:
                        if error is None:
                            error = failure
                        else:
                            error.add_note("Private control channel cleanup raised an error.")
            if adapter is not None:
                if (child is None or child.closed) and (tickets is None or tickets.closed):
                    try:
                        adapter.close()
                    except BaseException as failure:
                        if error is None:
                            error = failure
                        elif error is not failure:
                            error.add_note("Owned Windows adapter cleanup remains pending.")
                if not adapter.closed:
                    error.adapter_owner = adapter
            if runtime is not None:
                if (tickets is not None and not tickets.closed) or (
                    adapter is not None and not adapter.closed
                ):
                    error.runtime_owner = runtime
                elif error is not None:
                    runtime._cleanup_error(error)
                else:
                    try:
                        runtime.close()
                    except BaseException as failure:
                        error = failure
                        if not runtime.closed:
                            error.runtime_owner = runtime
            if (
                (intent is not None or windows_intent is not None)
                and (child is None or child.closed)
                and (tickets is None or (tickets.closed and not tickets.uncertain))
                and (adapter is None or adapter.closed)
            ):
                try:
                    if windows_intent is not None:
                        windows_intent = self.windows_networks.retire(
                            windows_intent, child, adapter
                        )
                        if intent is not None:
                            self.journal.complete(intent, child)
                        self.windows_networks.complete(windows_intent)
                    elif (
                        os.name != "nt"
                        and intent.network_guard is not None
                        and intent.network_guard["armed"]
                        and child is not None
                    ):
                        intent = self.journal.retire_network(intent, child, stream)
                        self.journal.complete(intent, child)
                    else:
                        self.journal.complete(intent, child)
                except BaseException as failure:
                    if error is None:
                        error = failure
                    else:
                        error.add_note(
                            "Connection intent remains pending; explicit recovery is required."
                        )
                    pending = getattr(failure, "cleanup_owner", None)
                    if pending is not None:
                        error.network_cleanup_owner = pending
            if error is not None:
                raise error
            emit("stopped")


def main(argv=None):
    parser = argparse.ArgumentParser(description="MaskProxy explicit protected-device client")
    parser.add_argument(
        "--state-dir", help="Private profile state directory; coordination stays per-user"
    )
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser(
        "tap-status", help="Inspect historical Windows TAP installation without changes"
    )
    initialize = commands.add_parser(
        "init", help="Import and explicitly create one fresh protected key"
    )
    initialize.add_argument("--profile", required=True, help="Private absolute file or - for stdin")
    initialize.add_argument(
        "--origin", required=True, help="Trusted portal origin supplied separately"
    )
    initialize.add_argument("--portal-ca", help="Separately trusted portal CA file")
    for operation in ("status", "open-key", "enroll", "connect", "recover"):
        command = commands.add_parser(operation)
        command.add_argument("identity", help="Public identity returned by init")
        if operation == "enroll":
            command.add_argument("--label", default="Desktop")
        if operation == "connect":
            command.add_argument("--runtime", required=True, help="Explicit approved runtime path")
    args = parser.parse_args(argv)
    previous = signal.getsignal(signal.SIGTERM)

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        if args.operation in ("connect", "recover"):
            require_network_policy()
        if args.operation == "tap-status":
            if args.state_dir is not None:
                raise ClientError(
                    "invalid_tap_status",
                    "TAP status uses only the current token's canonical profile.",
                )
            print(json.dumps(inspect_tap_status(), allow_nan=False), flush=True)
            return 0
        controller = Controller(args.state_dir, initialize=args.operation == "init")
        if args.operation == "init":
            ca = read_bounded(args.portal_ca, 16384).decode("ascii") if args.portal_ca else None
            result = controller.initialize(
                read_bounded(args.profile, MAX_PROFILE_BYTES, stdin=True), args.origin, ca_pem=ca
            )
        elif args.operation == "connect":
            controller.connect(
                args.identity,
                args.runtime,
                emit=lambda event: print(json.dumps(dict(event=event)), flush=True),
            )
            result = dict(event="stopped")
        elif args.operation == "enroll":
            result = controller.enroll(args.identity, label=args.label)
        elif args.operation == "open-key":
            result = controller.open_key(args.identity)
        else:
            result = getattr(controller, args.operation)(args.identity)
        print(json.dumps(result), flush=True)
        return 0
    except KeyboardInterrupt:
        print(
            json.dumps(
                dict(
                    error="client_cancelled",
                    message="Client stopped; inspect saved status before retrying.",
                )
            ),
            file=sys.stderr,
        )
        return 130
    except ClientError as error:
        print(json.dumps(dict(error=error.code, message=str(error))), file=sys.stderr)
        return 1
    except Exception:
        print(
            json.dumps(
                dict(
                    error="client_operation_failed",
                    message="The client operation failed; inspect saved status before retrying.",
                )
            ),
            file=sys.stderr,
        )
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
