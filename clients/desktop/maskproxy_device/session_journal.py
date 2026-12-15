"""Strict durable pre-spawn intent; only explicit verified recovery clears leftovers."""

import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from . import network_state
from .errors import ClientError
from .private_storage import dpapi
from .process_identity import (
    ProcessReference,
    boot_changed,
    boot_identity,
    process_identity,
    terminate_record,
    valid_record,
)
from .state import MAX_PAYLOAD, _PrivateStore
from .transport import decode_json
from .vpn_process import GuardedProcess


def fail(code="invalid_session_journal"):
    messages = {
        "invalid_session_journal": "The saved client session could not be verified.",
        "session_recovery_required": (
            "A prior connection needs explicit recovery before this operation."
        ),
        "session_spawn_uncertain": (
            "A prior startup has no confirmed child identity; verified host restart is required."
        ),
        "session_owner_alive": "The prior connection controller is still running.",
        "session_journal_conflict": "The saved client session changed; reload it before recovery.",
        "session_descendants_uncertain": (
            "Restart the host before recovering this interrupted connection."
        ),
        "network_recovery_required": "A prior network session needs explicit verified recovery.",
        "session_network_baseline_missing": (
            "The prior network baseline is missing; automatic recovery is unavailable."
        ),
        "session_process_context_changed": (
            "The saved process namespace cannot be safely recovered in this context."
        ),
        "session_dns_retirement_uncertain": (
            "DNS writers have not been confirmed retired; recovery remains required."
        ),
    }
    raise ClientError(code, messages[code]) from None


@dataclass(frozen=True, slots=True)
class Intent:
    identity: str
    revision: int
    token: str
    controller: dict
    child: dict | None
    helper_descendants: bool = False
    network_guard: dict | None = None
    legacy_network: bool = False
    pid_namespace: list | None = None
    version: int = 3


def pid_namespace():
    if os.name == "nt":
        return None
    info = Path("/proc/self/ns/pid").stat()
    if os.readlink("/proc/self") != str(os.getpid()):
        fail("session_process_context_changed")
    return [info.st_dev, info.st_ino]


def require_group_empty(pid, *, wait=0):
    """Read-only existence test; never signal a saved/recycled group."""
    if type(pid) is not int or not 1 < pid < 2**31:
        fail()
    deadline = time.monotonic() + wait
    while True:
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
        except OSError:
            fail("session_dns_retirement_uncertain")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            fail("session_dns_retirement_uncertain")
        time.sleep(min(0.01, remaining))


class SessionJournal(_PrivateStore):
    filename = "sessions.sqlite3"
    application_id = 0x4D505331

    def _decode(self, identity, revision, data):
        try:
            if not isinstance(identity, str) or not re.fullmatch("[a-f0-9]{64}", identity):
                fail()
            if type(revision) is not int or not 0 <= revision < 2**63:
                fail()
            if not isinstance(data, bytes) or not 0 < len(data) <= MAX_PAYLOAD:
                fail()
            raw = dpapi(data, identity.encode(), decrypt=True) if os.name == "nt" else data
            value = decode_json(raw, limit=MAX_PAYLOAD)
            version = value.get("v")
            fields = {"v", "revision", "token", "controller", "child"}
            if version in (2, 3, 4):
                fields.add("helper_descendants")
            if version in (3, 4):
                fields.add("network_guard")
            if version == 4:
                fields.add("pid_namespace")
            if (
                set(value) != fields
                or type(value["v"]) is not int
                or value["v"] not in (1, 2, 3, 4)
                or (value["v"] >= 2 and type(value["helper_descendants"]) is not bool)
                or type(value["revision"]) is not int
                or value["revision"] != revision
                or not isinstance(value["token"], str)
                or not re.fullmatch("[a-f0-9]{32}", value["token"])
                or not valid_record(value["controller"])
                or (
                    value["child"] is not None
                    and (
                        not valid_record(value["child"])
                        or value["child"]["boot"] != value["controller"]["boot"]
                        or value["child"]["owner"] != value["controller"]["owner"]
                        or value["child"]["pid"] == value["controller"]["pid"]
                    )
                )
            ):
                fail()
            scope = value.get("pid_namespace")
            if version == 4 and (
                (os.name == "nt" and scope is not None)
                or (
                    os.name != "nt"
                    and (
                        type(scope) is not list
                        or len(scope) != 2
                        or any(type(n) is not int or not 0 < n < 2**63 for n in scope)
                    )
                )
            ):
                fail()
            guard = value["network_guard"] if version >= 3 else None
            if guard is not None:
                if (
                    type(guard) is not dict
                    or set(guard)
                    != (
                        {"baseline", "armed", "retirement"}
                        if version == 4
                        else {"baseline", "armed"}
                    )
                    or type(guard["armed"]) is not bool
                    or (guard["armed"] and value["child"] is None)
                    or (
                        version == 4
                        and (
                            guard["retirement"]
                            not in (None, "file-group-empty", "dns-down-eof", "held-before-network")
                            or (guard["retirement"] is not None and not guard["armed"])
                        )
                    )
                ):
                    fail()
                try:
                    guard = dict(
                        baseline=network_state.validate(guard["baseline"]), armed=guard["armed"]
                    ) | (dict(retirement=guard["retirement"]) if version == 4 else {})
                    if version == 4:
                        baseline = guard["baseline"]
                        if baseline["v"] == 2 and baseline["namespaces"]["pid"] != scope:
                            fail()
                        if (
                            baseline["backend"] != "linux-regular-file"
                            and guard["retirement"] == "file-group-empty"
                        ):
                            fail()
                except ClientError:
                    fail()
            return Intent(
                identity,
                revision,
                value["token"],
                value["controller"],
                value["child"],
                value["helper_descendants"] if value["v"] >= 2 else os.name == "nt",
                guard,
                version < 3,
                scope,
                version,
            )
        except (OSError, ValueError, TypeError, KeyError, UnicodeError):
            fail()

    def _current(self, connection, identity, expected=None):
        if not isinstance(identity, str) or not re.fullmatch("[a-f0-9]{64}", identity):
            fail()
        row = connection.execute(
            "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
        ).fetchone()
        current = self._decode(identity, *row) if row is not None else None
        if expected is not None and current != expected:
            fail("session_journal_conflict")
        return current

    def load(self, identity):
        with self._connection() as connection:
            return self._current(connection, identity)

    def require_clear(self, identity):
        if self.load(identity) is not None:
            fail("session_recovery_required")

    def _network_pending(self, connection):
        rows = connection.execute(
            "SELECT identity,revision,payload FROM profiles LIMIT 129"
        ).fetchall()
        if len(rows) > 128:
            fail()
        pending = False
        for identity, revision, data in rows:
            current = self._decode(identity, revision, data)
            pending |= current.legacy_network or current.network_guard is not None
        return pending

    def network_pending(self):
        with self._connection() as connection:
            return self._network_pending(connection)

    def any_pending(self):
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT identity,revision,payload FROM profiles LIMIT 129"
            ).fetchall()
            if len(rows) > 128:
                fail()
            for identity, revision, data in rows:
                self._decode(identity, revision, data)
            return bool(rows)

    def require_network_clear(self):
        if self.network_pending():
            fail("network_recovery_required")

    def begin(self, identity, *, helper_descendants=False, network_baseline=None):
        if type(helper_descendants) is not bool:
            fail()
        guard = (
            dict(baseline=network_state.validate(network_baseline), armed=False, retirement=None)
            if network_baseline is not None
            else None
        )
        controller = process_identity(os.getpid())
        with self._connection() as connection:
            if self._current(connection, identity) is not None:
                fail("session_recovery_required")
            if guard is not None and self._network_pending(connection):
                fail("network_recovery_required")
            if connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] >= 128:
                fail()
            value = dict(
                v=4,
                revision=0,
                token=secrets.token_hex(16),
                controller=controller,
                child=None,
                helper_descendants=helper_descendants,
                network_guard=guard,
                pid_namespace=pid_namespace(),
            )
            blob = self._encode(identity, value)
            intent = self._decode(identity, 0, blob)
            connection.execute("INSERT INTO profiles VALUES (?,0,?)", (identity, blob))
        return intent

    def attach(self, intent, child):
        if (
            not isinstance(intent, Intent)
            or intent.version != 4
            or not isinstance(child, GuardedProcess)
            or child.closing
            or child.closed
        ):
            fail()
        identity = process_identity(child.pid)
        if os.name != "nt" and intent.network_guard is not None:
            if (
                pid_namespace() != intent.pid_namespace
                or os.getpgid(child.pid) != child.pid
                or os.getsid(child.pid) != child.pid
            ):
                fail("session_process_context_changed")
        with self._connection() as connection:
            current = self._current(connection, intent.identity, intent)
            if current.child is not None or current.controller != process_identity(os.getpid()):
                fail()
            if current.legacy_network and os.name != "nt":
                fail("session_network_baseline_missing")
            value = dict(
                v=4,
                revision=current.revision + 1,
                token=current.token,
                controller=current.controller,
                child=identity,
                helper_descendants=current.helper_descendants,
                network_guard=current.network_guard,
                pid_namespace=current.pid_namespace,
            )
            blob = self._encode(intent.identity, value)
            result = self._decode(intent.identity, current.revision + 1, blob)
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (result.revision, blob, intent.identity),
            )
        return result

    def arm(self, intent):
        """Commit the possibility of network effects before configuration EOF."""
        if not isinstance(intent, Intent) or intent.version != 4:
            fail()
        with self._connection() as connection:
            current = self._current(connection, intent.identity, intent)
            if (
                current.controller != process_identity(os.getpid())
                or current.child is None
                or current.legacy_network
                or current.network_guard is None
                or current.network_guard["armed"]
            ):
                fail()
            value = dict(
                v=4,
                revision=current.revision + 1,
                token=current.token,
                controller=current.controller,
                child=current.child,
                helper_descendants=current.helper_descendants,
                network_guard=dict(
                    baseline=current.network_guard["baseline"], armed=True, retirement=None
                ),
                pid_namespace=current.pid_namespace,
            )
            blob = self._encode(intent.identity, value)
            result = self._decode(intent.identity, current.revision + 1, blob)
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (result.revision, blob, intent.identity),
            )
        return result

    @staticmethod
    def _verify_network(intent, *, boot_changed=False):
        if intent.legacy_network and os.name != "nt":
            fail("session_network_baseline_missing")
        if intent.network_guard is not None and intent.network_guard["armed"]:
            network_state.verify(intent.network_guard["baseline"], allow_new_namespace=boot_changed)

    def retire_network(self, intent, child, stream=None):
        """Creator-only durable receipt after all owned mutators are closed."""
        if (
            not isinstance(intent, Intent)
            or not isinstance(child, GuardedProcess)
            or not child.closed
        ):
            fail()
        with self._connection() as connection:
            current = self._current(connection, intent.identity, intent)
            if (
                current.version != 4
                or current.controller != process_identity(os.getpid())
                or current.pid_namespace != pid_namespace()
                or current.child is None
                or current.child["pid"] != child.pid
                or current.network_guard is None
                or not current.network_guard["armed"]
            ):
                fail()
            guard = current.network_guard
            if guard["retirement"] is not None:
                return current
            require_group_empty(child.pid, wait=1)
            if guard["baseline"]["backend"] == "linux-regular-file":
                receipt = "file-group-empty"
            else:
                from .vpn_management import _ManagementStream

                if not isinstance(stream, _ManagementStream):
                    fail("session_dns_retirement_uncertain")
                receipt = stream.shutdown_receipt()
                if receipt is None:
                    fail("session_dns_retirement_uncertain")
            value = dict(
                v=4,
                revision=current.revision + 1,
                token=current.token,
                controller=current.controller,
                child=current.child,
                helper_descendants=current.helper_descendants,
                pid_namespace=current.pid_namespace,
                network_guard=dict(guard, retirement=receipt),
            )
            blob = self._encode(intent.identity, value)
            result = self._decode(intent.identity, current.revision + 1, blob)
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (result.revision, blob, intent.identity),
            )
        return result

    def complete(self, intent, child=None):
        """Only the live creating controller can attest its own completed cleanup.

        child=None is reserved for a startup which never returned an owned child
        and whose constructor reported no pending cleanup owner. Recovery never
        uses this path; it independently proves the stored OS identity is gone.
        """
        if not isinstance(intent, Intent):
            fail()
        if child is not None and (not isinstance(child, GuardedProcess) or not child.closed):
            fail()
        with self._connection() as connection:
            current = self._current(connection, intent.identity, intent)
            if current.controller != process_identity(os.getpid()):
                fail()
            if current.child is not None and (child is None or child.pid != current.child["pid"]):
                fail()
            if (
                os.name != "nt"
                and current.network_guard is not None
                and current.network_guard["armed"]
                and current.version == 4
                and current.network_guard["retirement"] is None
            ):
                fail("session_dns_retirement_uncertain")
            self._verify_network(current)
            connection.execute("DELETE FROM profiles WHERE identity=?", (intent.identity,))

    def recover(self, identity, *, windows_guard=None):
        # Caller holds the same canonical SessionLock used by every CLI operation.
        intent = self.load(identity)
        if intent is None:
            return False
        guarded = False
        if windows_guard is not None:
            from .windows_network_journal import WindowsNetworkJournal

            if os.name != "nt" or not isinstance(windows_guard, WindowsNetworkJournal):
                fail()
            changed_boot = windows_guard.authorize_session(self, intent)
            if type(changed_boot) is not bool:
                fail()
            guarded = True
        else:
            changed_boot = boot_changed(intent.controller["boot"], boot_identity())
        if not changed_boot:
            if os.name != "nt":
                if intent.version != 4 or intent.pid_namespace != pid_namespace():
                    fail("session_process_context_changed")
                if intent.network_guard is not None:
                    expected = intent.network_guard["baseline"]["namespaces"]
                    actual = network_state.namespaces(include_pid=True)
                    if any(actual[k] != v for k, v in expected.items()):
                        fail("session_process_context_changed")
            with ProcessReference(intent.controller["pid"]) as owner:
                if owner.identity is not None and (
                    owner.identity["boot"],
                    owner.identity["start"],
                ) == (intent.controller["boot"], intent.controller["start"]):
                    fail("session_owner_alive")
            if intent.child is None and not guarded:
                fail("session_spawn_uncertain")
            if not guarded:
                terminate_record(intent.child)
            if intent.helper_descendants and not guarded:
                # The creating controller's unnamed Job handle is gone. Exact
                # leader death cannot prove every contained helper has retired.
                fail("session_descendants_uncertain")
            if (
                os.name != "nt"
                and intent.network_guard is not None
                and intent.network_guard["armed"]
            ):
                if intent.network_guard["retirement"] is None:
                    if intent.network_guard["baseline"]["backend"] != "linux-regular-file":
                        fail("session_dns_retirement_uncertain")
                    require_group_empty(intent.child["pid"])
        with self._connection() as connection:
            self._current(connection, identity, intent)
            self._verify_network(intent, boot_changed=changed_boot)
            connection.execute("DELETE FROM profiles WHERE identity=?", (identity,))
        return True
