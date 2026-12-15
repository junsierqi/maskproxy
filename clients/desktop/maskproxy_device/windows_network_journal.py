"""First/last Windows network intent, separate from v4 core/TAP ownership.

Only cooperating current controllers in the canonical per-user root are
serialized. Writer receipts and configured-state verification are independent.
No route/DNS setters, guessed baselines or unknown-Job same-boot recovery.
"""

import hashlib
import os
import re
import secrets
from dataclasses import asdict, dataclass

from . import windows_network_state
from .adapter_journal import AdapterJournal
from .errors import ClientError
from .private_storage import dpapi, present, private_directory
from .process_identity import (
    ProcessReference,
    boot_changed,
    boot_identity,
    process_identity,
    valid_boot,
    valid_record,
)
from .session_journal import SessionJournal
from .session_lock import SessionLock
from .state import MAX_PAYLOAD, _PrivateStore
from .transport import decode_json
from .vpn_process import GuardedProcess
from .vpn_process_windows import normal_job_closed
from .windows_adapter import WindowsAdapter
from .windows_adapter_native import valid_driver


def fail(code="invalid_windows_network_journal"):
    messages = {
        "invalid_windows_network_journal": "Windows network recovery state could not be verified.",
        "windows_network_journal_conflict": "Windows network recovery state changed; reload it.",
        "network_recovery_required": "A prior network session needs explicit verified recovery.",
        "windows_network_baseline_missing": (
            "The prior Windows network baseline is missing; automatic recovery is unavailable."
        ),
        "windows_writer_retirement_uncertain": (
            "Windows network writers remain uncertain; a verified host restart is required."
        ),
        "windows_network_owner_alive": "The previous Windows network controller is still running.",
        "windows_legacy_restart_required": (
            "Legacy Windows recovery needs a persisted observation followed by a verified restart."
        ),
        "windows_legacy_adapter_pending": (
            "Automatic legacy Windows adapter recovery is unsupported; state was preserved."
        ),
    }
    raise ClientError(code, messages[code]) from None


def _token(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{32}", value) is not None


@dataclass(frozen=True, slots=True)
class NetworkIntent:
    identity: str
    revision: int
    token: str
    controller: dict
    baseline: dict
    session_token: str | None
    adapter_link: dict | None
    recovery_owner: dict | None
    retirement: dict | None
    legacy_observed_boot: str | None = None


class WindowsNetworkJournal(_PrivateStore):
    filename = "windows-networks.sqlite3"
    application_id = 0x4D50574E

    @classmethod
    def open(cls, directory, sessions, adapters):
        root = private_directory(directory)
        name = hashlib.sha256(b"maskproxy-windows-network-database-v1").hexdigest()
        with SessionLock(root, name):
            return cls(root, sessions, adapters, initialize=not present(root / cls.filename))

    def __init__(self, directory, sessions, adapters, *, initialize=False):
        super().__init__(directory, initialize=initialize)
        if (
            not isinstance(sessions, SessionJournal)
            or not isinstance(adapters, AdapterJournal)
            or sessions.directory != self.directory
            or adapters.directory != self.directory
        ):
            fail()
        self.sessions, self.adapters = sessions, adapters
        self._token = self._child = self._child_identity = self._adapter = None
        self._recovery_token = self._recovery_adapter = None

    def _decode(self, identity, revision, blob):
        try:
            if (
                type(identity) is not str
                or re.fullmatch(r"[a-f0-9]{64}", identity) is None
                or type(revision) is not int
                or not 0 <= revision < 2**63
                or type(blob) is not bytes
                or not 0 < len(blob) <= MAX_PAYLOAD
            ):
                fail()
            raw = dpapi(blob, identity.encode(), decrypt=True) if os.name == "nt" else blob
            value = decode_json(raw, limit=MAX_PAYLOAD)
            if (
                set(value)
                != {
                    "v",
                    "revision",
                    "token",
                    "controller",
                    "baseline",
                    "session_token",
                    "adapter_link",
                    "recovery_owner",
                    "retirement",
                }
                | ({"legacy_observed_boot"} if value.get("v") == 2 else set())
                or type(value["v"]) is not int
                or value["v"] not in (1, 2)
                or type(value["revision"]) is not int
                or value["revision"] != revision
                or not _token(value["token"])
                or not valid_record(value["controller"])
                or (value["session_token"] is not None and not _token(value["session_token"]))
            ):
                fail()
            observed = value.setdefault("legacy_observed_boot", None)
            legacy = not value["controller"]["boot"].startswith("win-system-v1:")
            if observed is not None and (
                not legacy or not valid_boot(observed) or not observed.startswith("win-system-v1:")
            ):
                fail()
            value["baseline"] = windows_network_state.validate(value["baseline"])
            if value["baseline"]["boot"] != value["controller"]["boot"]:
                fail()
            recovery = value["recovery_owner"]
            if recovery is not None and (
                not valid_record(recovery)
                or recovery["owner"] != value["controller"]["owner"]
                or recovery["boot"] == value["controller"]["boot"]
                or (
                    legacy
                    and recovery["boot"].startswith("win-system-v1:")
                    and (observed is None or recovery["boot"] == observed)
                )
            ):
                fail()
            link = value["adapter_link"]
            if link is not None and (
                type(link) is not dict
                or set(link) != {"token", "instance", "driver", "controller"}
                or not _token(link["token"])
                or link["instance"] != "ROOT\\MASKPROXYTAP\\" + link["token"].upper()
                or not valid_driver(link["driver"])
                or not valid_record(link["controller"])
                or link["controller"]["owner"] != value["controller"]["owner"]
                or value["session_token"] is None
            ):
                fail()
            retirement = value["retirement"]
            if retirement is not None and (
                type(retirement) is not dict
                or set(retirement) != {"kind", "owner"}
                or retirement["kind"] not in {"normal", "after-boot"}
                or not valid_record(retirement["owner"])
                or (
                    retirement["kind"] == "normal"
                    and (retirement["owner"] != value["controller"] or recovery is not None)
                )
                or (
                    retirement["kind"] == "after-boot"
                    and (recovery is None or retirement["owner"] != recovery)
                )
            ):
                fail()
            return NetworkIntent(identity=identity, **{k: v for k, v in value.items() if k != "v"})
        except (ValueError, TypeError, KeyError, OSError, UnicodeError, ClientError):
            fail()

    def _current(self, connection, identity, expected=None):
        if type(identity) is not str or re.fullmatch(r"[a-f0-9]{64}", identity) is None:
            fail()
        row = connection.execute(
            "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
        ).fetchone()
        current = self._decode(identity, *row) if row is not None else None
        if expected is not None and current != expected:
            fail("windows_network_journal_conflict")
        return current

    def load(self, identity):
        with self._connection() as connection:
            return self._current(connection, identity)

    def pending(self):
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT identity,revision,payload FROM profiles LIMIT 129"
            ).fetchall()
            if len(rows) > 128:
                fail()
            for identity, revision, blob in rows:
                self._decode(identity, revision, blob)
            return bool(rows)

    def require_clear(self):
        if self.pending() or self.sessions.any_pending() or self.adapters.any_pending():
            fail("network_recovery_required")

    def begin(self, identity, baseline):
        if os.name != "nt":
            fail()
        baseline = windows_network_state.validate(baseline)
        controller = process_identity(os.getpid())
        if baseline["boot"] != controller["boot"] or controller["boot"] != boot_identity():
            fail()
        # Caller also holds the canonical network lease. This first marker
        # survives every subsequent core/adapter begin/affiliation crash cut.
        with self._connection() as connection:
            if connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]:
                fail("network_recovery_required")
            if self.sessions.any_pending() or self.adapters.any_pending():
                fail("network_recovery_required")
            value = dict(
                v=2,
                revision=0,
                token=secrets.token_hex(16),
                controller=controller,
                baseline=baseline,
                session_token=None,
                adapter_link=None,
                recovery_owner=None,
                retirement=None,
                legacy_observed_boot=None,
            )
            blob = self._encode(identity, value)
            result = self._decode(identity, 0, blob)
            connection.execute("INSERT INTO profiles VALUES (?,0,?)", (identity, blob))
        self._token = result.token
        self._child = self._child_identity = self._adapter = None
        return result

    def _update(self, intent, **changes):
        if not isinstance(intent, NetworkIntent) or not set(changes) <= {
            "session_token",
            "adapter_link",
            "recovery_owner",
            "retirement",
            "legacy_observed_boot",
        }:
            fail()
        if "legacy_observed_boot" in changes and (
            intent.legacy_observed_boot is not None
            or not self._legacy(intent)
            or changes["legacy_observed_boot"] != boot_identity()
        ):
            fail()
        with self._connection() as connection:
            self._current(connection, intent.identity, intent)
            value = asdict(intent)
            del value["identity"]
            value.update(changes, v=2, revision=intent.revision + 1)
            blob = self._encode(intent.identity, value)
            result = self._decode(intent.identity, value["revision"], blob)
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (result.revision, blob, intent.identity),
            )
        return result

    def _created(self, intent):
        if (
            not isinstance(intent, NetworkIntent)
            or self._token != intent.token
            or intent.controller != process_identity(os.getpid())
            or intent.recovery_owner is not None
        ):
            fail()

    def remember_child(self, intent, child):
        self._created(intent)
        if not isinstance(child, GuardedProcess) or self._child not in (None, child):
            fail()
        self._child = child
        # The actual owned process handle still pins this PID here.
        if child.pid is not None and not child.closed:
            self._child_identity = process_identity(child.pid)

    def remember_adapter(self, intent, adapter):
        self._created(intent)
        if (
            not isinstance(adapter, WindowsAdapter)
            or self._adapter not in (None, adapter)
            or adapter.identity != intent.identity
            or adapter.root != self.directory
        ):
            fail()
        self._adapter = adapter

    def bind_session(self, intent, session):
        self._created(intent)
        if (
            session != self.sessions.load(intent.identity)
            or session.controller != intent.controller
            or session.child is not None
            or session.network_guard is not None
            or session.helper_descendants is not True
            or intent.session_token is not None
        ):
            fail()
        return self._update(intent, session_token=session.token)

    def bind_adapter(self, intent, adapter, prepared):
        self._created(intent)
        if (
            adapter is not self._adapter
            or prepared != adapter.intent
            or prepared != self.adapters.load(intent.identity)
            or prepared.controller != intent.controller
            or prepared.phase != "prepared"
            or prepared.operation != ""
            or prepared.worker is not None
            or prepared.guid is not None
            or intent.session_token is None
            or intent.adapter_link is not None
        ):
            fail()
        return self._update(
            intent,
            adapter_link=dict(
                token=prepared.token,
                instance=prepared.instance,
                driver=prepared.driver,
                controller=prepared.controller,
            ),
        )

    def _related(self, intent):
        session, adapter = self.sessions.load(intent.identity), self.adapters.load(intent.identity)
        if session is not None:
            if self._legacy(intent) and (
                session.version != 4
                or session.pid_namespace is not None
                or session.network_guard is not None
                or session.helper_descendants is not True
            ):
                fail()
            if session.controller != intent.controller:
                fail()
            if intent.session_token is None:
                if session.child is not None or session.network_guard is not None:
                    fail()
            elif session.token != intent.session_token:
                fail()
        if adapter is not None:
            link = intent.adapter_link
            if link is None:
                # Only the explicit before-callback, before-any-input shape.
                if (
                    adapter.controller != intent.controller
                    or adapter.phase != "prepared"
                    or adapter.operation != ""
                    or adapter.worker is not None
                    or adapter.guid is not None
                ):
                    fail()
            elif (
                adapter.token != link["token"]
                or adapter.instance != link["instance"]
                or adapter.driver != link["driver"]
                or adapter.controller
                not in (intent.controller, intent.recovery_owner, link["controller"])
            ):
                fail()
        return session, adapter

    def retire(self, intent, child, adapter):
        """Creator-only receipt; no state equality can manufacture this proof."""
        self._created(intent)
        if child is not self._child or adapter is not self._adapter:
            fail()
        if child is not None and (
            child.closed is not True
            or not normal_job_closed(child.process)
            or self._child_identity is None
        ):
            fail("windows_writer_retirement_uncertain")
        if adapter is not None and adapter.network_writers_retired is not True:
            fail("windows_writer_retirement_uncertain")
        session, pending_adapter = self._related(intent)
        if pending_adapter is not None:
            fail("windows_writer_retirement_uncertain")
        if (
            session is not None
            and session.child is not None
            and (child is None or session.child != self._child_identity)
        ):
            fail()
        if intent.retirement is not None:
            return intent
        return self._update(
            intent,
            session_token=session.token if session is not None else intent.session_token,
            retirement=dict(kind="normal", owner=intent.controller),
        )

    @staticmethod
    def _legacy(intent):
        return not intent.controller["boot"].startswith("win-system-v1:")

    def _changed(self, intent):
        if not self._legacy(intent):
            return boot_changed(intent.controller["boot"], boot_identity())
        if self.adapters.any_pending():
            fail("windows_legacy_adapter_pending")
        if intent.legacy_observed_boot is None or not boot_changed(
            intent.legacy_observed_boot, boot_identity()
        ):
            fail("windows_legacy_restart_required")
        return True

    def _observe_legacy(self, intent):
        if not self._legacy(intent):
            return
        if self.adapters.any_pending():
            fail("windows_legacy_adapter_pending")
        self._related(intent)
        current = process_identity(os.getpid())
        if current["owner"] != intent.controller["owner"]:
            fail()
        # Commit the observation before refusing. No old PID access, session
        # deletion or network command is needed to observe the current epoch.
        if intent.legacy_observed_boot is None:
            self._update(intent, legacy_observed_boot=current["boot"])
            fail("windows_legacy_restart_required")
        self._changed(intent)

    def _gone(self, owner, intent):
        if not owner["boot"].startswith("win-system-v1:"):
            self._changed(intent)
            session, _adapter = self._related(intent)
            affiliated = [intent.controller, intent.recovery_owner]
            if intent.retirement is not None:
                affiliated.append(intent.retirement["owner"])
            if session is not None:
                affiliated.append(session.child)
            if not self._legacy(intent) or owner not in affiliated:
                fail()
            return
        if not boot_changed(owner["boot"], boot_identity()):
            with ProcessReference(owner["pid"]) as actual:
                if actual.identity is not None and (
                    actual.identity["boot"],
                    actual.identity["start"],
                ) == (owner["boot"], owner["start"]):
                    fail("windows_network_owner_alive")

    def authorize_session(self, sessions, session):
        """Typed same-root authorization; never an arbitrary Boolean bypass."""
        if os.name != "nt" or sessions is not self.sessions:
            fail()
        intent = self.load(session.identity)
        if intent is None:
            fail("windows_network_baseline_missing")
        expected, _ = self._related(intent)
        if expected != session:
            fail()
        if intent.retirement is not None:
            self._gone(intent.controller, intent)
            self._gone(intent.retirement["owner"], intent)
            if self.adapters.load(intent.identity) is not None:
                fail()
            if session.child is not None:
                # Contradictory live child is not killed to make a receipt true.
                self._gone(session.child, intent)
            return self._changed(intent)
        current = process_identity(os.getpid())
        if (
            self._recovery_token != intent.token
            or intent.recovery_owner != current
            or not self._changed(intent)
        ):
            fail("windows_writer_retirement_uncertain")
        return True

    def _finish(self, intent, *, recovering=False):
        if intent.retirement is None:
            fail("windows_writer_retirement_uncertain")
        current = process_identity(os.getpid())
        if not recovering:
            self._created(intent)
        elif intent.retirement["owner"] == current and self._recovery_token == intent.token:
            pass
        else:
            self._gone(intent.controller, intent)
            self._gone(intent.retirement["owner"], intent)
        if (
            self.sessions.load(intent.identity) is not None
            or self.adapters.load(intent.identity) is not None
        ):
            fail()
        # No DB lock is held across OS queries. The canonical lease excludes
        # current mutators and the following CAS rejects a changed saved row.
        windows_network_state.verify(intent.baseline, allow_new_boot=self._changed(intent))
        with self._connection() as connection:
            self._current(connection, intent.identity, intent)
            if (
                self.sessions.load(intent.identity) is not None
                or self.adapters.load(intent.identity) is not None
            ):
                fail()
            connection.execute("DELETE FROM profiles WHERE identity=?", (intent.identity,))
        self._token = self._child = self._child_identity = self._adapter = None
        self._recovery_token = self._recovery_adapter = None

    def complete(self, intent):
        self._finish(intent)

    def recover(self, identity, factory):
        intent = self.load(identity)
        if intent is None:
            if self.sessions.load(identity) is not None or self.adapters.load(identity) is not None:
                fail("windows_network_baseline_missing")
            return False
        self._observe_legacy(intent)
        self._gone(intent.controller, intent)
        if intent.retirement is not None:
            self._gone(intent.retirement["owner"], intent)
            _, adapter = self._related(intent)
            if adapter is not None:
                fail()
            self.sessions.recover(identity, windows_guard=self)
            self._finish(intent, recovering=True)
            return True
        actual_boot = boot_identity()
        if not self._changed(intent) or (
            intent.recovery_owner is not None
            # Legacy owners were already in the protected snapshot before its
            # observation barrier. New recovery owners need their own boot gap.
            and (
                not self._legacy(intent)
                or intent.recovery_owner["boot"].startswith("win-system-v1:")
            )
            and not boot_changed(intent.recovery_owner["boot"], actual_boot)
        ):
            fail("windows_writer_retirement_uncertain")
        session, adapter_record = self._related(intent)
        link = intent.adapter_link
        if adapter_record is not None:
            link = dict(
                token=adapter_record.token,
                instance=adapter_record.instance,
                driver=adapter_record.driver,
                controller=adapter_record.controller,
            )
        intent = self._update(
            intent,
            recovery_owner=process_identity(os.getpid()),
            session_token=session.token if session is not None else intent.session_token,
            adapter_link=link,
        )
        self._recovery_token = intent.token
        self.sessions.recover(identity, windows_guard=self)
        adapter = None
        try:
            if adapter_record is not None:
                adapter = factory(identity)
                if not isinstance(adapter, WindowsAdapter) or adapter.root != self.directory:
                    fail()
                self._recovery_adapter = adapter
                adapter.recover()
                if adapter.network_writers_retired is not True:
                    fail("windows_writer_retirement_uncertain")
            if self.sessions.load(identity) is not None or self.adapters.load(identity) is not None:
                fail()
            intent = self._update(
                intent, retirement=dict(kind="after-boot", owner=intent.recovery_owner)
            )
            self._finish(intent, recovering=True)
            return True
        except BaseException as error:
            if adapter is not None and not adapter.closed:
                error.adapter_owner = adapter
            raise
