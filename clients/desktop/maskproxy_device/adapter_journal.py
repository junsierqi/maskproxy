"""Separate bounded resource intent; a saved TAP ID is not device authentication."""

import os
import re
import secrets
from dataclasses import asdict, dataclass

from .errors import ClientError
from .private_storage import dpapi
from .process_identity import process_identity, valid_record
from .state import MAX_PAYLOAD, _PrivateStore
from .transport import decode_json
from .vpn_process import GuardedProcess
from .windows_adapter_native import canonical_guid, valid_driver, valid_instance


def fail(code="invalid_adapter_journal"):
    raise ClientError(
        code,
        {
            "invalid_adapter_journal": "Windows adapter recovery state could not be verified.",
            "adapter_recovery_required": "A prior owned Windows adapter needs explicit recovery.",
            "adapter_journal_conflict": "Windows adapter recovery state changed; reload it.",
        }[code],
    ) from None


@dataclass(frozen=True, slots=True)
class AdapterIntent:
    identity: str
    revision: int
    token: str
    controller: dict
    instance: str
    driver: dict
    guid: str | None
    phase: str
    worker: dict | None
    operation: str
    nonce: str
    reboot_boot: str


class AdapterJournal(_PrivateStore):
    filename = "adapters.sqlite3"
    application_id = 0x4D504131

    def _decode(self, identity, revision, blob):
        try:
            if not isinstance(identity, str) or not re.fullmatch("[a-f0-9]{64}", identity):
                fail()
            if type(revision) is not int or not 0 <= revision < 2**63:
                fail()
            if not isinstance(blob, bytes) or not 0 < len(blob) <= MAX_PAYLOAD:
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
                    "instance",
                    "driver",
                    "guid",
                    "phase",
                    "worker",
                    "operation",
                    "nonce",
                    "reboot_boot",
                }
                or type(value["v"]) is not int
                or value["v"] != 1
                or type(value["revision"]) is not int
                or value["revision"] != revision
                or not isinstance(value["token"], str)
                or re.fullmatch("[a-f0-9]{32}", value["token"]) is None
                or value["instance"] != "ROOT\\MASKPROXYTAP\\" + value["token"].upper()
                or not valid_instance(value["instance"])
                or not valid_record(value["controller"])
                or not valid_driver(value["driver"])
                or value["phase"] not in ("prepared", "created", "retiring")
                or value["operation"] not in ("", "create", "remove")
                or not isinstance(value["nonce"], str)
                or (
                    re.fullmatch("[a-f0-9]{32}", value["nonce"]) is None
                    if value["operation"]
                    else value["nonce"] != ""
                )
                or (
                    value["phase"] == "created"
                    and (value["guid"] is None or value["operation"] != "")
                )
                or (value["operation"] == "create" and value["phase"] != "prepared")
                or (value["operation"] == "remove" and value["phase"] != "retiring")
                or (
                    value["reboot_boot"] != ""
                    and value["reboot_boot"] != value["controller"]["boot"]
                )
                or (
                    value["worker"] is not None
                    and (
                        not valid_record(value["worker"])
                        or value["worker"]["boot"] != value["controller"]["boot"]
                        or value["worker"]["owner"] != value["controller"]["owner"]
                        or value["worker"]["pid"] == value["controller"]["pid"]
                        or not value["operation"]
                    )
                )
            ):
                fail()
            if value["guid"] is not None:
                canonical_guid(value["guid"])
            return AdapterIntent(
                identity=identity, **{key: item for key, item in value.items() if key != "v"}
            )
        except (KeyError, TypeError, ValueError, OSError, UnicodeError):
            fail()

    def _current(self, connection, identity, expected=None):
        if not isinstance(identity, str) or re.fullmatch("[a-f0-9]{64}", identity) is None:
            fail()
        row = connection.execute(
            "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
        ).fetchone()
        current = self._decode(identity, *row) if row is not None else None
        if expected is not None and current != expected:
            fail("adapter_journal_conflict")
        return current

    def load(self, identity):
        with self._connection() as connection:
            return self._current(connection, identity)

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

    def begin(self, identity, driver):
        if not valid_driver(driver):
            fail()
        with self._connection() as connection:
            if self._current(connection, identity) is not None:
                fail("adapter_recovery_required")
            if connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] >= 128:
                fail()
            token = secrets.token_hex(16)
            value = dict(
                v=1,
                revision=0,
                token=token,
                controller=process_identity(os.getpid()),
                instance="ROOT\\MASKPROXYTAP\\" + token.upper(),
                driver=driver,
                guid=None,
                phase="prepared",
                worker=None,
                operation="",
                nonce="",
                reboot_boot="",
            )
            blob = self._encode(identity, value)
            result = self._decode(identity, 0, blob)
            connection.execute("INSERT INTO profiles VALUES (?,0,?)", (identity, blob))
        return result

    def update(self, intent, *, _claim=False, **changes):
        if not isinstance(intent, AdapterIntent) or not set(changes) <= {
            "guid",
            "phase",
            "worker",
            "operation",
            "nonce",
            "reboot_boot",
        }:
            fail()
        with self._connection() as connection:
            current = self._current(connection, intent.identity, intent)
            controller = process_identity(os.getpid())
            if not _claim and current.controller != controller:
                fail()
            value = asdict(current)
            del value["identity"]
            value.update(changes, v=1, revision=current.revision + 1)
            if _claim:
                # Caller has independently proved the previous controller and
                # exact worker gone before changing durable ownership.
                value.update(controller=controller, worker=None, reboot_boot="")
            blob = self._encode(intent.identity, value)
            result = self._decode(intent.identity, value["revision"], blob)
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (result.revision, blob, intent.identity),
            )
        return result

    def attach(self, intent, child):
        if (
            not isinstance(child, GuardedProcess)
            or child.closed
            or child.closing
            or not intent.operation
            or intent.worker is not None
        ):
            fail()
        return self.update(intent, worker=process_identity(child.pid))

    def finish(self, intent, child=None):
        if not isinstance(intent, AdapterIntent):
            fail()
        # Even a pre-input intent retires through an exact absence/removal
        # helper. No caller's empty worker field is an absence attestation.
        if (
            intent.worker is None
            or not isinstance(child, GuardedProcess)
            or not child.closed
            or child.pid != intent.worker["pid"]
            or intent.operation != "remove"
            or intent.phase != "retiring"
        ):
            fail()
        with self._connection() as connection:
            current = self._current(connection, intent.identity, intent)
            if current.controller != process_identity(os.getpid()):
                fail()
            connection.execute("DELETE FROM profiles WHERE identity=?", (intent.identity,))
