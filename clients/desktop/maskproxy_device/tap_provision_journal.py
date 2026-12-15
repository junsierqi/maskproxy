"""Bounded immutable installation operations; no unknown-result replay or deletion."""

import hashlib
import os
import re
import secrets
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from .driver_stage_journal import LIMIT, available, canonical, decode, validate_report
from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import dpapi, present, private_directory, private_file
from .private_store import SCHEMA, _PrivateStore
from .process_identity import process_identity, valid_record
from .session_lock import SessionLock
from .vpn_process import GuardedProcess
from .windows_adapter_native import valid_device, valid_driver
from .windows_driver_package import FILES
from .windows_driver_selection import PROVIDER

MAX_OPERATIONS = 8
DATABASE_LOCK = hashlib.sha256(b"maskproxy-tap-provision-database-v1").hexdigest()
PHASES = {
    "prepared": {"attached"},
    "attached": {"allocating", "reported"},
    "allocating": {"allocated", "reported"},
    "allocated": {"register_calling", "reported"},
    "register_calling": {"register_returned"},
    "register_returned": {"install_calling", "reported"},
    "install_calling": {"install_returned"},
    "install_returned": {"reported"},
    "reported": {"retired"},
    "retired": set(),
}
REASONS = {
    "",
    "source_unavailable",
    "allocation_failed",
    "candidate_unavailable",
    "registration_failed",
    "installation_failed",
    "reboot_required",
    "verification_failed",
}
IMMUTABLE = (
    "v",
    "sequence",
    "token",
    "controller",
    "source",
    "sdk_sha256",
    "package",
    "instance",
)


def fail(code="invalid_tap_provision"):
    messages = {
        "invalid_tap_provision": "TAP installation data could not be verified.",
        "tap_provision_pending": "Prior TAP installation needs explicit inspection.",
        "tap_provision_conflict": "TAP installation changed; reload its original record.",
        "tap_provision_owner_changed": "The TAP installation owner could not be verified.",
        "tap_provision_capacity": "TAP installation history needs explicit review.",
    }
    raise ClientError(code, messages[code]) from None


def operation_identity(token):
    return hashlib.sha256(b"maskproxy-tap-operation-v1\0" + token.encode("ascii")).hexdigest()


def _native_result(value, *, installation=False):
    keys = {"return", "error", "reboot"} if installation else {"return", "error"}
    if (
        type(value) is not dict
        or set(value) != keys
        or type(value["return"]) is not int
        or not -(2**31) <= value["return"] < 2**31
        or type(value["error"]) is not int
        or not 0 <= value["error"] < 2**32
        or (value["return"] != 0 and value["error"] != 0)
        or (
            installation
            and (type(value["reboot"]) is not int or not -(2**31) <= value["reboot"] < 2**31)
        )
    ):
        fail()
    return value


def _success(value):
    return value is not None and value["return"] != 0 and value["error"] == 0


def _native_ready(value):
    driver, device, installation = value["driver"], value["device"], value["installation"]
    status = value["native_status"]
    return (
        _success(value["registration"])
        and _success(installation)
        and installation["reboot"] == 0
        and status is not None
        and status["return"] == 0
        and status["problem"] == 0
        and status["status"] & 8 != 0
        and device is not None
        and valid_device(device, value["instance"], complete=True)
        and driver is not None
        and valid_driver(driver)
        and driver["inf"] == PureWindowsPath(value["package"]["destination"]).name.casefold()
        and driver["provider"] == PROVIDER
        and driver["inf_sha256"] == FILES["OemVista.inf"][1]
        and driver["image_sha256"] == FILES["tap0901.sys"][1]
    )


@dataclass(frozen=True, slots=True, repr=False)
class TapProvisionEntry:
    revision: int
    payload: bytes

    def value(self):
        return decode(self.payload)

    @property
    def ready(self):
        value = self.value()
        return (
            value["phase"] == "retired"
            and value["helper_retired"]
            and value["context_closed"]
            and not value["reason"]
            and _native_ready(value)
        )

    @property
    def permits_new_operation(self):
        value = self.value()
        return (
            value["phase"] == "retired"
            and value["helper_retired"]
            and value["context_closed"]
            and value["registration_attempted"] is False
            and value["registration"] is None
            and value["installation"] is None
            and value["device"] is None
            and value["driver"] is None
            and value["native_status"] is None
            and value["reason"]
            in {"source_unavailable", "allocation_failed", "candidate_unavailable"}
        )


def _entry(revision, value):
    try:
        if (
            type(revision) is not int
            or not 0 <= revision <= 32
            or type(value) is not dict
            or set(value)
            != {
                "v",
                "sequence",
                "revision",
                "token",
                "phase",
                "controller",
                "worker",
                "source",
                "sdk_sha256",
                "package",
                "instance",
                "registration_attempted",
                "registration",
                "installation",
                "device",
                "driver",
                "context_closed",
                "reason",
                "helper_retired",
                "native_status",
            }
            or type(value["v"]) is not int
            or value["v"] != 1
            or type(value["sequence"]) is not int
            or not 1 <= value["sequence"] <= MAX_OPERATIONS
            or type(value["revision"]) is not int
            or value["revision"] != revision
            or type(value["token"]) is not str
            or re.fullmatch("[a-f0-9]{32}", value["token"]) is None
            or type(value["phase"]) is not str
            or value["phase"] not in PHASES
            or not valid_record(value["controller"])
            or type(value["source"]) is not str
            or not 0 < len(value["source"]) <= 4096
            or "\0" in value["source"]
            or not Path(value["source"]).is_absolute()
            or ".." in Path(value["source"]).parts
            or type(value["sdk_sha256"]) is not str
            or re.fullmatch("[a-f0-9]{64}", value["sdk_sha256"]) is None
            or value["instance"] != "ROOT\\MASKPROXYTAP\\" + value["token"].upper()
            or type(value["registration_attempted"]) is not bool
            or type(value["context_closed"]) is not bool
            or type(value["helper_retired"]) is not bool
            or type(value["reason"]) is not str
            or value["reason"] not in REASONS
        ):
            fail()
        value["package"] = validate_report(value["package"])
        if not available(value["package"]):
            fail()
        phase, worker = value["phase"], value["worker"]
        if phase == "prepared":
            if revision != 0 or worker is not None:
                fail()
        elif (
            not valid_record(worker)
            or worker["pid"] == value["controller"]["pid"]
            or any(worker[k] != value["controller"][k] for k in ("boot", "owner"))
        ):
            fail()
        if value["registration"] is not None:
            _native_result(value["registration"])
            if not value["registration_attempted"]:
                fail()
        if value["installation"] is not None:
            _native_result(value["installation"], installation=True)
            if not _success(value["registration"]):
                fail()
        if phase in {"prepared", "attached", "allocating", "allocated"}:
            if value["registration_attempted"] or value["registration"] is not None:
                fail()
        if phase in {
            "register_calling",
            "register_returned",
            "install_calling",
            "install_returned",
        }:
            if not value["registration_attempted"]:
                fail()
        if phase in {"register_returned", "install_calling", "install_returned"}:
            if value["registration"] is None:
                fail()
        if phase in {"install_calling", "install_returned"}:
            if not _success(value["registration"]):
                fail()
        if phase == "install_returned" and value["installation"] is None:
            fail()
        if (
            phase
            in {
                "prepared",
                "attached",
                "allocating",
                "allocated",
                "register_calling",
                "register_returned",
                "install_calling",
            }
            and value["installation"] is not None
        ):
            fail()
        if phase == "register_calling" and value["registration"] is not None:
            fail()
        if any(value[k] is not None for k in ("device", "driver", "native_status")):
            if value["installation"] is None:
                fail()
        if value["device"] is not None and not valid_device(value["device"], value["instance"]):
            fail()
        if value["driver"] is not None and not valid_driver(value["driver"]):
            fail()
        status = value["native_status"]
        if status is not None:
            if (
                type(status) is not dict
                or set(status) != {"return", "status", "problem"}
                or type(status["return"]) is not int
                or not 0 <= status["return"] < 2**32
            ):
                fail()
            if status["return"] == 0:
                if any(
                    type(status[k]) is not int or not 0 <= status[k] < 2**32
                    for k in ("status", "problem")
                ):
                    fail()
            elif status["status"] is not None or status["problem"] is not None:
                fail()
        if phase not in {"reported", "retired"} and (
            value["reason"]
            or value["context_closed"]
            or value["helper_retired"]
            or value["device"] is not None
            or value["driver"] is not None
            or value["native_status"] is not None
        ):
            fail()
        if phase in {"reported", "retired"} and not value["reason"] and not _native_ready(value):
            fail()
        if phase == "retired":
            if not value["helper_retired"] or not value["context_closed"]:
                fail()
        elif value["helper_retired"]:
            fail()
        return TapProvisionEntry(revision, canonical(value))
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError):
        fail()


class TapProvisionJournal(_PrivateStore):
    filename = "tap-provision.sqlite3"
    application_id = 0x4D505431

    @classmethod
    def inspect_readonly(cls, directory):
        """Historical snapshot only; never initialize, recover or grant authority."""
        store = cls.__new__(cls)
        store.directory = private_directory(directory)
        store.path = store.directory / cls.filename
        private_file(store.path)

        def no_sidecars():
            if any(
                present(store.path.with_name(store.path.name + suffix))
                for suffix in ("-journal", "-wal", "-shm")
            ):
                fail("tap_provision_pending")

        no_sidecars()
        size = store.path.stat().st_size
        with store.path.open("rb") as stream:
            header = stream.read(100)
        if (
            not 4096 <= size <= 4096 * 4096
            or size % 4096
            or len(header) != 100
            or header[:16] != b"SQLite format 3\0"
            or header[16:20] != b"\x10\x00\x01\x01"
            or int.from_bytes(header[60:64], "big") != 1
            or int.from_bytes(header[68:72], "big") != cls.application_id
        ):
            fail()
        connection = None
        try:
            with defer_worker_interrupt():
                connection = sqlite3.connect(
                    store.path.as_uri() + "?mode=ro&cache=private", uri=True, timeout=2
                )
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA query_only=ON")
            if connection.execute("PRAGMA query_only").fetchone() != (1,):
                fail()
            connection.execute("BEGIN")
            if (
                connection.execute("PRAGMA application_id").fetchone() != (cls.application_id,)
                or connection.execute("PRAGMA user_version").fetchone() != (1,)
                or connection.execute("PRAGMA page_size").fetchone() != (4096,)
                or connection.execute("PRAGMA page_count").fetchone() != (size // 4096,)
                or connection.execute("PRAGMA journal_mode").fetchone() != ("delete",)
                or connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]
                or connection.execute(
                    "SELECT type, name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
                ).fetchall()
                != [("table", "profiles", SCHEMA)]
            ):
                fail()
            entries = tuple(store._rows(connection))
            no_sidecars()
            private_file(store.path)
            return entries
        except (sqlite3.Error, OSError, ValueError, TypeError, UnicodeError):
            fail()
        finally:
            original = sys.exc_info()[1]
            if connection is not None:
                try:
                    with defer_worker_interrupt():
                        connection.close()
                        connection = None
                except BaseException as error:
                    if connection is not None:
                        (original or error).tap_status_connection = connection
                    if original is None:
                        raise
                    original.add_note("Original read-only connection cleanup was not confirmed.")

    @classmethod
    def open(cls, directory, *, create=False):
        if type(create) is not bool:
            fail()
        root = private_directory(directory)
        with SessionLock(root, DATABASE_LOCK):
            exists = present(root / cls.filename)
            if not exists and not create:
                fail()
            return cls(root, initialize=not exists)

    def _decode(self, identity, revision, blob):
        if type(blob) is not bytes or not 0 < len(blob) <= LIMIT + 4096:
            fail()
        raw = dpapi(blob, identity.encode(), decrypt=True) if os.name == "nt" else blob
        entry = _entry(revision, decode(raw))
        if operation_identity(entry.value()["token"]) != identity:
            fail()
        return entry

    def _rows(self, connection):
        rows = connection.execute(
            "SELECT identity,revision,payload FROM profiles LIMIT ?", (MAX_OPERATIONS + 1,)
        ).fetchall()
        if len(rows) > MAX_OPERATIONS:
            fail()
        entries = sorted(
            (self._decode(*row) for row in rows), key=lambda entry: entry.value()["sequence"]
        )
        if [e.value()["sequence"] for e in entries] != list(range(1, len(entries) + 1)):
            fail()
        if any(not entry.permits_new_operation for entry in entries[:-1]):
            fail()
        return entries

    def _current(self, connection, expected=None):
        entries = self._rows(connection)
        current = entries[-1] if entries else None
        if expected is not None and current != expected:
            fail("tap_provision_conflict")
        return current

    def load(self):
        with self._connection() as connection:
            return self._current(connection)

    def history(self):
        with self._connection() as connection:
            return tuple(self._rows(connection))

    def _save(self, connection, value, *, insert=False):
        entry = _entry(value["revision"], value)
        identity = operation_identity(value["token"])
        blob = self._encode(identity, entry.value())
        if self._decode(identity, entry.revision, blob) != entry:
            fail()
        if insert:
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?)", (identity, entry.revision, blob)
            )
        else:
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (entry.revision, blob, identity),
            )
        return entry

    def begin(self, source, package, sdk_sha256):
        with self._connection() as connection:
            entries = self._rows(connection)
            if entries and not entries[-1].permits_new_operation:
                fail("tap_provision_pending")
            if len(entries) >= MAX_OPERATIONS:
                fail("tap_provision_capacity")
            token = secrets.token_hex(16)
            value = dict(
                v=1,
                sequence=len(entries) + 1,
                revision=0,
                token=token,
                phase="prepared",
                controller=process_identity(os.getpid()),
                worker=None,
                source=str(source),
                sdk_sha256=sdk_sha256,
                package=package,
                instance="ROOT\\MASKPROXYTAP\\" + token.upper(),
                registration_attempted=False,
                registration=None,
                installation=None,
                device=None,
                driver=None,
                native_status=None,
                context_closed=False,
                reason="",
                helper_retired=False,
            )
            result = self._save(connection, value, insert=True)
        return result

    @staticmethod
    def actor(expected, *, worker=False):
        if type(expected) is not TapProvisionEntry:
            fail()
        value = expected.value()
        if _entry(expected.revision, value) != expected:
            fail()
        if value["worker" if worker else "controller"] != process_identity(os.getpid()):
            fail("tap_provision_owner_changed")
        return value

    def assert_worker(self, expected, phase):
        value = self.actor(expected, worker=True)
        if value["phase"] != phase:
            fail()
        with self._connection() as connection:
            self._current(connection, expected)

    def attach(self, expected, child):
        value = self.actor(expected)
        if (
            value["phase"] != "prepared"
            or type(child) is not GuardedProcess
            or child.poll() is not None
        ):
            fail()
        value.update(
            revision=expected.revision + 1, phase="attached", worker=process_identity(child.pid)
        )
        with self._connection() as connection:
            self._current(connection, expected)
            result = self._save(connection, value)
        return result

    def advance(self, expected, phase, **changes):
        value = self.actor(expected, worker=True)
        if (
            phase not in PHASES[value["phase"]]
            or phase in {"attached", "retired"}
            or set(changes)
            - {
                "registration",
                "installation",
                "device",
                "driver",
                "context_closed",
                "reason",
                "native_status",
            }
        ):
            fail()
        value.update(changes)
        value.update(revision=expected.revision + 1, phase=phase)
        if phase == "register_calling":
            value["registration_attempted"] = True
        projected = _entry(value["revision"], value)
        with self._connection() as connection:
            current = self._current(connection)
            if current == projected:
                return current
            if current != expected:
                fail("tap_provision_conflict")
            result = self._save(connection, value)
        return result

    def retire(self, expected, child):
        value = self.actor(expected)
        if (
            value["phase"] != "reported"
            or not value["context_closed"]
            or type(child) is not GuardedProcess
            or child.closed is not True
            or child.exit_confirmed is not True
            or child.ownership_lost is not False
            or child.pid != value["worker"]["pid"]
        ):
            fail()
        if os.name == "nt":
            from .vpn_process_windows import normal_job_closed

            if not normal_job_closed(child.process):
                fail("tap_provision_pending")
        value.update(revision=expected.revision + 1, phase="retired", helper_retired=True)
        with self._connection() as connection:
            self._current(connection, expected)
            result = self._save(connection, value)
        return result
