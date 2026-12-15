"""Durable preinstallation history, never driver ownership or a cleanup grant."""

import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from .errors import ClientError
from .private_storage import dpapi, present, private_directory
from .private_store import _PrivateStore
from .process_identity import process_identity, valid_record
from .session_lock import SessionLock
from .vpn_process import GuardedProcess
from .windows_driver_package import ARCHIVE_SHA256, FILES

LIMIT = 16384
DATABASE_LOCK = hashlib.sha256(b"maskproxy-driver-stage-database-v1").hexdigest()
PHASES = ("prepared", "attached", "calling", "reported", "retired")


def fail(code="invalid_driver_stage"):
    messages = {
        "invalid_driver_stage": "Driver preparation data could not be verified.",
        "driver_stage_pending": "Prior driver preparation needs explicit inspection.",
        "driver_stage_conflict": "Driver preparation changed; reload the original record.",
        "driver_stage_owner_changed": "The driver preparation owner could not be verified.",
    }
    raise ClientError(code, messages[code]) from None


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            fail()
        value[key] = item
    return value


def decode(raw):
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= LIMIT:
            fail()
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=lambda _: fail())
    except (ValueError, TypeError, UnicodeError, RecursionError):
        fail()


def canonical(value):
    try:
        raw = json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True).encode()
        if len(raw) > LIMIT:
            fail()
        return raw
    except (ValueError, TypeError, RecursionError, UnicodeError):
        fail()


def _windows_path(value, *, published=False):
    if type(value) is not str or not value or len(value) > 260 or "\0" in value:
        return False
    path = PureWindowsPath(value)
    return (
        bool(re.fullmatch(r"[A-Za-z]:", path.drive))
        and path.is_absolute()
        and ".." not in path.parts
        and (
            re.fullmatch(r"oem[0-9]{1,5}\.inf", path.name.casefold()) is not None
            if published
            else path.name.casefold() == "oemvista.inf"
        )
    )


def validate_report(value):
    if (
        type(value) is not dict
        or set(value) != {"return", "error", "destination", "repository", "files"}
        or type(value["return"]) is not int
        or not -(2**31) <= value["return"] < 2**31
        or type(value["error"]) is not int
        or not 0 <= value["error"] < 2**32
        or type(value["destination"]) is not str
        or len(value["destination"]) > 260
        or "\0" in value["destination"]
        or (value["repository"] is not None and not _windows_path(value["repository"]))
        or type(value["files"]) is not dict
        or set(value["files"]) != {"published", *FILES}
    ):
        fail()
    if value["return"] and value["error"]:
        fail()  # LastError is meaningful only for a false native return.
    for fact in value["files"].values():
        if fact is not None and (
            type(fact) is not dict
            or set(fact) != {"size", "sha256"}
            or type(fact["size"]) is not int
            or not 0 < fact["size"] <= 32 * 1024 * 1024
            or type(fact["sha256"]) is not str
            or re.fullmatch(r"[a-f0-9]{64}", fact["sha256"]) is None
        ):
            fail()
    return decode(canonical(value))


def available(report):
    """Historical verified availability only; recheck before any device install."""
    value = validate_report(report)
    success = (value["return"] != 0 and value["error"] == 0) or (
        value["return"] == 0 and value["error"] == 80
    )
    expected = {name: {"size": item[0], "sha256": item[1]} for name, item in FILES.items()}
    expected["published"] = expected["OemVista.inf"]
    location = False
    if _windows_path(value["destination"], published=True) and value["repository"] is not None:
        destination = PureWindowsPath(value["destination"])
        repository = PureWindowsPath(value["repository"])
        root = destination.parent.parent / "System32/DriverStore/FileRepository"
        location = (
            destination.parent.name.casefold() == "inf"
            and repository.is_relative_to(root)
            and len(repository.relative_to(root).parts) == 2
        )
    return success and location and value["files"] == expected


@dataclass(frozen=True, slots=True, repr=False)
class StageEntry:
    revision: int
    payload: bytes

    def value(self):
        return decode(self.payload)


def _entry(revision, value):
    try:
        if (
            type(revision) is not int
            or not 0 <= revision <= 4
            or type(value) is not dict
            or set(value) != {"v", "revision", "token", "controller", "worker", "source", "report"}
            or type(value["v"]) is not int
            or value["v"] != 1
            or type(value["revision"]) is not int
            or value["revision"] != revision
            or type(value["token"]) is not str
            or re.fullmatch("[a-f0-9]{32}", value["token"]) is None
            or not valid_record(value["controller"])
            or type(value["source"]) is not str
            or not 0 < len(value["source"]) <= 4096
            or "\0" in value["source"]
            or not Path(value["source"]).is_absolute()
        ):
            fail()
        worker = value["worker"]
        if revision == 0:
            if worker is not None:
                fail()
        elif (
            not valid_record(worker)
            or any(worker[k] != value["controller"][k] for k in ("boot", "owner"))
            or worker["pid"] == value["controller"]["pid"]
        ):
            fail()
        if revision < 3:
            if value["report"] is not None:
                fail()
        else:
            value["report"] = validate_report(value["report"])
        return StageEntry(revision, canonical(value))
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError):
        fail()


class DriverStageJournal(_PrivateStore):
    filename = "driver-stage.sqlite3"
    application_id = 0x4D504453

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

    def _decode(self, revision, blob):
        if type(blob) is not bytes or not 0 < len(blob) <= LIMIT + 4096:
            fail()
        raw = dpapi(blob, ARCHIVE_SHA256.encode(), decrypt=True) if os.name == "nt" else blob
        return _entry(revision, decode(raw))

    def _current(self, connection, expected=None):
        rows = connection.execute(
            "SELECT identity,revision,payload FROM profiles LIMIT 2"
        ).fetchall()
        if len(rows) > 1 or (rows and rows[0][0] != ARCHIVE_SHA256):
            fail()
        current = self._decode(*rows[0][1:]) if rows else None
        if expected is not None and current != expected:
            fail("driver_stage_conflict")
        return current

    def load(self):
        with self._connection() as connection:
            return self._current(connection)

    def _save(self, connection, value, *, insert=False):
        record = _entry(value["revision"], value)
        blob = self._encode(ARCHIVE_SHA256, record.value())
        checked = self._decode(record.revision, blob)
        if checked != record:
            fail()
        if insert:
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?)", (ARCHIVE_SHA256, record.revision, blob)
            )
        else:
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (record.revision, blob, ARCHIVE_SHA256),
            )
        return record

    def begin(self, source):
        value = dict(
            v=1,
            revision=0,
            token=secrets.token_hex(16),
            controller=process_identity(os.getpid()),
            worker=None,
            source=str(source),
            report=None,
        )
        _entry(0, value)
        with self._connection() as connection:
            if self._current(connection) is not None:
                fail("driver_stage_pending")
            result = self._save(connection, value, insert=True)
        return result

    @staticmethod
    def _actor(expected, *, worker=False):
        if type(expected) is not StageEntry:
            fail()
        value = expected.value()
        if _entry(expected.revision, value) != expected:
            fail()
        if value["worker" if worker else "controller"] != process_identity(os.getpid()):
            fail("driver_stage_owner_changed")
        return value

    def attach(self, expected, child):
        value = self._actor(expected)
        if type(child) is not GuardedProcess or expected.revision != 0 or child.poll() is not None:
            fail()
        value["worker"] = process_identity(child.pid)
        value["revision"] = 1
        with self._connection() as connection:
            self._current(connection, expected)
            result = self._save(connection, value)
        return result

    def start(self, expected):
        value = self._actor(expected, worker=True)
        if expected.revision != 1:
            fail("driver_stage_pending")
        value["revision"] = 2
        with self._connection() as connection:
            self._current(connection, expected)
            result = self._save(connection, value)
        return result

    def assert_worker(self, expected):
        self._actor(expected, worker=True)
        if expected.revision != 2:
            fail()
        with self._connection() as connection:
            self._current(connection, expected)

    def report(self, expected, report):
        value = self._actor(expected, worker=True)
        report = validate_report(report)
        if expected.revision != 2:
            fail()
        with self._connection() as connection:
            current = self._current(connection)
            if current is None:
                fail("driver_stage_conflict")
            actual = current.value()
            if any(actual[k] != value[k] for k in ("v", "token", "controller", "worker", "source")):
                fail("driver_stage_conflict")
            if current.revision >= 3:
                if actual["report"] != report:
                    fail("driver_stage_conflict")
                return current
            if current != expected:
                fail("driver_stage_conflict")
            value.update(revision=3, report=report)
            result = self._save(connection, value)
        return result

    def retire(self, expected, child):
        value = self._actor(expected)
        if (
            expected.revision != 3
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
                fail("driver_stage_pending")
        value["revision"] = 4
        with self._connection() as connection:
            self._current(connection, expected)
            result = self._save(connection, value)
        return result
