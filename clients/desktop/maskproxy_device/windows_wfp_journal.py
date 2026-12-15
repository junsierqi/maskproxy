"""Bounded WFP mutation history; records never grant native adoption or deletion."""

import hashlib
import json
import os
import re
import sqlite3
import sys
from contextlib import contextmanager
from dataclasses import dataclass

from .errors import ClientError
from .json_contract import decode_json
from .key_process import defer_worker_interrupt
from .private_storage import dpapi, present, private_directory, private_file
from .private_store import SCHEMA, _PrivateStore
from .process_identity import process_identity, valid_record
from .session_lock import SessionLock

LIMIT = 16384
MAX_OPERATIONS = 32
DATABASE_LOCK = hashlib.sha256(b"maskproxy-wfp-mutation-database-v1").hexdigest()
DOMAIN = b"maskproxy-wfp-mutation-v1\0"


def fail(code="invalid_wfp_history"):
    messages = {
        "invalid_wfp_history": "Filtering operation history could not be verified.",
        "wfp_history_pending": "Prior filtering operation history remains unresolved.",
        "wfp_history_capacity": "Filtering operation history capacity was reached.",
        "wfp_history_conflict": "Filtering history changed; preserve the original record.",
        "wfp_history_actor": "The original filtering operation writer is unavailable.",
    }
    raise ClientError(code, messages[code]) from None


def _hex(value, count):
    return type(value) is str and re.fullmatch("[a-f0-9]{" + str(count) + "}", value) is not None


def canonical(value):
    try:
        raw = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
        if not 0 < len(raw) <= LIMIT:
            fail()
        return raw
    except (ValueError, TypeError, UnicodeError, RecursionError):
        fail()


def decode(raw):
    try:
        if type(raw) is not bytes:
            fail()
        return decode_json(raw, limit=LIMIT)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        fail()


def validate_intent(raw):
    value = decode(raw)
    if (
        set(value)
        != {
            "v",
            "operation",
            "key",
            "process",
            "flags",
            "provider_key",
            "provider_data_bytes",
            "weight",
            "no_filters",
        }
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["operation"] != "add_empty_dynamic_sublayer"
        or not _hex(value["key"], 32)
        or value["key"] == "0" * 32
        or not valid_record(value["process"])
        or not value["process"]["boot"].startswith("win-system-v1:")
        or type(value["flags"]) is not int
        or value["flags"] != 0
        or value["provider_key"] is not None
        or type(value["provider_data_bytes"]) is not int
        or value["provider_data_bytes"] != 0
        or type(value["weight"]) is not int
        or value["weight"] != 0
        or value["no_filters"] is not True
        or canonical(value) != raw
    ):
        fail()
    return value


def identity_for(intent):
    validate_intent(intent)
    return hashlib.sha256(DOMAIN + intent).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class WfpEntry:
    identity: str
    revision: int
    payload: bytes

    def value(self):
        return decode(self.payload)


def _entry(identity, revision, value):
    try:
        if (
            not _hex(identity, 64)
            or type(revision) is not int
            or not 0 <= revision <= 3
            or type(value) is not dict
            or set(value) != {"v", "revision", "phase", "intent", "report", "closure"}
            or type(value["v"]) is not int
            or value["v"] != 1
            or type(value["revision"]) is not int
            or value["revision"] != revision
            or type(value["phase"]) is not str
        ):
            fail()
        intent = canonical(value["intent"])
        if identity_for(intent) != identity:
            fail()
        report, closure = value["report"], value["closure"]
        if report is not None and (
            type(report) is not dict
            or set(report) != {"status", "engine_key"}
            or type(report["status"]) is not int
            or report["status"] != 0
            or not _hex(report["engine_key"], 32)
            or report["engine_key"] == "0" * 32
        ):
            fail()
        if closure is not None and (
            type(closure) is not dict
            or set(closure) != {"original_closed", "engine_close_confirmed"}
            or closure["original_closed"] is not True
            or type(closure["engine_close_confirmed"]) is not bool
            or (report is not None and closure["engine_close_confirmed"] is not True)
        ):
            fail()
        expected = {
            ("calling", False, False): 0,
            ("active", True, False): 1,
            ("closing", False, False): 1,
            ("closing", True, False): 2,
            ("closed", False, True): 2,
            ("closed", True, True): 3,
        }
        if expected.get((value["phase"], report is not None, closure is not None)) != revision:
            fail()
        return WfpEntry(identity, revision, canonical(value))
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        fail()


class WfpJournal(_PrivateStore):
    filename = "wfp-mutations.sqlite3"
    application_id = 0x4D505746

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

    @contextmanager
    def _connection(self, *, bootstrap=False):
        if not bootstrap:
            private_file(self.path)
            if not 4096 <= self.path.stat().st_size <= 4096 * 4096:
                fail()
        with super()._connection(bootstrap=bootstrap) as connection:
            if connection.execute("PRAGMA synchronous").fetchone() != (2,):
                fail()
            yield connection

    def _decode(self, identity, revision, blob):
        if not _hex(identity, 64) or type(blob) is not bytes or not 0 < len(blob) <= LIMIT + 4096:
            fail()
        raw = dpapi(blob, identity.encode(), decrypt=True) if os.name == "nt" else blob
        return _entry(identity, revision, decode(raw))

    def _rows(self, connection):
        metadata = connection.execute(
            "SELECT identity,revision,length(payload) FROM profiles ORDER BY identity LIMIT 33"
        ).fetchall()
        if len(metadata) > MAX_OPERATIONS:
            fail()
        entries = []
        for identity, revision, size in metadata:
            if not _hex(identity, 64) or type(size) is not int or not 0 < size <= LIMIT + 4096:
                fail()
            row = connection.execute(
                "SELECT payload FROM profiles WHERE identity=?", (identity,)
            ).fetchone()
            entries.append(self._decode(identity, revision, row[0]))
        return tuple(entries)

    def snapshot(self):
        """Ordinary transactional load, not forensic read-only inspection."""
        with self._connection() as connection:
            return self._rows(connection)

    def _save(self, connection, value, identity, *, insert=False):
        entry = _entry(identity, value["revision"], value)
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

    @staticmethod
    def _actor(intent):
        value = validate_intent(intent)
        if value["process"] != process_identity(os.getpid()):
            fail("wfp_history_actor")
        return value

    def begin(self, intent):
        value = self._actor(intent)
        identity = identity_for(intent)
        with self._connection() as connection:
            entries = self._rows(connection)
            for current in entries:
                if current.identity == identity:
                    if current.value()["intent"] != value:
                        fail("wfp_history_conflict")
                    return current  # Exact data replay only; this method has no native calls.
            if any(e.value()["phase"] != "closed" for e in entries):
                fail("wfp_history_pending")
            if len(entries) >= MAX_OPERATIONS:
                fail("wfp_history_capacity")
            result = self._save(
                connection,
                dict(v=1, revision=0, phase="calling", intent=value, report=None, closure=None),
                identity,
                insert=True,
            )
        return result

    def _current(self, connection, expected):
        if type(expected) is not WfpEntry:
            fail()
        value = expected.value()
        if _entry(expected.identity, expected.revision, value) != expected:
            fail()
        self._actor(canonical(value["intent"]))
        current = next((e for e in self._rows(connection) if e.identity == expected.identity), None)
        if current is None or current.value()["intent"] != value["intent"]:
            fail("wfp_history_conflict")
        if current.revision < expected.revision or (
            current.revision == expected.revision and current != expected
        ):
            fail("wfp_history_conflict")
        return current

    def applied(self, expected, engine_key):
        if not _hex(engine_key, 32) or engine_key == "0" * 32:
            fail()
        report = dict(status=0, engine_key=engine_key)
        with self._connection() as connection:
            current = self._current(connection, expected)
            value = current.value()
            if value["report"] is not None:
                if value["report"] != report:
                    fail("wfp_history_conflict")
                return current
            if current != expected or value["phase"] != "calling":
                fail("wfp_history_conflict")
            value.update(revision=1, phase="active", report=report)
            result = self._save(connection, value, current.identity)
        return result

    def closing(self, expected):
        with self._connection() as connection:
            current = self._current(connection, expected)
            value, original = current.value(), expected.value()
            if value["report"] != original["report"]:
                fail("wfp_history_conflict")
            if value["phase"] in ("closing", "closed"):
                return current
            if current != expected or value["phase"] not in ("calling", "active"):
                fail("wfp_history_conflict")
            value.update(revision=current.revision + 1, phase="closing")
            result = self._save(connection, value, current.identity)
        return result

    def closed(self, expected, *, engine_close_confirmed):
        if type(engine_close_confirmed) is not bool:
            fail()
        closure = dict(original_closed=True, engine_close_confirmed=engine_close_confirmed)
        with self._connection() as connection:
            current = self._current(connection, expected)
            value = current.value()
            if value["report"] != expected.value()["report"]:
                fail("wfp_history_conflict")
            if value["phase"] == "closed":
                if value["closure"] != closure:
                    fail("wfp_history_conflict")
                return current
            if current != expected or value["phase"] != "closing":
                fail("wfp_history_conflict")
            value.update(revision=current.revision + 1, phase="closed", closure=closure)
            result = self._save(connection, value, current.identity)
        return result

    @classmethod
    def inspect_readonly(cls, directory):
        """Bounded history snapshot; no initialization, hot recovery or native authority."""
        store = cls.__new__(cls)
        store.directory = private_directory(directory)
        store.path = store.directory / cls.filename
        private_file(store.path)

        def no_sidecars():
            if any(
                present(store.path.with_name(store.path.name + s))
                for s in ("-journal", "-wal", "-shm")
            ):
                fail("wfp_history_pending")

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
            connection.execute("BEGIN")
            if (
                connection.execute("PRAGMA query_only").fetchone() != (1,)
                or connection.execute("PRAGMA application_id").fetchone() != (cls.application_id,)
                or connection.execute("PRAGMA user_version").fetchone() != (1,)
                or connection.execute("PRAGMA page_size").fetchone() != (4096,)
                or connection.execute("PRAGMA page_count").fetchone() != (size // 4096,)
                or connection.execute("PRAGMA journal_mode").fetchone() != ("delete",)
                or connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]
                or connection.execute(
                    "SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
                ).fetchall()
                != [("table", "profiles", SCHEMA)]
            ):
                fail()
            result = store._rows(connection)
            no_sidecars()
            private_file(store.path)
            return result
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
                        (original or error).wfp_history_connection = connection
                    if original is None:
                        raise
                    original.add_note("Original read-only connection cleanup remains uncertain.")
