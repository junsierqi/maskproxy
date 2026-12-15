"""Fixed UDP mutation data history; saved data never grants native authority."""

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass

from .errors import ClientError
from .json_contract import decode_json
from .key_process import defer_worker_interrupt
from .private_storage import dpapi, present, private_directory, private_file
from .private_store import SCHEMA
from .process_identity import process_identity, valid_record
from .session_lock import SessionLock
from .windows_wfp_udp_intent import UdpBlockCandidate

LIMIT = 16384
MAX_OPERATIONS = 32
MAX_BYTES = 4096 * 4096
DOMAIN = b"maskproxy-fixed-udp-mutation-v1\0"
DATABASE_LOCK = hashlib.sha256(DOMAIN + b"database-lock").hexdigest()
_FAILED_CONNECTIONS = {}  # Original uncertain connections/errors survive their callers.
_FAILED_DESCRIPTORS = {}  # Create-only descriptors are never silently retried either.


def fail(code="invalid_udp_filter_history"):
    raise ClientError(code, "The fixed UDP operation history remains unavailable.") from None


def _hex(value, size):
    return type(value) is str and re.fullmatch("[a-f0-9]{" + str(size) + "}", value) is not None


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
    if type(raw) is not bytes:
        fail()
    try:
        return decode_json(raw, limit=LIMIT)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        fail()


def validate_intent(raw):
    value = decode(raw)
    try:
        if (
            type(value) is not dict
            or set(value)
            != {
                "v",
                "operation",
                "candidate",
                "application_id_sha256",
                "filter_key_le",
                "sublayer_key_le",
                "process",
            }
            or type(value["v"]) is not int
            or value["v"] != 1
            or value["operation"] != "add_dynamic_udp_block"
            or any(
                not _hex(value[key], size) or value[key] == "0" * size
                for key, size in (
                    ("application_id_sha256", 64),
                    ("filter_key_le", 32),
                    ("sublayer_key_le", 32),
                )
            )
            or value["filter_key_le"] == value["sublayer_key_le"]
            or type(value["process"]) is not dict
            or not valid_record(value["process"])
            or any(
                type(value["process"][key]) is not str
                for key in ("boot", "start", "owner", "executable")
            )
            or not value["process"]["boot"].startswith("win-system-v1:")
            or int(value["process"]["start"]) >= 2**64
            or re.fullmatch(r"S-[0-9]+(?:-[0-9]+){2,17}", value["process"]["owner"]) is None
            or canonical(value) != raw
        ):
            fail()
        UdpBlockCandidate.from_intent(canonical(value["candidate"]))
    except (KeyError, ValueError, TypeError, ClientError):
        fail()
    return value


def identity_for(raw):
    validate_intent(raw)
    return hashlib.sha256(DOMAIN + raw).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class UdpEntry:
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
            or identity_for(canonical(value["intent"])) != identity
        ):
            fail()
        report, closure, phase = value["report"], value["closure"], value["phase"]
        if report is not None and (
            type(report) is not dict
            or set(report) != {"status", "filter_id", "engine_key_le"}
            or type(report["status"]) is not int
            or report["status"] != 0
            or type(report["filter_id"]) is not int
            or not 1 <= report["filter_id"] < 2**64
            or not _hex(report["engine_key_le"], 32)
            or report["engine_key_le"] == "0" * 32
        ):
            fail()
        if closure is not None:
            if type(closure) is not dict or closure.get("original_closed") is not True:
                fail()
            if set(closure) == {"original_closed", "engine_close_confirmed"}:
                if closure["engine_close_confirmed"] is not True:
                    fail()
            elif set(closure) == {
                "original_closed",
                "engine_close_confirmed",
                "engine_open_attempted",
            }:
                # Separate actor-supplied data, not a false native close witness.
                # The integrating writer must prove its exact original never opened.
                if (
                    closure["engine_close_confirmed"] is not False
                    or closure["engine_open_attempted"] is not False
                    or report is not None
                ):
                    fail()
            else:
                fail()
        if type(phase) is not str or {
            "calling": (0, False, False),
            "active": (1, True, False),
            "closing": (2, report is not None, False),
            "closed": (3, report is not None, True),
        }.get(phase) != (revision, report is not None, closure is not None):
            fail()
        return UdpEntry(identity, revision, canonical(value))
    except (KeyError, ValueError, TypeError, UnicodeError, RecursionError):
        fail()


class UdpFilterJournal:
    """Bounded transactional data, never handles, native execution or deletion.

    A saved report/closure is data supplied by its current actor, not a native
    observation. Native writers must separately own the original resources.
    Closed history is retained; capacity32 refuses rather than deleting history.
    """

    filename = "udp-filter-mutations.sqlite3"
    application_id = 0x4D505544

    @classmethod
    def open(cls, directory, *, create=False):
        if cls is not UdpFilterJournal or type(create) is not bool:
            fail()
        result = cls.__new__(cls)
        result.directory = private_directory(directory)
        result.path = result.directory / cls.filename
        result._known()
        with SessionLock(result.directory, DATABASE_LOCK):
            exists = present(result.path)
            if not exists and not create:
                fail()
            if not exists:
                result._sidecars(readonly=True)
                descriptor = None
                try:
                    with defer_worker_interrupt():
                        descriptor = os.open(
                            result.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                        )
                        os.close(descriptor)
                        descriptor = None
                except BaseException as error:
                    if descriptor is not None:
                        error.udp_journal_descriptor = descriptor
                        error.udp_journal_owner = result
                        _FAILED_DESCRIPTORS.setdefault(result.path, []).append((descriptor, error))
                    raise
                with result._connection(bootstrap=True) as connection:
                    connection.execute(SCHEMA)
                    connection.execute(f"PRAGMA application_id={cls.application_id}")
                    connection.execute("PRAGMA user_version=1")
            else:
                with result._connection():
                    pass
        return result

    def _known(self):
        retained = _FAILED_CONNECTIONS.get(self.path) or _FAILED_DESCRIPTORS.get(self.path)
        if retained:
            error = ClientError(
                "udp_filter_history_connection", "Original storage closure is unknown."
            )
            error.original_error = retained[0][1]
            error.udp_journal_owner = self
            raise error

    def _sidecars(self, *, readonly=False):
        for suffix in ("-journal", "-wal", "-shm"):
            path = self.path.with_name(self.path.name + suffix)
            if present(path):
                if readonly:
                    fail("udp_filter_history_pending")
                try:
                    private_file(path)
                    if not 0 <= path.stat().st_size <= 2 * MAX_BYTES:
                        fail()
                except ClientError:
                    if present(path):
                        raise

    def _header(self):
        private_file(self.path)
        with self.path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            header = stream.read(100)
        if (
            not 4096 <= size <= MAX_BYTES
            or size % 4096
            or len(header) != 100
            or header[:16] != b"SQLite format 3\0"
            or header[16:20] != b"\x10\x00\x01\x01"
            or int.from_bytes(header[60:64], "big") != 1
            or int.from_bytes(header[68:72], "big") != self.application_id
        ):
            fail()
        return size

    def _structure(self, connection):
        if (
            connection.execute("PRAGMA application_id").fetchone() != (self.application_id,)
            or connection.execute("PRAGMA user_version").fetchone() != (1,)
            or connection.execute("PRAGMA page_size").fetchone() != (4096,)
            or connection.execute("PRAGMA page_count").fetchone()[0] > 4096
            or connection.execute("PRAGMA journal_mode").fetchone() != ("delete",)
            or connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]
            or connection.execute(
                "SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
            ).fetchall()
            != [("table", "profiles", SCHEMA)]
        ):
            fail()

    @contextmanager
    def _connection(self, *, bootstrap=False, readonly=False):
        self._known()
        connection, primary = None, None
        try:
            private_directory(self.directory)
            private_file(self.path)
            self._sidecars(readonly=readonly)
            if not bootstrap:
                self._header()
            with defer_worker_interrupt():
                connection = sqlite3.connect(
                    self.path.as_uri() + ("?mode=ro&cache=private" if readonly else "?mode=rw"),
                    uri=True,
                    timeout=2,
                )
            connection.execute("PRAGMA trusted_schema=OFF")
            if readonly:
                connection.execute("PRAGMA query_only=ON")
                connection.execute("BEGIN")
                if connection.execute("PRAGMA query_only").fetchone() != (1,):
                    fail()
            else:
                connection.execute("PRAGMA max_page_count=4096")
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute("BEGIN IMMEDIATE")
                if connection.execute("PRAGMA synchronous").fetchone() != (2,):
                    fail()
            if not bootstrap:
                self._structure(connection)
            yield connection
            if readonly:
                self._sidecars(readonly=True)
            else:
                connection.commit()
        except BaseException as error:
            primary = error
            raise
        finally:
            if connection is not None:
                try:
                    with defer_worker_interrupt():
                        connection.close()
                except BaseException as error:
                    original = primary if primary is not None else error
                    _FAILED_CONNECTIONS.setdefault(self.path, []).append((connection, original))
                    original.udp_journal_connection = connection
                    original.udp_journal_owner = self
                    if primary is None:
                        raise
                    primary.add_note("Original UDP storage connection closure remains unknown.")

    def _decode(self, identity, revision, blob):
        if not _hex(identity, 64) or type(blob) is not bytes or not 0 < len(blob) <= LIMIT + 4096:
            fail()
        raw = dpapi(blob, DOMAIN + identity.encode(), decrypt=True) if os.name == "nt" else blob
        return _entry(identity, revision, decode(raw))

    def _rows(self, connection):
        rows = connection.execute(
            "SELECT identity,revision,length(payload) FROM profiles ORDER BY identity LIMIT 33"
        ).fetchall()
        if len(rows) > MAX_OPERATIONS:
            fail()
        entries = []
        for identity, revision, size in rows:
            if type(size) is not int or not 0 < size <= LIMIT + 4096:
                fail()
            blob = connection.execute(
                "SELECT payload FROM profiles WHERE identity=?", (identity,)
            ).fetchone()[0]
            entries.append(self._decode(identity, revision, blob))
        return tuple(entries)

    def _save(self, connection, identity, value, *, insert=False):
        entry = _entry(identity, value["revision"], value)
        raw = entry.payload
        blob = dpapi(raw, DOMAIN + identity.encode()) if os.name == "nt" else raw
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
    def _actor(raw):
        value = validate_intent(raw)
        if value["process"] != process_identity(os.getpid()):
            fail("udp_filter_history_actor")
        return value

    def snapshot(self):
        """Ordinary read/write transaction; may recover SQLite's own hot journal."""
        with self._connection() as connection:
            return self._rows(connection)

    @classmethod
    def inspect_readonly(cls, directory):
        if cls is not UdpFilterJournal:
            fail()
        result = cls.__new__(cls)
        result.directory = private_directory(directory)
        result.path = result.directory / cls.filename
        with result._connection(readonly=True) as connection:
            return result._rows(connection)

    def begin(self, raw):
        value = self._actor(raw)
        identity = identity_for(raw)
        with self._connection() as connection:
            entries = self._rows(connection)
            for current in entries:
                if current.identity == identity:
                    if current.value()["intent"] != value:
                        fail("udp_filter_history_conflict")
                    return current  # Data replay never invokes a native Add.
            if any(e.value()["phase"] != "closed" for e in entries):
                fail("udp_filter_history_pending")
            if len(entries) >= MAX_OPERATIONS:
                fail("udp_filter_history_capacity")
            result = self._save(
                connection,
                identity,
                dict(v=1, revision=0, phase="calling", intent=value, report=None, closure=None),
                insert=True,
            )
        return result

    def _current(self, connection, expected):
        if (
            type(expected) is not UdpEntry
            or _entry(expected.identity, expected.revision, expected.value()) != expected
        ):
            fail()
        self._actor(canonical(expected.value()["intent"]))
        current = next((e for e in self._rows(connection) if e.identity == expected.identity), None)
        if (
            current is None
            or current.value()["intent"] != expected.value()["intent"]
            or current.revision < expected.revision
            or (current.revision == expected.revision and current != expected)
        ):
            fail("udp_filter_history_conflict")
        return current

    def applied(self, expected, *, filter_id, engine_key_le):
        report = dict(status=0, filter_id=filter_id, engine_key_le=engine_key_le)
        with self._connection() as connection:
            current = self._current(connection, expected)
            value = current.value()
            if value["report"] is not None:
                if value["report"] != report:
                    fail("udp_filter_history_conflict")
                # Equality alone must not accept bool/float for typed integers.
                _entry(current.identity, current.revision, dict(value, report=report))
                return current
            if current != expected or value["phase"] != "calling":
                fail("udp_filter_history_conflict")
            value.update(revision=1, phase="active", report=report)
            result = self._save(connection, current.identity, value)
        return result

    def closing(self, expected):
        with self._connection() as connection:
            current = self._current(connection, expected)
            value = current.value()
            if value["report"] != expected.value()["report"]:
                fail("udp_filter_history_conflict")
            if value["phase"] in ("closing", "closed"):
                return current
            if current != expected or value["phase"] not in ("calling", "active"):
                fail("udp_filter_history_conflict")
            # A failed/unreported Add may close its original engine too; no report is invented.
            value.update(revision=2, phase="closing")
            result = self._save(connection, current.identity, value)
        return result

    def closed(self, expected, *, engine_close_confirmed):
        if engine_close_confirmed is not True:
            fail()
        closure = dict(original_closed=True, engine_close_confirmed=True)
        with self._connection() as connection:
            current = self._current(connection, expected)
            value = current.value()
            if value["report"] != expected.value()["report"]:
                fail("udp_filter_history_conflict")
            if value["phase"] == "closed":
                if value["closure"] != closure:
                    fail("udp_filter_history_conflict")
                return current
            if current != expected or value["phase"] != "closing":
                fail("udp_filter_history_conflict")
            value.update(revision=3, phase="closed", closure=closure)
            result = self._save(connection, current.identity, value)
        return result

    def unstarted(self, expected):
        """Record a producer's distinct never-opened fact; never native authority.

        The original writer must independently prove its retired primitive never
        created an engine. Missing reports or unknown opens are not that proof.
        This method cannot complete another actor's row or a reported operation.
        """
        closure = dict(
            original_closed=True, engine_close_confirmed=False, engine_open_attempted=False
        )
        with self._connection() as connection:
            current = self._current(connection, expected)
            value = current.value()
            if value["report"] is not None or expected.value()["report"] is not None:
                fail("udp_filter_history_conflict")
            if value["phase"] == "closed":
                if value["closure"] != closure:
                    fail("udp_filter_history_conflict")
                return current
            if current != expected or value["phase"] != "closing":
                fail("udp_filter_history_conflict")
            value.update(revision=3, phase="closed", closure=closure)
            result = self._save(connection, current.identity, value)
        return result
