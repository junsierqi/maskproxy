"""Bounded v2 WFP data history; archived records never confer native authority."""

import hashlib
import os
import sqlite3
import sys
from contextlib import contextmanager

from . import windows_wfp_journal as legacy
from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import present, private_directory, private_file
from .private_store import SCHEMA

MAX_ARCHIVED = 4096
MAX_BYTES = 4096 * 4096
ARCHIVE_SCHEMA = SCHEMA.replace("CREATE TABLE profiles", "CREATE TABLE archived", 1)
TABLES = [("table", "archived", ARCHIVE_SCHEMA), ("table", "profiles", SCHEMA)]
CACHE_DOMAIN = b"maskproxy-wfp-closed-ciphertext-v2\0"


class WfpHistory(legacy.WfpJournal):
    """Fresh schema2 at the original filename, hot32 plus bounded closed history.

    V1 is deliberately refused, including an empty v1 database. There is no
    migration, alternate-root fallback, pruning, native adoption or native call.
    Original actor/CAS/report/closure semantics are inherited unchanged.
    """

    def __init__(self, directory, *, initialize=False):
        self.directory = private_directory(directory)
        self.path = self.directory / self.filename
        self._archive_cache = None
        if type(initialize) is not bool:
            legacy.fail()
        if initialize:
            self._sidecars(readonly=True)  # An orphaned journal must never become a fresh database.
            descriptor = None
            try:
                with defer_worker_interrupt():
                    descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    os.close(descriptor)
                    descriptor = None
                with self._connection(bootstrap=True) as connection:
                    connection.execute(SCHEMA)
                    connection.execute(ARCHIVE_SCHEMA)
                    connection.execute(f"PRAGMA application_id={self.application_id}")
                    connection.execute("PRAGMA user_version=2")
            except BaseException as error:
                if descriptor is not None:
                    error.wfp_history_descriptor = descriptor
                raise
        else:
            with self._connection():
                pass

    def _header(self):
        private_file(self.path)
        with self.path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            header = stream.read(100)
        if (
            len(header) == 100
            and header[:16] == b"SQLite format 3\0"
            and int.from_bytes(header[68:72], "big") == self.application_id
            and int.from_bytes(header[60:64], "big") == 1
        ):
            raise ClientError(
                "wfp_history_legacy", "Legacy filtering history is retained and requires review."
            ) from None
        if (
            not 4096 <= info.st_size <= MAX_BYTES
            or info.st_size % 4096
            or len(header) != 100
            or header[:16] != b"SQLite format 3\0"
            or header[16:20] != b"\x10\x00\x01\x01"
            or int.from_bytes(header[60:64], "big") != 2
            or int.from_bytes(header[68:72], "big") != self.application_id
        ):
            legacy.fail()
        return info.st_size

    def _sidecars(self, *, readonly=False):
        for suffix in ("-journal", "-wal", "-shm"):
            path = self.path.with_name(self.path.name + suffix)
            if present(path):
                if readonly:
                    legacy.fail("wfp_history_pending")
                try:
                    private_file(path)
                except ClientError:
                    if present(path):
                        raise

    def _structure(self, connection):
        if (
            connection.execute("PRAGMA application_id").fetchone() != (self.application_id,)
            or connection.execute("PRAGMA user_version").fetchone() != (2,)
            or connection.execute("PRAGMA page_size").fetchone() != (4096,)
            or connection.execute("PRAGMA page_count").fetchone()[0] > 4096
            or connection.execute("PRAGMA journal_mode").fetchone() != ("delete",)
            or connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]
            or connection.execute(
                "SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' "
                "ORDER BY name"
            ).fetchall()
            != TABLES
            or connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
            > legacy.MAX_OPERATIONS
            or connection.execute("SELECT COUNT(*) FROM archived").fetchone()[0] > MAX_ARCHIVED
        ):
            legacy.fail()

    @staticmethod
    def _close_connection(connection, original):
        if connection is None:
            return
        try:
            with defer_worker_interrupt():
                connection.close()
        except BaseException as error:
            target = error if original is None else original
            target.wfp_history_connection = connection
            if original is None:
                raise
            original.add_note("Original filtering history connection cleanup remains uncertain.")

    @contextmanager
    def _connection(self, *, bootstrap=False):
        connection = None
        try:
            private_directory(self.directory)
            private_file(self.path)
            self._sidecars()
            if not bootstrap:
                self._header()  # Refuse v1 before SQLite can recover or write it.
            with defer_worker_interrupt():
                connection = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA max_page_count=4096")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("PRAGMA synchronous").fetchone() != (2,):
                legacy.fail()
            if not bootstrap:
                self._structure(connection)
            yield connection
            connection.commit()
        except (sqlite3.Error, OSError, ValueError, TypeError, UnicodeError):
            legacy.fail()
        finally:
            self._close_connection(connection, sys.exc_info()[1])

    @staticmethod
    def _cipher(connection, identity, revision, size, digest):
        blob = connection.execute(
            "SELECT payload FROM archived WHERE identity=?", (identity,)
        ).fetchone()[0]
        if type(blob) is not bytes or len(blob) != size:
            legacy.fail()
        digest.update(identity.encode("ascii"))
        digest.update(bytes((revision,)))
        digest.update(size.to_bytes(4, "big"))
        digest.update(blob)
        return blob

    def _archived(self, connection):
        metadata = connection.execute(
            "SELECT identity,revision,length(payload) FROM archived ORDER BY identity LIMIT 4097"
        ).fetchall()
        if len(metadata) > MAX_ARCHIVED:
            legacy.fail()
        first = hashlib.sha256(CACHE_DOMAIN)
        for identity, revision, size in metadata:
            if (
                not legacy._hex(identity, 64)
                or type(revision) is not int
                or revision not in (2, 3)
                or type(size) is not int
                or not 0 < size <= legacy.LIMIT + 4096
            ):
                legacy.fail()
            self._cipher(connection, identity, revision, size, first)
        fingerprint = first.digest()
        cached = self._archive_cache
        if cached is not None and cached[0] == fingerprint:
            return cached[1]
        second = hashlib.sha256(CACHE_DOMAIN)
        entries = []
        for identity, revision, size in metadata:
            blob = self._cipher(connection, identity, revision, size, second)
            entry = self._decode(identity, revision, blob)
            if entry.value()["phase"] != "closed":
                legacy.fail("wfp_history_pending")
            entries.append(entry)
        if second.digest() != fingerprint:
            legacy.fail("wfp_history_conflict")
        result = tuple(entries)
        self._archive_cache = fingerprint, result  # Immutable data, never hot/native authority.
        return result

    def _rows(self, connection):
        hot = super()._rows(connection)  # Original32/lifetime/actor-entry schema validation.
        cold = self._archived(connection)
        if {entry.identity for entry in hot} & {entry.identity for entry in cold}:
            legacy.fail("wfp_history_conflict")
        return tuple(sorted(hot + cold, key=lambda entry: entry.identity))

    def begin(self, intent):
        value = self._actor(intent)
        identity = legacy.identity_for(intent)
        with self._connection() as connection:
            entries = self._rows(connection)
            for current in entries:
                if current.identity == identity:
                    if current.value()["intent"] != value:
                        legacy.fail("wfp_history_conflict")
                    return current  # Closed archived data cannot authorize another Add.
            if any(entry.value()["phase"] != "closed" for entry in entries):
                legacy.fail("wfp_history_pending")
            hot = connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
            cold = len(entries) - hot
            if hot == legacy.MAX_OPERATIONS:
                if cold + hot > MAX_ARCHIVED:
                    legacy.fail("wfp_history_capacity")
                connection.execute(
                    "INSERT INTO archived SELECT identity,revision,payload FROM profiles"
                )
                connection.execute("DELETE FROM profiles")
            result = self._save(
                connection,
                dict(v=1, revision=0, phase="calling", intent=value, report=None, closure=None),
                identity,
                insert=True,
            )
        return result

    @classmethod
    def inspect_readonly(cls, directory):
        store = cls.__new__(cls)
        store.directory = private_directory(directory)
        store.path = store.directory / cls.filename
        store._archive_cache = None
        store._sidecars(readonly=True)
        size = store._header()
        connection = None
        try:
            with defer_worker_interrupt():
                connection = sqlite3.connect(
                    store.path.as_uri() + "?mode=ro&cache=private", uri=True, timeout=2
                )
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            if connection.execute("PRAGMA query_only").fetchone() != (1,) or connection.execute(
                "PRAGMA page_count"
            ).fetchone() != (size // 4096,):
                legacy.fail()
            store._structure(connection)
            result = store._rows(connection)
            store._sidecars(readonly=True)
            private_file(store.path)
            return result
        except (sqlite3.Error, OSError, ValueError, TypeError, UnicodeError):
            legacy.fail()
        finally:
            store._close_connection(connection, sys.exc_info()[1])
