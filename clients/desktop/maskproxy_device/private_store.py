"""Shared private SQLite/DPAPI primitives; no account or signing dependencies."""

import json
import os
import sqlite3
from contextlib import contextmanager

from .errors import ClientError
from .private_storage import dpapi, present, private_directory, private_file

APPLICATION_ID = 0x4D504431

SCHEMA = (
    "CREATE TABLE profiles (identity TEXT PRIMARY KEY, "
    "revision INTEGER NOT NULL, payload BLOB NOT NULL)"
)

MAX_PAYLOAD = 256 * 1024


def fail(code="invalid_device_state"):
    messages = {
        "state_missing": "Device state is missing; initialize or recover it explicitly.",
        "state_conflict": "Device state changed; reload it before another explicit operation.",
        "state_capacity": "Device state capacity was reached.",
        "profile_changed": (
            "The saved profile or portal trust changed; explicit recovery is required."
        ),
        "invalid_device_state": "Device state could not be verified; it will not be replaced.",
    }
    raise ClientError(code, messages[code]) from None


class _PrivateStore:
    filename = "state.sqlite3"
    application_id = APPLICATION_ID

    def __init__(self, directory, *, initialize=False):
        self.directory = private_directory(directory)
        self.path = self.directory / self.filename
        try:
            if initialize:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
                with self._connection(bootstrap=True) as connection:
                    connection.execute(SCHEMA)
                    connection.execute(f"PRAGMA application_id={self.application_id}")
                    connection.execute("PRAGMA user_version=1")
            else:
                if not self.path.exists():
                    fail("state_missing")
                with self._connection():
                    pass
        except (OSError, sqlite3.Error, ValueError):
            fail()

    @contextmanager
    def _connection(self, *, bootstrap=False):
        connection = None
        try:
            private_directory(self.directory)
            private_file(self.path)
            for suffix in ("-journal", "-wal", "-shm"):
                sibling = self.path.with_name(self.path.name + suffix)
                if present(sibling):
                    try:
                        private_file(sibling)
                    except ClientError:
                        # A peer can commit/delete its journal between the
                        # existence check and stat/ACL lookup. Only verified
                        # absence is safe; an extant unsafe file still fails.
                        if present(sibling):
                            raise
            # mode=rw never initializes a missing database on a later call.
            connection = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA max_page_count=4096")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if not bootstrap:
                if (
                    connection.execute("PRAGMA application_id").fetchone() != (self.application_id,)
                    or connection.execute("PRAGMA user_version").fetchone() != (1,)
                    or connection.execute("PRAGMA page_size").fetchone() != (4096,)
                    or connection.execute("PRAGMA journal_mode").fetchone() != ("delete",)
                    or connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]
                    or connection.execute(
                        "SELECT type, name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
                    ).fetchall()
                    != [("table", "profiles", SCHEMA)]
                    or connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] > 128
                ):
                    fail()
            yield connection
            connection.commit()
        except (sqlite3.Error, OSError, ValueError, TypeError, UnicodeError):
            fail()
        finally:
            if connection is not None:
                connection.close()  # rolls back an uncommitted failed operation

    def _encode(self, identity, payload):
        data = json.dumps(payload, ensure_ascii=True, allow_nan=False).encode()
        if len(data) > MAX_PAYLOAD - 4096:
            fail()
        return dpapi(data, identity.encode()) if os.name == "nt" else data
