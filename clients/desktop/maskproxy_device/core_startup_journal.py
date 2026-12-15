"""Inactive startup transcript. No row grants execution, retirement or cleanup authority."""

import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import PureWindowsPath

from .errors import ClientError
from .json_contract import decode_json
from .private_storage import dpapi, present, private_directory
from .private_store import _PrivateStore
from .process_identity import process_identity
from .session_lock import SessionLock
from .vpn_runtime import VERSION, approved_manifest

IDENTITY = hashlib.sha256(b"maskproxy-core-startup-v1").hexdigest()
LIMIT = 16384
PHASES = ("prepared", "attached", "calling", "reported")


def fail(code="invalid_core_startup"):
    messages = {
        "invalid_core_startup": "Core startup evidence could not be verified.",
        "core_startup_pending": "Prior core startup evidence remains pending.",
        "core_startup_conflict": "Core startup evidence changed; inspect the original record.",
        "core_startup_owner_changed": "The original startup controller is unavailable.",
    }
    raise ClientError(code, messages[code]) from None


def _hex(value, length):
    return type(value) is str and re.fullmatch("[a-f0-9]{" + str(length) + "}", value) is not None


def _path(value):
    if type(value) is not str or not 0 < len(value) <= 4096 or "/" in value:
        return False
    path = PureWindowsPath(value)
    return (
        re.fullmatch(r"[A-Za-z]:", path.drive) is not None
        and path.is_absolute()
        and str(path) == value
        and all(
            part not in (".", "..")
            and not any(c in part for c in '<>"|?*\0:')
            and not part.endswith((" ", "."))
            for part in path.parts[1:]
        )
    )


def _identity(value):
    if (
        type(value) is not dict
        or set(value) != {"pid", "boot", "start", "owner", "executable"}
        or type(value["pid"]) is not int
        or not 1 < value["pid"] < 2**31
        or type(value["boot"]) is not str
        or re.fullmatch(r"win-system-v1:[1-9][0-9]{0,19}", value["boot"]) is None
        or int(value["boot"].split(":")[1]) >= 2**64
        or type(value["start"]) is not str
        or re.fullmatch(r"[1-9][0-9]{0,19}", value["start"]) is None
        or int(value["start"]) >= 2**64
        or type(value["owner"]) is not str
        or len(value["owner"]) > 128
        or re.fullmatch(r"S-[0-9]+(?:-[0-9]+){2,17}", value["owner"]) is None
        or not _path(value["executable"])
    ):
        fail()


def _report(value):
    if (
        type(value) is not dict
        or set(value) != {"attempted", "result", "error", "receipt"}
        or type(value["attempted"]) is not bool
        or type(value["receipt"]) is not bool
        or any(
            item is not None and (type(item) is not int or not 0 <= item < 2**32)
            for item in (value["result"], value["error"])
        )
        or (not value["attempted"] and any(value[k] is not None for k in ("result", "error")))
        or (value["error"] is not None and value["result"] != 0xFFFFFFFF)
        or (value["receipt"] and (not value["attempted"] or value["result"] != 1))
    ):
        fail()


def canonical(value):
    try:
        raw = json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True).encode("ascii")
        if len(raw) > LIMIT:
            fail()
        return raw
    except (ValueError, TypeError, UnicodeError, RecursionError):
        fail()


@dataclass(frozen=True, slots=True, repr=False)
class StartupEntry:
    revision: int
    payload: bytes

    def value(self):
        return decode_json(self.payload, limit=LIMIT)


def entry(revision, value):
    try:
        if (
            type(revision) is not int
            or not 0 <= revision <= 3
            or type(value) is not dict
            or set(value)
            != {
                "v",
                "revision",
                "phase",
                "token",
                "controller",
                "runtime",
                "command_sha256",
                "channel_nonce",
                "child",
                "report",
            }
            or type(value["v"]) is not int
            or value["v"] != 1
            or type(value["revision"]) is not int
            or value["revision"] != revision
            or value["phase"] != PHASES[revision]
            or not _hex(value["token"], 32)
            or not _hex(value["channel_nonce"], 32)
            or not _hex(value["command_sha256"], 64)
        ):
            fail()
        _identity(value["controller"])
        runtime = value["runtime"]
        if (
            type(runtime) is not dict
            or set(runtime) != {"version", "sha256", "executable"}
            or runtime["version"] != VERSION
            or runtime["sha256"] != approved_manifest()["files"]["openvpn.exe"]["sha256"]
            or not _path(runtime["executable"])
            or PureWindowsPath(runtime["executable"]).name != "openvpn.exe"
        ):
            fail()
        if revision == 0:
            if value["child"] is not None:
                fail()
        else:
            child, controller = value["child"], value["controller"]
            _identity(child)
            if (
                child["pid"] == controller["pid"]
                or any(child[k] != controller[k] for k in ("owner", "boot"))
                or child["executable"] != runtime["executable"]
            ):
                fail()
        if revision < 3:
            if value["report"] is not None:
                fail()
        else:
            _report(value["report"])
        return StartupEntry(revision, canonical(value))
    except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, RecursionError):
        fail()


class CoreStartupJournal(_PrivateStore):
    filename = "core-startup.sqlite3"
    application_id = 0x4D504353

    @classmethod
    def open(cls, directory, *, create=False):
        if type(create) is not bool:
            fail()
        root = private_directory(directory)
        with SessionLock(root, IDENTITY):
            exists = present(root / cls.filename)
            if not exists and not create:
                fail()
            return cls(root, initialize=not exists)

    def _current(self, connection, expected=None):
        rows = connection.execute(
            "SELECT identity,revision,payload FROM profiles LIMIT 2"
        ).fetchall()
        if len(rows) > 1 or (rows and rows[0][0] != IDENTITY):
            fail()
        current = None
        if rows:
            _, revision, blob = rows[0]
            if type(blob) is not bytes or not 0 < len(blob) <= LIMIT + 4096:
                fail()
            raw = dpapi(blob, IDENTITY.encode(), decrypt=True) if os.name == "nt" else blob
            current = entry(revision, decode_json(raw, limit=LIMIT))
        if expected is not None and current != expected:
            fail("core_startup_conflict")
        return current

    def load(self):
        with self._connection() as connection:
            return self._current(connection)

    def _save(self, connection, value, *, insert=False):
        checked = entry(value["revision"], value)
        blob = self._encode(IDENTITY, checked.value())
        raw = dpapi(blob, IDENTITY.encode(), decrypt=True) if os.name == "nt" else blob
        if entry(checked.revision, decode_json(raw, limit=LIMIT)) != checked:
            fail()
        if insert:
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?)", (IDENTITY, checked.revision, blob)
            )
        else:
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (checked.revision, blob, IDENTITY),
            )
        return checked

    def begin(self, runtime, command_sha256, channel_nonce):
        value = dict(
            v=1,
            revision=0,
            phase="prepared",
            token=secrets.token_hex(16),
            controller=process_identity(os.getpid()),
            runtime=runtime,
            command_sha256=command_sha256,
            channel_nonce=channel_nonce,
            child=None,
            report=None,
        )
        entry(0, value)
        with self._connection() as connection:
            if self._current(connection) is not None:
                fail("core_startup_pending")
            result = self._save(connection, value, insert=True)
        return result

    @staticmethod
    def _actor(expected):
        if type(expected) is not StartupEntry:
            fail()
        value = expected.value()
        if entry(expected.revision, value) != expected:
            fail()
        if value["controller"] != process_identity(os.getpid()):
            fail("core_startup_owner_changed")
        return value

    def advance(self, expected, *, child=None, report=None):
        value = self._actor(expected)
        if expected.revision == 0 and child is not None and report is None:
            value["child"] = child
        elif expected.revision == 1 and child is None and report is None:
            pass
        elif expected.revision == 2 and child is None and report is not None:
            _report(report)
            value["report"] = report
        else:
            fail()
        value["revision"] += 1
        value["phase"] = PHASES[value["revision"]]
        checked = entry(value["revision"], value)
        with self._connection() as connection:
            current = self._current(connection)
            if current == checked:
                return current  # Exact next-state replay never executes a process.
            if current != expected:
                fail("core_startup_conflict")
            result = self._save(connection, value)
        return result
