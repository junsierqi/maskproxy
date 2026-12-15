"""Inactive durable operation data, never native execution/ownership authority.

The future verified executor must commit an intent before its API call and
commit its exact report before acknowledgement. This module cannot delete,
reconcile or retire records. Even a fully reported transcript stays pending.
"""

import hashlib
import ipaddress
import os
import re
import secrets
from dataclasses import asdict, dataclass

from . import windows_network_state as observations
from .errors import ClientError
from .json_contract import decode_json
from .private_storage import dpapi, present, private_directory
from .private_store import MAX_PAYLOAD, _PrivateStore
from .process_identity import process_identity, valid_record
from .session_lock import SessionLock
from .windows_adapter_native import canonical_guid, valid_driver, valid_instance
from .windows_network_messages import ABI, RouteRequest, validate_request

MAX_OPERATIONS = 64
DATABASE_LOCK = hashlib.sha256(b"maskproxy-windows-network-operations-database-v1").hexdigest()
_CONTEXT = {"v", "token", "network_token", "controller", "core", "runtime", "adapter"}


def fail(code="invalid_windows_operations"):
    messages = {
        "invalid_windows_operations": "Windows operation evidence could not be verified.",
        "windows_operations_conflict": "Windows operation evidence changed; reload it.",
        "windows_operations_pending": "Prior Windows operation evidence remains pending.",
        "windows_operations_capacity": "Windows operation evidence capacity was reached.",
        "windows_operations_owner_changed": "The original Windows operation writer is unavailable.",
    }
    raise ClientError(code, messages[code]) from None


def _hex(value, length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{" + str(length) + "}", value) is not None


def _context(value):
    if (
        not _hex(value["token"], 32)
        or not _hex(value["network_token"], 32)
        or not valid_record(value["controller"])
        or not valid_record(value["core"])
        or any(value["core"][k] != value["controller"][k] for k in ("boot", "owner"))
        or value["core"]["pid"] == value["controller"]["pid"]
        or (os.name == "nt" and not value["controller"]["boot"].startswith("win-system-v1:"))
    ):
        fail()
    runtime, adapter = value["runtime"], value["adapter"]
    if (
        type(runtime) is not dict
        or set(runtime) != {"abi", "version", "core_sha256"}
        or runtime["abi"] != ABI
        or runtime["version"] != "2.7.10"
        or not _hex(runtime["core_sha256"], 64)
        or type(adapter) is not dict
        or set(adapter) != {"token", "instance", "guid", "luid", "index", "driver"}
        or not _hex(adapter["token"], 32)
        or adapter["instance"] != "ROOT\\MASKPROXYTAP\\" + adapter["token"].upper()
        or not valid_instance(adapter["instance"])
        or not valid_driver(adapter["driver"])
        or type(adapter["index"]) is not int
        or not 0 < adapter["index"] < 2**31
        or type(adapter["luid"]) is not str
        or re.fullmatch(r"[1-9][0-9]{0,19}", adapter["luid"]) is None
        or int(adapter["luid"]) >= 2**64
    ):
        fail()
    canonical_guid(adapter["guid"])


def _request(value, adapter):
    try:
        if type(value) is not dict:
            fail()
        request = validate_request(RouteRequest(**value))
        if request.interface_index != adapter["index"]:
            fail()
        return request
    except (ValueError, TypeError, KeyError, ClientError):
        fail()


def _view(value, request):
    # Keep every exposed property. This is a reported selected-row view, not
    # a global comparison, native GUID/LUID acquisition or ownership proof.
    try:
        table, rows = observations._table(value, "routes")
        if len(rows) > 1:
            fail()
        for row in rows:
            if (
                row["AddressFamily"] != request.family
                or row["InterfaceIndex"] != request.interface_index
                or ipaddress.ip_network(row["DestinationPrefix"])
                != ipaddress.ip_network(request.destination)
                or ipaddress.ip_address(row["NextHop"]).packed
                != ipaddress.ip_address(request.gateway).packed
            ):
                fail()
        return table
    except (ValueError, TypeError, KeyError, UnicodeError, ClientError):
        fail()


def _report(value, request):
    if (
        type(value) is not dict
        or set(value) != {"api", "status", "after"}
        or value["api"]
        != ("CreateIpForwardEntry2" if request.action == "add" else "DeleteIpForwardEntry2")
        or (
            value["status"] is not None
            and (type(value["status"]) is not int or not 0 <= value["status"] < 2**32)
        )
    ):
        fail()
    return dict(value, after=_view(value["after"], request) if value["after"] is not None else None)


def _payload(identity, revision, value):
    try:
        if (
            not _hex(identity, 64)
            or type(revision) is not int
            or not 0 <= revision < 2**63
            or type(value) is not dict
            or set(value) != _CONTEXT | {"revision", "operations"}
            or type(value["v"]) is not int
            or value["v"] != 1
            or type(value["revision"]) is not int
            or value["revision"] != revision
            or type(value["operations"]) is not list
            or len(value["operations"]) > MAX_OPERATIONS
        ):
            fail()
        _context(value)
        seen, unresolved, reports = set(), False, 0
        for index, operation in enumerate(value["operations"], 1):
            if (
                unresolved
                or type(operation) is not dict
                or set(operation) != {"id", "sequence", "request", "before", "report"}
                or not _hex(operation["id"], 32)
                or operation["id"] in seen
                or type(operation["sequence"]) is not int
                or operation["sequence"] != index
            ):
                fail()
            seen.add(operation["id"])
            request = _request(operation["request"], value["adapter"])
            operation["before"] = _view(operation["before"], request)
            if operation["report"] is not None:
                operation["report"] = _report(operation["report"], request)
                reports += 1
            unresolved = operation["report"] is None or operation["report"]["status"] is None
        if revision != len(value["operations"]) + reports:
            fail()
        raw = observations.canonical(value).encode("ascii")
        if len(raw) > MAX_PAYLOAD - 4096:
            fail()
        return Transcript(identity, revision, raw)
    except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, ClientError):
        fail()


@dataclass(frozen=True, slots=True, repr=False)
class Transcript:
    identity: str
    revision: int
    payload: bytes

    def value(self):
        """Return a defensive copy; callers cannot mutate the expected CAS value."""
        return decode_json(self.payload, limit=MAX_PAYLOAD)


class WindowsNetworkOperations(_PrivateStore):
    filename = "windows-network-operations.sqlite3"
    application_id = 0x4D504F50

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
        try:
            if (
                not _hex(identity, 64)
                or type(blob) is not bytes
                or not 0 < len(blob) <= MAX_PAYLOAD
            ):
                fail()
            raw = dpapi(blob, identity.encode(), decrypt=True) if os.name == "nt" else blob
            return _payload(identity, revision, decode_json(raw, limit=MAX_PAYLOAD))
        except (ValueError, TypeError, KeyError, OSError, UnicodeError, ClientError):
            fail()

    def _current(self, connection, identity, expected=None):
        if not _hex(identity, 64):
            fail()
        row = connection.execute(
            "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
        ).fetchone()
        current = self._decode(identity, *row) if row is not None else None
        if expected is not None and current != expected:
            fail("windows_operations_conflict")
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
            for identity, revision, blob in rows:
                self._decode(identity, revision, blob)
            return bool(rows)  # No report, status, or empty operation list clears a context.

    def _save(self, connection, identity, value, *, insert=False):
        record = _payload(identity, value["revision"], value)
        blob = self._encode(identity, record.value())
        # Revalidate the serialized protected bytes, not a borrowed input graph.
        record = self._decode(identity, record.revision, blob)
        if insert:
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?)", (identity, record.revision, blob)
            )
        else:
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (record.revision, blob, identity),
            )
        return record

    def begin(self, identity, network_token, core, runtime, adapter):
        value = dict(
            v=1,
            revision=0,
            token=secrets.token_hex(16),
            network_token=network_token,
            controller=process_identity(os.getpid()),
            core=core,
            runtime=runtime,
            adapter=adapter,
            operations=[],
        )
        record = _payload(identity, 0, value)
        with self._connection() as connection:
            if self._current(connection, identity) is not None:
                fail("windows_operations_pending")
            if connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] >= 128:
                fail("windows_operations_capacity")
            result = self._save(connection, identity, record.value(), insert=True)
        return result  # _connection committed FULL-sync before returning to a future executor.

    @staticmethod
    def _creator(expected):
        if (
            type(expected) is not Transcript
            or type(expected.payload) is not bytes
            or not 0 < len(expected.payload) <= MAX_PAYLOAD
        ):
            fail()
        try:
            checked = _payload(expected.identity, expected.revision, expected.value())
        except (ValueError, TypeError, UnicodeError):
            fail()
        if checked != expected:
            fail()
        value = checked.value()
        if value["controller"] != process_identity(os.getpid()):
            fail("windows_operations_owner_changed")
        return value

    def prepare(self, expected, request, before):
        value = self._creator(expected)
        request = validate_request(request)
        if request.interface_index != value["adapter"]["index"]:
            fail()
        operation = dict(
            id=secrets.token_hex(16),
            sequence=len(value["operations"]) + 1,
            request=asdict(request),
            before=_view(before, request),
            report=None,
        )
        with self._connection() as connection:
            self._current(connection, expected.identity, expected)
            if any(
                op["report"] is None or op["report"]["status"] is None for op in value["operations"]
            ):
                fail("windows_operations_pending")
            if len(value["operations"]) >= MAX_OPERATIONS:
                fail("windows_operations_capacity")
            value["operations"].append(operation)
            value["revision"] += 1
            result = self._save(connection, expected.identity, value)
        return result

    def report(self, expected, operation_id, status, after):
        expected_value = self._creator(expected)
        if not _hex(operation_id, 32):
            fail()
        with self._connection() as connection:
            current = self._current(connection, expected.identity)
            if current is None:
                fail("windows_operations_conflict")
            value = current.value()
            if any(value[k] != expected_value[k] for k in _CONTEXT):
                fail("windows_operations_conflict")
            operations = [op for op in value["operations"] if op["id"] == operation_id]
            if len(operations) != 1:
                fail("windows_operations_conflict")
            operation = operations[0]
            request = _request(operation["request"], value["adapter"])
            reported = _report(
                dict(
                    api="CreateIpForwardEntry2"
                    if request.action == "add"
                    else "DeleteIpForwardEntry2",
                    status=status,
                    after=after,
                ),
                request,
            )
            if operation["report"] is not None:
                if operation["report"] != reported:
                    fail("windows_operations_conflict")
                return current  # Exact saved report replay has no new write/revision.
            if current != expected:
                fail("windows_operations_conflict")
            operation["report"] = reported
            value["revision"] += 1
            result = self._save(connection, current.identity, value)
        return result
