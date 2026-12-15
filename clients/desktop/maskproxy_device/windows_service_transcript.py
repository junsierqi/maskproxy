"""Inactive service-request phases; no executor, ACK sender or cleanup authority.

Caller context and parsed bytes are data. A future live broker must separately
prove the original peer, native identity, allowed effects and ownership.
"""

import hashlib
import json
import os
import struct
from dataclasses import dataclass

from . import windows_network_messages as wire
from . import windows_network_operations as legacy
from .errors import ClientError
from .json_contract import decode_json
from .private_storage import dpapi, present, private_directory
from .private_store import MAX_PAYLOAD, _PrivateStore
from .process_identity import process_identity
from .session_lock import SessionLock

LOCK = hashlib.sha256(b"maskproxy-inactive-service-transcript-v2").hexdigest()
CONTEXT = frozenset(legacy._CONTEXT - {"v"}) | {"channel_token"}
PHASES = ("prepared", "calling", "reported")
_DECODERS = {
    1: wire.decode_address,
    2: wire.decode_address,
    3: wire.decode_route,
    4: wire.decode_route,
    5: wire.decode_dns,
    6: wire.decode_dns,
    7: wire.decode_nrpt,
    8: wire.decode_nrpt,
    11: wire.decode_flush_neighbors,
    12: wire.decode_wfp_block,
    13: wire.decode_wfp_block,
    17: wire.decode_mtu,
}


def fail(code="invalid_service_transcript"):
    messages = {
        "invalid_service_transcript": "Service request data could not be verified.",
        "service_transcript_conflict": "Original service request data changed.",
        "service_transcript_pending": "Prior service request outcome remains pending.",
        "service_transcript_owner_changed": "Original service request creator is unavailable.",
        "service_transcript_capacity": "Service request record capacity was reached.",
    }
    raise ClientError(code, messages[code]) from None


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False).encode("ascii")


def decode_request(raw):
    if type(raw) is not bytes or not 24 <= len(raw) <= wire.NRPT_SIZE:
        fail()
    decoder = _DECODERS.get(struct.unpack_from("<I", raw)[0])
    if decoder is None:
        fail()
    try:
        return wire.validate_service_request(decoder(raw))
    except ClientError:
        fail()


def _context(value):
    if type(value) is not dict or set(value) != CONTEXT:
        fail()
    if not legacy._hex(value["channel_token"], 32):
        fail()
    legacy._context(value)  # Same strict process/runtime/adapter data; no v1 store access.


def _report(value, request):
    if type(value) is not dict or set(value) != {"status", "candidate_ack"}:
        fail()
    status = value["status"]
    if status is not None and (type(status) is not int or not 0 <= status < 2**32):
        fail()
    expected = None if status is None else wire.encode_ack(request, status).hex()
    if value["candidate_ack"] != expected:
        fail()


@dataclass(frozen=True, slots=True, repr=False)
class ServiceRecord:
    identity: str
    revision: int
    payload: bytes

    def value(self):
        return decode_json(self.payload, limit=MAX_PAYLOAD)


def _payload(identity, revision, value):
    try:
        if (
            not legacy._hex(identity, 64)
            or type(revision) is not int
            or not 0 <= revision <= 2
            or type(value) is not dict
            or set(value)
            != {
                "v",
                "operation_id",
                "phase",
                "revision",
                "context",
                "wire",
                "wire_sha256",
                "type",
                "report",
            }
            or value["operation_id"] != identity
            or type(value["v"]) is not int
            or value["v"] != 2
            or type(value["revision"]) is not int
            or value["revision"] != revision
            or value["phase"] != PHASES[revision]
            or type(value["wire"]) is not str
            or not 48 <= len(value["wire"]) <= 2 * wire.NRPT_SIZE
        ):
            fail()
        _context(value["context"])
        raw = bytes.fromhex(value["wire"])
        if raw.hex() != value["wire"] or hashlib.sha256(raw).hexdigest() != value["wire_sha256"]:
            fail()
        request = decode_request(raw)
        if (
            value["type"] != type(request).__name__
            or request.interface_index != value["context"]["adapter"]["index"]
        ):
            fail()
        if revision == 2:
            _report(value["report"], request)
        elif value["report"] is not None:
            fail()
        encoded = canonical(value)
        if len(encoded) > MAX_PAYLOAD - 4096:
            fail()
        return ServiceRecord(identity, revision, encoded)
    except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, ClientError):
        fail()


def _creator(expected):
    if (
        type(expected) is not ServiceRecord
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
    if value["context"]["controller"] != process_identity(os.getpid()):
        fail("service_transcript_owner_changed")
    return value


class ServiceTranscript(_PrivateStore):
    filename = "windows-service-transcript-v2.sqlite3"
    application_id = 0x4D505332

    def receive(self, channel, operation_id, context, *, timeout=5):
        """Inactive original-channel intake: persist data, never execute or ACK.

        A consumed message or ambiguous commit is never read again. The original
        channel retains this store even when an exception is remapped by a caller.
        Adapter metadata remains data, not ownership or permission for effects.
        """
        from .key_process import defer_worker_interrupt
        from .vpn_process import single_threaded
        from .windows_message_pipe import MessagePipe, _timeout

        if (
            type(self) is not ServiceTranscript
            or os.name != "nt"
            or not single_threaded()
            or type(channel) is not MessagePipe
            or not legacy._hex(operation_id, 64)
        ):
            fail()
        _timeout(timeout)
        _context(context)
        frozen = canonical(context)
        with channel._lock:
            self._original_channel(channel, context)
            binding = getattr(channel, "_service_intake", None)
            if binding is not None and binding != (self, frozen):
                fail("service_transcript_conflict")
            if getattr(channel, "_service_intake_uncertain", False):
                fail("service_transcript_pending")
            with self._connection() as connection:
                records = self._all(connection)
                if self._current(connection, operation_id) is not None:
                    fail("service_transcript_conflict")  # Replay must not consume another message.
                if any(
                    item.revision != 2 or item.value()["report"]["status"] is None
                    for item in records
                ):
                    fail("service_transcript_pending")
                if len(records) >= 128:
                    fail("service_transcript_capacity")
            with defer_worker_interrupt():
                channel._service_intake = (self, frozen)
                channel._service_intake_uncertain = True
            try:
                raw = channel.read_message(timeout=timeout)
                self._original_channel(channel, context)
                if canonical(context) != frozen:
                    fail("service_transcript_conflict")
                result = self.prepare(operation_id, raw, context)
                channel._service_intake_uncertain = False
                return result
            except BaseException as error:
                channel._failed = True
                error.pipe_owner = channel
                raise

    def reject_next(self, channel, operation_id, context, *, timeout=5):
        """Consume and durably refuse one request; never reusable or successful.

        The saved status is a local unsupported decision, not a native result.
        A full local ACK write is not evidence of peer receipt. The runtime
        owner must still retire its original child before releasing file pins.
        """
        record = self.receive(channel, operation_id, context, timeout=timeout)
        runtime, completed = None, False

        def retain(error):
            error.pipe_owner = channel
            if runtime is not None:
                error.runtime_owner = runtime
            error.service_record = record  # Last acknowledged data, not current DB/IO authority.
            error.ack_write_completed = completed

        try:
            channel._service_intake_uncertain = True
            runtime = channel._child_owner._approved_runtime_owner
            record = self.calling(record)
            record = self.report(record, 50)  # ERROR_NOT_SUPPORTED, never caller-selected status.
            self._original_channel(channel, context)
            ack = bytes.fromhex(record.value()["report"]["candidate_ack"])
            channel.write_message(ack, timeout=timeout)
            completed = True
        except BaseException as error:
            retain(error)
            raise
        finally:
            channel._service_intake_uncertain = True
            channel._failed = True
        error = ClientError(
            "windows_service_request_refused",
            "This Windows service request is unsupported; the original channel must stop.",
        )
        retain(error)
        raise error

    @staticmethod
    def _original_channel(channel, context):
        from .vpn_process_windows import NativeWindowsProcess
        from .vpn_runtime import ApprovedRuntime

        child = channel._child_owner
        runtime = getattr(child, "_approved_runtime_owner", None)
        if (
            type(child) is not NativeWindowsProcess
            or type(runtime) is not ApprovedRuntime
            or channel.closed
            or channel._failed
            or channel._for_child is not True
            or channel._launch_attempted is not True
            or not channel._server
            or channel._client is not None
            or channel._pending is not None
            or child.message_pipe is not channel
            or child.closed
            or child.closing
            or not child.handle
            or not child.job
            or child.suspended is not False
            or child.resume_attempted is not True
            or type(child.resume_result) is not int
            or child.resume_result != 1
            or child.resume_error is not None
            or child.primary_thread is not None
            or runtime.closed
            or runtime.closing
            or not runtime.pins
            or runtime.descriptor is not None
            or runtime._pending_child is not child
            or runtime._pending_channel is not channel
            or context["runtime"]
            != dict(abi=wire.ABI, version=runtime.version, core_sha256=runtime.sha256)
            or context["controller"] != process_identity(os.getpid())
            or context["core"] != child.observe_identity(runtime.executable).as_record()
        ):
            fail("service_transcript_owner_changed")

    @classmethod
    def open(cls, directory, *, create=False):
        if type(create) is not bool:
            fail()
        root = private_directory(directory)
        with SessionLock(root, LOCK):
            exists = present(root / cls.filename)
            if not exists and not create:
                fail()
            return cls(root, initialize=not exists)

    def _decode(self, identity, revision, blob):
        try:
            if (
                not legacy._hex(identity, 64)
                or type(blob) is not bytes
                or not 0 < len(blob) <= MAX_PAYLOAD
            ):
                fail()
            raw = dpapi(blob, identity.encode(), decrypt=True) if os.name == "nt" else blob
            return _payload(identity, revision, decode_json(raw, limit=MAX_PAYLOAD))
        except (ValueError, TypeError, KeyError, OSError, UnicodeError, ClientError):
            fail()

    def _current(self, connection, identity):
        if not legacy._hex(identity, 64):
            fail()
        row = connection.execute(
            "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
        ).fetchone()
        return self._decode(identity, *row) if row is not None else None

    def _all(self, connection):
        rows = connection.execute(
            "SELECT identity,revision,payload FROM profiles LIMIT 129"
        ).fetchall()
        if len(rows) > 128:
            fail()
        return [self._decode(*row) for row in rows]

    def load(self, identity):
        with self._connection() as connection:
            return self._current(connection, identity)

    def any_pending(self):
        with self._connection() as connection:
            return bool(self._all(connection))  # Known results never retire an operation.

    def _save(self, connection, record, *, insert=False):
        value = _payload(record.identity, record.revision, record.value())
        blob = self._encode(value.identity, value.value())
        checked = self._decode(value.identity, value.revision, blob)
        if checked != value:
            fail()
        if insert:
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?)", (value.identity, value.revision, blob)
            )
        else:
            connection.execute(
                "UPDATE profiles SET revision=?,payload=? WHERE identity=?",
                (value.revision, blob, value.identity),
            )
        return checked

    def prepare(self, operation_id, raw, context):
        request = decode_request(raw)
        initial = _payload(
            operation_id,
            0,
            dict(
                v=2,
                operation_id=operation_id,
                phase="prepared",
                revision=0,
                context=context,
                wire=raw.hex(),
                wire_sha256=hashlib.sha256(raw).hexdigest(),
                type=type(request).__name__,
                report=None,
            ),
        )
        _creator(initial)
        with self._connection() as connection:
            records = self._all(connection)
            current = self._current(connection, operation_id)
            if current is not None:
                saved = current.value()
                saved.update(phase="prepared", revision=0, report=None)
                if _payload(operation_id, 0, saved) != initial:
                    fail("service_transcript_conflict")
                return current  # Never reissues calling authority, including after a lost return.
            if any(
                item.revision != 2 or item.value()["report"]["status"] is None for item in records
            ):
                fail("service_transcript_pending")
            if len(records) >= 128:
                fail("service_transcript_capacity")
            result = self._save(connection, initial, insert=True)
        return result

    def calling(self, expected):
        value = _creator(expected)
        if expected.revision != 0:
            fail("service_transcript_conflict")
        with self._connection() as connection:
            self._all(connection)
            if self._current(connection, expected.identity) != expected:
                fail("service_transcript_conflict")
            value.update(phase="calling", revision=1)
            result = self._save(connection, _payload(expected.identity, 1, value))
        return result  # FULL commit completed; data only, not a callable/native capability.

    def report(self, expected, status):
        value = _creator(expected)
        if expected.revision != 1:
            fail("service_transcript_conflict")
        request = decode_request(bytes.fromhex(value["wire"]))
        if status is not None and (type(status) is not int or not 0 <= status < 2**32):
            fail()
        report = dict(
            status=status,
            candidate_ack=None if status is None else wire.encode_ack(request, status).hex(),
        )
        with self._connection() as connection:
            self._all(connection)
            current = self._current(connection, expected.identity)
            if current is None:
                fail("service_transcript_conflict")
            if current.revision == 2:
                replay = current.value()
                replay.update(phase="calling", revision=1, report=None)
                if _payload(expected.identity, 1, replay) != expected:
                    fail("service_transcript_conflict")
                if current.value()["report"] != report:
                    fail("service_transcript_conflict")
                return current
            if current != expected:
                fail("service_transcript_conflict")
            value.update(phase="reported", revision=2, report=report)
            result = self._save(connection, _payload(expected.identity, 2, value))
        return result
