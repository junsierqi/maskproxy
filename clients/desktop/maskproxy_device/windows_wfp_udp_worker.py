"""Fixed UDP policy protocol; activation requires an approved original supervisor.

Active uncertainty parks with original policy retained. Hold is a monitoring
deadline, not permission to remove protection from a possibly live core.
"""

import json
import re
import sys
import time
from dataclasses import dataclass, field

from .errors import ClientError
from .json_contract import decode_json
from .private_storage import local_windows_path
from .windows_read_pipe import NativeReadPipe
from .windows_udp_filter_journal import UdpEntry, _entry, canonical
from .windows_wfp_udp_intent import UdpBlockCandidate
from .windows_wfp_udp_writer import DurableUdpBlock

_RETAINED = []
MAX_REQUEST = MAX_LINE = 8192
MAX_OUTPUT = 16384


def fail():
    raise ClientError("windows_wfp_udp_worker_refused", "The fixed UDP worker refused input.")


@dataclass(slots=True)
class _State:
    owner: object = None
    ready_possible: bool = False
    close_attempted: bool = False
    quarantined: bool = False
    first_error: object = None
    errors: dict = field(default_factory=dict)


def _remember(state, phase, error):
    if state.first_error is None:
        state.first_error = error
    state.errors.setdefault(phase, error)  # Finite phase names; never an error queue.


def _request(raw):
    if (
        type(raw) is not bytes
        or not 0 < len(raw) <= MAX_REQUEST
        or not raw.endswith(b"\n")
        or raw.count(b"\n") != 1
    ):
        fail()
    value = decode_json(raw[:-1], limit=MAX_REQUEST)
    if (
        type(value) is not dict
        or set(value) != {"v", "run", "root", "hold_ms", "candidate", "application_id"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["run"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["run"]) is None
        or type(value["root"]) is not str
        or not 1 <= len(value["root"]) <= 512
        or type(value["hold_ms"]) is not int
        or value["hold_ms"] not in (1000, 60000)
        or type(value["candidate"]) is not dict
        or type(value["application_id"]) is not str
        or re.fullmatch("(?:[a-f0-9]{2}){1,2048}", value["application_id"]) is None
    ):
        fail()
    local_windows_path(value["root"])  # Lexical only; no target probe.
    UdpBlockCandidate.from_intent(canonical(value["candidate"]))
    return value


class _Emitter:
    def __init__(self, sink):
        self.sink, self.records, self.total = sink, 0, 0

    def send(self, value):
        raw = (
            json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("ascii")
        if not 0 < len(raw) <= MAX_LINE or self.records >= 3 or self.total + len(raw) > MAX_OUTPUT:
            fail()
        self.records += 1  # Consume output attempt before an uncertain write.
        self.total += len(raw)
        count = self.sink.write(raw)
        if type(count) is not int or count != len(raw):
            fail()
        self.sink.flush()


def _startup(reader):
    data = bytearray()
    until = time.monotonic() + 5
    while time.monotonic() < until:
        raw = reader.read(min(4096, MAX_REQUEST + 1 - len(data)))
        if raw is None:
            time.sleep(0.005)
            continue
        if type(raw) is not bytes:
            fail()
        if raw == b"":
            if not data:
                return None
            fail()
        data.extend(raw)
        if len(data) > MAX_REQUEST:
            fail()
        if b"\n" in data:
            return _request(bytes(data))
    fail()


def _control(reader, seconds):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        raw = reader.read(2)
        if raw is None:
            time.sleep(0.005)
            continue
        if type(raw) is not bytes:
            fail()
        return raw  # EOF/invalid/extra input is never a release instruction.
    fail()


def _checked(owner, phase, revision):
    entry = owner.entry
    if (
        type(entry) is not UdpEntry
        or _entry(entry.identity, entry.revision, entry.value()) != entry
        or entry.revision != revision
        or entry.value()["phase"] != phase
    ):
        fail()
    return entry


def _close(state):
    if state.close_attempted:
        fail()
    state.close_attempted = True
    state.owner.close()


def _serve(reader, emitter, state):
    if type(state) is not _State or _RETAINED:
        fail()
    _RETAINED.append(state)  # Keep original partial objects and errors, never adopt an exception.
    try:
        request = _startup(reader)
        if request is None:
            _RETAINED.remove(state)
            return 0  # No writer/engine and no native-close witness.
        candidate = UdpBlockCandidate.from_intent(canonical(request["candidate"]))
        state.owner = DurableUdpBlock.__new__(DurableUdpBlock)
        state.owner.__init__(request["root"], candidate, bytes.fromhex(request["application_id"]))
        owner = state.owner
        entry = _checked(owner, "calling", 0)
        if (
            owner.ready is not False
            or owner.closed is not False
            or owner.intent != canonical(entry.value()["intent"])
        ):
            fail()
        emitter.send(
            dict(
                v=1,
                stage="prepared",
                run=request["run"],
                operation_id=entry.identity,
                revision=0,
                intent=entry.value()["intent"],
                hold_ms=request["hold_ms"],
            )
        )
        if _control(reader, 15) != b"a":
            fail()
        returned = owner.add()
        active = _checked(owner, "active", 1)
        if returned != active or active.identity != entry.identity or owner.ready is not True:
            fail()
        # Set before any ready bytes can reach parent and permit core resume.
        state.ready_possible = True
        emitter.send(
            dict(
                v=1,
                stage="ready",
                run=request["run"],
                operation_id=active.identity,
                revision=1,
                report=active.value()["report"],
            )
        )
        if _control(reader, request["hold_ms"] / 1000) != b"q":
            fail()
        # Only the future fixed original supervisor may send q, after core retirement.
        _close(state)
        closed = _checked(owner, "closed", 3)
        if (
            closed.identity != active.identity
            or closed.value()["report"] != active.value()["report"]
            or owner.closed is not True
            or owner.resources_retired is not True
            or owner.durable_closed is not True
            or owner.engine_close_confirmed is not True
            or owner.never_started is not False
        ):
            fail()
        emitter.send(
            dict(
                v=1,
                stage="closed",
                run=request["run"],
                operation_id=closed.identity,
                revision=3,
                original_resources_retired=True,
                engine_close_confirmed=True,
                durable_closed=True,
                never_started=False,
            )
        )
        _RETAINED.remove(state)
        return 0
    except BaseException as error:
        _remember(state, "serve", error)
        if state.ready_possible:
            state.quarantined = True  # No finally close after possibly observed ready.
        elif state.owner is not None and not state.close_attempted:
            try:
                _close(state)  # Trusted original parent still must hold core suspended.
                if state.owner.closed is not True:
                    fail()
            except BaseException as cleanup:
                _remember(state, "cleanup", cleanup)
                state.quarantined = True
        raise


def _park(state):
    """Retain policy; original parent must retire core then force the original Job."""
    state.quarantined = True
    while True:
        try:
            time.sleep(0.05)
        except BaseException as error:
            _remember(state, "park", error)


def main():
    state = _State()
    emitter = _Emitter(sys.stdout.buffer)
    try:
        return _serve(NativeReadPipe(sys.stdin.buffer), emitter, state)
    except BaseException as error:
        _remember(state, "main", error)
        try:
            emitter.send(dict(v=1, stage="error", code="udp_worker_uncertain"))
        except BaseException as output:
            _remember(state, "output", output)
        if state.quarantined:
            _park(state)  # Never return/exit while active policy is uncertain.
            fail()
        return 130 if isinstance(error, KeyboardInterrupt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
