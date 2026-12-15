"""Fixed finite durable empty-object worker; requires an approved original Job parent."""

import json
import re
import sys
import time

from .errors import ClientError
from .json_contract import decode_json
from .private_storage import local_windows_path
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_journal import WfpEntry, _entry
from .windows_wfp_writer import DurableWfpSublayer


def fail():
    raise ClientError("windows_wfp_durable_worker_refused", "The filtering worker refused input.")


def _request(raw):
    if (
        type(raw) is not bytes
        or not 0 < len(raw) <= 1024
        or not raw.endswith(b"\n")
        or raw.count(b"\n") != 1
    ):
        fail()
    value = decode_json(raw[:-1], limit=1024)
    if (
        set(value) != {"v", "run", "root", "hold_ms"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["run"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["run"]) is None
        or type(value["root"]) is not str
        or not 1 <= len(value["root"]) <= 512
        or type(value["hold_ms"]) is not int
        or value["hold_ms"] not in (1000, 60000)
    ):
        fail()
    local_windows_path(value["root"])  # Lexical only; no target resolve/probe.
    return value


class _Emitter:
    def __init__(self, sink):
        self.sink, self.records, self.total = sink, 0, 0

    def send(self, value):
        raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("ascii")
        if len(raw) > 1024 or self.records >= 2 or self.total + len(raw) > 2048:
            fail()
        self.records += 1  # Unknown/partial output consumes its attempt.
        self.total += len(raw)
        count = self.sink.write(raw)
        if type(count) is not int or count != len(raw):
            fail()
        self.sink.flush()


def _startup(reader):
    data = bytearray()
    until = time.monotonic() + 5
    while time.monotonic() < until:
        raw = reader.read(1025 - len(data))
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
        if len(data) > 1024:
            fail()
        if b"\n" in data:
            return _request(bytes(data))
    fail()


def _checked_entry(owner):
    entry = owner.entry
    if type(entry) is not WfpEntry:
        fail()
    value = entry.value()
    if _entry(entry.identity, entry.revision, value) != entry:
        fail()
    return entry, value


def _serve(reader, emitter):
    request = _startup(reader)
    if request is None:
        return 0  # No writer, journal or engine; not an engine-close witness.
    owner = None
    reason, code = "timeout", 0
    try:
        try:
            owner = DurableWfpSublayer(request["root"], retained=True)
        except BaseException as error:
            original = getattr(error, "wfp_writer_owner", None)
            if type(original) is DurableWfpSublayer:
                owner = original
            raise
        entry, value = _checked_entry(owner)
        key = owner.key_le_hex
        if (
            owner.ready is not True
            or owner.closed is not False
            or owner.resources_retired is not False
            or owner.durable_closed is not False
            or entry.revision != 1
            or value["phase"] != "active"
            or value["intent"]["key"] != key
        ):
            fail()
        emitter.send(
            dict(
                v=1,
                stage="ready",
                run=request["run"],
                hold_ms=request["hold_ms"],
                key_le_hex=key,
                operation_id=entry.identity,
                revision=entry.revision,
            )
        )
        until = time.monotonic() + request["hold_ms"] / 1000
        while time.monotonic() < until:
            raw = reader.read(2)
            if raw is None:
                time.sleep(0.005)
                continue
            if raw == b"q":
                reason = "released"
            elif raw == b"":
                reason = "peer_eof"
            else:
                reason, code = "invalid_control", 2
            break
    finally:
        if owner is not None:
            owner.close()  # Unknown native/data completion cannot emit success.
    closed_entry, value = _checked_entry(owner)
    if (
        owner.closed is not True
        or owner.resources_retired is not True
        or owner.durable_closed is not True
        or owner.engine_close_confirmed is not True
        or closed_entry.identity != entry.identity
        or closed_entry.revision != 3
        or value["phase"] != "closed"
        or value["intent"]["key"] != key
    ):
        fail()
    emitter.send(
        dict(
            v=1,
            stage="closed",
            run=request["run"],
            reason=reason,
            normal=reason == "released",
            original_resources_retired=True,
            engine_close_confirmed=True,
            durable_closed=True,
        )
    )
    return code


def main():
    emitter = _Emitter(sys.stdout.buffer)
    try:
        return _serve(NativeReadPipe(sys.stdin.buffer), emitter)
    except BaseException as error:
        if emitter.records < 2:
            try:
                emitter.send(dict(v=1, stage="error", code="durable_worker_uncertain"))
            except BaseException:
                pass  # No retry or private diagnostics.
        return 130 if isinstance(error, KeyboardInterrupt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
