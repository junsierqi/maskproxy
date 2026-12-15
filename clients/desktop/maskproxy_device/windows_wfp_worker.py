"""Fixed empty-session worker; native RPC deadlines require an original Job parent."""

import json
import re
import sys
import time

from .errors import ClientError
from .json_contract import decode_json
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_session import WfpSession


def fail():
    raise ClientError("windows_wfp_worker_refused", "The empty filtering worker refused input.")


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
        set(value) != {"v", "run", "hold_ms"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["run"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["run"]) is None
        or type(value["hold_ms"]) is not int
        or value["hold_ms"] not in (1000, 60000)
    ):
        fail()
    return value


class _Emitter:
    def __init__(self, sink):
        self.sink, self.records, self.total = sink, 0, 0

    def send(self, value):
        raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("ascii")
        if len(raw) > 1024 or self.records >= 2 or self.total + len(raw) > 2048:
            fail()
        self.records += 1  # A partial/unknown write consumes its attempt; never replay it.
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
        if raw == b"":
            if not data:
                return None
            fail()
        if type(raw) is not bytes:
            fail()
        data.extend(raw)
        if len(data) > 1024:
            fail()
        if b"\n" in data:
            return _request(bytes(data))  # Trailing or pipelined control is rejected.
    fail()


def _serve(reader, emitter):
    request = _startup(reader)
    if request is None:
        return 0  # Cold EOF creates no engine and carries no closure attestation.
    owner = None
    reason, code = "timeout", 0
    try:
        try:
            owner = WfpSession()
        except BaseException as error:
            pending = getattr(error, "wfp_session_owner", None)
            if type(pending) is WfpSession:
                owner = pending
            raise
        emitter.send(
            dict(
                v=1,
                stage="ready",
                run=request["run"],
                hold_ms=request["hold_ms"],
                session_key_le_hex=bytes(owner._session.sessionKey).hex(),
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
            owner.close()  # Unknown close raises; no terminal success is synthesized.
    if owner.closed is not True:
        fail()
    emitter.send(
        dict(
            v=1,
            stage="closed",
            run=request["run"],
            reason=reason,
            normal=reason == "released",
            engine_closed=True,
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
                emitter.send(dict(v=1, stage="error", code="empty_worker_uncertain"))
            except BaseException:
                pass  # No write retry or unbounded diagnostic output.
        return 130 if isinstance(error, KeyboardInterrupt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
