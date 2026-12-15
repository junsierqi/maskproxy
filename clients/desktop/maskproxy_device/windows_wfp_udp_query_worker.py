"""Fixed one-shot read-only query entry; requires an approved bounded original Job."""

import json
import re
import sys
import time
from dataclasses import dataclass

from .errors import ClientError
from .json_contract import decode_json
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_udp_query import ReadOnlyUdpKeys, UdpKeyObservation, _key

MAX_REQUEST = MAX_OUTPUT = 1024


def fail():
    raise ClientError("windows_wfp_udp_query_worker_refused", "The fixed UDP query refused input.")


@dataclass(slots=True)
class _State:
    owner: object = None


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
        or set(value) != {"v", "run", "filter_key_le", "sublayer_key_le"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["run"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["run"]) is None
    ):
        fail()
    _key(value["filter_key_le"])
    _key(value["sublayer_key_le"])
    return value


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


class _Emitter:
    def __init__(self, sink):
        self.sink, self.attempted = sink, False

    def send(self, value):
        raw = (
            json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("ascii")
        if self.attempted or not 0 < len(raw) <= MAX_OUTPUT:
            fail()
        self.attempted = True
        count = self.sink.write(raw)
        if type(count) is not int or count != len(raw):
            fail()
        self.sink.flush()


def _serve(reader, emitter, state):
    if type(state) is not _State or state.owner is not None:
        fail()
    request = _startup(reader)
    if request is None:
        return 0  # No engine and no engine-close witness.
    state.owner = ReadOnlyUdpKeys.__new__(ReadOnlyUdpKeys)
    state.owner.__init__(request["filter_key_le"], request["sublayer_key_le"])
    observation = state.owner.observation
    if (
        state.owner.closed is not True
        or state.owner.engine_close_confirmed is not True
        or type(observation) is not UdpKeyObservation
        or observation.filter_key_le != request["filter_key_le"]
        or observation.sublayer_key_le != request["sublayer_key_le"]
        or observation.query_engine_closed is not True
    ):
        fail()
    emitter.send(dict(v=1, stage="observed", run=request["run"], **observation.value()))
    return 0


def main():
    state = _State()
    emitter = _Emitter(sys.stdout.buffer)
    try:
        return _serve(NativeReadPipe(sys.stdin.buffer), emitter, state)
    except BaseException as error:
        if not emitter.attempted:
            try:
                emitter.send(dict(v=1, stage="error", code="udp_query_uncertain"))
            except BaseException:
                pass  # Original owner retains uncertainty; never retry cleanup or output.
        return 130 if isinstance(error, KeyboardInterrupt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
