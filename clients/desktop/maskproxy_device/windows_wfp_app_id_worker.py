"""Fixed one-shot application identifier entry; requires an approved bounded original Job."""

import ctypes
import json
import re
import sys
import time
from dataclasses import dataclass

from .errors import ClientError
from .json_contract import decode_json
from .windows_read_pipe import NativeReadPipe
from .windows_wfp_app_id import ApplicationId, ApplicationIdFromPath, _Output, _path

MAX_REQUEST = 8192
MAX_OUTPUT = 12288


def fail():
    raise ClientError(
        "windows_app_id_worker_refused", "The fixed application identifier refused input."
    )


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
        or set(value) != {"v", "run", "path"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["run"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["run"]) is None
    ):
        fail()
    _path(value["path"])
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
        return 0  # No allocation and no native-free witness.
    state.owner = ApplicationIdFromPath.__new__(ApplicationIdFromPath)
    state.owner.__init__(request["path"])
    observation = state.owner.observation
    output = state.owner._retired
    if (
        type(state.owner) is not ApplicationIdFromPath
        or state.owner.closed is not True
        or type(observation) is not ApplicationId
        or observation.path != request["path"]
        or type(output) is not _Output
        or any(
            flag is not True
            for flag in (output.attempted, output.owned, output.free_attempted, output.freed)
        )
        or type(output.pointer) is not ctypes.c_void_p
        or output.pointer.value is not None
    ):
        fail()
    # Revalidate detached data, never trust a mutable or aliased record.
    ApplicationId(observation.path, observation.data)
    emitter.send(
        dict(
            v=1,
            stage="observed",
            run=request["run"],
            path=observation.path,
            app_id_hex=observation.data.hex(),
            allocation_freed=True,
        )
    )
    return 0


def main():
    state = _State()
    emitter = _Emitter(sys.stdout.buffer)
    try:
        return _serve(NativeReadPipe(sys.stdin.buffer), emitter, state)
    except BaseException as error:
        if not emitter.attempted:
            try:
                emitter.send(dict(v=1, stage="error", code="app_id_uncertain"))
            except BaseException:
                pass  # Original owner retains uncertainty; never retry cleanup or output.
        return 130 if isinstance(error, KeyboardInterrupt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
