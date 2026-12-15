"""Owned lock test process, public configuration on stdin and bounded lifetime."""

import json
import os
import sys
import time
from pathlib import Path

from maskproxy_device.errors import ClientError
from maskproxy_device.session_lock import SessionLock


def main():
    data = json.loads(sys.stdin.buffer.read(4097))
    go, release = Path(data["go"]), Path(data["release"])
    deadline = time.monotonic() + 8
    while not go.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError("Owned lock fixture start timeout")
        time.sleep(0.01)
    try:
        with SessionLock(data["directory"], data["identity"]):
            print(json.dumps({"status": "acquired", "pid": os.getpid()}), flush=True)
            while not release.exists():
                if time.monotonic() >= deadline:
                    raise RuntimeError("Owned lock fixture release timeout")
                time.sleep(0.01)
    except ClientError as error:
        print(json.dumps({"status": error.code, "pid": os.getpid()}), flush=True)


if __name__ == "__main__":
    main()
