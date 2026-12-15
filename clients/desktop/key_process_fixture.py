"""Synthetic process boundaries only, never substitute this for hardware evidence."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from maskproxy_device.key_process import MAX_INPUT, parent_death


def pending_failure():
    """Own a real EOF worker behind an injected operation/cleanup refusal.

    The test caller MUST retry the returned owner's close in finally. This is
    not a hardware operation or fabricated worker-death acknowledgement.
    """
    from unittest.mock import patch

    from maskproxy_device import key_process
    from maskproxy_device.errors import ClientError

    owned = []
    start = key_process.BoundedWorker.start
    original = ClientError("key_operation_failed", "Injected owned worker operation failure")

    def record(owner, *args, **kwargs):
        owned.append(owner)
        start(owner, *args, **kwargs)

    with (
        patch.object(key_process.BoundedWorker, "start", record),
        patch.object(key_process.BoundedWorker, "poll", side_effect=original),
        patch.object(key_process.BoundedWorker, "close", side_effect=OSError("Injected refusal")),
    ):
        try:
            key_process.run_bounded(
                [sys._base_executable, __file__, "hang", str(os.getpid())], b"owned", timeout=3
            )
        except ClientError as error:
            assert error is original and error.cleanup_owner is owned[0]
        else:
            raise AssertionError("Pending worker unexpectedly returned success")
    return owned[0], original


def main():
    mode = sys.argv[1]
    parent_death(int(sys.argv[2]))
    if mode == "no-read":
        time.sleep(30)
        return
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    if not data:
        return
    if mode == "echo":
        sys.stdout.buffer.write(data)
    elif mode == "hang":
        time.sleep(30)
    elif mode == "flood":
        while True:
            os.write(sys.stdout.fileno(), b"x" * 4096)
    elif mode == "bad-json":
        print("secret-sentinel not-json")
    elif mode == "bad-response":
        print('{"v":true,"ok":true}')
    elif mode == "deep-response":
        print("[" * 2000 + "0" + "]" * 2000)
    elif mode == "unknown-error":
        print('{"v":1,"ok":false,"code":"secret-sentinel"}')
    elif mode == "exit":
        sys.exit(12)
    elif mode == "record-wait":
        info = json.loads(data)
        Path(info["path"]).write_text(str(os.getpid()))
        time.sleep(30)
    elif mode == "spawn-wait":
        info = json.loads(data)
        child = subprocess.Popen(
            [sys.executable, __file__, "grandchild", info["path"], str(os.getpid())],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        try:
            time.sleep(30)
        finally:
            child.kill()
            child.wait()


if __name__ == "__main__":
    if sys.argv[1] == "grandchild":
        parent_death(int(sys.argv[3]))
        Path(sys.argv[2]).write_text(str(os.getpid()))
        time.sleep(30)
    elif sys.argv[1] == "driver":
        from maskproxy_device.key_process import run_bounded

        run_bounded(
            [sys.executable, __file__, "record-wait", str(os.getpid())],
            json.dumps({"path": sys.argv[2]}).encode(),
            timeout=20,
        )
    else:
        main()
