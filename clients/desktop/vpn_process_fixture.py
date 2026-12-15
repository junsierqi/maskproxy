"""Uncooperative process fixtures, never a real VPN or credential source."""

import ctypes
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

from maskproxy_device.vpn_process import GuardedProcess


def save(path, value):
    Path(path).write_text(json.dumps(value), encoding="utf-8")


def wait_file(path):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            time.sleep(0.01)
    raise RuntimeError("Fixture readiness timeout")


def command(mode, directory, handle="0", forbidden="-"):
    # Windows venv python.exe is a redirector that spawns a second PID. Use
    # the actual interpreter so process/PID assertions exercise direct exec.
    return [
        sys._base_executable,
        str(Path(__file__).resolve()),
        mode,
        str(directory),
        handle,
        forbidden,
    ]


def main():
    mode, directory = sys.argv[1], Path(sys.argv[2])
    if mode in {"parent", "cancel"}:
        if mode == "parent":
            process = GuardedProcess(command("tree" if os.name == "nt" else "eager", directory))
            child = wait_file(directory / "child.json")
            if os.name == "nt":
                wait_file(directory / "grandchild.json")
            save(directory / "ready.json", dict(pid=process.pid, child=child))
            while True:
                time.sleep(1)
        if os.name == "nt":
            from maskproxy_device import vpn_process_windows as native

            original = native.NativeWindowsProcess

            def interrupted(*args, **kwargs):
                child = original(*args, **kwargs)
                wait_file(directory / "child.json")
                signal.raise_signal(signal.SIGINT)
                return child

            native.NativeWindowsProcess = interrupted
        else:
            original = subprocess.Popen

            def interrupted(*args, **kwargs):
                child = original(*args, **kwargs)
                wait_file(directory / "child.json")
                signal.raise_signal(signal.SIGINT)
                return child

            subprocess.Popen = interrupted
        try:
            GuardedProcess(command("eager", directory))
        except KeyboardInterrupt:
            save(directory / "cancel.json", dict(cancelled=True))
            return
        raise RuntimeError("Fixture cancellation was swallowed")

    inherited = False
    if len(sys.argv) > 4 and sys.argv[3] != "0":
        handle = int(sys.argv[3])
        if os.name == "nt":
            api = ctypes.WinDLL("kernel32")
            api.GetFinalPathNameByHandleW.argtypes = [
                wintypes.HANDLE,
                wintypes.LPWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
            ]
            name = ctypes.create_unicode_buffer(4096)
            if api.GetFinalPathNameByHandleW(handle, name, len(name), 0):
                inherited = name.value.removeprefix("\\\\?\\").lower() == sys.argv[4].lower()
        else:
            try:
                inherited = os.readlink(f"/proc/self/fd/{handle}") == sys.argv[4]
            except OSError:
                pass
    save(
        directory / ("grandchild.json" if mode == "grandchild" else "child.json"),
        dict(
            pid=os.getpid(),
            cwd=os.getcwd(),
            inherited=inherited,
            injected=any(
                name in os.environ
                for name in ("PYTHONPATH", "SSLKEYLOGFILE", "LD_PRELOAD", "HTTP_PROXY")
            ),
            crypto_config=os.environ.get("OPENSSL_CONF"),
            system_root=os.environ.get("SystemRoot"),
            windows_directory=os.environ.get("WINDIR"),
        ),
    )
    if mode == "exit":
        sys.exit(7)
    if mode == "capture":
        sys.stdout.buffer.write(b"public-version-fixture\n")
        return
    if mode == "flood":
        while True:
            os.write(sys.stdout.fileno(), b"x" * 4096)
    if mode == "eof-wait":
        os.close(sys.stdout.fileno())
        while True:
            time.sleep(1)
    if mode in {"tree", "leave"}:
        subprocess.Popen(
            command("grandchild", directory),
            stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if mode == "leave":
            wait_file(directory / "grandchild.json")
            return
    if mode in {"block", "tree", "grandchild"}:
        while True:
            time.sleep(1)
    data = sys.stdin.buffer.read(256 * 1024 + 1)
    # A leak through stdout/stderr must never reach the controller's console.
    print("FIXTURE_PRIVATE_OUTPUT", flush=True)
    print("FIXTURE_PRIVATE_OUTPUT", file=sys.stderr, flush=True)
    save(directory / "input.json", dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))


if __name__ == "__main__":
    main()
