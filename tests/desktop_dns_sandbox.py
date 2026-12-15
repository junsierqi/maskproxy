"""Test-only Linux DNS fallback sandbox; never a production VPN launcher."""

import ctypes
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
BASELINE = b"# owned DNS sandbox\nnameserver 127.0.0.54\noptions timeout:1 attempts:1\n"
ADDRESS = "203.0.113.77"
MODES = {"normal", "fail-after-isolation", "wait-after-isolation"}


def reject():
    raise ValueError("DNS sandbox precondition failed")


def validate(value):
    if not isinstance(value, dict) or set(value) != {
        "directory",
        "helper",
        "helper_sha256",
        "parent",
        "mode",
    }:
        reject()
    for name in ("directory", "helper"):
        path = value[name]
        if (
            not isinstance(path, str)
            or not 2 <= len(path) <= 512
            or not path.isascii()
            or any(ord(c) < 33 for c in path)
            or "\\" in path
            or "//" in path
            or not path.startswith("/")
            or any(p in {".", ".."} for p in path.split("/"))
            or str(PurePosixPath(path)) != path
        ):
            reject()
    if not isinstance(value["helper_sha256"], str) or not re.fullmatch(
        r"[a-f0-9]{64}", value["helper_sha256"]
    ):
        reject()
    parent = value["parent"]
    if not isinstance(parent, dict) or set(parent) != {"mnt", "net"}:
        reject()
    for identity in parent.values():
        if (
            not isinstance(identity, list)
            or len(identity) != 2
            or any(type(n) is not int or n <= 0 for n in identity)
        ):
            reject()
    if not isinstance(value["mode"], str) or value["mode"] not in MODES:
        reject()
    return value


def identities():
    return {
        name: [info.st_dev, info.st_ino]
        for name in ("mnt", "net")
        for info in [Path("/proc/self/ns", name).stat()]
    }


def trusted(path, *, directory=False):
    path = Path(path)
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            reject()
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o022 | 0o6000):
        reject()
    if not directory and (not info.st_mode & 0o111 or not 0 < info.st_size <= 65536):
        reject()
    return path


def private_mounts(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= 2 * 1024 * 1024:
        reject()
    rows = data.splitlines()
    if len(rows) > 4096:
        reject()
    for row in rows:
        left, separator, right = row.partition(b" - ")
        fields = left.split()
        if not separator or not right or len(fields) < 6:
            reject()
        if any(
            field.startswith((b"shared:", b"master:", b"propagate_from:")) for field in fields[6:]
        ):
            reject()


class NativeIsolation:
    def __init__(self):
        if sys.platform != "linux" or os.geteuid() != 0:
            reject()
        self.api = ctypes.CDLL(None, use_errno=True)
        self.api.unshare.argtypes = [ctypes.c_int]
        self.api.unshare.restype = ctypes.c_int
        self.api.mount.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ]
        self.api.mount.restype = ctypes.c_int
        self.admin = sorted({str(Path(p).resolve(strict=True)) for p in ("/sbin", "/usr/sbin")})
        for path in ("/etc", "/run", *self.admin):
            trusted(path, directory=True)

    def identities(self):
        return identities()

    def unshare(self):
        if self.api.unshare(0x00020000 | 0x40000000) != 0:  # NEWNS | NEWNET
            raise OSError("DNS sandbox namespace isolation failed")

    def private(self):
        if self.api.mount(None, b"/", None, 0x40000 | 0x4000, None) != 0:
            raise OSError("DNS sandbox private propagation failed")
        with Path("/proc/self/mountinfo").open("rb") as stream:
            private_mounts(stream.read(2 * 1024 * 1024 + 1))

    def bind(self, source, target):
        if self.api.mount(os.fsencode(source), os.fsencode(target), None, 0x1000, None) != 0:
            raise OSError("DNS sandbox private view failed")


def enter_isolation(directory, parent, native):
    """Both identities and propagation must be proven before the first bind."""
    if native.identities() != parent:
        reject()
    native.unshare()
    isolated = native.identities()
    if any(isolated[name] == parent[name] for name in ("mnt", "net")):
        reject()
    native.private()
    native.bind(directory / "etc", "/etc")
    native.bind(directory / "run", "/run")
    for target in native.admin:
        native.bind(directory / "admin", target)
    if native.identities() != isolated:
        reject()
    return isolated


def dns_reply(packet, name):
    """One owned .test A question only, max512bytes; never a public resolver."""
    if not 12 <= len(packet) <= 512:
        reject()
    _id, flags, questions, answers, authority, additional = struct.unpack("!6H", packet[:12])
    if flags & 0xF800 or questions != 1 or answers or authority or additional:
        reject()
    labels, offset = [], 12
    while True:
        if offset >= len(packet):
            reject()
        length = packet[offset]
        offset += 1
        if not length:
            break
        if length > 63 or offset + length > len(packet):
            reject()
        labels.append(packet[offset : offset + length].decode("ascii"))
        offset += length
    if ".".join(labels).lower() != name or packet[offset:] != b"\x00\x01\x00\x01":
        reject()
    question = packet[12:]
    return (
        packet[:2]
        + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        + question
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 0, 4)
        + socket.inet_aton(ADDRESS)
    )


def lookup(name):
    replies, failures = [], []
    stop = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.53", 53))
        server.settimeout(0.1)

        def respond():
            deadline = time.monotonic() + 3
            try:
                while not stop.is_set() and time.monotonic() < deadline and len(replies) < 8:
                    try:
                        packet, peer = server.recvfrom(513)
                    except TimeoutError:
                        continue
                    response = dns_reply(packet, name)
                    server.sendto(response, peer)
                    replies.append(hashlib.sha256(packet).hexdigest())
            except BaseException as error:
                failures.append(type(error).__name__)

        thread = threading.Thread(target=respond, daemon=True)
        thread.start()
        try:
            resolved = {row[4][0] for row in socket.getaddrinfo(name, 443, socket.AF_INET)}
        finally:
            stop.set()
            thread.join(timeout=1)
        if thread.is_alive() or failures or not replies or resolved != {ADDRESS}:
            reject()
    return len(replies)


def helper_run(helper, direction):
    process = subprocess.Popen(
        [str(helper)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env={
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "dev": "mpdnstest0",
            "script_type": "dns-" + direction,
            "dns_server_1_address_1": "127.0.0.53",
        },
    )
    # Preserve the outer bounded worker's group. No new session/preexec here.
    # Its unconditional close also retires helper descendants after errors.
    os.set_blocking(process.stdout.fileno(), False)
    deadline, size, eof = time.monotonic() + 3, 0, False
    try:
        while True:
            if time.monotonic() >= deadline:
                reject()
            if not eof:
                try:
                    chunk = os.read(process.stdout.fileno(), 1024)
                    size += len(chunk)
                    eof = not chunk
                    if size > 8192:
                        reject()
                except BlockingIOError:
                    pass
            status = process.poll()
            if status is not None:
                if status != 0:
                    reject()
                if eof:
                    return
            time.sleep(0.005)
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=1)


def worker(value):
    value = validate(value)
    if sys.platform != "linux" or os.geteuid() != 0:
        reject()
    directory = trusted(value["directory"], directory=True)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700 or any(directory.iterdir()):
        reject()
    helper = trusted(value["helper"])
    if hashlib.sha256(helper.read_bytes()).hexdigest() != value["helper_sha256"]:
        reject()
    for name in ("etc", "run", "admin"):
        (directory / name).mkdir(mode=0o700)
    (directory / "etc/resolv.conf").write_bytes(BASELINE)
    (directory / "etc/hosts").write_bytes(b"127.0.0.1 localhost\n")
    (directory / "etc/nsswitch.conf").write_bytes(b"hosts: files dns\n")
    isolated = enter_isolation(directory, value["parent"], NativeIsolation())
    if (
        Path("/etc/resolv.conf").is_symlink()
        or Path("/etc/resolv.conf").read_bytes() != BASELINE
        or Path("/run/dbus/system_bus_socket").exists()
        or Path("/sbin/resolvconf").exists()
        or {name for _index, name in socket.if_nameindex()} != {"lo"}
    ):
        reject()
    (directory / "isolated.json").write_text(json.dumps(isolated))
    if value["mode"] == "fail-after-isolation":
        reject()
    if value["mode"] == "wait-after-isolation":
        time.sleep(25)
        reject()
    subprocess.run(
        ["/usr/bin/ip", "link", "set", "lo", "up"],
        check=True,
        timeout=2,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    helper_run(helper, "up")
    applied = Path("/etc/resolv.conf").read_bytes()
    if applied == BASELINE or b"nameserver 127.0.0.53\n" not in applied:
        reject()
    count = lookup("sandbox-" + secrets.token_hex(8) + ".maskproxy.test")
    helper_run(helper, "down")
    if Path("/etc/resolv.conf").read_bytes() != BASELINE:
        reject()
    try:
        socket.getaddrinfo("after-" + secrets.token_hex(8) + ".maskproxy.test", 443, socket.AF_INET)
    except socket.gaierror:
        pass
    else:
        reject()
    return dict(
        isolated=isolated,
        helper_sha256=value["helper_sha256"],
        applied=True,
        unique_lookup=True,
        dns_queries=count,
        restored_exactly=True,
    )


def run(directory, helper, digest, *, mode="normal", timeout=15):
    sys.path.insert(0, str(ROOT / "clients/desktop"))
    from maskproxy_device.key_process import run_bounded

    context = validate(
        dict(
            directory=str(directory),
            helper=str(helper),
            helper_sha256=digest,
            parent=identities(),
            mode=mode,
        )
    )
    output = run_bounded(
        [sys._base_executable, str(Path(__file__).resolve()), "--worker"],
        json.dumps(context).encode(),
        timeout=timeout,
        death_guard=True,
    )
    return json.loads(output)


if __name__ == "__main__":
    try:
        if sys.argv[1:] != ["--worker"]:
            reject()
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            reject()
        print(json.dumps(worker(json.loads(raw))), flush=True)
    except Exception:
        print("DNS sandbox refused or failed.", file=sys.stderr)
        sys.exit(1)
