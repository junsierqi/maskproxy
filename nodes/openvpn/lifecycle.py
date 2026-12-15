"""Linux owned-daemon identity and pidfd exit barriers; never signal a bare PID."""

import ctypes
import os
import select
import shutil
import signal
import stat
from pathlib import Path

_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.prctl.argtypes = [
    ctypes.c_int,
    ctypes.c_ulong,
    ctypes.c_ulong,
    ctypes.c_ulong,
    ctypes.c_ulong,
]
_LIBC.prctl.restype = ctypes.c_int


def secure_binary():
    binary = shutil.which("openvpn")
    if binary is None:
        raise RuntimeError("Standard OpenVPN executable is required")
    path = Path(binary).resolve(strict=True)
    info = path.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
    ):
        raise RuntimeError("Root-owned normal OpenVPN executable required")
    try:
        capabilities = os.getxattr(path, "security.capability")
    except OSError as error:
        if error.errno not in (61, 95):  # ENODATA / EOPNOTSUPP
            raise
        capabilities = b""
    if capabilities:
        raise RuntimeError("OpenVPN file capabilities can clear parent-death protection")
    for parent in path.parents:
        metadata = parent.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise RuntimeError("OpenVPN executable path must not be writable by other users")
    return str(path)


def parent_death_guard(parent_pid):
    """Run only as preexec_fn in the single-threaded root Agent, before exec."""
    if _LIBC.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent_pid:
        os._exit(126)


def process_identity(pid):
    path = Path("/proc") / str(pid)
    try:
        metadata = path.stat()
        fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] in ("Z", "X"):
            return None
        with (path / "cmdline").open("rb") as source:
            raw = source.read(32769)
        if len(raw) > 32768 or not raw.endswith(b"\0"):
            raise RuntimeError("Invalid owned process command line")
        return dict(
            pid=pid,
            uid=metadata.st_uid,
            start_ticks=fields[19],
            boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            argv=[part.decode("utf-8", errors="strict") for part in raw[:-1].split(b"\0")],
            executable=os.readlink(path / "exe"),
        )
    except (FileNotFoundError, ProcessLookupError):
        return None


def terminate_record(record):
    """Open pidfd first, then match the live task; wait for that fd to report exit."""
    if not isinstance(record, dict) or type(record.get("pid")) is not int or record["pid"] <= 1:
        raise RuntimeError("Invalid owned daemon identity")
    try:
        descriptor = os.pidfd_open(record["pid"], 0)
    except ProcessLookupError:
        return
    try:
        current = process_identity(record["pid"])
        if current is None:
            return
        if (current["boot_id"], current["start_ticks"]) != (
            record.get("boot_id"),
            record.get("start_ticks"),
        ):
            return  # Original task exited; PID was reused. Do not touch replacement.
        if current != record or current["uid"] != os.geteuid():
            raise RuntimeError("Owned process identity changed; refusing signal")
        signal.pidfd_send_signal(descriptor, signal.SIGKILL, None, 0)
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        if not poller.poll(5000):
            raise RuntimeError("Owned daemon exit not confirmed")
    finally:
        os.close(descriptor)


def remove_old_daemons(record, arguments, socket_path):
    """Caller already holds private Agent lock and has withdrawn kernel access."""
    if record is not None:
        argv = record.get("argv", []) if isinstance(record, dict) else []
        for option in ("--dev", "--management", "--ca", "--cert", "--key"):
            try:
                matches = argv[argv.index(option) + 1] == arguments[arguments.index(option) + 1]
            except (ValueError, IndexError):
                matches = False
            if not matches:
                raise RuntimeError("Stored daemon does not belong to this private configuration")
        terminate_record(record)

    # Legacy journals lack a PID; only precisely generated private command lines
    # are owned. A similar but ambiguous process fails closed, never broad pkill.
    def normalize(argv):
        values = [value for value in argv[1:] if value != "--auth-user-pass-optional"]
        if "--reneg-sec" in values:
            index = values.index("--reneg-sec")
            if values[index + 1 : index + 2] == ["3600"]:
                del values[index : index + 2]
        return values

    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            with (path / "cmdline").open("rb") as source:
                raw = source.read(32769)
        except (FileNotFoundError, ProcessLookupError):
            continue
        if str(socket_path).encode() + b"\0" not in raw:
            continue
        identity = process_identity(int(path.name))
        if identity is None:
            continue
        if (
            identity["uid"] != os.geteuid()
            or Path(identity["executable"]).name != "openvpn"
            or normalize(identity["argv"]) != normalize(arguments)
        ):
            raise RuntimeError("Ambiguous old daemon; verify private ownership before restart")
        terminate_record(identity)
