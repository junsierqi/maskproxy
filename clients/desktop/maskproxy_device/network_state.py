"""Read-only Linux DNS/route baselines; observations never prove writer retirement.

Standalone prerequisite: callers must durably store before-network state and
retire exact process owners before verification. This module performs neither.
"""

import errno
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

from . import resolved_observer
from .errors import ClientError
from .key_process import defer_worker_interrupt, run_bounded
from .transport import decode_json
from .vpn_process import single_threaded

MAX_BASELINE = 49152
MAX_SERVICE_BASELINE = 233472


def fail(code="network_state_unavailable"):
    messages = {
        "network_state_unavailable": "The network state could not be verified.",
        "network_state_changed": "Network cleanup is not confirmed; recovery remains required.",
        "unsupported_network_backend": (
            "This Linux DNS backend is not supported by the approved runtime."
        ),
        "invalid_network_baseline": "The saved network baseline could not be verified.",
    }
    raise ClientError(code, messages[code]) from None


def canonical(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")
    )


def validate(value):
    try:
        if (
            type(value) is not dict
            or len(value) != 6
            or set(value) != {"v", "backend", "namespaces", "routes4", "routes6", "dns"}
            or type(value["v"]) is not int
            or value["v"] not in (1, 2)
            or value["backend"] not in {"linux-regular-file", "linux-systemd-resolved"}
            or (value["v"] == 1 and value["backend"] != "linux-regular-file")
            or type(value["namespaces"]) is not dict
            or set(value["namespaces"])
            != ({"mnt", "net"} if value["v"] == 1 else {"mnt", "net", "pid"})
        ):
            fail("invalid_network_baseline")
        for identity in value["namespaces"].values():
            if (
                type(identity) is not list
                or len(identity) != 2
                or any(type(n) is not int or not 0 < n < 2**64 for n in identity)
            ):
                fail("invalid_network_baseline")
        total = 0
        for family in ("routes4", "routes6"):
            rows = value[family]
            if type(rows) is not list or len(rows) > 256:
                fail("invalid_network_baseline")
            if any(type(row) is not str or not 2 <= len(row) <= 16384 for row in rows):
                fail("invalid_network_baseline")
            total += sum(len(row) for row in rows)
            if total > 32768:
                fail("invalid_network_baseline")
            if rows != sorted(rows):
                fail("invalid_network_baseline")
            for row in rows:
                if canonical(decode_json(row.encode("ascii"), limit=16384)) != row:
                    fail("invalid_network_baseline")
        dns = value["dns"]
        if value["backend"] == "linux-systemd-resolved":
            dns = resolved_observer.validate(dns)
            if dns["caller"] != {k: value["namespaces"][k] for k in ("mnt", "net")}:
                fail("invalid_network_baseline")
            return decode_json(canonical(value).encode("ascii"), limit=MAX_SERVICE_BASELINE)
        if (
            type(dns) is not dict
            or len(dns) != 3
            or set(dns) != {"sha256", "mode", "gid"}
            or not isinstance(dns["sha256"], str)
            or len(dns["sha256"]) != 64
            or not re.fullmatch("[a-f0-9]{64}", dns["sha256"])
            or type(dns["mode"]) is not int
            or not 0 <= dns["mode"] <= 0o777
            or dns["mode"] & 0o133
            or not dns["mode"] & 0o400
            or type(dns["gid"]) is not int
            or not 0 <= dns["gid"] < 2**32
        ):
            fail("invalid_network_baseline")
        # Bound structure and scalar sizes before serialization, including
        # callers passing Python objects rather than an already bounded blob.
        return decode_json(canonical(value).encode("ascii"), limit=MAX_BASELINE)
    except (OSError, ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
        fail("invalid_network_baseline")


def namespaces(*, include_pid=False):
    return {
        name: [info.st_dev, info.st_ino]
        for name in (("mnt", "net", "pid") if include_pid else ("mnt", "net"))
        for info in [Path("/proc/self/ns", name).stat()]
    }


def trusted_directories(path):
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            fail()


def file_backend():
    # The approved helper tries resolved only for a systemd resolver symlink,
    # then resolvconf. Refuse every symlink and any resolvconf entry, even a
    # currently non-executable one; this component does not verify services.
    if not stat.S_ISREG(Path("/etc/resolv.conf").lstat().st_mode):
        fail("unsupported_network_backend")
    try:
        Path("/sbin/resolvconf").lstat()
    except FileNotFoundError:
        return
    fail("unsupported_network_backend")


def dns_snapshot():
    path = Path("/etc/resolv.conf")
    trusted_directories(path)
    descriptor = None
    try:
        before = path.lstat()
        with defer_worker_interrupt():
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & (0o133 | 0o6000)
            or not info.st_mode & 0o400
            or info.st_nlink != 1
            or not 1 <= info.st_size <= 16384
            or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)
        ):
            fail()
        raw = os.read(descriptor, 16385)
        after = os.fstat(descriptor)
        current = path.lstat()
        fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_gid",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if len(raw) != info.st_size or any(
            getattr(info, field) != getattr(other, field)
            for other in (after, current)
            for field in fields
        ):
            fail()
        return dict(
            sha256=hashlib.sha256(raw).hexdigest(), mode=stat.S_IMODE(info.st_mode), gid=info.st_gid
        )
    finally:
        if descriptor is not None:
            with defer_worker_interrupt():
                os.close(descriptor)


def trusted_ip():
    path = Path("/usr/bin/ip").resolve(strict=True)
    trusted_directories(path)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (0o022 | 0o6000)
        or not info.st_mode & 0o111
        or info.st_nlink != 1
        or not 1 <= info.st_size <= 16 * 1024 * 1024
    ):
        fail()
    try:
        capabilities = os.getxattr(path, "security.capability", follow_symlinks=False)
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        capabilities = b""
    if capabilities:
        fail()
    return str(path)  # Root pathname/dynamic libraries remain trusted, not FD-exec.


def route_rows(executable, family):
    raw = run_bounded(
        [executable, "-j", family, "route", "show", "table", "all"],
        b"",
        timeout=3,
        death_guard=True,
    )
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= 16384:
        fail()
    value = decode_json(b'{"routes":' + raw + b"}", limit=16400)
    rows = value["routes"]
    if (
        not isinstance(rows, list)
        or len(rows) > 256
        or any(not isinstance(row, dict) for row in rows)
    ):
        fail()
    return sorted(canonical(row) for row in rows)


def capture(*, allow_resolved=False):
    try:
        if type(allow_resolved) is not bool:
            fail("invalid_network_baseline")
        if sys.platform != "linux" or os.geteuid() != 0 or not single_threaded():
            fail("unsupported_network_backend")
        initial = namespaces(include_pid=True)
        service = allow_resolved and stat.S_ISLNK(Path("/etc/resolv.conf").lstat().st_mode)
        if not service:
            file_backend()
        dns = resolved_observer.observe() if service else dns_snapshot()
        executable = trusted_ip()
        value = dict(
            v=2,
            backend="linux-systemd-resolved" if service else "linux-regular-file",
            namespaces=initial,
            routes4=route_rows(executable, "-4"),
            routes6=route_rows(executable, "-6"),
            dns=dns,
        )
        if not service:
            file_backend()
        if initial != namespaces(include_pid=True) or dns != (
            resolved_observer.observe() if service else dns_snapshot()
        ):
            fail()
        return validate(value)
    except (OSError, ValueError, TypeError, UnicodeError, OverflowError):
        fail()
    # ClientError from bounded execution retains its exact cleanup owner.


def verify(expected, *, allow_new_namespace=False):
    if type(allow_new_namespace) is not bool:
        fail("invalid_network_baseline")
    expected = validate(expected)
    service = expected["backend"] == "linux-systemd-resolved"
    actual = capture(allow_resolved=True) if service else capture()
    if expected["v"] == 1:
        # Only legacy file comparisons drop the newly recorded PID field.
        # Journal recovery separately refuses unknown legacy PID scope.
        actual["v"] = 1
        actual["namespaces"].pop("pid", None)
    if allow_new_namespace:
        # Only a caller that independently proved a changed OS boot may use
        # this. Persistent DNS and complete routes must still match exactly.
        expected["namespaces"] = actual["namespaces"]
        if service:
            # A proven OS boot retires old IPC/processes, not persistent config.
            # Keep configured bytes, complete inventory and trusted image hash.
            if (
                expected["dns"]["interfaces"] != actual["dns"]["interfaces"]
                or expected["dns"]["configured"] != actual["dns"]["configured"]
                or expected["dns"]["service"]["executable"]["sha256"]
                != actual["dns"]["service"]["executable"]["sha256"]
            ):
                fail("network_state_changed")
            expected["dns"] = actual["dns"]
    if actual != expected:
        fail("network_state_changed")
