"""Explicit test-only private resolved/bus fixture; never a product launcher.

No host service setters run. Root PID1 remains the namespace guardian while
services may drop UID or create new sessions. Unknown ownership never passes.
"""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import secrets
import signal
import socket
import stat
import struct
import sys
import time
import traceback
from pathlib import Path, PurePosixPath

import desktop_dns_sandbox as sandbox
import desktop_parent_isolation as parent_isolation
import desktop_routed_vpn_test as routed

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients/desktop"))

from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.key_process import BoundedWorker, run_bounded  # noqa: E402
from maskproxy_device.process_identity import ProcessReference, process_identity  # noqa: E402
from maskproxy_device.resolved_contract import configured_properties, configured_view  # noqa: E402
from maskproxy_device.resolved_observer import observe as observe_resolved  # noqa: E402
from maskproxy_device.transport import decode_json  # noqa: E402
from maskproxy_device.vpn_process import GuardedProcess, single_threaded  # noqa: E402

NAMES = ("mnt", "net", "pid")
PROPERTY_WIRES = []
SERVICE_OBSERVATIONS = []
MODES = {"guardian-self-test", "normal", "deny-domains", "pending-request"}
HELPER_SHA = "2bf8c9fe32e61d804ba10dfae6862546b2097bf83f63e6b9adb9a52971f75036"
PROGRAMS = {
    "/usr/bin/unshare": "b1c4c685b5b3967076692dc0525894bf975b2b743284374ab591fd326f373043",
    "/usr/bin/dbus-daemon": "21280e93dc82a2e374ffdb61639debd04a0a4686af5af4444feb0c5451cc014b",
    "/usr/lib/systemd/systemd-resolved": (
        "99c990fc8fb0b81ee4879ddbf9973979da52a1bf63a71a7c92eb636f4eb870db"
    ),
}
SERVICE = "org.freedesktop.resolve1"
OBJECT = "/org/freedesktop/resolve1"
DEVICE = "qa-dns0"


def refuse():
    raise ValueError("Private resolved fixture context or preservation failed")


def identities(pid=None):
    base = Path("/proc/self/ns") if pid is None else Path("/proc", str(pid), "ns")
    return {name: [item.st_dev, item.st_ino] for name in NAMES for item in [(base / name).stat()]}


def namespace_values(value):
    if type(value) is not dict or set(value) != set(NAMES):
        refuse()
    for identity in value.values():
        if (
            type(identity) is not list
            or len(identity) != 2
            or any(type(n) is not int or not 0 < n < 2**64 for n in identity)
        ):
            refuse()
    return value


def validate(value):
    if type(value) is not dict or set(value) != {
        "directory",
        "helper",
        "mode",
        "parent",
        "token",
        "uid",
        "gid",
    }:
        refuse()
    for field in ("directory", "helper"):
        routed.absolute(value[field])
    if type(value["mode"]) is not str or value["mode"] not in MODES:
        refuse()
    if type(value["token"]) is not str or not re.fullmatch("[a-f0-9]{32}", value["token"]):
        refuse()
    if any(type(value[key]) is not int or not 0 < value[key] < 2**31 for key in ("uid", "gid")):
        refuse()
    namespace_values(value["parent"])
    return value


def ready_check(value, ready):
    if type(ready) is not dict or set(ready) != {"token", "namespaces", "pid", "uid"}:
        refuse()
    if (
        ready["token"] != value["token"]
        or type(ready["pid"]) is not int
        or ready["pid"] != 1
        or type(ready["uid"]) is not int
        or ready["uid"] != 0
    ):
        refuse()
    actual = namespace_values(ready["namespaces"])
    if any(actual[name] == value["parent"][name] for name in NAMES):
        refuse()
    return actual


def birth_check(record, executable):
    if type(record) is not dict or set(record) != {"pid", "boot", "start", "owner", "executable"}:
        refuse()
    if (
        type(record["pid"]) is not int
        or not 1 < record["pid"] < 2**31
        or record["owner"] != "0"
        or type(record["boot"]) is not str
        or not re.fullmatch("[a-f0-9]{32}", record["boot"])
        or type(record["start"]) is not str
        or not re.fullmatch("[1-9][0-9]{0,19}", record["start"])
        or record["executable"] != executable
        or not PurePosixPath(executable).is_absolute()
    ):
        refuse()


def acknowledgment(value, ready, ack, executable):
    ready_check(value, ready)
    if type(ack) is not dict or set(ack) != {"ready", "birth"} or ack["ready"] != ready:
        refuse()
    birth_check(ack["birth"], executable)


def read_json(path):
    trusted_source(path)
    with Path(path).open("rb") as stream:
        raw = stream.read(32769)
    return decode_json(raw, limit=32768)


def trusted_source(path):
    path = Path(path)
    for parent in reversed(path.parents):
        sandbox.trusted(parent, directory=True)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_nlink != 1
        or info.st_mode & 0o6022
        or not 0 < info.st_size <= 256 * 1024
    ):
        refuse()
    return path


def trusted_program(path):
    path = Path(path)
    for parent in reversed(path.parents):
        sandbox.trusted(parent, directory=True)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_nlink != 1
        or info.st_mode & 0o6022
        or not info.st_mode & 0o111
        or not 0 < info.st_size <= 32 * 1024 * 1024
    ):
        refuse()
    try:
        caps = os.getxattr(path, "security.capability", follow_symlinks=False)
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        caps = b""
    if caps or (
        str(path) in PROGRAMS
        and hashlib.sha256(path.read_bytes()).hexdigest() != PROGRAMS[str(path)]
    ):
        refuse()
    return str(path)


def require_helper(path):
    path = trusted_source(path)
    data = path.read_bytes()
    if len(data) != 7198 or hashlib.sha256(data).hexdigest() != HELPER_SHA:
        refuse()
    return path


def namespace_empty(expected):
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        for name in NAMES:
            try:
                info = (process / "ns" / name).stat()
            except (FileNotFoundError, ProcessLookupError):
                continue
            if [info.st_dev, info.st_ino] == expected[name]:
                refuse()


def pin_init(owner, birth, ready):
    pins, reference = [], None
    try:
        with ProcessReference(owner.pid) as outer:
            if outer.identity != birth or outer.exited():
                refuse()
            with Path("/proc", str(owner.pid), "task", str(owner.pid), "children").open(
                "rb"
            ) as stream:
                raw = stream.read(4097)
            if len(raw) > 4096 or not re.fullmatch(rb"[1-9][0-9]{0,9} ?", raw):
                refuse()
            reference = ProcessReference(int(raw.strip()))
            birth_check(reference.identity, str(Path(sys.executable).resolve(strict=True)))
            if reference.exited():
                refuse()
            for name in NAMES:
                descriptor = os.open(
                    Path("/proc", str(reference.identity["pid"]), "ns", name),
                    os.O_RDONLY | os.O_CLOEXEC,
                )
                pins.append(descriptor)
                info = os.fstat(descriptor)
                if [info.st_dev, info.st_ino] != ready["namespaces"][name]:
                    refuse()
            if reference.exited() or outer.exited():
                refuse()
        return reference, pins
    except BaseException:
        for descriptor in pins:
            os.close(descriptor)
        if reference is not None:
            reference.close()
        raise


def wait_file(path, owner, deadline):
    while not path.exists():
        if time.monotonic() >= deadline or owner.poll() is not None:
            refuse()
        time.sleep(0.02)


def retire(owner, reference, namespaces):
    """Direct leader exit can precede the contained init kernel teardown."""
    started = time.monotonic()
    owner.close()
    if owner.closed is not True:
        refuse()
    initial = reference.exited()
    if type(initial) is not bool:
        refuse()
    exited = initial
    while not exited:
        if time.monotonic() >= started + 5:
            refuse()
        time.sleep(0.01)
        exited = reference.exited()
        if type(exited) is not bool:
            refuse()
    namespace_empty(namespaces)
    return dict(init_exited_at_direct_close=initial, retirement_seconds=time.monotonic() - started)


def require_outside_preserved(before, after):
    import desktop_physical_server as physical

    if not physical.host_preserved(before, after) or any(
        before[key] != after[key] for key in ("link", "namespaces", "mountinfo")
    ):
        refuse()


def prepare_views(directory, value):
    for name, mode in (("etc", 0o755), ("run", 0o755), ("tmp", 0o1777), ("var", 0o755)):
        path = directory / name
        path.mkdir(mode=0o700)
        path.chmod(mode)
    for name in (
        "etc/systemd",
        "etc/systemd/resolved.conf.d",
        "etc/dbus-1",
        "run/dbus",
        "run/systemd",
        "run/systemd/resolve",
        "var/lib",
        "var/lib/dbus",
        "var/tmp",
    ):
        path = directory / name
        path.mkdir(mode=0o755)
    (directory / "var/tmp").chmod(0o1777)
    os.chown(directory / "run/systemd/resolve", value["uid"], value["gid"])
    files = {
        "etc/passwd": (
            "root:x:0:0:root:/:/usr/sbin/nologin\n"
            f"systemd-resolve:x:{value['uid']}:{value['gid']}:resolver:/:/usr/sbin/nologin\n"
        ),
        "etc/group": f"root:x:0:\nsystemd-resolve:x:{value['gid']}:\n",
        "etc/nsswitch.conf": "passwd: files\ngroup: files\nhosts: files dns\n",
        "etc/hosts": "127.0.0.1 localhost\n::1 localhost\n",
        "etc/machine-id": value["token"] + "\n",
        "etc/systemd/resolved.conf": (
            "[Resolve]\nDNS=\nFallbackDNS=\nDomains=\nLLMNR=no\nMulticastDNS=no\n"
            "DNSSEC=no\nDNSOverTLS=no\nDNSStubListener=yes\nReadEtcHosts=no\n"
        ),
    }
    for name, text in files.items():
        path = directory / name
        with path.open("x", encoding="ascii") as stream:
            stream.write(text)
        path.chmod(0o644)
    (directory / "etc/resolv.conf").symlink_to("../run/systemd/resolve/stub-resolv.conf")
    (directory / "var/lib/dbus/machine-id").symlink_to("/etc/machine-id")
    denied = (
        ""
        if value["mode"] != "deny-domains"
        else (
            f'<deny send_destination="{SERVICE}" send_interface="{SERVICE}.Manager" '
            'send_member="SetLinkDomains"/>'
            f'<deny send_destination="{SERVICE}" send_interface="{SERVICE}.Link" '
            'send_member="SetDomains"/>'
        )
    )
    policy = (
        '<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
        "<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>"
        '<limit name="max_connections_per_user">16</limit>'
        '<limit name="max_message_size">65536</limit>'
        '<policy context="default"><deny user="*"/><allow user="root"/>'
        '<allow user="systemd-resolve"/><deny own="*"/><deny send_destination="*"/>'
        '<deny receive_sender="*"/></policy>'
        '<policy user="root"><allow own="*"/><allow send_destination="*"/>'
        f'<allow receive_sender="*"/>{denied}</policy>'
        f'<policy user="systemd-resolve"><allow own="{SERVICE}"/>'
        '<allow send_destination="*"/><allow receive_sender="*"/></policy>'
        "</busconfig>\n"
    )
    path = directory / "etc/dbus-1/fixture.conf"
    with path.open("x", encoding="ascii") as stream:
        stream.write(policy)
    path.chmod(0o600)


def limits():
    import resource

    for kind, amount in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, 262144),
        (resource.RLIMIT_CPU, 20),
        (resource.RLIMIT_AS, 512 * 1024 * 1024),
        (resource.RLIMIT_NOFILE, 256),
        (resource.RLIMIT_NPROC, 128),
    ):
        resource.setrlimit(kind, (amount, amount))


def enter_views(directory, value, actual):
    native = sandbox.NativeIsolation()
    native.private()
    if identities() != actual:
        refuse()
    for name in ("etc", "run", "tmp", "var"):
        target = Path("/") / name
        info = target.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
            refuse()
        native.bind(directory / name, str(target))
        current, source = target.stat(), (directory / name).stat()
        if (current.st_dev, current.st_ino) != (source.st_dev, source.st_ino):
            refuse()
    if native.api.mount(b"sysfs", b"/sys", b"sysfs", 1 | 2 | 4 | 8, None) != 0:
        raise OSError("Private read-only sysfs mount failed")
    if (
        identities() != actual
        or {name for _index, name in socket.if_nameindex()} != {"lo"}
        or Path("/run/dbus/system_bus_socket").exists()
    ):
        refuse()
    if Path("/etc/machine-id").read_text(encoding="ascii").strip() != value["token"]:
        refuse()


def drop_child(value):
    if sys.platform != "linux" or os.geteuid() != 0:
        refuse()
    value = validate(value)
    if any(identities()[name] == value["parent"][name] for name in NAMES):
        refuse()
    directory = sandbox.trusted(value["directory"], directory=True)
    if (
        stat.S_IMODE(directory.stat().st_mode) != 0o700
        or read_json(directory / "intent.json") != value
    ):
        refuse()
    ready = read_json(directory / "ready.json")
    if ready_check(value, ready) != identities():
        refuse()
    acknowledgment(
        value,
        ready,
        read_json(directory / "ack.json"),
        str(Path(sys.executable).resolve(strict=True)),
    )
    os.setgroups([])
    os.setgid(value["gid"])
    os.setuid(value["uid"])
    setting = ctypes.c_int(-1)
    if (
        ctypes.CDLL(None, use_errno=True).prctl(2, ctypes.byref(setting), 0, 0, 0) != 0
        or setting.value != 0
    ):
        refuse()
    data = dict(
        uid=os.geteuid(),
        gid=os.getegid(),
        pid=os.getpid(),
        group=os.getpgrp(),
        parent_death_signal=setting.value,
        namespaces=identities(),
    )
    live_frame(data)
    time.sleep(30)


def live_frame(value):
    """Standard TextIO close does not close its underlying closefd=False FD."""
    raw = json.dumps(value, allow_nan=False).encode("ascii") + b"\n"
    if not 1 <= len(raw) <= 16384:
        refuse()
    descriptor = sys.stdout.fileno()
    try:
        sys.stdout.flush()
        if os.write(descriptor, raw) != len(raw):
            refuse()
    finally:
        os.close(descriptor)


def init(value):
    value = validate(value)
    if sys.platform != "linux" or os.geteuid() != 0 or os.getpid() != 1 or not single_threaded():
        refuse()
    directory = sandbox.trusted(value["directory"], directory=True)
    actual = identities()
    ready = dict(token=value["token"], namespaces=actual, pid=1, uid=0)
    ready_check(value, ready)
    sandbox.NativeIsolation().private()
    routed.private_json(directory / "ready.json", ready)
    deadline = time.monotonic() + 15
    while not (directory / "ack.json").exists():
        if time.monotonic() >= deadline:
            refuse()
        time.sleep(0.02)
    acknowledgment(
        value,
        ready,
        read_json(directory / "ack.json"),
        str(Path(sys.executable).resolve(strict=True)),
    )
    limits()
    enter_views(directory, value, actual)
    if value["mode"] == "guardian-self-test":
        owner = GuardedProcess(
            [sys.executable, str(Path(__file__).resolve()), "--drop-child"], capture_output=True
        )
        owner.write_input(json.dumps(value).encode("ascii"))
        output, eof = bytearray(), False
        while not eof:
            if time.monotonic() >= deadline or owner.poll() is not None:
                refuse()
            try:
                chunk = os.read(owner.process.stdout.fileno(), 4096)
                output.extend(chunk)
                eof = chunk == b""
            except BlockingIOError:
                pass
            if len(output) > 16384:
                refuse()
            time.sleep(0.01)
        routed.private_json(directory / "dropuid.json", decode_json(bytes(output), limit=16384))
        # Outer exact guardian closure is the test; do not close this child here.
        while time.monotonic() < deadline + 15:
            time.sleep(0.1)
        refuse()
    service_case(directory, value)


def run(directory, helper, mode):
    if sys.platform != "linux" or os.geteuid() != 0 or not single_threaded():
        refuse()
    import pwd

    user = pwd.getpwnam("systemd-resolve")
    value = validate(
        dict(
            directory=directory,
            helper=helper,
            mode=mode,
            parent=identities(),
            token=secrets.token_hex(16),
            uid=user.pw_uid,
            gid=user.pw_gid,
        )
    )
    directory = sandbox.trusted(directory, directory=True)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700 or any(directory.iterdir()):
        refuse()
    require_helper(helper)
    trusted_source(__file__)
    for path in PROGRAMS:
        trusted_program(path)
    prepare_views(directory, value)
    outside = parent_isolation.parent_snapshot(directory, "before")
    routed.private_json(directory / "outside-before.json", outside)
    routed.private_json(directory / "intent.json", value)
    owner = reference = None
    pins, ready = [], None
    try:
        owner = GuardedProcess(
            [
                "/usr/bin/unshare",
                "--mount",
                "--net",
                "--pid",
                "--fork",
                "--kill-child=SIGKILL",
                "--mount-proc",
                "--propagation",
                "private",
                sys.executable,
                str(Path(__file__).resolve()),
                "--init",
            ]
        )
        birth = process_identity(owner.pid)
        routed.private_json(directory / "owner.json", dict(identity=birth, closed=False))
        owner.write_input(json.dumps(value).encode("ascii"))
        deadline = time.monotonic() + 60
        wait_file(directory / "ready.json", owner, min(deadline, time.monotonic() + 15))
        ready = read_json(directory / "ready.json")
        ready_check(value, ready)
        reference, pins = pin_init(owner, birth, ready)
        routed.private_json(directory / "ack.json", dict(ready=ready, birth=reference.identity))
        if mode == "guardian-self-test":
            wait_file(directory / "dropuid.json", owner, deadline)
            dropped = read_json(directory / "dropuid.json")
            if (
                dropped["uid"] != value["uid"]
                or dropped["gid"] != value["gid"]
                or dropped["parent_death_signal"] != 0
                or dropped["namespaces"] != ready["namespaces"]
                or dropped["group"] == 0
            ):
                refuse()
            summary = dict(guardian_uid_drop_test=True, cleared_parent_death_signal=True)
        else:
            wait_file(directory / "result.json", owner, deadline)
            summary = read_json(directory / "result.json")
            while owner.poll() is None:
                if time.monotonic() >= deadline:
                    refuse()
                time.sleep(0.02)
            if owner.poll() != 0 or summary.get("pass") is not True:
                refuse()
        observation = retire(owner, reference, ready["namespaces"])
        routed.private_json(directory / "retirement.json", observation)
        after = parent_isolation.parent_snapshot(directory, "after")
        routed.private_json(directory / "outside.json", dict(before=outside, after=after))
        require_outside_preserved(outside, after)
        reference.close()
        for descriptor in pins:
            os.close(descriptor)
        pins = []
        routed.private_json(directory / "owner.json", dict(identity=birth, closed=True))
        result = dict(mode=mode, namespaces_retired=True, owner_closed=True, summary=summary)
        routed.private_json(directory / "completed.json", result)
        return result
    except BaseException as error:
        try:
            routed.private_json(directory / "outside-after-failure.json", routed.host_snapshot())
        except BaseException:
            error.add_note("Outside observation could not be saved.")
        if owner is not None:
            try:
                if ready is not None and reference is not None:
                    observation = retire(owner, reference, ready["namespaces"])
                    routed.private_json(directory / "failure-retirement.json", observation)
                    routed.private_json(directory / "owner.json", dict(identity=birth, closed=True))
                else:
                    owner.close()
            except BaseException:
                error.cleanup_owner = owner
                error.namespace_pins = pins
                error.init_reference = reference
                raise error from None
        if reference is not None:
            reference.close()
        for descriptor in pins:
            os.close(descriptor)
        raise


class Daemon:
    """Owned unreaped child, bounded combined console output, no external reaper."""

    def __init__(self, arguments):
        self.owner = BoundedWorker()
        self.output = bytearray()
        try:
            self.owner.start(
                [
                    "/usr/bin/bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    'exec "$@" 2>&1',
                    "--",
                    *arguments,
                ],
                pass_fds=(),
                death_guard=True,
            )
            self.owner.process.stdin.close()
            os.set_blocking(self.owner.process.stdout.fileno(), False)
        except BaseException as error:
            try:
                self.owner.close()
            except BaseException:
                error.cleanup_owner = self.owner
                error.add_note("Owned daemon constructor cleanup remains uncertain.")
            raise error

    def drain(self, *, require_running=True):
        while True:
            try:
                chunk = os.read(self.owner.process.stdout.fileno(), 4096)
            except BlockingIOError:
                break
            if not chunk:
                break
            self.output.extend(chunk)
            if len(self.output) > 128 * 1024:
                refuse()
        if require_running and self.owner.poll() is not None:
            refuse()

    def close(self):
        if self.owner.closed is True:
            return
        self.drain(require_running=False)
        self.owner.close()
        if not self.owner.closed:
            refuse()


def call(arguments, *, timeout=3):
    if arguments[0] == "/usr/bin/busctl":
        raw = run_bounded(
            [
                "/usr/bin/bash",
                "--noprofile",
                "--norc",
                "-c",
                '"$@" 2>&1; code=$?; printf "\\nMP_EXIT=%s\\n" "$code"',
                "--",
                *arguments,
            ],
            b"",
            timeout=timeout,
            death_guard=True,
        )
        match = re.fullmatch(rb"(.*?)\nMP_EXIT=([0-9]{1,3})\n", raw, re.DOTALL)
        if match is None:
            refuse()
        if int(match[2]) != 0:
            error = ClientError("key_operation_failed", "Private service query failed.")
            error.fixture_output = match[1].decode("utf-8", errors="replace")[:2048]
            raise error
        return match[1]
    return run_bounded(arguments, b"", timeout=timeout, death_guard=True)


def dbus(method, signature, values, expected):
    raw = call(
        [
            "/usr/bin/busctl",
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            signature,
            *values,
        ]
    )
    value = decode_json(raw, limit=16384)
    if (
        set(value) != {"type", "data"}
        or value["type"] != expected
        or type(value["data"]) is not list
        or len(value["data"]) != 1
    ):
        refuse()
    return value["data"][0]


def properties(path):
    interface = SERVICE + (".Manager" if path == OBJECT else ".Link")
    raw = call(
        [
            "/usr/bin/busctl",
            "--system",
            "--json=short",
            "call",
            SERVICE,
            path,
            "org.freedesktop.DBus.Properties",
            "GetAll",
            "s",
            interface,
        ]
    )
    if len(PROPERTY_WIRES) >= 64 or len(raw) > 16384:
        refuse()
    PROPERTY_WIRES.append((path, raw))
    return configured_properties(raw, "manager" if path == OBJECT else "link")


def data_field(fields, name, signature):
    item = fields.get(name)
    if type(item) is not dict or item.get("type") != signature:
        refuse()
    return item["data"]


def stub_state(value):
    path = Path("/run/systemd/resolve/stub-resolv.conf")
    link = Path("/etc/resolv.conf").lstat()
    if (
        not stat.S_ISLNK(link.st_mode)
        or link.st_uid != 0
        or os.readlink("/etc/resolv.conf") != "../run/systemd/resolve/stub-resolv.conf"
    ):
        refuse()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != value["uid"]
            or before.st_gid != value["gid"]
            or before.st_nlink != 1
            or before.st_mode & 0o6022
            or not 1 <= before.st_size <= 16384
        ):
            refuse()
        raw = os.read(descriptor, 16385)
        after, named = os.fstat(descriptor), path.lstat()
        keys = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_gid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
            "st_nlink",
        )
        if len(raw) != before.st_size or any(
            getattr(before, key) != getattr(item, key) for key in keys for item in (after, named)
        ):
            refuse()
        return dict(
            sha256=hashlib.sha256(raw).hexdigest(),
            uid=before.st_uid,
            gid=before.st_gid,
            mode=stat.S_IMODE(before.st_mode),
        )
    finally:
        os.close(descriptor)


def service_state(value, link):
    before = stub_state(value)
    manager, configured = properties(OBJECT), properties(link)
    if data_field(manager, "ResolvConfMode", "s") != "stub" or before != stub_state(value):
        refuse()
    view = configured_view(manager, {link: configured}, before)
    if len(SERVICE_OBSERVATIONS) >= 16:
        refuse()
    observation = observe_resolved()
    complete = json.loads(observation["configured"])
    if (
        complete["manager"] != manager
        or complete["stub"] != before
        or complete["links"].get(link) != configured
        or any(
            properties(path) != fields for path, fields in complete["links"].items() if path != link
        )
    ):
        refuse()
    SERVICE_OBSERVATIONS.append(observation)
    return dict(manager=view["manager"], link=view["links"][link], stub=view["stub"])


def helper_receipt(value, direction):
    helper = require_helper(value["helper"])
    raw = call(
        [
            "/usr/bin/bash",
            "--noprofile",
            "--norc",
            "-c",
            '"$@"; code=$?; printf "\\nMP_EXIT=%s\\n" "$code"',
            "--",
            "/usr/bin/env",
            "script_type=dns-" + direction,
            "dev=" + DEVICE,
            "dns_server_1_address_1=198.18.0.2",
            "dns_server_1_dnssec=no",
            "dns_server_1_transport=Do53",
            "/usr/bin/bash",
            str(helper),
        ],
        timeout=5,
    )
    match = re.fullmatch(rb"(.*?)\nMP_EXIT=([0-9]{1,3})\n", raw, re.DOTALL)
    if match is None:
        refuse()
    return int(match[2]), match[1]


def query_packet(name, identifier):
    labels = name.encode("ascii").split(b".")
    if any(not 1 <= len(label) <= 63 for label in labels):
        refuse()
    return (
        struct.pack("!6H", identifier, 0x100, 1, 0, 0, 0)
        + b"".join(bytes([len(label)]) + label for label in labels)
        + b"\0\0\x01\0\x01"
    )


def answer_packet(packet, expected):
    if not 12 <= len(packet) <= 512:
        refuse()
    identifier, flags, qd, an, ns, ar = struct.unpack("!6H", packet[:12])
    if flags & 0xF800 or qd != 1 or an or ns or ar not in (0, 1):
        refuse()
    labels, offset = [], 12
    while True:
        if offset >= len(packet):
            refuse()
        length = packet[offset]
        offset += 1
        if not length:
            break
        if length > 63 or offset + length > len(packet):
            refuse()
        labels.append(packet[offset : offset + length].decode("ascii"))
        offset += length
    if ".".join(labels).lower() != expected or packet[offset : offset + 4] != b"\0\x01\0\x01":
        refuse()
    end = offset + 4
    additional = b""
    if ar:
        if len(packet) < end + 11 or packet[end] != 0:
            refuse()
        kind, payload, ttl, length = struct.unpack("!HHIH", packet[end + 1 : end + 11])
        if kind != 41 or payload < 512 or ttl >> 16 or len(packet) != end + 11 + length:
            refuse()
        options, position, count = b"", end + 11, 0
        while position < len(packet):
            if position + 4 > len(packet) or count >= 8:
                refuse()
            option, size = struct.unpack("!HH", packet[position : position + 4])
            position += 4
            if size > 128 or position + size > len(packet):
                refuse()
            if option == 10:
                if not 8 <= size <= 40:
                    refuse()
                cookie = packet[position : position + 8] + secrets.token_bytes(8)
                options += struct.pack("!HH", 10, len(cookie)) + cookie
            position += size
            count += 1
        additional = b"\0" + struct.pack("!HHIH", 41, 512, 0, len(options)) + options
    elif len(packet) != end:
        refuse()
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton("198.18.0.9")
    return (
        struct.pack("!6H", identifier, 0x8180, 1, 1, 0, int(bool(additional)))
        + packet[12:end]
        + answer
        + additional
    )


def dns_echo(value):
    if sys.platform != "linux" or os.geteuid() != 0:
        refuse()
    if type(value) is not dict or set(value) != {"context", "name"}:
        refuse()
    context = validate(value["context"])
    ready = read_json(Path(context["directory"]) / "ready.json")
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or identities() != ready_check(context, ready)
        or value["name"] != "resolved-" + context["token"] + ".maskproxy.test"
    ):
        refuse()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("198.18.0.2", 53))
        server.settimeout(3)
        routed.private_json(
            Path(context["directory"]) / "echo-ready.json", dict(token=context["token"])
        )
        packet, peer = server.recvfrom(513)
        if peer[0] not in {"198.18.0.2", "127.0.0.1"}:
            refuse()
        response = answer_packet(packet, value["name"])
        server.sendto(response, peer)
    print(json.dumps(dict(questions=1, bytes=len(packet) + len(response))), flush=True)


def link_path(index):
    if type(index) is not int or not 1 <= index < 2**31:
        refuse()
    digits = str(index)
    # systemd bus_label_escape hex-escapes a leading digit, not the whole number.
    return OBJECT + "/link/_" + format(ord(digits[0]), "02x") + digits[1:]


def signal_owned_daemon(daemon, signum):
    # waitid(WNOWAIT) in BoundedWorker keeps this direct child unreaped. Its
    # numeric PID cannot be reused between the ownership check and signal.
    if (
        signum not in {signal.SIGSTOP, signal.SIGCONT}
        or not isinstance(daemon, Daemon)
        or daemon.owner.closed is not False
        or daemon.owner.poll() is not None
        or type(daemon.owner.process.pid) is not int
        or not 1 < daemon.owner.process.pid < 2**31
    ):
        refuse()
    os.kill(daemon.owner.process.pid, signum)


def monitor_frames(raw, index):
    if (
        type(raw) is not bytes
        or len(raw) > 16384
        or type(index) is not int
        or not 1 <= index < 2**31
    ):
        refuse()
    lines = raw.split(b"\n")
    if len(lines) > 17 or any(len(line) > 8192 for line in lines):
        refuse()
    result = []
    required = {
        "type",
        "endian",
        "flags",
        "version",
        "cookie",
        "timestamp-realtime",
        "sender",
        "destination",
        "path",
        "interface",
        "member",
        "payload",
    }
    optional = {"monotonic", "realtime", "seqnum"}
    for line in lines[:-1]:
        frame = decode_json(line, limit=8192)
        if (
            not required <= set(frame) <= required | optional
            or frame["type"] != "method_call"
            or type(frame["endian"]) is not str
            or frame["endian"] not in {"l", "B"}
            or type(frame["flags"]) is not int
            or not 0 <= frame["flags"] <= 7
            or type(frame["version"]) is not int
            or frame["version"] != 1
            or type(frame["cookie"]) is not int
            or not 1 <= frame["cookie"] < 2**63
            or type(frame["timestamp-realtime"]) is not int
            or not 0 < frame["timestamp-realtime"] < 2**63
            or type(frame["sender"]) is not str
            or re.fullmatch(r":[1-9][0-9]*\.[0-9]+", frame["sender"]) is None
            or any(
                type(frame[key]) is not int or not 0 <= frame[key] < 2**63
                for key in optional & set(frame)
            )
        ):
            refuse()
        if (
            frame["destination"] == "org.freedesktop.DBus"
            and frame["path"] == "/org/freedesktop/DBus"
            and frame["interface"] == "org.freedesktop.DBus"
            and frame["member"] == "GetId"
            and frame["payload"] == {"type": "", "data": []}
        ):
            result.append(("marker", frame))
        elif (
            frame["destination"] == SERVICE
            and frame["path"] == OBJECT
            and frame["interface"] == SERVICE + ".Manager"
            and frame["member"] == "SetLinkDNS"
            and json.dumps(frame["payload"], sort_keys=True)
            == json.dumps(
                {"type": "ia(iay)", "data": [index, [[2, [198, 18, 0, 2]]]]}, sort_keys=True
            )
        ):
            result.append(("setter", frame))
        else:
            refuse()
    return result


def caller_matches(frame, pid, observed_pid):
    if (
        type(frame) is not dict
        or type(pid) is not int
        or not 1 < pid < 2**31
        or type(observed_pid) is not int
        or observed_pid != pid
        or frame.get("member") != "SetLinkDNS"
    ):
        refuse()


def pending_request(directory, value, resolved, index, link, before, daemons):
    events, stopped = [], False

    def record(phase, **detail):
        events.append(dict(phase=phase, observed=time.monotonic(), **detail))
        routed.private_json(directory / "pending-events.json", events)

    monitor = Daemon(
        [
            "/usr/bin/busctl",
            "--system",
            "--json=short",
            "--match=type='method_call',destination='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='GetId'",
            "--match=type='method_call',destination='org.freedesktop.resolve1',interface='org.freedesktop.resolve1.Manager',member='SetLinkDNS'",
            "monitor",
        ]
    )
    daemons.append(monitor)
    for _attempt in range(10):
        dbus("GetId", "", [], "s")
        monitor.drain()
        if any(kind == "marker" for kind, _frame in monitor_frames(bytes(monitor.output), index)):
            break
        time.sleep(0.02)
    else:
        refuse()
    record("monitor_ready")
    try:
        stopped = True
        signal_owned_daemon(resolved, signal.SIGSTOP)
        deadline = time.monotonic() + 2
        while True:
            witness = os.waitid(
                os.P_PID, resolved.owner.process.pid, os.WSTOPPED | os.WNOHANG | os.WNOWAIT
            )
            if witness is not None:
                if (
                    witness.si_pid != resolved.owner.process.pid
                    or witness.si_code != os.CLD_STOPPED
                    or witness.si_status != signal.SIGSTOP
                ):
                    refuse()
                break
            if time.monotonic() >= deadline:
                refuse()
            time.sleep(0.01)
        record("service_stopped", pid=witness.si_pid, status=witness.si_status)
        caller = Daemon(
            [
                "/usr/bin/busctl",
                "--system",
                "--timeout=10",
                "call",
                SERVICE,
                OBJECT,
                SERVICE + ".Manager",
                "SetLinkDNS",
                "ia(iay)",
                str(index),
                "1",
                "2",
                "4",
                "198",
                "18",
                "0",
                "2",
            ]
        )
        daemons.append(caller)
        deadline = time.monotonic() + 2
        while True:
            monitor.drain()
            caller.drain()
            setters = [
                frame
                for kind, frame in monitor_frames(bytes(monitor.output), index)
                if kind == "setter"
            ]
            if setters:
                if len(setters) != 1:
                    refuse()
                frame = setters[0]
                break
            if time.monotonic() >= deadline:
                refuse()
            time.sleep(0.01)
        pid = dbus("GetConnectionUnixProcessID", "s", [frame["sender"]], "u")
        caller_matches(frame, caller.owner.process.pid, pid)
        birth = process_identity(pid)
        record(
            "setter_observed",
            sender=frame["sender"],
            pid=pid,
            cookie=frame["cookie"],
            payload=frame["payload"],
        )
        caller.close()
        deadline = time.monotonic() + 2
        while dbus("NameHasOwner", "s", [frame["sender"]], "b") is not False:
            if time.monotonic() >= deadline:
                refuse()
            time.sleep(0.01)
        record("caller_retired", identity=birth, closed=caller.owner.closed, bus_name_absent=True)
        signal_owned_daemon(resolved, signal.SIGCONT)
        stopped = False
        record("service_resumed")
        observed = service_state(value, link)
        routed.private_json(directory / "service-pending-observed.json", observed)
        dns = data_field(observed["link"], "DNS", "a(iay)")
        applied = dns == [[2, [198, 18, 0, 2]]]
        if not applied and observed != before:
            refuse()
        record("state_observed", late_effect_observed=applied)
        routed.private_json(
            directory / "owned-revert-intent.json",
            dict(token=value["token"], link=index, expected_dns=dns),
        )
        call(["/usr/bin/resolvectl", "revert", DEVICE])
        if service_state(value, link) != before:
            refuse()
        record("owned_reverted")
        return {
            "pass": True,
            "late_effect_observed": applied,
            "caller_retired_before_resume": True,
            "bus_name_absent": True,
            "owned_revert": True,
            "queries": 0,
        }
    finally:
        if stopped:
            original = sys.exception()
            try:
                signal_owned_daemon(resolved, signal.SIGCONT)
            except BaseException:
                if original is None:
                    raise
                original.add_note("Owned stopped service resume was not confirmed.")
                original.service_owner = resolved


def service_case(directory, value):
    daemons, echo = [], None
    result = None
    try:
        for program in (
            "/usr/bin/bash",
            "/usr/bin/busctl",
            "/usr/bin/env",
            "/usr/bin/resolvectl",
            "/usr/bin/ip",
        ):
            trusted_program(program)
        call(["/usr/bin/ip", "link", "set", "lo", "up"])
        call(["/usr/bin/ip", "link", "add", DEVICE, "type", "dummy"])
        call(["/usr/bin/ip", "addr", "add", "198.18.0.2/32", "dev", DEVICE])
        call(["/usr/bin/ip", "link", "set", DEVICE, "up"])
        index = socket.if_nametoindex(DEVICE)
        link = link_path(index)
        bus_owner = Daemon(
            [
                "/usr/bin/dbus-daemon",
                "--nofork",
                "--nopidfile",
                "--nosyslog",
                "--config-file=/etc/dbus-1/fixture.conf",
            ]
        )
        daemons.append(bus_owner)
        deadline = time.monotonic() + 5
        while not Path("/run/dbus/system_bus_socket").exists():
            bus_owner.drain()
            if time.monotonic() >= deadline:
                refuse()
            time.sleep(0.02)
        resolved = Daemon(["/usr/lib/systemd/systemd-resolved"])
        daemons.append(resolved)
        uid = pid = None
        while True:
            for daemon in daemons:
                daemon.drain()
            if time.monotonic() >= deadline:
                try:
                    tree = call(["/usr/bin/busctl", "--system", "--list", "tree", SERVICE])
                    routed.private_json(
                        directory / "readiness-tree.json", dict(tree=tree.decode("utf-8")[:8192])
                    )
                except ClientError as error:
                    routed.private_json(
                        directory / "readiness-tree.json",
                        dict(error=getattr(error, "fixture_output", error.code)),
                    )
                refuse()
            try:
                phase = "name-owner"
                unique = dbus("GetNameOwner", "s", [SERVICE], "s")
                phase = "owner-uid"
                uid = dbus("GetConnectionUnixUser", "s", [unique], "u")
                phase = "owner-pid"
                pid = dbus("GetConnectionUnixProcessID", "s", [unique], "u")
                phase = "link-properties"
                properties(link)
            except ClientError as error:
                if (
                    error.code != "key_operation_failed"
                    or getattr(error, "cleanup_owner", None) is not None
                ):
                    raise
                routed.private_json(
                    directory / "readiness-last.json",
                    dict(
                        phase=phase,
                        code=error.code,
                        output=getattr(error, "fixture_output", ""),
                        owner_uid=uid,
                        owner_pid=pid,
                        expected_link=index,
                    ),
                )
                time.sleep(0.02)
                continue
            break
        if (
            uid != value["uid"]
            or pid != resolved.owner.process.pid
            or Path("/proc", str(pid)).stat().st_uid != uid
            or identities(pid)["net"] != identities()["net"]
        ):
            refuse()
        before = service_state(value, link)
        routed.private_json(directory / "service-before.json", before)
        if data_field(before["link"], "DNS", "a(iay)") or data_field(
            before["link"], "Domains", "a(sb)"
        ):
            refuse()
        if value["mode"] == "pending-request":
            result = pending_request(directory, value, resolved, index, link, before, daemons)
        else:
            status, output = helper_receipt(value, "up")
            configured = service_state(value, link)
            routed.private_json(directory / "service-configured.json", configured)
            if data_field(configured["link"], "DNS", "a(iay)") != [[2, [198, 18, 0, 2]]]:
                refuse()
            if value["mode"] == "deny-domains":
                if (
                    status != 1
                    or output
                    != b"setting DNS using resolvectl\nsetting DNS failed for selected backend\n"
                    or data_field(configured["link"], "Domains", "a(sb)")
                ):
                    refuse()
                routed.private_json(
                    directory / "owned-revert-intent.json",
                    dict(
                        token=value["token"],
                        namespaces=identities(),
                        link=index,
                        expected_dns=[[2, [198, 18, 0, 2]]],
                    ),
                )
                call(["/usr/bin/resolvectl", "revert", DEVICE])
                result = {
                    "pass": True,
                    "partial_change_proved": True,
                    "selected_failure": True,
                    "alternate_backend": False,
                    "owned_revert": True,
                    "queries": 0,
                }
            else:
                if (
                    status != 0
                    or output != b"setting DNS using resolvectl\n"
                    or data_field(configured["link"], "Domains", "a(sb)") != [[".", True]]
                    or data_field(configured["link"], "DefaultRoute", "b") is not True
                ):
                    refuse()
                name = "resolved-" + value["token"] + ".maskproxy.test"
                echo = GuardedProcess(
                    [sys.executable, str(Path(__file__).resolve()), "--dns-echo"],
                    capture_output=True,
                )
                echo.write_input(json.dumps(dict(context=value, name=name)).encode("ascii"))
                wait_file(directory / "echo-ready.json", echo, time.monotonic() + 3)
                identifier = secrets.randbelow(65536)
                packet = query_packet(name, identifier)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(3)
                    client.connect(("127.0.0.53", 53))
                    client.send(packet)
                    reply = client.recv(513)
                if not 12 <= len(reply) <= 512:
                    refuse()
                answer_id, flags, questions, answers, authorities, _extra = struct.unpack(
                    "!6H", reply[:12]
                )
                answer_start = len(packet)
                if (
                    answer_id != identifier
                    or flags & 0x800F != 0x8000
                    or (questions, answers, authorities) != (1, 1, 0)
                    or reply[12:answer_start] != packet[12:]
                    or reply[answer_start : answer_start + 2] != b"\xc0\x0c"
                    or reply[answer_start + 2 : answer_start + 6] != b"\0\x01\0\x01"
                    or reply[answer_start + 10 : answer_start + 12] != b"\0\x04"
                    or reply[answer_start + 12 : answer_start + 16]
                    != socket.inet_aton("198.18.0.9")
                ):
                    refuse()
                echo_result = decode_json(echo.read_output(timeout=3), limit=16384)
                if (
                    echo_result.get("questions") != 1
                    or not 1 <= echo_result.get("bytes", 0) <= 1024
                ):
                    refuse()
                status, output = helper_receipt(value, "down")
                if status != 0 or output != b"unsetting DNS using resolvectl\n":
                    refuse()
                result = {
                    "pass": True,
                    "actual_service_query": True,
                    "questions": 1,
                    "dns_bytes": echo_result["bytes"],
                    "down_succeeded": True,
                }
        after = service_state(value, link)
        routed.private_json(directory / "service-after.json", after)
        if before != after:
            refuse()
        result.update(config_restored=True, service_uid_verified=True, private_bus_verified=True)
    finally:
        failure = sys.exception()
        cleanup_failure = None
        if echo is not None and not echo.closed:
            try:
                echo.close()
            except BaseException as error:
                cleanup_failure = error
        outputs = []
        for daemon in reversed(daemons):
            try:
                daemon.close()
            except BaseException as error:
                if cleanup_failure is None:
                    cleanup_failure = error
            outputs.append(bytes(daemon.output))
        if sum(map(len, outputs)) > 256 * 1024:
            refuse()
        for number, data in enumerate(outputs):
            path = directory / ("daemon-" + str(number) + ".log")
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        paths = []
        for number, (object_path, raw) in enumerate(PROPERTY_WIRES):
            filename = "property-wire-" + str(number) + ".json"
            descriptor = os.open(
                directory / filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            paths.append(dict(file=filename, path=object_path))
        routed.private_json(directory / "property-paths.json", paths)
        for number, observation in enumerate(SERVICE_OBSERVATIONS):
            routed.private_json(
                directory / ("service-observation-" + str(number) + ".json"), observation
            )
        if cleanup_failure is not None:
            if failure is not None:
                failure.add_note("Owned private service cleanup remains uncertain.")
                failure.service_owners = daemons
            else:
                cleanup_failure.service_owners = daemons
                raise cleanup_failure
    if result is None:
        refuse()
    routed.private_json(directory / "result.json", result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory")
    parser.add_argument("--helper")
    parser.add_argument("--mode", choices=sorted(MODES), default="guardian-self-test")
    parser.add_argument("--init", action="store_true")
    parser.add_argument("--drop-child", action="store_true")
    parser.add_argument("--dns-echo", action="store_true")
    options = parser.parse_args()
    if sum((options.init, options.drop_child, options.dns_echo)) > 1:
        refuse()
    if options.init or options.drop_child or options.dns_echo:
        if options.init and sys.platform == "linux" and os.geteuid() == 0 and os.getpid() == 1:
            limits()
        raw = sys.stdin.buffer.read(32769)
        value = decode_json(raw, limit=32768)
        if options.init:
            try:
                init(value)
            except BaseException as error:
                try:
                    validate(value)
                    directory = sandbox.trusted(value["directory"], directory=True)
                    if (
                        stat.S_IMODE(directory.stat().st_mode) == 0o700
                        and read_json(directory / "intent.json") == value
                    ):
                        routed.private_json(
                            directory / "failure.json",
                            dict(
                                error_type=type(error).__name__,
                                trace=traceback.format_exc()[-16384:],
                            ),
                        )
                except BaseException:
                    error.add_note("Private failure receipt could not be recorded.")
                raise error
        elif options.drop_child:
            drop_child(value)
        else:
            dns_echo(value)
    else:
        print(json.dumps(run(options.directory, options.helper, options.mode)))


if __name__ == "__main__":
    main()
