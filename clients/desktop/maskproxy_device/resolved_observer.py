"""Read-only Linux resolved observations, separate from process termination.

Root/kernel/pathname execution and system libraries remain trusted. Two equal
observations are finite consistency evidence, never atomicity or queue drain.
"""

import errno
import hashlib
import json
import math
import os
import re
import select
import socket
import stat
import struct
import sys
import time
from pathlib import Path, PurePosixPath

from . import resolved_contract
from .errors import ClientError
from .key_process import defer_worker_interrupt, run_bounded
from .process_identity import boot_identity, valid_record
from .transport import decode_json
from .vpn_process import single_threaded

SERVICE = "org.freedesktop.resolve1"
OBJECT = resolved_contract.OBJECT
BUSCTL = Path("/usr/bin/busctl")
EXECUTABLE = Path("/usr/lib/systemd/systemd-resolved")
BUS_EXECUTABLE = Path("/usr/bin/dbus-daemon")
BUS_SOCKET = Path("/run/dbus/system_bus_socket")
STUB = Path("/run/systemd/resolve/stub-resolv.conf")
ATTRS = (
    "st_dev",
    "st_ino",
    "st_uid",
    "st_gid",
    "st_mode",
    "st_nlink",
    "st_size",
    "st_mtime_ns",
    "st_ctime_ns",
)
MAX_OBSERVATION = 196608


def _saved_identity(value):
    # Saved Linux data has Linux path semantics even in Windows schema tests.
    return (
        type(value) is dict
        and set(value) == {"pid", "owner", "boot", "start", "executable"}
        and type(value["pid"]) is int
        and 1 < value["pid"] < 2**31
        and type(value["owner"]) is str
        and re.fullmatch(r"[1-9][0-9]{0,9}", value["owner"]) is not None
        and int(value["owner"]) < 2**32
        and type(value["boot"]) is str
        and re.fullmatch(r"[a-f0-9]{32}", value["boot"]) is not None
        and type(value["start"]) is str
        and re.fullmatch(r"[1-9][0-9]{0,19}", value["start"]) is not None
        and type(value["executable"]) is str
        and value["executable"] == EXECUTABLE.as_posix()
        and PurePosixPath(value["executable"]).is_absolute()
    )


def validate(value):
    """Validate saved observation data without touching the OS or a service."""
    try:
        if (
            type(value) is not dict
            or set(value)
            != {"v", "backend", "caller", "bus", "service", "interfaces", "configured"}
            or type(value["v"]) is not int
            or value["v"] != 1
            or value["backend"] != "linux-systemd-resolved"
        ):
            fail()
        for namespaces in (value["caller"], value["service"]["namespaces"]):
            if type(namespaces) is not dict or set(namespaces) != {"mnt", "net"}:
                fail()
            for pair in namespaces.values():
                if (
                    type(pair) is not list
                    or len(pair) != 2
                    or any(type(n) is not int or not 0 < n < 2**63 for n in pair)
                ):
                    fail()
        service, bus = value["service"], value["bus"]
        if (
            type(service) is not dict
            or set(service) != {"identity", "namespaces", "executable"}
            or not _saved_identity(service["identity"])
            or service["identity"]["executable"] != EXECUTABLE.as_posix()
            or service["namespaces"]["net"] != value["caller"]["net"]
            or type(bus) is not dict
            or set(bus) != {"id", "unique", "socket"}
            or type(bus["id"]) is not str
            or re.fullmatch(r"[a-f0-9]{32}", bus["id"]) is None
            or type(bus["unique"]) is not str
            or re.fullmatch(r":[1-9][0-9]*\.[0-9]+", bus["unique"]) is None
        ):
            fail()
        executable = service["executable"]
        if (
            type(executable) is not dict
            or set(executable) != {"sha256", "metadata"}
            or type(executable["sha256"]) is not str
            or re.fullmatch(r"[a-f0-9]{64}", executable["sha256"]) is None
        ):
            fail()
        for stamp, kind in ((bus["socket"], stat.S_ISSOCK), (executable["metadata"], stat.S_ISREG)):
            if (
                type(stamp) is not list
                or len(stamp) != len(ATTRS)
                or any(type(n) is not int or not 0 <= n < 2**63 for n in stamp)
                or stamp[0] == 0
                or stamp[1] == 0
                or stamp[2] != 0
                or not kind(stamp[4])
                or stamp[5] != 1
            ):
                fail()
        mode = executable["metadata"][4]
        if mode & (0o022 | 0o6000) or not mode & 0o111:
            fail()
        if (
            type(value["configured"]) is not str
            or not 1 <= len(value["configured"]) <= resolved_contract.MAX_VIEW
        ):
            fail()
        configured = resolved_contract.decode_view(value["configured"].encode("ascii"))
        if resolved_contract.encode_view(configured).decode("ascii") != value["configured"]:
            fail()
        interfaces = value["interfaces"]
        if (
            type(interfaces) is not dict
            or not 1 <= len(interfaces) <= 64
            or set(interfaces) != set(configured["links"])
            or len(set(interfaces.values())) != len(interfaces)
        ):
            fail()
        for path, name in interfaces.items():
            if (
                type(path) is not str
                or type(name) is not str
                or not 1 <= len(name.encode("utf-8")) <= 15
                or any(c.isspace() or c in "\0/:" for c in name)
            ):
                fail()
        wire = json.dumps(value, ensure_ascii=True, sort_keys=True).encode("ascii")
        if len(wire) > MAX_OBSERVATION:
            fail()
        return decode_json(wire, limit=MAX_OBSERVATION)
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        fail()


def _pid_scope(deadline):
    """Bus-reported PIDs must be interpreted in this caller's proc/PID scope."""
    if os.readlink("/proc/self") != str(os.getpid()):
        fail()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(_remaining(deadline))
        connection.connect(str(BUS_SOCKET))
        pid, uid, _gid = struct.unpack(
            "iII", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if not 1 <= pid < 2**31 or uid != 0:
            fail()
        driver = _bus("GetConnectionUnixProcessID", "s", ["org.freedesktop.DBus"], "u", deadline)
        if type(driver) is not int or not 1 < driver < 2**31:
            fail()
        # SO_PEERCRED can identify PID1, which created a systemd-activated
        # listener. Prove the accepted endpoint's actual holder instead.
        _prove_bus_peer(connection, driver, deadline)


def _diag_peer(raw, inode, sequence, port):
    """One UNIX_DIAG response, never a socket dump or a mutation command."""
    if type(raw) is not bytes or not 32 <= len(raw) <= 1024:
        fail()
    size, kind, flags, seq, destination = struct.unpack_from("=IHHII", raw)
    family, socktype, state, pad, actual, _low, _high = struct.unpack_from("=BBBBIII", raw, 16)
    if (
        size != len(raw)
        or kind != 20
        or flags != 0
        or seq != sequence
        or destination != port
        or (family, socktype, state, pad, actual) != (1, 1, 1, 0, inode)
    ):
        fail()
    offset, values = 32, {}
    while offset < len(raw):
        if offset + 4 > len(raw):
            fail()
        length, attribute = struct.unpack_from("=HH", raw, offset)
        aligned = (length + 3) & ~3
        if (
            length < 4
            or offset + aligned > len(raw)
            or attribute not in (2, 6)
            or attribute in values
            or any(raw[offset + length : offset + aligned])
        ):
            fail()
        values[attribute] = raw[offset + 4 : offset + length]
        offset += aligned
    if len(values.get(2, b"")) != 4 or (6 in values and values[6] != b"\0"):
        fail()
    peer = struct.unpack("=I", values[2])[0]
    if peer == 0 or peer == inode:
        fail()
    return peer


def _socket_peer(connection, deadline):
    inode = os.fstat(connection.fileno()).st_ino
    if not 0 < inode < 2**32:
        fail()
    # Linux uapi unix_diag.h: SOCK_DIAG_BY_FAMILY=20, UDIAG_SHOW_PEER=4.
    # A fresh netlink endpoint sends exactly one own-inode query; no DUMP flag.
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as diagnostic:
        diagnostic.settimeout(_remaining(deadline))
        diagnostic.bind((0, 0))
        port, groups = diagnostic.getsockname()
        if groups != 0 or not 0 < port < 2**32:
            fail()
        request = struct.pack("=IHHII", 40, 20, 1, 1, port) + struct.pack(
            "=BBHIIIII", 1, 0, 0, 0xFFFFFFFF, inode, 4, 0xFFFFFFFF, 0xFFFFFFFF
        )
        if diagnostic.sendto(request, (0, 0)) != len(request):
            fail()
        raw, ancillary, flags, sender = diagnostic.recvmsg(1024)
        if ancillary or flags != 0 or sender != (0, 0):
            fail()
        return _diag_peer(raw, inode, 1, port)


def _prove_bus_peer(connection, pid, deadline):
    program = _program(BUS_EXECUTABLE)
    uid = _bus("GetConnectionUnixUser", "s", ["org.freedesktop.DBus"], "u", deadline)
    if type(uid) is not int or (uid != 0 and uid != _account("messagebus")[0]):
        fail()
    with _Handles() as handles:
        descriptor = handles.open(lambda: os.pidfd_open(pid, 0))
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        _alive(poller)
        identity = _identity(pid, uid, BUS_EXECUTABLE)
        caller = (Path("/proc/self/ns/pid")).stat()
        namespace = handles.open(
            lambda: os.open(Path("/proc") / str(pid) / "ns/pid", os.O_RDONLY | os.O_CLOEXEC)
        )
        info = os.fstat(namespace)
        if (info.st_dev, info.st_ino) != (caller.st_dev, caller.st_ino):
            fail()
        peer = _socket_peer(connection, deadline)
        accepted = False
        until = time.monotonic() + min(1, _remaining(deadline))
        while not accepted:
            _remaining(deadline)
            with os.scandir(Path("/proc") / str(pid) / "fd") as entries:
                for count, entry in enumerate(entries, 1):
                    if count > 1024 or not re.fullmatch(r"0|[1-9][0-9]{0,6}", entry.name):
                        fail()
                    try:
                        target = os.readlink(entry.path)
                    except FileNotFoundError:
                        continue
                    if target == f"socket:[{peer}]":
                        accepted = True
            if not accepted:
                if time.monotonic() >= until:
                    fail()
                time.sleep(0.01)
        if (
            identity != _identity(pid, uid, BUS_EXECUTABLE)
            or program != _program(BUS_EXECUTABLE)
            or peer != _socket_peer(connection, deadline)
        ):
            fail()
        _alive(poller)


def fail():
    raise ClientError(
        "resolved_state_unavailable", "The trusted resolver state could not be observed."
    ) from None


class _Handles:
    """Read handles only. Never signal, wait on, terminate or adopt a process."""

    def __init__(self):
        self.descriptors = []

    def open(self, opener):
        with defer_worker_interrupt():
            descriptor = opener()
            try:
                self.descriptors.append(descriptor)
            except BaseException as original:
                try:
                    os.close(descriptor)
                except BaseException:
                    original.add_note("Read-only descriptor adoption cleanup was not confirmed.")
                raise
        return descriptor

    def __enter__(self):
        return self

    def __exit__(self, _kind, original, _trace):
        first = None
        descriptors, self.descriptors = self.descriptors, []
        for descriptor in reversed(descriptors):
            try:
                os.close(descriptor)  # Never retry a numeric FD after close error.
            except BaseException as error:
                if first is None:
                    first = error
        if first is not None:
            if original is None:
                raise first
            original.add_note("Read-only service observer handle closure was not confirmed.")


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        fail()
    return min(3, remaining)


def _stamp(info):
    return [getattr(info, name) for name in ATTRS]


def _directory(path, uid=0):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        fail()


def _parents(path):
    for parent in reversed(path.parents):
        _directory(parent)


def _read(path, uid, limit, *, executable=False, gid=None):
    before = path.lstat()
    with _Handles() as handles:
        descriptor = handles.open(
            lambda: os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        )
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or (gid is not None and info.st_gid != gid)
            or info.st_nlink != 1
            or info.st_mode & 0o6022
            or not 1 <= info.st_size <= limit
            or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)
            or (executable and not info.st_mode & 0o111)
            or (not executable and (info.st_mode & 0o111 or not info.st_mode & 0o400))
        ):
            fail()
        if executable:
            try:
                caps = os.getxattr(descriptor, "security.capability")
            except OSError as error:
                if error.errno != errno.ENODATA:
                    raise
                caps = b""
            if caps:
                fail()
        raw = os.read(descriptor, limit + 1)
        if len(raw) != info.st_size or any(
            _stamp(item) != _stamp(info) for item in (os.fstat(descriptor), path.lstat())
        ):
            fail()
        return raw, info


def _program(path):
    _parents(path)
    raw, info = _read(path, 0, 32 * 1024 * 1024, executable=True)
    return dict(sha256=hashlib.sha256(raw).hexdigest(), metadata=_stamp(info))


def _account(name="systemd-resolve"):
    path = Path("/etc/passwd")
    _parents(path)
    raw, _info = _read(path, 0, 65536)
    matches = [
        line.split(":") for line in raw.decode("utf-8").splitlines() if line.startswith(name + ":")
    ]
    if len(matches) != 1 or len(matches[0]) != 7:
        fail()
    uid, gid = matches[0][2:4]
    if not re.fullmatch(r"[1-9][0-9]{0,9}", uid) or not re.fullmatch(r"0|[1-9][0-9]{0,9}", gid):
        fail()
    uid, gid = int(uid), int(gid)
    if not 0 < uid < 2**32 or not 0 <= gid < 2**32:
        fail()
    return uid, gid


def _layout(uid, gid):
    for path, owner in (
        (Path("/etc"), 0),
        (Path("/run"), 0),
        (Path("/run/systemd"), 0),
        (STUB.parent, uid),
    ):
        _directory(path, owner)
    resolver = Path("/etc/resolv.conf")
    link = resolver.lstat()
    if (
        not stat.S_ISLNK(link.st_mode)
        or link.st_uid != 0
        or link.st_nlink != 1
        or os.readlink(resolver)
        not in {"../run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve/stub-resolv.conf"}
    ):
        fail()
    raw, info = _read(STUB, uid, 16384, gid=gid)
    return dict(
        sha256=hashlib.sha256(raw).hexdigest(), uid=uid, gid=gid, mode=stat.S_IMODE(info.st_mode)
    ), dict(link=os.readlink(resolver), metadata=_stamp(link))


def _socket():
    _parents(BUS_SOCKET)
    info = BUS_SOCKET.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
        fail()
    return _stamp(info)


def _namespaces(pid="self"):
    return {
        name: [item.st_dev, item.st_ino]
        for name in ("mnt", "net")
        for item in [(Path("/proc") / str(pid) / "ns" / name).stat()]
    }


def _identity(pid, uid, executable=EXECUTABLE):
    path = Path("/proc") / str(pid)
    info = path.stat()
    with (path / "stat").open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192 or info.st_uid != uid:
        fail()
    fields = raw.decode("ascii").rsplit(")", 1)[1].split()
    if fields[0] in {"Z", "X", "x"}:
        fail()
    result = dict(
        pid=pid,
        owner=str(uid),
        boot=boot_identity(),
        start=fields[19],
        executable=os.readlink(path / "exe"),
    )
    if not valid_record(result) or result["executable"] != str(executable):
        fail()
    named, actual = executable.lstat(), (path / "exe").stat()
    if (named.st_dev, named.st_ino) != (actual.st_dev, actual.st_ino):
        fail()
    return result


def _alive(poller):
    if poller.poll(0) != []:
        fail()


def _call(arguments, deadline):
    return run_bounded(
        [str(BUSCTL), "--system", *arguments], b"", timeout=_remaining(deadline), death_guard=True
    )


def _bus(method, signature, values, expected, deadline):
    data = decode_json(
        _call(
            [
                "--json=short",
                "call",
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                method,
                signature,
                *values,
            ],
            deadline,
        ),
        limit=16384,
    )
    if (
        set(data) != {"type", "data"}
        or data["type"] != expected
        or type(data["data"]) is not list
        or len(data["data"]) != 1
    ):
        fail()
    value = data["data"][0]
    if expected == "u":
        if type(value) is not int or not 0 <= value < 2**32:
            fail()
    elif type(value) is not str or not 1 <= len(value) <= 128 or "\0" in value:
        fail()
    return value


def _owner(deadline):
    unique = _bus("GetNameOwner", "s", [SERVICE], "s", deadline)
    if re.fullmatch(r":[1-9][0-9]*\.[0-9]+", unique) is None:
        fail()
    pid = _bus("GetConnectionUnixProcessID", "s", [unique], "u", deadline)
    uid = _bus("GetConnectionUnixUser", "s", [unique], "u", deadline)
    if not 1 < pid < 2**31:
        fail()
    return unique, pid, uid


def _link_path(index):
    if type(index) is not int or not 1 <= index < 2**31:
        fail()
    digits = str(index)
    return OBJECT + "/link/_" + format(ord(digits[0]), "02x") + digits[1:]


def _inventory(raw, interfaces):
    if (
        type(raw) is not bytes
        or not 1 <= len(raw) <= 16384
        or type(interfaces) is not list
        or not 1 <= len(interfaces) <= 64
    ):
        fail()
    paths = raw.decode("ascii").splitlines()
    if not 1 <= len(paths) <= 71 or len(paths) != len(set(paths)):
        fail()
    fixed = {
        "/",
        "/org",
        "/org/freedesktop",
        "/org/freedesktop/LogControl1",
        OBJECT,
        OBJECT + "/dnssd",
        OBJECT + "/link",
    }
    expected = {}
    for item in interfaces:
        if (
            type(item) is not tuple
            or len(item) != 2
            or type(item[1]) is not str
            or not 1 <= len(item[1]) <= 15
            or "\0" in item[1]
        ):
            fail()
        if len(item[1].encode("utf-8")) > 15 or any(
            character.isspace() or character in "/:" for character in item[1]
        ):
            fail()
        path = _link_path(item[0])
        if path in expected or item[1] in expected.values():
            fail()
        expected[path] = item[1]
    if set(paths) - fixed != set(expected) or not {OBJECT, OBJECT + "/link"} <= set(paths):
        fail()
    return dict(sorted(expected.items()))


def _sweep(unique, deadline, uid, gid):
    raw = _call(["--list", "tree", unique], deadline)
    interfaces = socket.if_nameindex()
    links = _inventory(raw, interfaces)
    values = {}
    for path in [OBJECT, *links]:
        _remaining(deadline)
        kind = "manager" if path == OBJECT else "link"
        wire = _call(
            [
                "--json=short",
                "call",
                unique,
                path,
                "org.freedesktop.DBus.Properties",
                "GetAll",
                "s",
                SERVICE + (".Manager" if kind == "manager" else ".Link"),
            ],
            deadline,
        )
        values[path] = resolved_contract.configured_properties(wire, kind)
    if links != _inventory(_call(["--list", "tree", unique], deadline), socket.if_nameindex()):
        fail()
    stub, layout = _layout(uid, gid)
    manager = values.pop(OBJECT)
    if manager["ResolvConfMode"]["data"] != "stub":
        fail()
    view = resolved_contract.configured_view(manager, values, stub)
    return view, links, layout


def observe():
    """Return finite trusted context/view; perform no network configuration."""
    if sys.platform != "linux" or os.geteuid() != 0 or not single_threaded():
        fail()
    deadline = time.monotonic() + 10
    try:
        _program(BUSCTL)
        executable = _program(EXECUTABLE)
        uid, gid = _account()
        caller, bus_socket = _namespaces(), _socket()
        initial_stub, initial_layout = _layout(uid, gid)
        _pid_scope(deadline)
        bus_id = _bus("GetId", "", [], "s", deadline)
        if re.fullmatch(r"[a-f0-9]{32}", bus_id) is None:
            fail()
        unique, pid, owner_uid = _owner(deadline)
        if owner_uid != uid:
            fail()
        with _Handles() as handles:
            descriptor = handles.open(lambda: os.pidfd_open(pid, 0))
            poller = select.poll()
            poller.register(descriptor, select.POLLIN)
            _alive(poller)
            identity = _identity(pid, uid)
            namespaces = _namespaces(pid)
            if namespaces["net"] != caller["net"]:
                fail()
            for name in ("mnt", "net"):
                pin = handles.open(
                    lambda name=name: os.open(
                        Path("/proc") / str(pid) / "ns" / name, os.O_RDONLY | os.O_CLOEXEC
                    )
                )
                info = os.fstat(pin)
                if [info.st_dev, info.st_ino] != namespaces[name]:
                    fail()
            first = _sweep(unique, deadline, uid, gid)
            _alive(poller)
            second = _sweep(unique, deadline, uid, gid)
            if (
                first != second
                or first[0]["stub"] != initial_stub
                or first[2] != initial_layout
                or (unique, pid, uid) != _owner(deadline)
                or bus_id != _bus("GetId", "", [], "s", deadline)
                or identity != _identity(pid, uid)
                or namespaces != _namespaces(pid)
                or caller != _namespaces()
                or bus_socket != _socket()
                or executable != _program(EXECUTABLE)
            ):
                fail()
            _alive(poller)
            _pid_scope(deadline)
            _remaining(deadline)
            result = dict(
                v=1,
                backend="linux-systemd-resolved",
                caller=caller,
                bus=dict(id=bus_id, unique=unique, socket=bus_socket),
                service=dict(identity=identity, namespaces=namespaces, executable=executable),
                interfaces=first[1],
                configured=resolved_contract.encode_view(first[0]).decode("ascii"),
            )
            if (
                len(json.dumps(result, ensure_ascii=True, sort_keys=True).encode("ascii"))
                > MAX_OBSERVATION
            ):
                fail()
            return validate(result)
    except (OSError, ValueError, TypeError, KeyError, IndexError, UnicodeError, OverflowError):
        fail()
    # ClientError/interrupt with a pending bounded worker retains original owner.
