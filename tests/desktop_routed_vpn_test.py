"""Explicit owned Linux full-push diagnosis; worker modes never import Django."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import runpy
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

import desktop_dns_sandbox as sandbox
import desktop_installed_client as installed_client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients/desktop"))


def reject():
    raise ValueError("Owned routed fixture context refused")


def identity(value):
    if (
        not isinstance(value, list)
        or len(value) != 2
        or any(type(n) is not int or n <= 0 for n in value)
    ):
        reject()
    return value


def absolute(value):
    if (
        not isinstance(value, str)
        or not 2 <= len(value) <= 1024
        or not value.isascii()
        or not value.startswith("/")
        or any(ord(c) < 33 for c in value)
        or "\\" in value
        or "//" in value
        or any(p in {".", ".."} for p in value.split("/"))
        or str(PurePosixPath(value)) != value
    ):
        reject()
    return value


def private_json(path, value):
    temporary = path.with_suffix(".pending")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def read_context():
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        reject()
    value = json.loads(raw)
    if not isinstance(value, dict):
        reject()
    return value


def setns(descriptor, flag):
    api = ctypes.CDLL(None, use_errno=True)
    api.setns.argtypes = [ctypes.c_int, ctypes.c_int]
    api.setns.restype = ctypes.c_int
    if api.setns(descriptor, flag) != 0:
        raise OSError("Owned namespace entry failed")


def join_network(name, expected):
    if not isinstance(name, str) or not re.fullmatch(r"mop[scdr][a-f0-9]{6}", name):
        reject()
    identity(expected)
    descriptor = os.open("/run/netns/" + name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if [info.st_dev, info.st_ino] != expected or sandbox.identities()["net"] == expected:
            reject()
        setns(descriptor, 0x40000000)
        if sandbox.identities()["net"] != expected:
            reject()
    finally:
        os.close(descriptor)


def program(path):
    result = Path(absolute(path)).resolve(strict=True)
    for parent in reversed(result.parents):
        sandbox.trusted(parent, directory=True)
    info = result.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (0o022 | 0o6000)
        or not info.st_mode & 0o111
    ):
        reject()
    # Keep the explicitly supplied venv entry point after checking its real image.
    return path


def validate_bootstrap(value):
    if not isinstance(value, dict) or set(value) != {
        "namespace",
        "namespace_identity",
        "log",
        "log_identity",
        "arguments",
        "environment",
        "private_input",
    }:
        reject()
    arguments = value["arguments"]
    if (
        not isinstance(arguments, list)
        or not 1 <= len(arguments) <= 32
        or any(
            not isinstance(v, str) or not v or len(v) > 4096 or any(c in v for c in "\0\r\n")
            for v in arguments
        )
        or sum(map(len, arguments)) > 16384
    ):
        reject()
    absolute(arguments[0])
    absolute(value["log"])
    identity(value["log_identity"])
    if value["namespace"] is None:
        if value["namespace_identity"] is not None or arguments[1:] not in (
            [str(Path(__file__).resolve()), "--isolated-client"],
            [str(ROOT / "tests/desktop_resolved_native.py"), "--worker"],
            ["-I", str(ROOT / "tests/desktop_installed_client.py"), "--isolated-client"],
        ):
            reject()
        if arguments[1] == "-I":
            payload = value["private_input"]
            if type(payload) is not dict or "installed_root" not in payload:
                reject()
            root = installed_client.absolute(payload["installed_root"])
            if arguments[0] != root + "/venv/bin/python":
                reject()
    elif not isinstance(value["namespace"], str) or not re.fullmatch(
        r"mop[scdr][a-f0-9]{6}", value["namespace"]
    ):
        reject()
    else:
        identity(value["namespace_identity"])
    environment = value["environment"]
    if not isinstance(environment, dict) or len(environment) > 24:
        reject()
    for name, item in environment.items():
        if (
            not isinstance(name, str)
            or name
            not in {
                "DJANGO_SETTINGS_MODULE",
                "MASKPROXY_DATABASE",
                "MASKPROXY_DATA_DIR",
                "MASKPROXY_NODE_TOKEN",
                "MASKPROXY_SECRET_KEY",
                "MASKPROXY_ALLOWED_HOSTS",
            }
            or not isinstance(item, str)
            or len(item) > 4096
            or "\0" in item
        ):
            reject()
    if value["private_input"] is not None and not isinstance(value["private_input"], dict):
        reject()
    if len(json.dumps(value).encode()) > 60000:
        reject()
    return value


def owned_bootstrap(value):
    value = validate_bootstrap(value)
    if sys.platform != "linux" or os.geteuid() != 0:
        reject()
    arguments = [program(value["arguments"][0]), *value["arguments"][1:]]
    path = Path(value["log"])
    sandbox.trusted(path.parent, directory=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if (
            [info.st_dev, info.st_ino] != value["log_identity"]
            or info.st_uid != 0
            or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size != 0
        ):
            reject()
        if value["namespace"] is not None:
            join_network(value["namespace"], value["namespace_identity"])
        os.dup2(descriptor, 1)
        os.dup2(descriptor, 2)
    finally:
        os.close(descriptor)
    source = os.memfd_create("owned-fixture-input", os.MFD_CLOEXEC)
    try:
        data = (
            b"" if value["private_input"] is None else json.dumps(value["private_input"]).encode()
        )
        if len(data) > 32768 or os.write(source, data) != len(data):
            reject()
        os.lseek(source, 0, os.SEEK_SET)
        os.dup2(source, 0)
    finally:
        os.close(source)
    environment = fixture_environment(value["environment"])
    os.execve(arguments[0], arguments, environment)


def fixture_environment(additional):
    from maskproxy_device.key_process import clean_environment

    environment = clean_environment() | additional
    # Server/OS fixture tools use fixed root system directories. The protected
    # source client's GuardedProcess still supplies its original environment.
    environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    return environment


def snapshot():
    rows = []
    for family in ("-4", "-6"):
        rows += json.loads(
            subprocess.check_output(
                ["/usr/bin/ip", "-j", family, "route", "show", "table", "all"], timeout=3
            )
        )
    data = Path("/etc/resolv.conf").read_bytes()
    service_state = None
    if Path("/etc/resolv.conf").is_symlink():
        import desktop_resolved_native as resolved

        service_state, applied = resolved.configured_snapshot()
    result = dict(
        routes=rows,
        dns_sha256=hashlib.sha256(data).hexdigest(),
        dns_expected=applied if service_state is not None else b"nameserver 198.18.0.2\n" in data,
        namespaces=sandbox.identities(),
    )
    if service_state is not None:
        result["resolved"] = service_state
    return result


def host_snapshot():
    import desktop_physical_server as physical

    rows = []
    for family in ("-4", "-6"):
        rows += json.loads(
            subprocess.check_output(
                ["/usr/bin/ip", "-j", family, "route", "show", "table", "all"], timeout=3
            )
        )
    interfaces = json.loads(
        subprocess.check_output(["/usr/bin/ip", "-j", "-6", "address", "show"], timeout=3)
    )
    resolver = Path("/etc/resolv.conf")
    return dict(
        routes=rows,
        dns=hashlib.sha256(resolver.read_bytes()).hexdigest(),
        observed=time.monotonic(),
        refreshable=sorted(physical.refreshable_routes(rows, interfaces)),
        link=os.readlink(resolver) if resolver.is_symlink() else None,
        namespaces=sandbox.identities(),
        mountinfo=hashlib.sha256(Path("/proc/self/mountinfo").read_bytes()).hexdigest(),
    )


def fd_probe(value):
    if not isinstance(value, dict) or set(value) != {"fds", "expected", "parent", "action", "name"}:
        reject()
    fds = value["fds"]
    if (
        not isinstance(fds, list)
        or len(fds) != 2
        or any(type(n) is not int or not 3 <= n < 2**20 for n in fds)
        or len(set(fds)) != 2
        or value["action"] not in {"snapshot", "dns"}
        or not isinstance(value["name"], str)
        or not re.fullmatch(r"routed-[a-f0-9]{16}\.maskproxy\.test", value["name"])
    ):
        reject()
    for field in ("expected", "parent"):
        if not isinstance(value[field], dict) or set(value[field]) != {"mnt", "net"}:
            reject()
        for item in value[field].values():
            identity(item)
    if sandbox.identities() != value["parent"]:
        reject()
    for index, name in enumerate(("mnt", "net")):
        info = os.fstat(fds[index])
        if [info.st_dev, info.st_ino] != value["expected"][name] or value["expected"][
            name
        ] == value["parent"][name]:
            reject()
    for descriptor, flag in zip(fds, (0x00020000, 0x40000000), strict=True):
        setns(descriptor, flag)
    if sandbox.identities() != value["expected"]:
        reject()
    if value["action"] == "snapshot":
        return snapshot()
    try:
        addresses = {row[4][0] for row in socket.getaddrinfo(value["name"], 443, socket.AF_INET)}
    except socket.gaierror:
        return dict(resolved=False)
    return dict(resolved=addresses == {sandbox.ADDRESS})


class JoinedIsolation(sandbox.NativeIsolation):
    def __init__(self, namespace, expected):
        super().__init__()
        self.namespace, self.expected = namespace, expected

    def unshare(self):
        if self.api.unshare(0x00020000) != 0:
            raise OSError("Private mount namespace creation failed")
        join_network(self.namespace, self.expected)


def fault_flag(value):
    if type(value) is not bool:
        reject()
    return value


def native_test_name(write_denied, expect_rejection):
    fault_flag(write_denied)
    fault_flag(expect_rejection)
    if expect_rejection and not write_denied:
        reject()
    return (
        "test_denied_dns_stops_before_connected"
        if expect_rejection
        else "test_full_source_routes_dns_reauth_normal_stop_and_ledger"
    )


def deny_private_dns_write(directory, parent, expected):
    """Test-only EROFS fault, exclusively in the already owned private view."""
    for identities in (parent, expected):
        if not isinstance(identities, dict) or set(identities) != {"mnt", "net"}:
            reject()
        for value in identities.values():
            identity(value)
    if sandbox.identities() != expected or any(expected[n] == parent[n] for n in parent):
        reject()
    directory = sandbox.trusted(directory, directory=True)

    def backing():
        rows = []
        for target, source, kind in (
            (Path("/etc"), directory / "etc", stat.S_ISDIR),
            (Path("/etc/resolv.conf"), directory / "etc/resolv.conf", stat.S_ISREG),
        ):
            actual, owned = target.lstat(), source.lstat()
            if (
                not kind(actual.st_mode)
                or not kind(owned.st_mode)
                or actual.st_uid != 0
                or owned.st_uid != 0
                or (actual.st_dev, actual.st_ino) != (owned.st_dev, owned.st_ino)
            ):
                reject()
            rows.append([actual.st_dev, actual.st_ino])
        with Path("/etc/resolv.conf").open("rb") as stream:
            if stream.read(1025) != sandbox.BASELINE:
                reject()
        return rows

    before = backing()
    with Path("/proc/self/mountinfo").open("rb") as stream:
        sandbox.private_mounts(stream.read(2 * 1024 * 1024 + 1))
    native = sandbox.NativeIsolation()
    if native.api.mount(None, b"/etc", None, 0x1000 | 0x20 | 1, None) != 0:
        raise OSError("Private DNS denial remount failed")
    if not os.statvfs("/etc").f_flag & os.ST_RDONLY:
        reject()
    try:
        descriptor = os.open(
            "/etc/resolv.conf", os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except OSError as error:
        if error.errno != errno.EROFS:
            raise
    else:
        os.close(descriptor)
        reject()
    if sandbox.identities() != expected or backing() != before:
        reject()
    return dict(
        mode="read-only-private-etc",
        open_errno=errno.EROFS,
        namespaces=expected,
        backing=before,
        resolver_sha256=hashlib.sha256(sandbox.BASELINE).hexdigest(),
    )


def isolated_client(value, *, installed=None):
    import grp
    import pwd

    denied = fault_flag(value.get("dns_write_denied", False))
    resolved_backend = fault_flag(value.get("resolved_backend", False))
    if set(value) - {"dns_write_denied", "resolved_backend"} != {
        "directory",
        "namespace",
        "namespace_identity",
        "runtime",
        "helper",
        "helper_sha256",
        "state",
        "identity",
        "parent",
    } or not re.fullmatch(r"[a-f0-9]{64}", value.get("identity", "")):
        reject()
    context = sandbox.validate(
        dict(
            directory=value["directory"],
            helper=value["helper"],
            helper_sha256=value["helper_sha256"],
            parent=value["parent"],
            mode="normal",
        )
    )
    for name in ("runtime", "state"):
        absolute(value[name])
    directory = sandbox.trusted(context["directory"], directory=True)
    helper = sandbox.trusted(context["helper"])
    if (
        any(directory.iterdir())
        or hashlib.sha256(helper.read_bytes()).hexdigest() != context["helper_sha256"]
    ):
        reject()
    account, group = pwd.getpwuid(os.geteuid()), grp.getgrgid(os.getegid())
    if resolved_backend:
        import desktop_resolved_native as resolved

        resolved.prepare(directory, denied)
    else:
        for name in ("etc", "run", "admin"):
            (directory / name).mkdir(mode=0o700)
        (directory / "etc/resolv.conf").write_bytes(sandbox.BASELINE)
        (directory / "etc/nsswitch.conf").write_text(
            "passwd: files\ngroup: files\nhosts: files dns\n"
        )
        (directory / "etc/hosts").write_text("127.0.0.1 localhost\n")
        (directory / "etc/passwd").write_text(
            f"{account.pw_name}:x:{account.pw_uid}:{account.pw_gid}::{account.pw_dir}:/bin/sh\n"
        )
        (directory / "etc/group").write_text(f"{group.gr_name}:x:{group.gr_gid}:\n")
    isolated = sandbox.enter_isolation(
        directory,
        context["parent"],
        JoinedIsolation(value["namespace"], value["namespace_identity"]),
    )
    if Path("/run/dbus/system_bus_socket").exists() or Path("/sbin/resolvconf").exists():
        reject()
    private_json(directory / "isolation.json", isolated)
    if resolved_backend:
        deadline = time.monotonic() + 30
        while not (directory / "resolver-ready.json").exists():
            if time.monotonic() >= deadline:
                reject()
            time.sleep(0.02)
        expected_token = json.loads((directory / "resolver-context.json").read_bytes())["token"]
        ready = json.loads((directory / "resolver-ready.json").read_bytes())
        if ready["token"] != expected_token:
            reject()
    private_json(directory / "before.json", snapshot())
    if denied and not resolved_backend:
        private_json(
            directory / "dns-fault.json",
            deny_private_dns_write(directory, context["parent"], isolated),
        )
    trace, stopping, forced = [], False, False

    def observe(frame, event, returned):
        nonlocal stopping, forced
        name = frame.f_code.co_name
        filename = frame.f_code.co_filename.replace("\\", "/")
        if filename.endswith("/controller.py") and name == "stop_core":
            if event == "call":
                stopping, forced = True, False
                trace.append(dict(event="normal-stop-requested"))
            elif event == "return":
                stream = frame.f_locals.get("stream")
                if resolved_backend and stream is not None:
                    failure = frame.f_locals.get("error")
                    trace.append(
                        dict(
                            event="shutdown-receipt-observed",
                            eof=stream.shutdown_eof,
                            exit=stream.final_exit,
                            uncertain=stream.dns_uncertain,
                            last_dns=stream.last_dns,
                            released=stream.ever_hold_released,
                            error=getattr(
                                failure, "code", type(failure).__name__ if failure else None
                            ),
                        )
                    )
                stopping = False
        if stopping and filename.endswith("/vpn_process.py"):
            if name == "close" and event == "call":
                forced = True
                trace.append(dict(event="exact-close-started"))
            elif name == "_poll" and event == "return" and type(returned) is int and not forced:
                trace.append(dict(event="exit-before-forced-close", code=returned))

    sys.setprofile(observe)
    try:
        sys.argv = [
            str(ROOT / "clients/desktop/maskproxy_device"),
            "--state-dir",
            value["state"],
            "connect",
            value["identity"],
            "--runtime",
            value["runtime"],
        ]
        if installed is not None:
            installed.postcheck()
            from maskproxy_device.controller import main as installed_main

            return installed_main(sys.argv[1:])
        runpy.run_path(
            str(ROOT / "clients/desktop/maskproxy_device/__main__.py"), run_name="__main__"
        )
    finally:
        sys.setprofile(None)
        original = sys.exception()
        try:
            private_json(directory / "normal-stop.json", trace)
            private_json(directory / "after.json", snapshot())
        except BaseException:
            if original is None:
                raise
            original.add_note("Private normal-stop observations remain incomplete.")


class FixtureProcess:
    """Popen-like test adapter; the existing exact guarded owner keeps the group."""

    def __init__(self, log_path):
        self.log_path, self.owner, self.record, self.code = log_path, None, None, None

    @property
    def pid(self):
        return self.owner.pid

    @property
    def closed(self):
        return self.owner is None or self.owner.closed

    @property
    def returncode(self):
        return self.poll()

    def start(self, context, record):
        from maskproxy_device.process_identity import process_identity
        from maskproxy_device.vpn_process import GuardedProcess

        validate_bootstrap(context)
        try:
            try:
                self.owner = GuardedProcess(
                    [sys._base_executable, str(Path(__file__).resolve()), "--owned-process"]
                )
            except BaseException as error:
                pending = getattr(error, "cleanup_owner", None)
                if isinstance(pending, GuardedProcess):
                    self.owner = pending
                raise
            self.record = process_identity(self.pid)
            record(self, "bootstrap")  # Durable ownership before private environment/input.
            self.owner.write_input(json.dumps(context).encode())
            deadline = time.monotonic() + 3
            expected = str(Path(context["arguments"][0]).resolve(strict=True))
            while self.poll() is None and time.monotonic() < deadline:
                actual = process_identity(self.pid)
                if actual["executable"] == expected:
                    self.record = actual
                    record(self, "running")
                    return
                time.sleep(0.01)
            raise RuntimeError("Owned fixture image did not become ready")
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                error.add_note("Exact fixture group cleanup remains pending.")
            if not self.closed:
                error.fixture_owner = self
            raise

    def poll(self):
        if self.owner is None:
            return self.code
        if self.owner.closed:
            self.code = (
                self.owner.process.returncode if self.owner.process is not None else self.code
            )
            return self.code
        self.code = self.owner.poll()
        return self.code

    def wait(self, timeout):
        deadline = time.monotonic() + timeout
        while self.poll() is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("owned-fixture", timeout)
            time.sleep(0.01)
        return self.code

    def terminate(self):
        from maskproxy_device.process_identity import ProcessReference

        with ProcessReference(self.pid) as reference:
            if reference.exited():
                return
            if reference.identity != self.record:
                reject()
            signal.pidfd_send_signal(reference.fd, signal.SIGTERM)

    def close(self):
        if self.owner is not None:
            self.owner.close()


def pin_namespaces(process, expected):
    from maskproxy_device.process_identity import ProcessReference

    fds = []
    try:
        with ProcessReference(process.pid) as reference:
            if reference.identity != process.record or reference.exited():
                reject()
            for name in ("mnt", "net"):
                descriptor = os.open(f"/proc/{process.pid}/ns/{name}", os.O_RDONLY | os.O_CLOEXEC)
                fds.append(descriptor)
                info = os.fstat(descriptor)
                if [info.st_dev, info.st_ino] != identity(expected[name]):
                    reject()
            if reference.exited():
                reject()
        return fds
    except BaseException:
        for descriptor in fds:
            os.close(descriptor)
        raise


def probe_fds(fds, expected, action, name):
    from maskproxy_device.key_process import run_bounded

    value = dict(fds=fds, expected=expected, parent=sandbox.identities(), action=action, name=name)
    output = run_bounded(
        [sys._base_executable, str(Path(__file__).resolve()), "--fd-probe"],
        json.dumps(value).encode(),
        pass_fds=tuple(fds),
        timeout=10,
        death_guard=True,
    )
    return json.loads(output)


def dns_target(value):
    if (
        set(value) - {"resolved_backend"} != {"name", "ready", "snapshot"}
        or not isinstance(value["name"], str)
        or not re.fullmatch(r"routed-[a-f0-9]{16}\.maskproxy\.test", value["name"])
    ):
        reject()
    ready, output = Path(absolute(value["ready"])), Path(absolute(value["snapshot"]))
    sandbox.trusted(ready.parent, directory=True)
    sandbox.trusted(output.parent, directory=True)
    stopped = False

    def stop(*_args):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    totals = dict(upload=0, download=0, queries=0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("198.18.0.2", 53))
        server.settimeout(0.1)
        private_json(output, totals)
        private_json(ready, dict(ready=True))
        deadline = time.monotonic() + 180
        while not stopped and time.monotonic() < deadline and totals["queries"] < 8:
            try:
                packet, peer = server.recvfrom(513)
            except TimeoutError:
                continue
            if fault_flag(value.get("resolved_backend", False)):
                import desktop_resolved_sandbox as resolved

                response = resolved.answer_packet(packet, value["name"])
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
                needle = answer + socket.inet_aton("198.18.0.9")
                if response.count(needle) != 1:
                    reject()
                response = response.replace(needle, answer + socket.inet_aton(sandbox.ADDRESS), 1)
            else:
                response = sandbox.dns_reply(packet, value["name"])
            server.sendto(response, peer)
            totals["upload"] += len(packet) + 28
            totals["download"] += len(response) + 28
            totals["queries"] += 1
            private_json(output, totals)


def native_suite(options):
    resolved_backend = fault_flag(getattr(options, "resolved_backend", False))
    selected = native_test_name(options.dns_write_denied, options.expect_dns_rejection)
    import tempfile
    import unittest

    if sys.platform != "linux" or os.geteuid() != 0:
        reject()
    installed_root = getattr(options, "installed_root", None)
    installed_arguments = None
    if installed_root is not None:
        if options.dns_write_denied or options.expect_dns_rejection:
            reject()
        installed_arguments = installed_client.client_arguments(installed_root)
    build = sandbox.trusted(ROOT / "build", directory=True)
    absolute(options.runtime)
    helper = sandbox.trusted(absolute(options.dns_helper))
    if (
        not re.fullmatch(r"[a-f0-9]{64}", options.helper_sha256)
        or hashlib.sha256(helper.read_bytes()).hexdigest() != options.helper_sha256
    ):
        reject()
    tempfile.tempdir = str(build)  # Keep every private ancestor root-controlled.
    import desktop_physical_server as physical
    import desktop_vpn_test as desktop
    import test_profiles as profiles
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from django.db import connections
    from django.db.models import Sum
    from maskproxy_device.keys import ProviderClient, fingerprint
    from maskproxy_device.state import identity_for

    desktop.RUNTIME = options.runtime
    native = desktop.native
    native.TEMP._finalizer.detach()
    original_command = native.command

    class RoutedTests(desktop.DesktopVpnTests):
        @classmethod
        def setUpClass(cls):
            cls.namespace_records, cls.process_records = {}, []
            cls.link_requests = []
            cls.host_before = host_snapshot()
            cls.processes, cls.namespaces, cls.logs = [], [], []
            cls.addClassCleanup(cls.host_check)

            def observed(arguments, *, text=None):
                adding = arguments[:3] == ["ip", "netns", "add"]
                if adding:
                    private_json(
                        native.WORK / "routed-pending-namespace.json", dict(name=arguments[3])
                    )
                if arguments[:3] == ["ip", "link", "add"]:
                    if len(arguments) != 9 or arguments[4:8] != ["type", "veth", "peer", "name"]:
                        reject()
                    cls.link_requests += [arguments[3], arguments[8]]
                    private_json(
                        native.WORK / "routed-link-creation.json", dict(requested=cls.link_requests)
                    )
                result = original_command(arguments, text=text)
                if adding:
                    info = Path("/run/netns", arguments[3]).stat()
                    cls.namespace_records[arguments[3]] = [info.st_dev, info.st_ino]
                    private_json(native.WORK / "routed-namespaces.json", cls.namespace_records)
                    (native.WORK / "routed-pending-namespace.json").unlink()
                return result

            native.command = observed
            try:
                super().setUpClass()
            finally:
                native.command = original_command

        @classmethod
        def record_process(cls, process, phase):
            rows = [row for row in cls.process_records if row["identity"]["pid"] != process.pid]
            rows.append(dict(identity=process.record, phase=phase))
            private_json(native.WORK / "routed-processes.json", rows)
            cls.process_records = rows

        @classmethod
        def spawn(cls, namespace, arguments, label, private_input=None):
            if len(cls.processes) >= 64:
                reject()
            path = native.WORK / (label + "-" + secrets.token_hex(4) + ".log")
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            info = os.fstat(descriptor)
            os.close(descriptor)
            process = FixtureProcess(path)
            cls.processes.append(process)  # Retain it even if startup/receipt fails.
            environment = {
                key: os.environ[key]
                for key in (
                    "DJANGO_SETTINGS_MODULE",
                    "MASKPROXY_DATABASE",
                    "MASKPROXY_DATA_DIR",
                    "MASKPROXY_NODE_TOKEN",
                    "MASKPROXY_SECRET_KEY",
                    "MASKPROXY_ALLOWED_HOSTS",
                )
                if key in os.environ
            }
            if arguments[1:] == [
                "-I",
                str(ROOT / "tests/desktop_installed_client.py"),
                "--isolated-client",
            ]:
                environment = {}  # Installed product needs no manager settings/secrets.
            context = dict(
                namespace=namespace,
                namespace_identity=cls.namespace_records[namespace] if namespace else None,
                log=str(path),
                log_identity=[info.st_dev, info.st_ino],
                arguments=arguments,
                environment=environment,
                private_input=private_input,
            )
            process.start(context, cls.record_process)
            return process

        @classmethod
        def stop_process(cls, process):
            if process.closed:
                return
            original = None
            try:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=15)
            except BaseException as error:
                original = error
            try:
                process.close()
            except BaseException:
                if original is None:
                    raise
                original.add_note("Fixture exact-group close remains pending.")
            if original is not None:
                raise original

        @classmethod
        def cleanup(cls):
            first = None
            for process in reversed(cls.processes):
                try:
                    cls.stop_process(process)
                except BaseException as error:
                    if first is None:
                        first = error
            for namespace in reversed(cls.namespaces):
                try:
                    path = Path("/run/netns", namespace)
                    try:
                        info = path.stat()
                    except FileNotFoundError:
                        continue
                    expected = cls.namespace_records.get(namespace)
                    if expected != [info.st_dev, info.st_ino] or any(
                        not p.closed for p in cls.processes
                    ):
                        reject()
                    for process in Path("/proc").iterdir():
                        if not process.name.isdigit():
                            continue
                        try:
                            current = (process / "ns/net").stat()
                        except (FileNotFoundError, ProcessLookupError):
                            continue
                        if [current.st_dev, current.st_ino] == expected:
                            reject()
                    original_command(["ip", "netns", "delete", namespace])
                except BaseException as error:
                    if first is None:
                        first = error
            connections.close_all()
            if first is not None:
                raise first

        @classmethod
        def host_check(cls):
            after = host_snapshot()
            private_json(
                native.WORK / "routed-host-comparison.json",
                dict(before=cls.host_before, after=after),
            )
            if not physical.host_preserved(cls.host_before, after) or any(
                cls.host_before[key] != after[key] for key in ("link", "namespaces", "mountinfo")
            ):
                raise AssertionError("Host changed; private evidence retained without host restore")
            if set(cls.link_requests) & {name for _index, name in socket.if_nameindex()}:
                raise AssertionError("Requested fixture veth remains; no unverified host deletion")
            print(json.dumps(dict(routed_host_preserved=True, work=str(native.WORK))), flush=True)

        @classmethod
        def start_agent(cls):
            config = json.loads(cls.config.read_text())
            config["reneg_seconds"], config["dns"] = 70, "198.18.0.2"
            cls.config.write_text(json.dumps(config))
            return super().start_agent()

        def test_full_source_routes_dns_reauth_normal_stop_and_ledger(self):
            self.run_source_session(expect_dns_rejection=False)

        def test_denied_dns_stops_before_connected(self):
            self.run_source_session(expect_dns_rejection=True)

        def run_source_session(self, *, expect_dns_rejection):
            from types import SimpleNamespace

            before = native.entitlement_json(self.user)
            self.owner_unbind(self.identities[self.serial]["binding_id"])
            self.wait_switch()
            original_command(
                [
                    "ip",
                    "netns",
                    "exec",
                    self.client,
                    "/usr/bin/ip",
                    "route",
                    "add",
                    "default",
                    "via",
                    "192.0.2.1",
                ]
            )
            relays = []
            for namespace, mode in ((self.server, "server"), (self.client, "client")):
                relay = self.spawn(
                    namespace,
                    [sys.executable, str(ROOT / "tests/desktop_control_relay.py"), mode],
                    "routed-control-relay",
                )
                self.wait_log(relay, "ready", timeout=5)
                relays.append(relay)
            name = "routed-" + secrets.token_hex(8) + ".maskproxy.test"
            dns_ready, dns_counts = (
                native.WORK / "routed-dns-ready.json",
                native.WORK / "routed-dns-counts.json",
            )
            self.spawn(
                self.router,
                [sys.executable, str(Path(__file__).resolve()), "--dns-target"],
                "routed-dns-target",
                private_input=dict(
                    name=name,
                    ready=str(dns_ready),
                    snapshot=str(dns_counts),
                    **(dict(resolved_backend=True) if resolved_backend else {}),
                ),
            )
            deadline = time.monotonic() + 5
            while not dns_ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(dns_ready.exists())
            ipv6_arguments = [
                sys.executable,
                str(ROOT / "tests/openvpn_test.py"),
                "--probe6",
                "2001:db8:2::2",
                "17000",
                "3",
                "128",
            ]
            ipv6_before = int(self.run_in(self.client, ipv6_arguments))
            self.assertGreater(ipv6_before, 0, "Owned preexisting IPv6 underlay was not reachable")
            original = self.client_config.read_text()
            ca = x509.load_pem_x509_certificate(
                re.search(r"<ca>\s*(.*?)\s*</ca>", original, re.S).group(1).encode()
            )
            certificate = x509.load_pem_x509_certificate(
                re.search(r"<cert>\s*(.*?)\s*</cert>", original, re.S).group(1).encode()
            )
            configuration = profiles.browser_export(
                ca, certificate, self.profile_private_key(), host="192.0.2.1", port=1194
            )
            profile = native.WORK / "routed-profile.ovpn"
            profile.write_bytes(configuration)
            profile.chmod(0o600)
            self.state_directory = native.WORK / "routed-state"
            origin = "http://127.0.0.1:18083"
            _, local_identity = identity_for(origin, self.device.pk)
            alias = "maskproxy-device-v1-" + local_identity
            client, pins, clean = None, [], False
            private = native.WORK / "routed-private-view"
            private.mkdir(mode=0o700)
            try:
                imported = self.command_result(
                    "init", "--profile", str(profile), "--origin", origin
                )
                self.assertEqual(imported["identity"], local_identity)
                key = ProviderClient(self.state_directory / "keys").open(alias)
                self.assertTrue(key.export_rejected())
                public = serialization.load_pem_public_key(key.public_key_pem.encode())
                self.assertEqual(fingerprint(key.public_key_pem), imported["fingerprint"])
                self.owner_approve(SimpleNamespace(public_key=lambda: public))
                registered = self.command_result("enroll", local_identity)
                binding_id = registered["binding_id"]
                client = self.spawn(
                    None,
                    installed_arguments
                    or [sys.executable, str(Path(__file__).resolve()), "--isolated-client"],
                    "routed-protected-controller",
                    private_input=dict(
                        directory=str(private),
                        namespace=self.client,
                        namespace_identity=self.namespace_records[self.client],
                        runtime=options.runtime,
                        helper=options.dns_helper,
                        helper_sha256=options.helper_sha256,
                        state=str(self.state_directory),
                        dns_write_denied=options.dns_write_denied,
                        **(dict(resolved_backend=True) if resolved_backend else {}),
                        identity=local_identity,
                        parent=sandbox.identities(),
                        **(
                            {"installed_root": installed_root} if installed_root is not None else {}
                        ),
                    ),
                )
                self.clients.append(client)
                if resolved_backend:
                    deadline = time.monotonic() + 15
                    while not (private / "isolation.json").exists():
                        if client.poll() is not None or time.monotonic() >= deadline:
                            reject()
                        time.sleep(0.02)
                    isolated_context = json.loads((private / "isolation.json").read_bytes())
                    resolver_context = json.loads((private / "resolver-context.json").read_bytes())
                    resolver = self.spawn(
                        None,
                        [
                            sys.executable,
                            str(ROOT / "tests/desktop_resolved_native.py"),
                            "--worker",
                        ],
                        "routed-resolver-owner",
                        private_input=dict(
                            directory=str(private),
                            client=client.record,
                            expected=isolated_context,
                            parent=sandbox.identities(),
                            token=resolver_context["token"],
                            uid=resolver_context["uid"],
                            gid=resolver_context["gid"],
                        ),
                    )
                    self.clients.append(resolver)
                if expect_dns_rejection:
                    client.wait(timeout=45)
                    self.assertEqual(client.returncode, 1)
                    messages = [
                        json.loads(line) for line in client.log_path.read_text().splitlines()
                    ]
                    errors = [row["error"] for row in messages if "error" in row]
                    public_events = [row["event"] for row in messages if "event" in row]
                    self.assertEqual(errors, ["vpn_dns_failed"])
                    self.assertNotIn("connected", public_events)
                    if not resolved_backend:
                        denial = json.loads((private / "dns-fault.json").read_text())
                        self.assertEqual(denial["open_errno"], errno.EROFS)
                    stop_trace = json.loads((private / "normal-stop.json").read_text())
                    self.assertIn(dict(event="exit-before-forced-close", code=0), stop_trace)
                    initial = json.loads((private / "before.json").read_text())
                    retired = json.loads((private / "after.json").read_text())
                    actual_routes = []
                    for family in ("-4", "-6"):
                        actual_routes += json.loads(
                            self.run_in(
                                self.client,
                                ["/usr/bin/ip", "-j", family, "route", "show", "table", "all"],
                            )
                        )
                    self.assertEqual(initial["routes"], actual_routes)
                    self.assertEqual(initial["routes"], retired["routes"])
                    if resolved_backend:
                        self.assertEqual(
                            initial["resolved"]["configured"], retired["resolved"]["configured"]
                        )
                    else:
                        self.assertEqual(
                            (private / "etc/resolv.conf").read_bytes(), sandbox.BASELINE
                        )
                    self.owner_unbind(binding_id)
                    self.wait_switch()
                    status = self.command_result("status", local_identity)
                    if resolved_backend:
                        # A failed setter is not a fully successful service receipt.
                        self.assertTrue(status["recovery_required"])
                    else:
                        self.assertFalse(status["recovery_required"])
                    self.assertEqual(status["fingerprint"], imported["fingerprint"])
                    self.assertEqual(profile.read_bytes(), configuration)
                    deadline = time.monotonic() + 6
                    while True:
                        with native.transaction.atomic():
                            account = native.AccountEntitlement.objects.get(user=self.user)
                            events = native.UsageEvent.objects.filter(
                                user=self.user, epoch=account.epoch
                            ).aggregate(
                                upload=Sum("upload_bytes"),
                                download=Sum("download_bytes"),
                                uncertain=Sum("unconfirmed_bytes"),
                            )
                            active = native.OpenVpnLease.objects.filter(
                                user=self.user, epoch=account.epoch, state="active"
                            )
                            active_count = active.count()
                            escrow = active.aggregate(total=Sum("amount"))["total"] or 0
                        if (
                            not account.reserved_bytes
                            and not active_count
                            or time.monotonic() >= deadline
                        ):
                            break
                        time.sleep(0.1)
                    self.assertEqual(
                        (
                            account.upload_bytes,
                            account.download_bytes,
                            account.unconfirmed_bytes,
                            account.reserved_bytes,
                            active_count,
                            escrow,
                        ),
                        (0, 0, 0, 0, 0, 0),
                    )
                    self.assertEqual(
                        (events["upload"] or 0, events["download"] or 0, events["uncertain"] or 0),
                        (0, 0, 0),
                    )
                    self.assertEqual(
                        (account.quota_bytes, int(account.valid_until.timestamp())),
                        (before["quota_bytes"], before["valid_until"]),
                    )
                    self.assertIsNone(
                        native.OpenVpnCertificate.objects.get(pk=self.serial).revoked_at
                    )
                    totals = json.loads(dns_counts.read_text())
                    self.assertEqual(
                        (totals["queries"], totals["upload"], totals["download"]), (0, 0, 0)
                    )
                    result = dict(
                        expected_dns_rejection=True,
                        error=errors[0],
                        public_events=public_events,
                        dns_write_denied=True,
                        dns_queries=0,
                        echo_probe_sent=False,
                        independent_routes_restored=True,
                        private_backing_restored=True,
                        normal_stop=stop_trace,
                        upload=0,
                        download=0,
                        uncertain=0,
                        reserved=0,
                        active_leases=0,
                        quota=account.quota_bytes,
                    )
                    private_json(native.WORK / "routed-rejection-result.json", result)
                    print(json.dumps(result), flush=True)
                    clean = True
                    return
                self.wait_log(client, '"event": "connected"')
                isolated = json.loads((private / "isolation.json").read_text())
                pins = pin_namespaces(client, isolated)
                live = probe_fds(pins, isolated, "snapshot", name)
                dns = probe_fds(pins, isolated, "dns", name)
                ipv6_connected = int(self.run_in(self.client, ipv6_arguments))
                trace_path = native.WORK / "routed-probe-trace.json"
                sequence = self.spawn(
                    self.client,
                    [
                        sys.executable,
                        str(ROOT / "tests/traffic_probe.py"),
                        "198.18.0.2",
                        "17000",
                        "--duration",
                        "75",
                        "--interval",
                        "2",
                        "--drain",
                        "1",
                        "--trace-file",
                        str(trace_path),
                    ],
                    "routed-sequence",
                )
                self.clients.append(sequence)
                sequence.wait(timeout=90)
                measurement = json.loads(sequence.log_path.read_text())
                used = native.DeviceAuthTicket.objects.filter(
                    certificate_id=self.serial, binding_id=binding_id, used_key_id__isnull=False
                )
                kids, cids = (
                    set(used.values_list("used_key_id", flat=True)),
                    set(used.values_list("used_client_id", flat=True)),
                )
                client.terminate()
                client.wait(timeout=20)
                self.assertEqual(client.returncode, 130)
                self.stop_process(client)
                retired = probe_fds(pins, isolated, "snapshot", name)
                stop_trace = json.loads((private / "normal-stop.json").read_text())
                self.owner_unbind(binding_id)
                self.wait_switch()
                status = self.command_result("status", local_identity)
                self.assertFalse(status["recovery_required"])
                self.assertEqual(status["fingerprint"], imported["fingerprint"])
                clean = True
                totals = json.loads(dns_counts.read_text())
                expected_up = measurement["received"] * 156 + totals["upload"]
                expected_down = measurement["received"] * 156 + totals["download"]
                deadline = time.monotonic() + 6
                while True:
                    with native.transaction.atomic():
                        account = native.AccountEntitlement.objects.get(user=self.user)
                        events = native.UsageEvent.objects.filter(
                            user=self.user, epoch=account.epoch
                        ).aggregate(
                            upload=Sum("upload_bytes"),
                            download=Sum("download_bytes"),
                            uncertain=Sum("unconfirmed_bytes"),
                        )
                        active_rows = native.OpenVpnLease.objects.filter(
                            user=self.user, epoch=account.epoch, state="active"
                        )
                        active = active_rows.aggregate(total=Sum("amount"))["total"] or 0
                        active_count = active_rows.count()
                    if not account.reserved_bytes and not active_count:
                        break
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.1)
                ledger = dict(
                    upload=account.upload_bytes,
                    download=account.download_bytes,
                    uncertain=account.unconfirmed_bytes,
                    reserved=account.reserved_bytes,
                    quota=account.quota_bytes,
                    expected_upload=expected_up,
                    expected_download=expected_down,
                    active_leases=active_count,
                )
                initial = json.loads((private / "before.json").read_text())
                result = dict(
                    full_source_linux=installed_root is None,
                    full_installed_linux=installed_root is not None,
                    dns=dns,
                    dns_applied=live["dns_expected"],
                    dns_queries=totals["queries"],
                    dns_write_denied=options.dns_write_denied,
                    sequence=measurement,
                    used_cids=len(cids),
                    used_kids=len(kids),
                    normal_stop=stop_trace,
                    route_restored=initial["routes"] == retired["routes"],
                    resolver_restored=(
                        initial["resolved"]["configured"] == retired["resolved"]["configured"]
                        if resolved_backend
                        else initial["dns_sha256"] == retired["dns_sha256"]
                    ),
                    ledger=ledger,
                    source_profile_unchanged=profile.read_bytes() == configuration,
                    ipv6_underlay_before=ipv6_before,
                    ipv6_connected_delivered=ipv6_connected,
                )
                private_json(native.WORK / "routed-result.json", result)
                print(json.dumps(result), flush=True)
                self.assertEqual(
                    (account.upload_bytes, account.download_bytes, account.unconfirmed_bytes),
                    (events["upload"] or 0, events["download"] or 0, events["uncertain"] or 0),
                )
                self.assertEqual(
                    (account.upload_bytes, account.download_bytes), (expected_up, expected_down)
                )
                self.assertEqual(
                    (account.unconfirmed_bytes, account.reserved_bytes, active), (0, 0, 0)
                )
                self.assertEqual(active_count, 0)
                self.assertEqual(
                    (account.quota_bytes, int(account.valid_until.timestamp())),
                    (before["quota_bytes"], before["valid_until"]),
                )
                self.assertIsNone(native.OpenVpnCertificate.objects.get(pk=self.serial).revoked_at)
                self.assertEqual(measurement["sent"], measurement["received"])
                self.assertEqual((measurement["duplicates"], measurement["invalid"]), (0, 0))
                self.assertEqual(sequence.returncode, 0, measurement)
                self.assertEqual(len(cids), 1)
                self.assertGreaterEqual(len(kids), 2)
                self.assertTrue(result["route_restored"] and result["resolver_restored"])
                self.assertIn(dict(event="exit-before-forced-close", code=0), stop_trace)
                self.assertEqual(
                    ipv6_connected, 0, "Full source client allowed preexisting IPv6 bypass"
                )
                for destination in ("0.0.0.0/1", "128.0.0.0/1"):
                    self.assertTrue(
                        any(
                            row.get("dst") == destination and row.get("dev", "").startswith("tun")
                            for row in live["routes"]
                        )
                    )
                self.assertTrue(
                    dns["resolved"] and result["dns_applied"],
                    "Actual source DNS was not applied; no fixture policy relaxation",
                )
            finally:
                failure = sys.exception()
                for process in self.clients:
                    try:
                        self.stop_process(process)
                    except BaseException:
                        if failure is None:
                            raise
                        failure.add_note("Owned client fixture retirement remains pending.")
                if resolved_backend:
                    receipt = json.loads((private / "resolver-retired.json").read_bytes())
                    self.assertTrue(
                        receipt["owner_closed"]
                        and receipt["pid_namespace_retired"]
                        and receipt["bus_closed"]
                    )
                for relay in relays:
                    self.stop_process(relay)
                for descriptor in pins:
                    os.close(descriptor)
                if clean:
                    ProviderClient(self.state_directory / "keys").open(alias).delete()

    return unittest.TestSuite([RoutedTests(selected)])


def main():
    if sys.argv[1:] == ["--owned-process"]:
        owned_bootstrap(read_context())
    elif sys.argv[1:] == ["--isolated-client"]:
        isolated_client(read_context())
    elif sys.argv[1:] == ["--fd-probe"]:
        print(json.dumps(fd_probe(read_context())), flush=True)
    elif sys.argv[1:] == ["--dns-target"]:
        dns_target(read_context())
    else:
        import unittest

        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--runtime", required=True)
        parser.add_argument("--dns-helper", required=True)
        parser.add_argument("--helper-sha256", required=True)
        parser.add_argument("--dns-write-denied", action="store_true")
        parser.add_argument("--expect-dns-rejection", action="store_true")
        parser.add_argument("--resolved-backend", action="store_true")
        parser.add_argument("--installed-root")
        options = parser.parse_args()
        outcome = unittest.TextTestRunner(verbosity=2).run(native_suite(options))
        sys.exit(0 if outcome.wasSuccessful() else 1)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Owned routed fixture failed; private evidence retained.", file=sys.stderr)
        sys.exit(1)
