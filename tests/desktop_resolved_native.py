"""Test-only persistent resolver owner for the existing real routed VPN suite.

The CLI and bus retain the caller's PID scope. A root PID1 guards the resolver's
dropped-UID descendants. Its inherited proc view is intentional, not a sandbox
claim; all effects require the client's exact owned mount/net handles first.
"""

import json
import os
import re
import secrets
import signal
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import desktop_dns_sandbox as sandbox
import desktop_resolved_sandbox as service
import desktop_routed_vpn_test as routed
from maskproxy_device.process_identity import process_identity, valid_record
from maskproxy_device.resolved_observer import observe
from maskproxy_device.vpn_process import GuardedProcess, single_threaded


def validate(value):
    if (
        type(value) is not dict
        or set(value) != {"directory", "client", "expected", "parent", "token", "uid", "gid"}
        or not valid_record(value["client"])
        or value["client"]["owner"] != "0"
        or type(value["token"]) is not str
        or re.fullmatch(r"[a-f0-9]{32}", value["token"]) is None
    ):
        routed.reject()
    routed.absolute(value["directory"])
    for key in ("expected", "parent"):
        if type(value[key]) is not dict or set(value[key]) != {"mnt", "net"}:
            routed.reject()
        for item in value[key].values():
            routed.identity(item)
    for key in ("uid", "gid"):
        if type(value[key]) is not int or not 0 < value[key] < 2**32:
            routed.reject()
    service.parent_isolation.check_isolated(value["parent"], value["expected"])
    return value


def prepare(directory, denied):
    import pwd

    routed.fault_flag(denied)
    user, root = pwd.getpwnam("systemd-resolve"), pwd.getpwuid(0)
    value = dict(
        uid=user.pw_uid,
        gid=user.pw_gid,
        token=secrets.token_hex(16),
        mode="deny-domains" if denied else "normal",
    )
    service.prepare_views(directory, value)
    (directory / "admin").mkdir(mode=0o700)
    text = (directory / "etc/passwd").read_text(encoding="ascii")
    text = text.replace(
        "root:x:0:0:root:/:/usr/sbin/nologin", f"root:x:0:0:root:{root.pw_dir}:/usr/sbin/nologin"
    )
    (directory / "etc/passwd").write_text(text, encoding="ascii")
    routed.private_json(directory / "resolver-context.json", value)


def ready_check(value, ready):
    if (
        type(ready) is not dict
        or set(ready) != {"token", "namespaces", "pid", "uid"}
        or ready["token"] != value["token"]
        or type(ready["pid"]) is not int
        or ready["pid"] != 1
        or type(ready["uid"]) is not int
        or ready["uid"] != 0
    ):
        routed.reject()
    service.namespace_values(ready["namespaces"])
    if (
        ready["namespaces"]["net"] != value["expected"]["net"]
        or ready["namespaces"]["mnt"] == value["expected"]["mnt"]
        or ready["namespaces"]["pid"] == service.identities()["pid"]
    ):
        routed.reject()


def init(value):
    value = validate(value)
    if os.geteuid() != 0 or os.getpid() != 1 or not single_threaded():
        routed.reject()
    directory = sandbox.trusted(value["directory"], directory=True)
    actual = service.identities()
    if actual["net"] != value["expected"]["net"] or actual["mnt"] == value["expected"]["mnt"]:
        routed.reject()
    ready = dict(token=value["token"], namespaces=actual, pid=1, uid=0)
    sandbox.NativeIsolation().private()
    routed.private_json(directory / "resolver-init-ready.json", ready)
    deadline = time.monotonic() + 15
    while not (directory / "resolver-init-ack.json").exists():
        if time.monotonic() >= deadline:
            routed.reject()
        time.sleep(0.02)
    acknowledgment = service.read_json(directory / "resolver-init-ack.json")
    if set(acknowledgment) != {"ready", "birth"} or acknowledgment["ready"] != ready:
        routed.reject()
    service.birth_check(acknowledgment["birth"], str(Path(sys.executable).resolve(strict=True)))
    native = sandbox.NativeIsolation()
    for name in ("tmp", "var"):
        native.bind(directory / name, "/" + name)
    # Do not mount a private proc here: the root bus reports host-scope PIDs.
    # Kernel PID1 death, not a process-group guess, retires the service tree.
    resolver = service.Daemon(["/usr/lib/systemd/systemd-resolved"])
    routed.private_json(directory / "resolver-started.json", dict(started=True))
    while time.monotonic() < deadline + 180:
        resolver.drain()
        time.sleep(0.02)
    routed.reject()


def pid_namespace_empty(expected):
    for item in Path("/proc").iterdir():
        if not item.name.isdigit():
            continue
        try:
            info = (item / "ns/pid").stat()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if [info.st_dev, info.st_ino] == expected:
            return False
    return True


def worker(value):
    value = validate(value)
    if sys.platform != "linux" or os.geteuid() != 0 or not single_threaded():
        routed.reject()
    if sandbox.identities() != value["parent"]:
        routed.reject()
    directory = sandbox.trusted(value["directory"], directory=True)
    service.trusted_source(__file__)
    for path in service.PROGRAMS:
        service.trusted_program(path)
    pins = routed.pin_namespaces(
        SimpleNamespace(pid=value["client"]["pid"], record=value["client"]), value["expected"]
    )
    bus = owner = reference = None
    init_pins, ready, birth = [], None, None
    stopped = False

    def stop(*_args):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    try:
        for descriptor, flag in zip(pins, (0x00020000, 0x40000000), strict=True):
            routed.setns(descriptor, flag)
        if sandbox.identities() != value["expected"]:
            routed.reject()
        if Path("/etc/machine-id").read_text().strip() != value["token"]:
            routed.reject()
        bus = service.Daemon(
            [
                "/usr/bin/dbus-daemon",
                "--nofork",
                "--nopidfile",
                "--nosyslog",
                "--config-file=/etc/dbus-1/fixture.conf",
            ]
        )
        deadline = time.monotonic() + 15
        service.wait_file(Path("/run/dbus/system_bus_socket"), bus.owner, deadline)
        owner = GuardedProcess(
            [
                "/usr/bin/unshare",
                "--mount",
                "--pid",
                "--fork",
                "--kill-child=SIGKILL",
                "--propagation",
                "private",
                sys.executable,
                str(Path(__file__).resolve()),
                "--init",
            ]
        )
        birth = process_identity(owner.pid)
        routed.private_json(directory / "resolver-owner.json", dict(identity=birth, closed=False))
        owner.write_input(json.dumps(value).encode("ascii"))
        service.wait_file(directory / "resolver-init-ready.json", owner, deadline)
        ready = service.read_json(directory / "resolver-init-ready.json")
        ready_check(value, ready)
        reference, init_pins = service.pin_init(owner, birth, ready)
        routed.private_json(
            directory / "resolver-init-ack.json", dict(ready=ready, birth=reference.identity)
        )
        service.wait_file(directory / "resolver-started.json", owner, deadline)
        while True:
            bus.drain()
            if owner.poll() is not None or time.monotonic() >= deadline:
                routed.reject()
            try:
                observed = observe()
            except service.ClientError as error:
                if (
                    error.code not in {"key_operation_failed", "resolved_state_unavailable"}
                    or getattr(error, "cleanup_owner", None) is not None
                ):
                    raise
                time.sleep(0.02)
                continue
            if observed["service"]["identity"]["owner"] != str(value["uid"]):
                routed.reject()
            break
        routed.private_json(
            directory / "resolver-ready.json", dict(token=value["token"], observation=observed)
        )
        deadline = time.monotonic() + 180
        while not stopped and time.monotonic() < deadline:
            bus.drain()
            if owner.poll() is not None:
                routed.reject()
            time.sleep(0.02)
        if not stopped:
            routed.reject()
    finally:
        original = sys.exception()
        try:
            # Every failure keeps exact receipts on disk; close only owned objects.
            if owner is not None:
                owner.close()
                if not owner.closed:
                    routed.reject()
            if reference is not None:
                deadline = time.monotonic() + 5
                while not reference.exited() or not pid_namespace_empty(ready["namespaces"]["pid"]):
                    if time.monotonic() >= deadline:
                        routed.reject()
                    time.sleep(0.01)
                reference.close()
            if bus is not None:
                bus.close()
            for descriptors in (init_pins, pins):
                while descriptors:
                    # Retire numeric ownership before close; never retry a
                    # potentially released/reused FD after a close error.
                    descriptor = descriptors.pop()
                    os.close(descriptor)
            routed.private_json(
                directory / "resolver-retired.json",
                dict(
                    owner_closed=owner is None or owner.closed,
                    pid_namespace_retired=reference is not None,
                    bus_closed=bus is None or bus.owner.closed,
                    token=value["token"],
                ),
            )
        except BaseException as failure:
            retained = original if original is not None else failure
            retained.cleanup_owner = owner
            retained.resolver_bus = bus
            retained.init_reference = reference
            retained.namespace_pins = init_pins + pins
            if original is not None:
                original.add_note(
                    "Owned resolver retirement remains uncertain; exact owners retained."
                )
                raise original from None
            raise


def configured_snapshot():
    observed = observe()
    configured = json.loads(observed["configured"])
    applied = False
    for path, name in observed["interfaces"].items():
        fields = configured["links"][path]
        if name.startswith("tun") and fields["DNS"]["data"] == [[2, [198, 18, 0, 2]]]:
            applied = (
                fields["DefaultRoute"]["data"] is True and [".", True] in fields["Domains"]["data"]
            )
    return observed, applied


def main():
    # Exact internal argv only; never accept arbitrary command/path options.
    if sys.argv[1:] == ["--init"]:
        init(routed.read_context())
    elif sys.argv[1:] == ["--worker"]:
        worker(routed.read_context())
    else:
        routed.reject()


if __name__ == "__main__":
    main()
