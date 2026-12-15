"""Explicit Linux-root test-parent isolation; no production VPN launcher."""

import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import desktop_dns_sandbox as sandbox
import desktop_installed_client as installed_client
import desktop_routed_vpn_test as routed

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = {
    "self-test",
    "healthy",
    "rejection",
    "crash-diagnostic",
    "network-self-test",
    "controller-self-test",
    "crash-recovery",
    "resolved-healthy",
    "resolved-rejection",
    "resolved-crash",
}


def reject():
    raise ValueError("Owned parent fixture precondition failed")


def validate(value):
    if not isinstance(value, dict) or set(value) - {"installed_root"} != {
        "directory",
        "runtime",
        "parent",
        "action",
        "token",
    }:
        reject()
    for key in ("directory", "runtime"):
        routed.absolute(value[key])
    if "installed_root" in value:
        installed_client.absolute(value["installed_root"])
        if type(value["action"]) is not str or value["action"] not in {
            "healthy",
            "resolved-healthy",
            "crash-recovery",
            "resolved-crash",
        }:
            reject()
    if (
        not isinstance(value["action"], str)
        or value["action"] not in ACTIONS
        or not isinstance(value["token"], str)
    ):
        reject()
    if not re.fullmatch(r"[a-f0-9]{32}", value["token"]):
        reject()
    if not isinstance(value["parent"], dict) or set(value["parent"]) != {"mnt", "net"}:
        reject()
    for identity in value["parent"].values():
        routed.identity(identity)
    return value


def check_isolated(parent, actual):
    if set(actual) != {"mnt", "net"}:
        reject()
    for name in ("mnt", "net"):
        routed.identity(actual[name])
        if actual[name] == parent[name]:
            reject()


def enter(directory, parent, native, *, hide_admin=False, coordination=None):
    if native.identities() != parent:
        reject()
    native.unshare()
    actual = native.identities()
    check_isolated(parent, actual)
    native.private()  # Recursive PRIVATE + bounded mountinfo proof before binds.
    routed.private_json(directory / "isolated.json", actual)
    native.bind(directory / "etc", "/etc")
    native.bind(directory / "run", "/run")
    if coordination is not None:
        native.bind(directory / "coordination", str(coordination))
    if hide_admin:
        for target in native.admin:
            native.bind(directory / "admin", target)
    if native.identities() != actual:
        reject()
    return actual


def require_ack(value, actual, acknowledgment):
    if acknowledgment != {"token": value["token"], "namespaces": actual}:
        reject()


def trusted_source(path):
    path = Path(path)
    for parent in reversed(path.parents):
        sandbox.trusted(parent, directory=True)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (0o022 | 0o6000)
        or info.st_nlink != 1
        or not 0 < info.st_size <= 256 * 1024
    ):
        reject()
    return path


def command(arguments):
    return subprocess.run(
        ["/usr/bin/ip", *arguments],
        check=True,
        timeout=5,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def prime_registry(directory, token):
    # This anchor is inside a PRIVATE ancestor and private /run. ip makes only
    # this owned registry shared so later original fixture mounts can propagate
    # between its children. Prime before the original strict host snapshots.
    name = "mopw" + token[:12]
    path = Path("/run/netns", name)
    if path.exists():
        reject()
    routed.private_json(directory / "registry-intent.json", dict(name=name))
    command(["netns", "add", name])
    info = path.stat()
    identity = [info.st_dev, info.st_ino]
    routed.private_json(directory / "registry-created.json", dict(name=name, identity=identity))
    namespace_empty([identity])
    if [path.stat().st_dev, path.stat().st_ino] != identity:
        reject()
    command(["netns", "delete", name])
    try:
        path.stat()
    except FileNotFoundError:
        return
    reject()


def namespace_empty(identities):
    """Unknown procfs access is failure; only disappearing processes are skipped."""
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        for name in ("mnt", "net"):
            try:
                info = (process / "ns" / name).stat()
            except (FileNotFoundError, ProcessLookupError):
                continue
            if [info.st_dev, info.st_ino] in identities:
                reject()


def mountinfo_bytes():
    with Path("/proc/self/mountinfo").open("rb") as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if not 0 < len(raw) <= 2 * 1024 * 1024:
        reject()
    return raw


def parent_snapshot(directory, phase):
    if phase not in {"before", "after"}:
        reject()
    raw = mountinfo_bytes()
    descriptor = os.open(
        directory / ("mountinfo-" + phase + ".txt"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    with os.fdopen(descriptor, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    result = routed.host_snapshot()
    # Never replace the original observation hash with a convenient value.
    if result["mountinfo"] != hashlib.sha256(raw).hexdigest():
        reject()
    return result


def native_arguments(value):
    from maskproxy_device.dns_helper import CHECKED_SHA256
    from maskproxy_device.dns_service_helper import SERVICE_CHECKED_SHA256

    if "installed_root" in value and value["action"] not in {
        "healthy",
        "resolved-healthy",
        "crash-recovery",
        "resolved-crash",
    }:
        reject()

    if value["action"].startswith("resolved-"):
        action = value["action"].removeprefix("resolved-")
        mapped = {"healthy": "healthy", "rejection": "rejection", "crash": "crash-recovery"}[action]
        arguments = native_arguments(dict(value, action=mapped))
        arguments[arguments.index("--helper-sha256") + 1] = SERVICE_CHECKED_SHA256
        arguments.append("--resolved-backend")
        return arguments

    if value["action"] == "network-self-test":
        return [
            sys.executable,
            str(ROOT / "clients/desktop/test_network_state.py"),
            "--owned-context",
            value["directory"],
            "-v",
        ]
    helper = Path(value["runtime"]).parent.parent / "libexec/openvpn/dns-updown"
    if value["action"] == "controller-self-test":
        return [
            sys.executable,
            str(ROOT / "clients/desktop/test_controller.py"),
            "--hardware",
            "--runtime",
            value["runtime"],
            "-v",
        ]
    entry = (
        "desktop_crash_test.py"
        if value["action"] in {"crash-diagnostic", "crash-recovery"}
        else "desktop_routed_vpn_test.py"
    )
    arguments = [
        sys.executable,
        str(ROOT / "tests" / entry),
        "--runtime",
        value["runtime"],
        "--dns-helper",
        str(helper),
        "--helper-sha256",
        CHECKED_SHA256,
    ]
    if value["action"] == "rejection":
        arguments.extend(["--dns-write-denied", "--expect-dns-rejection"])
    elif value["action"] == "crash-recovery":
        arguments.append("--expect-network-pending")
    elif value["action"] not in {"healthy", "crash-diagnostic"}:
        reject()
    if "installed_root" in value:
        installed_client.absolute(value["installed_root"])
        arguments.extend(["--installed-root", value["installed_root"]])
    return arguments


def worker(value):
    value = validate(value)
    if sys.platform != "linux" or os.geteuid() != 0:
        reject()
    if "installed_root" in value:
        installed_client.client_arguments(value["installed_root"])
    directory = sandbox.trusted(value["directory"], directory=True)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700 or set(
        p.name for p in directory.iterdir()
    ) != {"owner.json"}:
        reject()
    # Keep the actual canonical pathname shared by all test source children,
    # but isolate its backing store from unrelated root application sessions.
    import pwd
    import sqlite3

    from maskproxy_device.private_storage import private_directory, private_file

    coordination = private_directory(
        Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".maskproxy-device/coordination"
    )
    saved = coordination / "sessions.sqlite3"
    if saved.exists():
        private_file(saved)
        with sqlite3.connect(saved.as_uri() + "?mode=ro", uri=True) as connection:
            if connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] != 0:
                reject()
    for name in ("etc", "run", "coordination"):
        (directory / name).mkdir(mode=0o700)
    hide_admin = value["action"] in {"network-self-test", "controller-self-test"}
    if hide_admin:
        (directory / "admin").mkdir(mode=0o700)
    for name, data in {
        "resolv.conf": sandbox.BASELINE,
        "hosts": b"127.0.0.1 localhost\n",
        "nsswitch.conf": b"hosts: files dns\n",
    }.items():
        (directory / "etc" / name).write_bytes(data)
    for name in ("passwd", "group"):
        source = trusted_source(Path("/etc") / name)
        (directory / "etc" / name).write_bytes(source.read_bytes())
    actual = enter(
        directory,
        value["parent"],
        sandbox.NativeIsolation(),
        hide_admin=hide_admin,
        coordination=coordination,
    )
    if (
        Path("/etc/resolv.conf").is_symlink()
        or Path("/etc/resolv.conf").read_bytes() != sandbox.BASELINE
        or Path("/run/dbus/system_bus_socket").exists()
        or {name for _, name in socket.if_nameindex()} != {"lo"}
    ):
        reject()
    command(["link", "set", "lo", "up"])
    prime_registry(directory, value["token"])
    routed.private_json(directory / "ready.json", dict(token=value["token"], namespaces=actual))
    deadline = time.monotonic() + 10
    while not (directory / "ack.json").exists():
        if time.monotonic() >= deadline:
            reject()
        time.sleep(0.02)
    require_ack(value, actual, json.loads((directory / "ack.json").read_bytes()))
    before = parent_snapshot(directory, "before")
    works_before = set((ROOT / "build").glob("maskproxy-openvpn-*"))
    if value["action"] == "self-test":
        time.sleep(0.1)
        code = 0
    else:
        # Original fixture owns and records its inner processes/namespaces. Do
        # not add a leader-only timeout that could imply whole-tree retirement.
        native = subprocess.Popen(
            native_arguments(value),
            env=routed.fixture_environment({}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        total = 0
        descriptor = os.open(directory / "native.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as log:
            while chunk := native.stdout.read1(8192):
                total += len(chunk)
                if total > 256 * 1024:
                    reject()  # Exact outer owner/pins remain pending on uncertainty.
                log.write(chunk)
                log.flush()
        native.stdout.close()
        code = native.wait()
    after = parent_snapshot(directory, "after")
    import desktop_physical_server as physical

    preserved = physical.host_preserved(before, after) and all(
        before[name] == after[name] for name in ("link", "namespaces", "mountinfo")
    )
    works = sorted(str(p) for p in set((ROOT / "build").glob("maskproxy-openvpn-*")) - works_before)
    if len(works) != (
        0 if value["action"] in {"self-test", "network-self-test", "controller-self-test"} else 1
    ):
        reject()
    inner = []
    for work in works:
        records = json.loads((Path(work) / "routed-namespaces.json").read_bytes())
        inner.extend(records.values())
        private = json.loads((Path(work) / "routed-private-view/isolation.json").read_bytes())
        inner.extend(private.values())
    if list(Path("/run/netns").iterdir()):
        reject()
    namespace_empty(inner)
    routed.private_json(
        directory / "result.json",
        dict(
            exit=code,
            owned_parent_preserved=preserved,
            before=before,
            after=after,
            namespaces=actual,
            inner_namespaces=inner,
            works=works,
        ),
    )
    return code if preserved else 1


def retire(owner, pins, identities):
    owner.close()
    if not owner.closed:
        reject()
    namespace_empty(identities)
    while pins:
        os.close(pins[-1])
        pins.pop()


def run(directory, runtime, action, *, installed_root=None):
    from maskproxy_device.process_identity import process_identity
    from maskproxy_device.vpn_process import GuardedProcess
    from maskproxy_device.vpn_runtime import ApprovedRuntime

    value = validate(
        dict(
            directory=directory,
            runtime=runtime,
            action=action,
            parent=sandbox.identities(),
            token=secrets.token_hex(16),
            **({"installed_root": installed_root} if installed_root is not None else {}),
        )
    )
    if sys.platform != "linux" or os.geteuid() != 0:
        reject()
    directory = sandbox.trusted(directory, directory=True)
    if installed_root is not None:
        installed_client.client_arguments(installed_root)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700 or any(directory.iterdir()):
        reject()
    for path in (Path(__file__), ROOT / "tests/desktop_routed_vpn_test.py"):
        trusted_source(path)
    if installed_root is not None:
        trusted_source(ROOT / "tests/desktop_installed_client.py")
    if action in {"crash-diagnostic", "crash-recovery", "resolved-crash"}:
        trusted_source(ROOT / "tests/desktop_crash_test.py")
    if action == "network-self-test":
        trusted_source(ROOT / "clients/desktop/test_network_state.py")
    if action == "controller-self-test":
        trusted_source(ROOT / "clients/desktop/test_controller.py")
    routed.program(sys.executable)
    routed.program("/usr/bin/ip")
    with ApprovedRuntime(runtime) as context:
        context.require_network_support()
    outside = routed.host_snapshot()
    owner, pins, actual = None, [], None
    try:
        owner = GuardedProcess([sys.executable, str(Path(__file__).resolve()), "--worker"])
        birth = process_identity(owner.pid)
        routed.private_json(directory / "owner.json", dict(identity=birth, closed=False))
        owner.write_input(json.dumps(value).encode())  # Receipt precedes EOF.
        deadline = time.monotonic() + 15
        while not (directory / "ready.json").exists():
            if owner.poll() is not None or time.monotonic() >= deadline:
                reject()
            time.sleep(0.02)
        ready = json.loads((directory / "ready.json").read_bytes())
        actual = ready["namespaces"]
        check_isolated(value["parent"], actual)
        require_ack(value, actual, ready)
        pins = routed.pin_namespaces(SimpleNamespace(pid=owner.pid, record=birth), actual)
        routed.private_json(directory / "ack.json", ready)
        deadline = time.monotonic() + 240
        while owner.poll() is None:
            if time.monotonic() >= deadline:
                raise TimeoutError("Owned parent fixture deadline; inner ownership retained")
            time.sleep(0.05)
        code = owner.poll()
        result = json.loads((directory / "result.json").read_bytes())
        retire(owner, pins, [*actual.values(), *result["inner_namespaces"]])
        routed.private_json(directory / "owner.json", dict(identity=birth, closed=True))
        routed.private_json(
            directory / "outside.json", dict(before=outside, after=routed.host_snapshot())
        )
        if code or result["exit"] or not result["owned_parent_preserved"]:
            reject()
        return result
    except BaseException as error:
        # Unknown inner cleanup cannot be turned into success by killing only
        # this group. Keep owner and any pins attached for explicit recovery.
        error.cleanup_owner, error.namespace_pins = owner, pins
        if owner is not None and actual is None:
            try:
                owner.close()
            except BaseException:
                error.add_note("Exact outer process cleanup remains pending.")
        raise


def main():
    if sys.argv[1:] == ["--worker"]:
        sys.exit(worker(routed.read_context()))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--action", choices=sorted(ACTIONS), required=True)
    parser.add_argument("--installed-root")
    options = parser.parse_args()
    result = run(
        options.directory, options.runtime, options.action, installed_root=options.installed_root
    )
    print(
        json.dumps(dict(action=options.action, owned_parent_preserved=True, works=result["works"]))
    )


if __name__ == "__main__":
    main()
