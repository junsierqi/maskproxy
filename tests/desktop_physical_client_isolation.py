"""Test-only Linux physical client view and fixed reverse TLS/UDP transport.

No profile rewriting, generic proxy, host route/NAT/DNS reset or product signer
substitution. The existing physical server owns the client network namespace.
"""

import json
import os
import re
import select
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import desktop_dns_sandbox as sandbox
import desktop_parent_isolation as parent
import desktop_physical_bridge as bridge
import desktop_routed_vpn_test as routed
from maskproxy_device.key_process import run_bounded
from maskproxy_device.private_storage import private_directory, private_file
from maskproxy_device.process_identity import ProcessReference, process_identity, valid_record
from maskproxy_device.transport import decode_json
from maskproxy_device.vpn_process import GuardedProcess, single_threaded

MAX_CONNECTIONS = 128


def validate(value):
    if type(value) is not dict or set(value) != {
        "directory",
        "namespace",
        "namespace_identity",
        "parent",
        "token",
        "host",
        "duration",
    }:
        routed.reject()
    routed.absolute(value["directory"])
    if (
        type(value["namespace"]) is not str
        or re.fullmatch(r"mopc[a-f0-9]{6}", value["namespace"]) is None
        or type(value["token"]) is not str
        or re.fullmatch(r"[a-f0-9]{32}", value["token"]) is None
        or type(value["duration"]) is not int
        or not 60 <= value["duration"] <= 900
        or type(value["parent"]) is not dict
        or set(value["parent"]) != {"mnt", "net"}
    ):
        routed.reject()
    routed.identity(value["namespace_identity"])
    for pair in value["parent"].values():
        routed.identity(pair)
    if value["namespace_identity"] == value["parent"]["net"]:
        routed.reject()
    bridge.address(value["host"])
    return value


def read(path):
    private_file(path)
    with path.open("rb") as stream:
        raw = stream.read(16385)
    return decode_json(raw, limit=16384)


def prepare(directory):
    for name in ("etc", "run", "admin", "coordination"):
        (directory / name).mkdir(mode=0o700)
    for name, raw in (
        ("resolv.conf", sandbox.BASELINE),
        ("hosts", b"127.0.0.1 localhost\n"),
        ("nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files dns\n"),
    ):
        (directory / "etc" / name).write_bytes(raw)
    for name in ("passwd", "group"):
        path = parent.trusted_source(Path("/etc") / name)
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if not 1 <= len(raw) <= 65536:
            routed.reject()
        (directory / "etc" / name).write_bytes(raw)


def ready_check(value, ready):
    if (
        type(ready) is not dict
        or set(ready) != {"token", "identity", "namespaces"}
        or ready["token"] != value["token"]
        or not valid_record(ready["identity"])
        or ready["identity"]["owner"] != "0"
    ):
        routed.reject()
    parent.check_isolated(value["parent"], ready["namespaces"])
    if ready["namespaces"]["net"] != value["namespace_identity"]:
        routed.reject()
    return ready


def enter(directory):
    """Join only an exact live keeper; caller retains its original PID scope."""
    directory = private_directory(directory)
    value = validate(read(directory / "context.json"))
    ready = ready_check(value, read(directory / "ready.json"))
    if sandbox.identities() != value["parent"]:
        routed.reject()
    pins = routed.pin_namespaces(
        SimpleNamespace(pid=ready["identity"]["pid"], record=ready["identity"]), ready["namespaces"]
    )
    try:
        for descriptor, flag in zip(pins, (0x00020000, 0x40000000), strict=True):
            routed.setns(descriptor, flag)
        if sandbox.identities() != ready["namespaces"]:
            routed.reject()
    finally:
        original, errors = sys.exception(), []
        while pins:
            descriptor = pins.pop()
            try:
                os.close(descriptor)
            except OSError as error:
                errors.append(error)
        if errors:
            error = original or errors[0]
            error.namespace_pin_cleanup_uncertain = True
            raise error
    return value, ready


def keeper(value):
    value = validate(value)
    if sys.platform != "linux" or os.geteuid() != 0 or not single_threaded():
        routed.reject()
    directory = private_directory(value["directory"])
    prepare(directory)
    import pwd
    import sqlite3

    coordination = private_directory(
        Path(pwd.getpwuid(0).pw_dir) / ".maskproxy-device/coordination"
    )
    existing = coordination / "sessions.sqlite3"
    private_file(existing)
    with sqlite3.connect(existing.as_uri() + "?mode=ro", uri=True) as database:
        if database.execute("SELECT COUNT(*) FROM profiles").fetchone() != (0,):
            routed.reject()
    actual = parent.enter(
        directory,
        value["parent"],
        routed.JoinedIsolation(value["namespace"], value["namespace_identity"]),
        hide_admin=True,
        coordination=coordination,
    )
    run_bounded(
        ["/usr/bin/ip", "address", "add", value["host"] + "/32", "dev", "lo"],
        b"",
        timeout=3,
        death_guard=True,
    )
    ready = ready_check(
        value, dict(token=value["token"], identity=process_identity(os.getpid()), namespaces=actual)
    )
    routed.private_json(directory / "initial.json", routed.snapshot())
    routed.private_json(directory / "ready.json", ready)
    stopped = False

    def stop(*_args):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    deadline = time.monotonic() + value["duration"]
    while not stopped and time.monotonic() < deadline:
        time.sleep(0.05)
    if not stopped:
        raise TimeoutError("Owned physical client keeper expired")
    routed.private_json(directory / "final.json", routed.snapshot())
    if read(directory / "initial.json") != read(directory / "final.json"):
        raise RuntimeError("Owned physical client baseline differs after retirement")
    private_journal = coordination / "sessions.sqlite3"
    if private_journal.exists():
        private_file(private_journal)
        with sqlite3.connect(private_journal.as_uri() + "?mode=ro", uri=True) as database:
            if database.execute("SELECT COUNT(*) FROM profiles").fetchone() != (0,):
                raise RuntimeError("Owned physical client journal remains pending")


def owner(value):
    value = validate(value)
    directory = private_directory(value["directory"])
    if any(directory.iterdir()):
        routed.reject()
    before = parent.parent_snapshot(directory, "before")
    routed.private_json(directory / "context.json", value)
    child = None
    pins = []
    ready = None
    birth = None
    try:
        child = GuardedProcess([sys.executable, str(Path(__file__).resolve()), "--keeper"])
        birth = process_identity(child.pid)
        routed.private_json(directory / "owner.json", dict(identity=birth, closed=False))
        child.write_input(json.dumps(value).encode("ascii"))
        deadline = time.monotonic() + 20
        while not (directory / "ready.json").exists():
            if child.poll() is not None or time.monotonic() >= deadline:
                routed.reject()
            time.sleep(0.02)
        ready = ready_check(value, read(directory / "ready.json"))
        if ready["identity"] != process_identity(child.pid):
            routed.reject()
        pins = routed.pin_namespaces(
            SimpleNamespace(pid=child.pid, record=ready["identity"]), ready["namespaces"]
        )
        print(json.dumps(dict(action="ready", ready=ready)), flush=True)
        request = shutdown_request(child, value["duration"])
        if request != {"action": "shutdown"}:
            routed.reject()
    finally:
        original = sys.exception()
        try:
            if child is not None:
                if child.poll() is None:
                    from maskproxy_device.process_identity import terminate_record

                    if ready is not None:
                        with ProcessReference(child.pid) as reference:
                            if reference.identity != ready["identity"] or reference.exited():
                                routed.reject()
                            signal.pidfd_send_signal(reference.fd, signal.SIGTERM)
                        deadline = time.monotonic() + 5
                        while child.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.02)
                    if child.poll() is None:
                        terminate_record(birth)
                result = child.poll()
                child.close()
                if not child.closed:
                    routed.reject()
                if ready is not None and (result != 0 or not (directory / "final.json").exists()):
                    raise RuntimeError("Owned keeper did not finish its final observation")
            if ready is not None:
                parent.namespace_empty(list(ready["namespaces"].values()))
            after = parent.parent_snapshot(directory, "after")
            import desktop_physical_server as physical

            routed.private_json(directory / "outside.json", dict(before=before, after=after))
            if not physical.host_preserved(before, after) or any(
                before[k] != after[k] for k in ("link", "namespaces", "mountinfo")
            ):
                routed.reject()
            while pins:
                os.close(pins.pop())
            routed.private_json(directory / "owner.json", dict(identity=birth, closed=True))
            routed.private_json(
                directory / "retired.json", dict(owner_closed=True, namespace_processes=0)
            )
        except BaseException as error:
            retained = original if original is not None else error
            retained.cleanup_owner, retained.namespace_pins = child, pins
            if original is not None:
                original.add_note("Physical client keeper retirement remains uncertain.")
                raise original from None
            raise
    print('{"action":"shutdown","owner_closed":true}', flush=True)


def shutdown_request(child, duration):
    deadline, raw = time.monotonic() + duration, bytearray()
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError("Owned keeper stopped before shutdown")
        readable, _, _ = select.select([sys.stdin.fileno()], [], [], 0.1)
        if not readable:
            continue
        chunk = os.read(sys.stdin.fileno(), 8193 - len(raw))
        if not chunk:
            routed.reject()
        raw.extend(chunk)
        if len(raw) > 8192:
            routed.reject()
        if b"\n" in raw:
            if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
                routed.reject()
            return decode_json(bytes(raw), limit=8192)
    raise TimeoutError("Owned keeper shutdown request expired")


def relay_context(value):
    if type(value) is not dict or set(value) != {"directory", "tls_port", "udp_port"}:
        routed.reject()
    routed.absolute(value["directory"])
    for key in ("tls_port", "udp_port"):
        if type(value[key]) is not int or not 1 <= value[key] <= 65535:
            routed.reject()
    if value["tls_port"] == value["udp_port"]:
        routed.reject()
    return value


class Reverse:
    """Opaque test transport to two fixed endpoints, with host-created sockets."""

    def __init__(self, value):
        self.value = relay_context(value)
        self.bank, self.listeners, self.udp_upstreams = [], [], {}
        self.threads, self.active = [], set()
        self.lock, self.slots = threading.Lock(), threading.BoundedSemaphore(8)
        self.stop, self.budget = threading.Event(), bridge.Budget()
        self.accepted = 0
        self.datagrams = 0

    def prepare(self):
        context = validate(read(Path(self.value["directory"]) / "context.json"))
        self.host, self.duration = context["host"], context["duration"]
        if sandbox.identities() != context["parent"]:
            routed.reject()
        # A socket's network namespace is fixed at creation. Do not replace
        # these with create_connection() after entering the client's namespace.
        for _ in range(MAX_CONNECTIONS):
            self.bank.append(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        for index in range(8):
            self.udp_upstreams[index] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        enter(self.value["directory"])
        for kind, port in (
            (socket.SOCK_STREAM, self.value["tls_port"]),
            (socket.SOCK_DGRAM, self.value["udp_port"]),
        ):
            connection = socket.socket(socket.AF_INET, kind)
            self.listeners.append(connection)
            connection.bind((self.host, port))
        self.tcp, self.udp = self.listeners
        self.tcp.listen(8)
        self.udp.setblocking(False)
        self.peers = {}
        routed.private_json(Path(self.value["directory"]) / "relay-ready.json", dict(ready=True))

    def serve(self, client, upstream):
        try:
            upstream.settimeout(2)
            upstream.connect((self.host, self.value["tls_port"]))
            client.settimeout(2)
            bridge.exchange(client, upstream, time.monotonic() + 10, self.budget)
        except (OSError, bridge.LimitReached):
            pass  # The real protected client reports the bounded exchange error.
        finally:
            for connection in (client, upstream):
                with self.lock:
                    self.active.discard(connection)
                connection.close()
            self.slots.release()

    def accept(self):
        client, peer = self.tcp.accept()
        if (
            peer[0] != self.host
            or self.accepted >= MAX_CONNECTIONS
            or not self.slots.acquire(False)
        ):
            client.close()
            return
        upstream = self.bank[self.accepted]
        self.accepted += 1
        with self.lock:
            self.active.update((client, upstream))
        worker = threading.Thread(target=self.serve, args=(client, upstream), daemon=True)
        try:
            worker.start()
        except BaseException:
            with self.lock:
                self.active.difference_update((client, upstream))
            client.close()
            upstream.close()
            self.slots.release()
            raise
        self.threads.append(worker)

    def datagram(self):
        data, peer = self.udp.recvfrom(2049)
        if peer[0] != self.host or not 0 < len(data) <= 2048:
            return
        self.datagrams += 1
        if self.datagrams > 2048:
            raise bridge.LimitReached
        if peer not in self.peers:
            if len(self.peers) == 8:
                return
            upstream = self.udp_upstreams[len(self.peers)]
            upstream.connect((self.host, self.value["udp_port"]))
            upstream.setblocking(False)
            self.peers[peer] = upstream
        self.budget.consume(len(data))
        self.peers[peer].send(data)

    def run(self):
        try:
            self.prepare()
            deadline = time.monotonic() + self.duration
            while not self.stop.is_set() and time.monotonic() < deadline:
                reverse = {connection: peer for peer, connection in self.peers.items()}
                readable, _, _ = select.select([self.tcp, self.udp, *reverse], [], [], 0.1)
                for connection in readable:
                    if connection is self.tcp:
                        self.accept()
                    elif connection is self.udp:
                        self.datagram()
                    else:
                        data = connection.recv(2049)
                        if 0 < len(data) <= 2048:
                            self.datagrams += 1
                            if self.datagrams > 2048:
                                raise bridge.LimitReached
                            self.budget.consume(len(data))
                            self.udp.sendto(data, reverse[connection])
        finally:
            original = sys.exception()
            errors = []
            for connection in [*self.listeners, *self.bank, *self.udp_upstreams.values()]:
                try:
                    connection.close()
                except OSError as error:
                    errors.append(error)
            with self.lock:
                active = list(self.active)
            for connection in active:
                try:
                    connection.close()
                except OSError as error:
                    errors.append(error)
            deadline = time.monotonic() + 12
            for worker in self.threads:
                worker.join(max(0, deadline - time.monotonic()))
            if errors or any(worker.is_alive() for worker in self.threads):
                error = original or RuntimeError("Owned reverse transport retirement is uncertain")
                error.reverse_owner = self
                raise error


def main():
    if sys.platform != "linux" or os.geteuid() != 0 or not single_threaded():
        routed.reject()
    value = decode_json(sys.stdin.buffer.readline(16385), limit=16384)
    if sys.argv[1:] == ["--keeper"]:
        try:
            keeper(value)
        except BaseException as error:
            import traceback

            directory = private_directory(validate(value)["directory"])
            routed.private_json(
                directory / "keeper-failure.json",
                {"error_type": type(error).__name__, "traceback": traceback.format_exc()[-16384:]},
            )
            raise
    elif sys.argv[1:] == ["--owner"]:
        owner(value)
    elif sys.argv[1:] == ["--relay"]:
        relay = Reverse(value)
        signal.signal(signal.SIGTERM, lambda *_args: relay.stop.set())
        relay.run()
        print('{"relay_closed":true}', flush=True)
    else:
        routed.reject()


if __name__ == "__main__":
    main()
