"""Bounded test-only TLS/UDP entry into one exact owned native namespace.

Listeners are bound on the explicit host address before setns. No host routes,
firewall rules or DNS settings are changed. Private context enters stdin only.
"""

import ipaddress
import json
import os
import re
import select
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients/desktop"))
from maskproxy_device.private_storage import private_directory, private_file  # noqa: E402
from maskproxy_device.transport import decode_json  # noqa: E402

MAX_BYTES = 32 * 1024 * 1024
MAX_CONNECTIONS = 128
MAX_PEERS = 8


class LimitReached(Exception):
    pass


def address(value):
    parsed = ipaddress.ip_address(value)
    if (
        not isinstance(parsed, ipaddress.IPv4Address)
        or not parsed.is_private
        or parsed.is_loopback
        or parsed.is_multicast
        or parsed.is_unspecified
        or str(parsed) != value
    ):
        raise ValueError("Explicit private IPv4 test context required")
    return value


def validate(value):
    if not isinstance(value, dict) or set(value) != {
        "listen_host",
        "peers",
        "namespace",
        "namespace_identity",
        "certificate_file",
        "private_key_file",
        "ready_file",
        "duration",
    }:
        raise ValueError("Invalid physical bridge context")
    address(value["listen_host"])
    if (
        not isinstance(value["peers"], list)
        or not 1 <= len(value["peers"]) <= 2
        or any(not isinstance(peer, str) for peer in value["peers"])
        or len(set(value["peers"])) != len(value["peers"])
    ):
        raise ValueError("Explicit bounded peer set required")
    for peer in value["peers"]:
        address(peer)
    if (
        not isinstance(value["namespace"], str)
        or re.fullmatch("mops[a-f0-9]{6}", value["namespace"]) is None
        or not isinstance(value["namespace_identity"], list)
        or len(value["namespace_identity"]) != 2
        or any(type(item) is not int or item <= 0 for item in value["namespace_identity"])
        or type(value["duration"]) not in (int, float)
        or not 0.1 <= value["duration"] <= 900
    ):
        raise ValueError("Invalid owned namespace or lifetime")
    for name in ("certificate_file", "private_key_file", "ready_file"):
        if not isinstance(value[name], str) or not Path(value[name]).is_absolute():
            raise ValueError("Private absolute context paths required")
    return value


class Budget:
    def __init__(self, limit=MAX_BYTES):
        self.remaining = limit
        self.lock = threading.Lock()

    def consume(self, length):
        with self.lock:
            if type(length) is not int or length <= 0 or length > self.remaining:
                raise LimitReached
            self.remaining -= length


def exchange(client, upstream, deadline, budget):
    """Only already-connected sockets; bounded bidirectional test HTTP stream."""
    peers = {client: upstream, upstream: client}
    total = 0
    while time.monotonic() < deadline:
        readable = [item for item in peers if isinstance(item, ssl.SSLSocket) and item.pending()]
        if not readable:
            readable, _, _ = select.select(list(peers), [], [], 0.1)
        for source in readable:
            data = source.recv(4096)
            if not data:
                return
            total += len(data)
            if total > 64 * 1024:
                raise LimitReached
            budget.consume(len(data))
            peers[source].sendall(data)
    raise TimeoutError("Bounded test connection expired")


class Bridge:
    def __init__(self, context):
        self.context = validate(context)
        self.stop = threading.Event()
        self.budget = Budget()
        self.slots = threading.BoundedSemaphore(MAX_PEERS)
        self.lock = threading.Lock()
        self.active, self.threads, self.udp_peers = set(), [], {}
        self.listeners = []
        self.accepted = 0
        self.tls = None

    def prepare(self):
        value = self.context
        for name in ("certificate_file", "private_key_file"):
            path = Path(value[name])
            private_directory(path.parent)
            private_file(path)
            if not 0 < path.stat().st_size <= 16384:
                raise ValueError("Bounded TLS context required")
        ready = Path(value["ready_file"])
        private_directory(ready.parent)
        if ready.exists():
            raise ValueError("Existing bridge readiness context refused")
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(value["certificate_file"], value["private_key_file"])
        # Socket network namespace is fixed at creation, before joining server.
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            connection = socket.socket(socket.AF_INET, kind)
            self.listeners.append(connection)
            connection.bind((value["listen_host"], 0))
        self.udp, self.listener = self.listeners
        self.listener.listen(8)
        self.udp.setblocking(False)
        path = Path("/run/netns") / value["namespace"]
        with path.open("rb") as handle:
            info = os.fstat(handle.fileno())
            if [info.st_dev, info.st_ino] != value["namespace_identity"]:
                raise ValueError("Owned namespace identity changed")
            os.setns(handle.fileno(), os.CLONE_NEWNET)
        info = Path("/proc/self/ns/net").stat()
        if [info.st_dev, info.st_ino] != value["namespace_identity"]:
            raise ValueError("Entered namespace identity differs")
        descriptor = os.open(ready, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(
                dict(udp_port=self.udp.getsockname()[1], tls_port=self.listener.getsockname()[1]),
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())

    def serve_tls(self, raw):
        connection = upstream = None
        try:
            raw.settimeout(3)
            connection = self.tls.wrap_socket(raw, server_side=True)
            with self.lock:
                self.active.discard(raw)
                self.active.add(connection)
            upstream = socket.create_connection(("127.0.0.1", 18081), timeout=2)
            upstream.settimeout(2)
            with self.lock:
                self.active.add(upstream)
            exchange(connection, upstream, time.monotonic() + 10, self.budget)
        except (OSError, LimitReached):
            pass  # The real bounded control client reports exchange failures.
        finally:
            for item in (upstream, connection, raw):
                if item is not None:
                    with self.lock:
                        self.active.discard(item)
                    item.close()
            self.slots.release()

    def accept_tls(self):
        raw, peer = self.listener.accept()
        if peer[0] not in self.context["peers"] or self.accepted >= MAX_CONNECTIONS:
            raw.close()
            return
        if not self.slots.acquire(blocking=False):
            raw.close()
            return
        self.accepted += 1
        with self.lock:
            self.active.add(raw)
        worker = threading.Thread(target=self.serve_tls, args=(raw,), daemon=True)
        try:
            worker.start()
        except BaseException:
            with self.lock:
                self.active.discard(raw)
            raw.close()
            self.slots.release()
            raise
        self.threads.append(worker)

    def receive_udp(self):
        data, peer = self.udp.recvfrom(2049)
        if peer[0] not in self.context["peers"] or not 0 < len(data) <= 2048:
            return
        if peer not in self.udp_peers:
            if len(self.udp_peers) >= MAX_PEERS:
                return
            connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                connection.connect(("192.0.2.1", 1194))
                connection.setblocking(False)
                self.udp_peers[peer] = connection
            except BaseException:
                connection.close()
                raise
        self.budget.consume(len(data))
        self.udp_peers[peer].send(data)

    def run(self):
        try:
            self.prepare()
            deadline = time.monotonic() + self.context["duration"]
            while not self.stop.is_set() and time.monotonic() < deadline:
                reverse = {item: peer for peer, item in self.udp_peers.items()}
                readable, _, _ = select.select([self.udp, self.listener, *reverse], [], [], 0.1)
                for source in readable:
                    if source is self.listener:
                        self.accept_tls()
                    elif source is self.udp:
                        self.receive_udp()
                    else:
                        data = source.recv(2049)
                        if 0 < len(data) <= 2048:
                            self.budget.consume(len(data))
                            self.udp.sendto(data, reverse[source])
        finally:
            for connection in [*self.listeners, *self.udp_peers.values()]:
                connection.close()
            with self.lock:
                active = list(self.active)
            for connection in active:
                connection.close()
            deadline = time.monotonic() + 12
            for worker in self.threads:
                worker.join(max(0, deadline - time.monotonic()))
            if any(worker.is_alive() for worker in self.threads):
                raise RuntimeError("Owned test TLS worker remains active")


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Explicit native Linux root test context required")
    value = decode_json(sys.stdin.buffer.readline(8193), limit=8192)
    bridge = Bridge(value)
    signal.signal(signal.SIGTERM, lambda *_args: bridge.stop.set())
    signal.signal(signal.SIGINT, lambda *_args: bridge.stop.set())
    bridge.run()
    print('{"physical_bridge_stopped":true}', flush=True)


if __name__ == "__main__":
    main()
