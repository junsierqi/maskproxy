"""Bounded test-only TCP bridge inside the established disposable namespaces.

No request/response bytes are logged. This is not a portal TLS implementation.
"""

import os
import re
import select
import socket
import socketserver
import subprocess
import sys
import threading
import time


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            with socket.create_connection(self.server.upstream, timeout=2) as upstream:
                upstream.settimeout(2)
                peers = {self.request: upstream, upstream: self.request}
                deadline, total = time.monotonic() + 10, 0
                while time.monotonic() < deadline:
                    readable, _, _ = select.select(list(peers), [], [], 0.1)
                    for source in readable:
                        data = source.recv(4096)
                        if not data:
                            return
                        total += len(data)
                        if total > 64 * 1024:
                            return
                        peers[source].sendall(data)
        except OSError:
            pass  # The actual bounded HTTP client reports any failed exchange.


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, upstream):
        self.upstream = upstream
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Relay)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            request.close()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def main():
    if sys.platform != "linux" or os.geteuid() != 0 or sys.argv[1:] not in (["server"], ["client"]):
        raise RuntimeError("Only the explicit owned native namespace fixture is supported")
    mode = sys.argv[1]
    namespace = (
        subprocess.run(
            ["ip", "netns", "identify", str(os.getpid())],
            capture_output=True,
            timeout=2,
            check=True,
        )
        .stdout.decode("ascii")
        .strip()
    )
    expected = "s" if mode == "server" else "c"
    if not re.fullmatch("mop" + expected + "[a-f0-9]{6}", namespace):
        raise RuntimeError("Refusing relay outside the exact test namespace family")
    address, upstream = (
        (("192.0.2.1", 18082), ("127.0.0.1", 18081))
        if mode == "server"
        else (("127.0.0.1", 18083), ("192.0.2.1", 18082))
    )
    with Server(address, upstream) as server:
        print("ready", flush=True)
        server.serve_forever(poll_interval=0.1)


if __name__ == "__main__":
    main()
