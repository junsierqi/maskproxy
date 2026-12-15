"""Bounded private HTTP and Unix OpenVPN management adapters."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from node_http import ControlTransport  # noqa: E402


class Manager(ControlTransport):
    def call(self, action, data):
        return self.post("/api/v1/internal/openvpn/" + action, data)


class Management:
    def __init__(self, connection):
        self.socket = connection
        connection.settimeout(0.05)
        self.buffer = b""
        self.event = None
        self.environment = {}
        self.ready = False
        self.status_request = None
        self.status_result = None
        self.broken = False
        self.environment_bytes = 0

    def send(self, message):
        if self.broken:
            raise RuntimeError("OpenVPN management stream is unusable")
        self.socket.sendall(message.encode("ascii"))

    def request_status(self):
        """Only one status reply in flight; a timed-out stream cannot be reused."""
        self._check_deadline()
        if self.status_request is not None or self.status_result is not None:
            return False
        self.status_request = dict(
            started=time.monotonic(), phase="title", bytes=0, cids=set(), columns=None
        )
        self.send("status 3\n")
        return True

    def _check_deadline(self):
        if self.broken or (
            self.status_request is not None
            and time.monotonic() - self.status_request["started"] > 2
        ):
            self.broken = True
            self.status_result = None
            raise RuntimeError("OpenVPN management reply unavailable; restart required")

    def take_status(self):
        self._check_deadline()
        result, self.status_result = self.status_result, None
        return result

    def _status_line(self, line):
        status = self.status_request
        if status is None:
            # Ordinary acknowledgements are not physical disconnect evidence.
            return
        status["bytes"] += len(line.encode("utf-8")) + 1
        if status["bytes"] > 256 * 1024:
            raise RuntimeError("OpenVPN status exceeded bound")
        if line.startswith(("SUCCESS:", "ERROR:", ">")):
            return
        fields = line.split("\t")
        kind, phase = fields[0], status["phase"]
        if phase == "title" and kind == "TITLE" and len(fields) == 2:
            status["phase"] = "time"
        elif phase == "time" and kind == "TIME" and len(fields) == 3:
            if not fields[2].isascii() or not fields[2].isdecimal():
                raise RuntimeError("Invalid OpenVPN status time")
            status["phase"] = "header"
        elif phase == "header" and fields[:2] == ["HEADER", "CLIENT_LIST"]:
            names = fields[2:]
            if len(names) != len(set(names)) or "Client ID" not in names or len(names) > 32:
                raise RuntimeError("Invalid OpenVPN client status header")
            status["columns"] = names
            status["phase"] = "clients"
        elif phase == "clients" and kind == "CLIENT_LIST":
            if len(fields) != len(status["columns"]) + 1:
                raise RuntimeError("Invalid OpenVPN client status row")
            cid = fields[1 + status["columns"].index("Client ID")]
            if (
                not cid.isascii()
                or not cid.isdecimal()
                or len(cid) > 10
                or int(cid) >= 2**32
                or str(int(cid)) != cid
                or cid in status["cids"]
                or len(status["cids"]) >= 1000
            ):
                raise RuntimeError("Invalid OpenVPN status client identity")
            status["cids"].add(cid)
        elif phase == "clients" and fields[:2] == ["HEADER", "ROUTING_TABLE"]:
            status["phase"] = "routes"
        elif phase == "routes" and kind == "ROUTING_TABLE" and len(fields) >= 3:
            pass
        elif phase in ("routes", "stats") and kind == "GLOBAL_STATS" and len(fields) == 3:
            status["phase"] = "stats"
        elif phase == "stats" and line == "END":
            self.status_result = dict(
                requested_at=status["started"],
                received_at=time.monotonic(),
                cids=frozenset(status["cids"]),
            )
            self.status_request = None
        else:
            raise RuntimeError("Incomplete or malformed OpenVPN status reply")

    def events(self):
        try:
            return self._events()
        except Exception:
            self.broken = True
            self.status_result = None
            raise

    def _events(self):
        self._check_deadline()
        try:
            chunk = self.socket.recv(65536)
            if not chunk:
                raise RuntimeError("OpenVPN management connection closed")
            self.buffer += chunk
        except TimeoutError:
            return []
        if len(self.buffer) > 256 * 1024:
            raise RuntimeError("OpenVPN management notification exceeded bound")
        result = []
        while b"\n" in self.buffer:
            raw, self.buffer = self.buffer.split(b"\n", 1)
            line = raw.decode("utf-8", errors="strict").rstrip("\r")
            if len(raw) > 16384:
                raise RuntimeError("OpenVPN management line exceeded bound")
            if line.startswith(">STATE:") and ",CONNECTED,SUCCESS," in line:
                self.ready = True
            if line.startswith(">CLIENT:ENV,"):
                self.environment_bytes += len(raw) + 1
                if self.environment_bytes > 256 * 1024:
                    raise RuntimeError("OpenVPN notification environment exceeded bound")
                if line == ">CLIENT:ENV,END":
                    if self.event:
                        result.append((self.event, self.environment))
                    self.event, self.environment = None, {}
                    self.environment_bytes = 0
                else:
                    name, separator, value = line[len(">CLIENT:ENV,") :].partition("=")
                    if not separator or len(self.environment) >= 256 or len(value) > 8192:
                        raise RuntimeError("Invalid OpenVPN environment notification")
                    self.environment[name] = value
            elif line.startswith(">CLIENT:"):
                if self.event is not None:
                    raise RuntimeError("Incomplete OpenVPN client notification")
                self.event = line[len(">CLIENT:") :].split(",")
                self.environment = {}
                self.environment_bytes = 0
                if self.event[0] == "ADDRESS":
                    self.event = None
            elif not line.startswith(">"):
                self._status_line(line)
        self._check_deadline()
        return result
