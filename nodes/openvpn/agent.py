"""Privileged native OpenVPN adapter with private IPC and expiring kernel budgets."""

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from control import Management, Manager
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from lifecycle import parent_death_guard, process_identity, remove_old_daemons, secure_binary

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "wireguard"))
from firewall import Firewall, command  # noqa: E402

STOP = False


def stop(_signal, _frame):
    global STOP
    STOP = True


def private_file(path):
    path = Path(path).absolute()
    info, parent = path.lstat(), path.parent.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Owner-only regular file required: " + str(path))
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise ValueError("Private directory ownership required")
    return path


class Agent:
    closure_limit = 256

    def __init__(self, path):
        self.path = private_file(path)
        self.config = json.loads(self.path.read_text())
        config = self.config
        self.interface = config.get("interface", "mpov0")
        self.address = ipaddress.IPv4Interface(config.get("server_address", "10.78.0.1/24"))
        self.firewall = Firewall(
            self.interface,
            config["egress_interface"],
            str(self.address.network),
            config.get("allow_private", False),
        )
        if not re.fullmatch(r"mpov[0-9]{1,2}", self.interface):
            raise ValueError("OpenVPN interface must be mpov0..99")
        if (
            not 16 <= self.address.network.prefixlen <= 24
            or self.address.ip != self.address.network[1]
        ):
            raise ValueError("Invalid VPN subnet")
        if config.get("protocol", "udp") not in ("udp", "tcp"):
            raise ValueError("Invalid OpenVPN transport")
        if not 1 <= config.get("listen_port", 1194) <= 65535:
            raise ValueError("Invalid OpenVPN port")
        reneg = config.get("reneg_seconds", 3600)
        if type(reneg) is not int or not 10 <= reneg <= 3600:
            raise ValueError("OpenVPN renegotiation interval must be 10..3600 seconds")
        for field in ("ca_file", "certificate_file", "private_key_file"):
            config[field] = str(private_file(config[field]))
        self.fingerprint = (
            x509.load_pem_x509_certificate(Path(config["certificate_file"]).read_bytes())
            .fingerprint(hashes.SHA256())
            .hex()
        )
        self.manager = Manager(config["control_url"], config["node_token"])
        self.state_path = self.path.with_suffix(self.path.suffix + ".state")
        lock = os.open(
            self.path.with_suffix(self.path.suffix + ".lock"),
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
        )
        info = os.fstat(lock)
        if info.st_uid != os.geteuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            os.close(lock)
            raise ValueError("Invalid private OpenVPN lock")
        self.lock = os.fdopen(lock, "a+")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.state = (
            json.loads(private_file(self.state_path).read_text())
            if self.state_path.exists()
            else {}
        )
        identity = hashlib.sha256(
            json.dumps(
                {
                    "interface": self.interface,
                    "fingerprint": self.fingerprint,
                    "address": str(self.address),
                    "egress": config["egress_interface"],
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()
        if self.state and self.state.get("identity") != identity:
            raise ValueError("OpenVPN configuration differs from owned kernel identity")
        self.owned_before = bool(self.state)
        self.kernel_owned = False
        self.state["identity"] = identity
        # New instance is an authorization epoch, not proof of old daemon death.
        self.instance = secrets.token_hex(16)
        self.sessions = {}
        self.revoking = {}
        self.closed_sessions = []
        self.daemon_reset = False
        self.next_status_at = 0
        self.deferred_events = []
        self.process = None
        self.management = None
        self.listener = None
        self.socket_path = self.path.with_suffix(self.path.suffix + ".sock")
        self.binary = secure_binary()

    def journal(self):
        fd, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".openvpn-state-")
        try:
            with os.fdopen(fd, "w") as output:
                json.dump(self.state, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.state_path)
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def setup(self):
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
            raise ValueError("Enable IPv4 forwarding explicitly")
        links = json.loads(command(["ip", "-j", "address", "show"]))
        exists = any(link["ifname"] == self.interface for link in links)
        for link in links:
            if link["ifname"] == self.interface:
                continue
            for item in link.get("addr_info", []):
                if item["family"] == "inet" and self.address.network.overlaps(
                    ipaddress.IPv4Interface(f"{item['local']}/{item['prefixlen']}").network
                ):
                    raise ValueError("OpenVPN pool overlaps another interface")
        tables = json.loads(command(["nft", "-j", "list", "tables"]))["nftables"]
        found = any(item.get("table", {}).get("name") == self.firewall.table for item in tables)
        if (exists or found) and not self.owned_before:
            raise ValueError("Refusing existing unowned OpenVPN interface/table")
        self.kernel_owned = True
        # Publish ownership before mutation; partially initialized state remains inspectable.
        self.journal()
        if found:
            self.recover()
        else:
            self.firewall.create(self.config.get("nat", True))
            if self.state.get("grants") or self.state.get("retired_grants"):
                raise ValueError("Owned firewall missing; retained leases need operator recovery")
            self.firewall.quiesce()  # Require the owner-table fence before admitting clients.
        self.journal()
        # Withdraw access before touching an old owned process. A paused daemon
        # must be dead, not merely sent SIGTERM, before a new address can reopen.
        self.firewall.freeze()
        self.firewall.quiesce()
        remove_old_daemons(self.state.get("daemon"), self.arguments(), self.socket_path)
        self.daemon_reset = True
        self.state.pop("daemon", None)
        self.state.pop("sessions", None)
        self.journal()
        if not exists:
            command(["ip", "tuntap", "add", "dev", self.interface, "mode", "tun"])
        command(["ip", "address", "replace", str(self.address), "dev", self.interface])
        command(["ip", "link", "set", self.interface, "mtu", "1280", "up"])
        if self.socket_path.exists():
            if not stat.S_ISSOCK(self.socket_path.lstat().st_mode):
                raise ValueError("Refusing non-socket management path")
            self.socket_path.unlink()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.socket_path))
        self.socket_path.chmod(0o600)
        self.listener.listen(1)
        self.listener.settimeout(10)
        parent_pid = os.getpid()
        self.process = subprocess.Popen(
            self.arguments(),
            stdout=sys.stdout,
            stderr=sys.stderr,
            preexec_fn=lambda: parent_death_guard(parent_pid),
        )
        identity = process_identity(self.process.pid)
        if identity is None:
            raise RuntimeError("OpenVPN exited before daemon identity was durable")
        self.state["daemon"] = identity
        self.journal()
        connection, _ = self.listener.accept()
        self.management = Management(connection)
        self.management.send("state on\n")
        deadline = time.monotonic() + 20
        while True:
            try:
                self.sync()
                break
            except Exception:
                self.firewall.freeze()
                if STOP or time.monotonic() >= deadline:
                    raise RuntimeError("OpenVPN startup control registration failed") from None
                time.sleep(0.5)
        self.management.send("hold release\n")

    def arguments(self):
        config = self.config
        return [
            self.binary,
            "--dev",
            self.interface,
            "--dev-type",
            "tun",
            "--topology",
            "subnet",
            "--server",
            str(self.address.network.network_address),
            str(self.address.netmask),
            "nopool",
            "--local",
            config.get("listen_host", "0.0.0.0"),
            "--port",
            str(config.get("listen_port", 1194)),
            "--proto",
            "udp4" if config.get("protocol", "udp") == "udp" else "tcp4-server",
            "--ca",
            config["ca_file"],
            "--cert",
            config["certificate_file"],
            "--key",
            config["private_key_file"],
            "--dh",
            "none",
            "--tls-version-min",
            "1.2",
            "--remote-cert-tls",
            "client",
            "--allow-compression",
            "no",
            "--disable-dco",
            "--management",
            str(self.socket_path),
            "unix",
            "--management-client",
            "--management-client-auth",
            "--management-hold",
            "--duplicate-cn",
            "--max-clients",
            "100",
            "--reneg-sec",
            str(config.get("reneg_seconds", 3600)),
            "--keepalive",
            "5",
            "20",
            "--push",
            "redirect-gateway def1",
            "--push",
            "dhcp-option DNS " + config.get("dns", "1.1.1.1"),
            "--ifconfig-ipv6",
            "fd78::1/64",
            "fd78::2",
            "--block-ipv6",
            "--push",
            "redirect-gateway ipv6",
            "--push",
            "block-ipv6",
            "--tun-mtu",
            "1280",
            "--verb",
            "3",
        ]

    def events(self):
        if len(self.closed_sessions) >= self.closure_limit:
            raise RuntimeError("Closure backlog full; owned daemon restart required")
        notifications = self.management.events()
        if self.management.status_request is not None:
            self.deferred_events.extend(notifications)
            size = sum(
                32
                + sum(len(value.encode("utf-8")) + 1 for value in event)
                + sum(
                    len(name.encode("utf-8")) + len(value.encode("utf-8")) + 16
                    for name, value in environment.items()
                )
                for event, environment in self.deferred_events
            )
            if len(self.deferred_events) > 1000 or size > 256 * 1024:
                raise RuntimeError("Deferred OpenVPN notification exceeded bound")
            return  # Complete the requested snapshot before any blocking HTTP.
        notifications = self.deferred_events + notifications
        self.deferred_events = []
        for event, environment in notifications:
            action, cid = event[0], event[1] if len(event) > 1 else ""
            if not cid.isascii() or not cid.isdecimal():
                raise RuntimeError("Invalid OpenVPN client ID")
            if action in ("CONNECT", "REAUTH"):
                kid = event[2]
                if not kid.isascii() or not kid.isdecimal():
                    raise RuntimeError("Invalid OpenVPN key ID")
                session_id = self.sessions.get(cid, secrets.token_hex(16))
                if cid in self.revoking:
                    self.management.send(f"client-deny {cid} {kid} access_denied\n")
                    continue
                # A lost admission response must not orphan a possibly accepted
                # CID. Persist the exact session ID before the HTTP mutation.
                self.sessions[cid] = session_id
                self.state["sessions"] = self.sessions.copy()
                self.journal()
                try:
                    serial = (
                        environment.get("tls_serial_hex_0", "").replace(":", "").lower().lstrip("0")
                    )
                    result = self.manager.call(
                        "admit",
                        {
                            "instance_id": self.instance,
                            "session_id": session_id,
                            "client_id": int(cid),
                            "key_id": int(kid),
                            "username": environment.get("username"),
                            "password": environment.get("password"),
                            "device_id": environment.get("common_name"),
                            "serial": serial,
                            "source_ip": environment.get("untrusted_ip")
                            or environment.get("trusted_ip"),
                        },
                    )
                    if (
                        type(result.get("device_auth_version")) is not int
                        or result["device_auth_version"] != 1
                    ):
                        raise RuntimeError("Manager does not enforce device authorization")
                    address = str(ipaddress.IPv4Address(result["address"]))
                    self.sessions[cid] = result["session_id"]
                    if action == "CONNECT":
                        ipv6 = f"fd78::{int(ipaddress.IPv4Address(address)) & 65535:x}"
                        self.management.send(
                            f"client-auth {cid} {kid}\n"
                            f"ifconfig-push {address} {self.address.netmask}\n"
                            f"ifconfig-ipv6-push {ipv6}/64 fd78::1\nEND\n"
                        )
                    else:
                        self.management.send(f"client-auth-nt {cid} {kid}\n")
                except Exception:
                    self.management.send(f"client-deny {cid} {kid} access_denied\n")
                    # Initial deny already destroys the unauthenticated client.
                    # An immediate RESTART can overtake AUTH_FAILED on the wire.
                    # REAUTH, however, may leave the prior data key alive.
                    self.revoke_client(cid, session_id, kill=action == "REAUTH")
            elif action == "DISCONNECT":
                session = self.sessions.get(cid)
                if session:
                    self.revoking[cid] = dict(id=session, after=time.monotonic())
        snapshot = self.management.take_status()
        if snapshot:
            for cid, revoked in list(self.revoking.items()):
                if snapshot["requested_at"] > revoked["after"] and cid not in snapshot["cids"]:
                    if len(self.closed_sessions) >= self.closure_limit:
                        raise RuntimeError("Closure backlog full; owned daemon restart required")
                    self.closed_sessions.append(dict(id=revoked["id"], client_id=int(cid)))
                    self.sessions.pop(cid, None)
                    self.revoking.pop(cid)
                    self.state["sessions"] = self.sessions.copy()
                    self.state["closed_sessions"] = self.closed_sessions.copy()
                    self.journal()
                    if len(self.closed_sessions) >= self.closure_limit:
                        raise RuntimeError("Closure backlog full; owned daemon restart required")
        if self.revoking and not snapshot and time.monotonic() >= self.next_status_at:
            if self.management.request_status():
                self.next_status_at = time.monotonic() + 0.2

    def revoke_client(self, cid, session, *, kill=True):
        if cid not in self.revoking:
            self.revoking[cid] = dict(id=session, after=time.monotonic())
            if kill:
                self.management.send(f"client-kill {cid}\n")

    def collect(self, grants, snapshot):
        """Persist final reports only after their rules are fenced or frozen.

        Pending payloads are immutable. Durable recovered values take precedence
        over a fresh snapshot; missing installed counters never justify a refund.
        """
        pending = {item["id"] for item in self.state.get("pending", {}).get("settlements", [])}
        reports = {
            item["id"]: item
            for item in self.state.get("recovered_reports", [])
            if item["id"] not in pending
        }
        objects = {
            item[kind]["name"] for item in snapshot for kind in ("quota", "counter") if kind in item
        }
        uninstalled = set(self.state.get("uninstalled_ids", []))
        for grant in grants:
            identity = grant["id"]
            if identity in pending or identity in reports:
                continue
            names = {prefix + identity for prefix in ("q_", "u_", "d_")}
            present = names.intersection(objects)
            if present != names and (present or identity not in uninstalled):
                raise RuntimeError("Installed grant counters missing; refusing unsafe refund")
            reports[identity] = self.firewall.reports([grant], snapshot)[0]
        self.state["recovered_reports"] = list(reports.values())

    def recover(self):
        self.firewall.freeze()
        self.firewall.quiesce()
        snapshot = self.firewall.snapshot()
        self.collect(self.state.get("grants", []) + self.state.get("retired_grants", []), snapshot)
        self.state["grants"], self.state["retired_grants"] = [], []
        self.state["uninstalled_ids"] = []
        self.journal()  # Final consumption survives deletion of any old kernel objects.

    def request(self, stopping=False, settlement_only=False):
        if stopping:
            self.recover()
        elif self.state.get("retired_grants"):
            self.firewall.quiesce()
        snapshot = self.firewall.snapshot()
        if not self.state.get("pending"):
            retired = self.state.get("retired_grants", [])
            self.collect(retired, snapshot)
            self.state["retired_grants"] = []
            retired_ids = {grant["id"] for grant in retired}
            self.state["uninstalled_ids"] = [
                value for value in self.state.get("uninstalled_ids", []) if value not in retired_ids
            ]
            reports = self.state.get("recovered_reports", [])
            # Each report is small and bounded by the grant schema. Keep ample
            # headroom below both the API's 1000-report and 256KiB body caps.
            self.state["recovered_reports"] = reports[256:]
            self.state["pending"] = {
                "request_id": secrets.token_hex(16),
                "instance_id": self.instance,
                "fingerprint": self.fingerprint,
                "endpoint": self.config["endpoint"],
                "protocol": self.config.get("protocol", "udp"),
                "server_address": str(self.address),
                "dns": self.config.get("dns", "1.1.1.1"),
                "settlements": reports[:256],
                "sessions": []
                if stopping or settlement_only
                else [
                    session for cid, session in self.sessions.items() if cid not in self.revoking
                ],
                "mode": "settlement" if settlement_only else "policy",
                "daemon_reset": self.daemon_reset,
                "closed_sessions": self.closed_sessions[:256],
                "applied_request_id": self.state.get("applied_request_id", ""),
                "stopping": stopping,
            }
            self.state["pending_kind"] = "settlement_only" if settlement_only else "rotation"
            self.journal()
        return snapshot

    def exchange(self, *, stopping=False, activate=True, settlement_only=False):
        snapshot = self.request(stopping, settlement_only)
        request = self.state["pending"]
        result = self.manager.call("sync", request)
        reported = {item["id"] for item in request.get("closed_sessions", [])}
        self.closed_sessions = [item for item in self.closed_sessions if item["id"] not in reported]
        self.state["closed_sessions"] = self.closed_sessions.copy()
        if self.state.get("pending_kind") == "settlement_only":
            if result["grants"] or result.get("revocations") or result.get("switch_fences"):
                raise RuntimeError("Settlement-only response unexpectedly changed policy")
            self.state.pop("pending")
            self.state.pop("pending_kind")
            self.journal()
            if activate and request["instance_id"] != self.instance:
                raise RuntimeError("Recovered previous instance; current registration required")
            if activate and (
                type(result.get("device_auth_version")) is not int
                or result["device_auth_version"] != 1
            ):
                raise RuntimeError("Manager does not enforce device authorization")
            if activate and abs(time.time() - result["server_time"]) > 2:
                raise RuntimeError("Control response exceeded safe clock/replay margin")
            # No sessions were submitted, so the empty acceptance list is not
            # a revocation of the current policy. It was checked by rotation.
            return set()
        previous = self.state.get("grants", [])
        self.state["retired_grants"] = previous
        self.state["grants"] = result["grants"]
        self.state["uninstalled_ids"] = list(
            set(self.state.get("uninstalled_ids", [])) | {grant["id"] for grant in result["grants"]}
        )
        self.state.pop("pending")
        self.state.pop("pending_kind", None)
        self.journal()  # Both successor and retired escrow survive a crash before the swap.
        if activate and request["instance_id"] != self.instance:
            raise RuntimeError("Recovered previous instance; current registration required")
        if activate and (
            type(result.get("device_auth_version")) is not int or result["device_auth_version"] != 1
        ):
            raise RuntimeError("Manager does not enforce device authorization")
        if activate and abs(time.time() - result["server_time"]) > 2:
            raise RuntimeError("Control response exceeded safe clock/replay margin")
        accepted = {item["id"] for item in result["sessions"]}
        for item in result.get("revocations", []):
            cid, session = str(item["client_id"]), item["id"]
            if cid in self.sessions and self.sessions[cid] != session:
                raise RuntimeError("Control revocation mismatches current daemon identity")
            self.sessions[cid] = session
            self.revoke_client(cid, session)
        for cid, session in list(self.sessions.items()):
            if session not in accepted:
                self.revoke_client(cid, session)
        if activate:
            installed = self.firewall.install(
                result["grants"], retain=[grant["id"] for grant in previous], snapshot=snapshot
            )
            self.state["uninstalled_ids"] = [
                value for value in self.state["uninstalled_ids"] if value not in installed
            ]
            if result.get("switch_fences"):
                self.firewall.quiesce()
            self.state["applied_request_id"] = request["request_id"]
            self.state["sessions"] = self.sessions.copy()
            self.journal()
        return {g["user_id"] for g in previous} - {g["user_id"] for g in result["grants"]}

    def sync(self, stopping=False):
        try:
            self.synchronize(stopping)
        except Exception:
            try:
                self.firewall.freeze()
            except Exception:
                pass  # Kernel permits expire even when the control tool fails.
            raise

    def synchronize(self, stopping=False):
        if stopping:
            self.firewall.freeze()
            # First replay an outstanding request exactly. Never activate its
            # successor during shutdown, even if it was a normal request.
            if self.state.get("pending"):
                self.exchange(activate=False)
            while (
                self.state.get("grants")
                or self.state.get("retired_grants")
                or self.state.get("recovered_reports")
            ):
                self.exchange(stopping=True, activate=False)
            # A stopped node must be reported even when there were no leases.
            self.exchange(stopping=True, activate=False)
            self.firewall.install([])
        else:
            if self.state.get("pending_kind") == "settlement_only":
                self.exchange()  # Drain the exact receipt before a fresh policy request.
            if self.exchange():
                # At a fully reserved tail there may be no free successor escrow.
                # Reconcile immediately instead of carrying stale policy or
                # alternating a second of traffic with a second off.
                self.recover()
                self.exchange()
            if self.state.get("retired_grants") or self.state.get("recovered_reports"):
                # Publish the final old usage now, retaining the original
                # one-cycle accounting visibility without allocating another
                # successor or interrupting the current policy.
                self.exchange(settlement_only=True)

    def run(self):
        try:
            self.setup()
            next_sync = 0
            while not STOP:
                if self.process.poll() is not None:
                    raise RuntimeError("OpenVPN process exited")
                self.events()
                if self.management.status_request is not None:
                    continue  # Status has its own two-second deadline; drain it first.
                if self.management.ready and time.monotonic() >= next_sync:
                    # Keep the control cadence independent of fsync/HTTP cost;
                    # schedule before doing work rather than accumulating drift.
                    next_sync = time.monotonic() + 1
                    try:
                        self.sync()
                    except Exception as error:
                        self.firewall.freeze()
                        print("OpenVPN control unavailable: " + type(error).__name__, flush=True)
        finally:
            if self.kernel_owned:
                try:
                    self.firewall.freeze()
                except Exception:
                    pass  # Existing permits expire even if owned cleanup fails.
            if self.process and self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
            if self.process and self.process.poll() is not None:
                # Keep the precise dead-daemon identity and bounded unacked
                # queue. Do not append an unbounded shutdown tail or discard
                # records. The next verified startup reset closes every old
                # instance row, including lost replies and this shutdown tail.
                self.journal()
            self.sessions = {}
            if self.management and self.management.ready:
                try:
                    self.sync(stopping=True)
                except Exception:
                    pass  # Expired unconfirmed budgets are conservatively charged, never guessed.
            if self.management:
                self.management.socket.close()
            if self.listener:
                self.listener.close()
            self.lock.close()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    Agent(sys.argv[1]).run()
