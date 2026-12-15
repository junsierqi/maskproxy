"""Privileged single-node WireGuard adapter. Run separately from the web service."""

import fcntl
import hashlib
import ipaddress
import json
import os
import secrets
import signal
import stat
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from firewall import Firewall, command  # noqa: E402
from node_http import ControlTransport  # noqa: E402

STOP = False


def stop(_signal, _frame):
    global STOP
    STOP = True


def private_file(path):
    path = Path(path).resolve()
    mode = path.stat()
    if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
        raise ValueError(f"Owner-only file required: {path}")
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise ValueError("Configuration/key directory must be owned and not writable by others")
    return path


class Agent:
    def __init__(self, config_path):
        self.config_path = private_file(config_path)
        self.config = json.loads(self.config_path.read_text())
        config = self.config
        self.key_path = private_file(config["private_key_file"])
        self.public_key = command(
            ["wg", "pubkey"], text=self.key_path.read_text().strip() + "\n"
        ).strip()
        self.interface = config.get("interface", "mpwg0")
        self.server_address = str(
            ipaddress.IPv4Interface(config.get("server_address", "10.77.0.1/24"))
        )
        self.firewall = Firewall(
            self.interface,
            config["egress_interface"],
            str(ipaddress.IPv4Interface(self.server_address).network),
            config.get("allow_private", False),
        )
        self.token = config["node_token"]
        self.transport = ControlTransport(config["control_url"], self.token)
        self.control = self.transport.url
        if not 1 <= config.get("listen_port", 51820) <= 65535:
            raise ValueError("Invalid WireGuard listen port")
        self.state_path = self.config_path.with_suffix(self.config_path.suffix + ".state")
        lock_path = self.config_path.with_suffix(self.config_path.suffix + ".lock")
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        lock_stat = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid != os.geteuid():
            os.close(lock_fd)
            raise ValueError("Invalid ownership lock file")
        self.lock = os.fdopen(lock_fd, "a+")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            identity = hashlib.sha256(
                json.dumps(
                    {
                        "interface": self.interface,
                        "key": self.public_key,
                        "address": self.server_address,
                        "egress": config["egress_interface"],
                    },
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            self.state = (
                json.loads(private_file(self.state_path).read_text())
                if self.state_path.exists()
                else {}
            )
            if self.state and self.state.get("identity") != identity:
                raise ValueError("Configuration identity differs from owned kernel state")
            self.owned_before = bool(self.state)
            self.state.update(
                identity=identity,
                instance_id=self.state.get("instance_id", secrets.token_hex(16)),
            )
            self.ready = False
        except BaseException:
            self.lock.close()
            raise

    def journal(self):
        fd, temporary = tempfile.mkstemp(dir=self.state_path.parent, prefix=".maskproxy-state-")
        try:
            with os.fdopen(fd, "w") as output:
                json.dump(self.state, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.state_path)
            directory = os.open(self.state_path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def setup(self):
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
            raise ValueError("Enable IPv4 forwarding explicitly before starting this node")
        links = json.loads(command(["ip", "-j", "link", "show"]))
        exists = any(link["ifname"] == self.interface for link in links)
        network = ipaddress.IPv4Interface(self.server_address).network
        for link in json.loads(command(["ip", "-j", "address", "show"])):
            if link["ifname"] == self.interface:
                continue
            for address in link.get("addr_info", []):
                if address["family"] == "inet" and network.overlaps(
                    ipaddress.IPv4Interface(f"{address['local']}/{address['prefixlen']}").network
                ):
                    raise ValueError("VPN address pool overlaps another node interface")
        tables = json.loads(command(["nft", "-j", "list", "tables"]))["nftables"]
        table_exists = any(
            item.get("table", {}).get("name") == self.firewall.table for item in tables
        )
        if (exists or table_exists) and not self.owned_before:
            raise ValueError("Refusing to modify existing unowned interface/table")
        if exists and (
            command(["wg", "show", self.interface, "public-key"]).strip() != self.public_key
        ):
            raise ValueError("Owned interface has a different key; manual inspection required")
        # Claim validated, exclusively owned names before creating resources.
        self.journal()
        if table_exists:
            snapshot = self.firewall.freeze()
            reports = self.firewall.reports(self.state.get("grants", []), snapshot)
            recovered = {report["id"]: report for report in self.state.get("recovered_reports", [])}
            recovered.update({report["id"]: report for report in reports})
            self.state["recovered_reports"] = list(recovered.values())
        else:
            self.firewall.create(nat=self.config.get("nat", True))
            # Missing counters cannot justify a refund. Old reservations expire conservatively.
            self.state.setdefault("recovered_reports", [])
        self.ready = True
        self.state["grants"] = []
        self.journal()
        if not exists:
            command(["ip", "link", "add", self.interface, "type", "wireguard"])
        arguments = [
            "wg",
            "set",
            self.interface,
            "listen-port",
            str(self.config.get("listen_port", 51820)),
        ]
        if not exists:
            arguments += ["private-key", str(self.key_path)]
        command(arguments)
        command(["ip", "address", "replace", self.server_address, "dev", self.interface])
        command(["ip", "link", "set", "dev", self.interface, "mtu", "1280", "up"])

    def peers(self, peers):
        desired = {peer["public_key"]: peer["address"] for peer in peers}
        current = command(["wg", "show", self.interface, "peers"]).split()
        for key in set(current) - desired.keys():
            command(["wg", "set", self.interface, "peer", key, "remove"])
        for key, address in desired.items():
            command(
                [
                    "wg",
                    "set",
                    self.interface,
                    "peer",
                    key,
                    "allowed-ips",
                    address + "/32",
                ]
            )

    def sync(self):
        snapshot = self.firewall.freeze()
        if not self.state.get("pending"):
            reports = self.state.pop("recovered_reports", [])
            reports += self.firewall.reports(self.state.get("grants", []), snapshot)
            self.state["pending"] = {
                "request_id": secrets.token_hex(16),
                "instance_id": self.state["instance_id"],
                "public_key": self.public_key,
                "endpoint": self.config["endpoint"],
                "server_address": self.server_address,
                "dns": self.config.get("dns", "1.1.1.1"),
                "settlements": reports,
                "applied_request_id": self.state.get("applied_request_id", ""),
            }
            self.journal()
        result = self.transport.post("/api/v1/internal/vpn/sync", self.state["pending"])
        if abs(time.time() - result["server_time"]) > 2:
            # A replayed response can be old, but must still be journaled and safely settled next.
            self.state["grants"] = result["grants"]
            self.state.pop("pending")
            self.journal()
            self.firewall.install([])
            self.state["recovered_reports"] = [
                {"id": g["id"], "upload_bytes": 0, "download_bytes": 0} for g in result["grants"]
            ]
            self.state["grants"] = []
            self.journal()
            raise RuntimeError("Control clock/replayed response exceeds safe timing margin")
        applied_request = self.state["pending"]["request_id"]
        self.state["grants"] = result["grants"]
        self.state.pop("pending")
        # After this point recover counters or forfeit; never refund blindly.
        self.journal()
        self.peers(result["peers"])
        self.firewall.install(result["grants"])
        self.state["applied_request_id"] = applied_request
        self.journal()

    def close(self):
        if not self.ready:
            return
        # Freeze first; retain counters/journal for restart and exact settlement.
        self.firewall.freeze()
        # Retain the interface/session keys for restart. Frozen permits deny all data.

    def run(self):
        self.setup()
        print("WireGuard agent ready on " + self.interface, flush=True)
        while not STOP:
            try:
                self.sync()
            except (OSError, ValueError, KeyError, RuntimeError) as error:
                # No credentials or packet data in messages; no permit survives its kernel timeout.
                print(
                    type(error).__name__ + ": VPN synchronization unavailable",
                    file=sys.stderr,
                    flush=True,
                )
                self.firewall.freeze()
            deadline = time.monotonic() + 0.75
            while not STOP and time.monotonic() < deadline:
                time.sleep(0.05)


def main():
    if len(sys.argv) != 2 or os.geteuid() != 0:
        raise SystemExit("Usage as root: python agent.py /absolute/path/wireguard.json")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    agent = Agent(sys.argv[1])
    try:
        agent.run()
    finally:
        agent.close()


if __name__ == "__main__":
    main()
