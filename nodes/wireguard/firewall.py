"""Owned nftables policy; no global ruleset flush and no host default-route changes."""

import ipaddress
import json
import re
import secrets
import subprocess
import time


def command(args, *, text=None):
    result = subprocess.run(
        args, input=text, text=True, capture_output=True, timeout=10, check=False
    )
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr.strip()}")
    return result.stdout


class Firewall:
    def __init__(self, interface, egress, network, allow_private=False):
        if not re.fullmatch(r"mp(?:wg|ov)[0-9]{1,2}", interface):
            raise ValueError("Owned VPN interface must be mpwg0..99 or mpov0..99")
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", egress) or interface == egress:
            raise ValueError("Invalid explicit egress interface")
        self.interface, self.egress = interface, egress
        self.network = str(ipaddress.IPv4Network(network))
        self.table = "maskproxy_" + interface
        self.allow_private = allow_private

    def apply(self, script):
        return command(["nft", "-f", "-"], text=script)

    def snapshot(self):
        return json.loads(command(["nft", "-j", "list", "table", "inet", self.table]))["nftables"]

    def create(self, nat=True):
        table = self.table
        self.apply(
            f"add table inet {table}\n"
            f"add set inet {table} active {{ type ipv4_addr; flags timeout; timeout 3s; }}\n"
            + "".join(
                f"add chain inet {table} {hook} "
                f"{{ type filter hook {hook} priority -50; policy accept; }}\n"
                for hook in ("input", "output", "forward")
            )
            + f'add rule inet {table} input iifname "{self.interface}" drop\n'
            + f'add rule inet {table} output oifname "{self.interface}" drop\n'
            + f'add rule inet {table} forward iifname "{self.interface}" drop\n'
            + f'add rule inet {table} forward oifname "{self.interface}" drop\n'
            + (
                f"add chain inet {table} nat "
                "{ type nat hook postrouting priority srcnat; policy accept; }\n"
                f"add rule inet {table} nat ip saddr {self.network} "
                f'iifname "{self.interface}" oifname "{self.egress}" masquerade\n'
                if nat
                else ""
            )
        )

    def freeze(self):
        self.apply(f"flush set inet {self.table} active\n")
        return self.snapshot()

    def quiesce(self):
        """Fence retired rule readers without interrupting current forwarding.

        The one-shot nft process closes its netlink socket on exit. Kernel
        owner-table cleanup unlinks its empty table and synchronizes RCU before
        returning. A timer or ordinary counter dump cannot provide this fence.
        Unsupported owner tables fail the command; callers must fail closed.
        """
        name = self.table + "_fence_" + secrets.token_hex(8)
        self.apply(f"create table inet {name} {{ flags owner; }}\n")

    def reports(self, grants, snapshot):
        counters = {
            item["counter"]["name"]: item["counter"].get("bytes", 0)
            for item in snapshot
            if "counter" in item
        }
        quotas = {
            item["quota"]["name"]: item["quota"].get("used", 0)
            for item in snapshot
            if "quota" in item
        }
        reports = []
        for grant in grants:
            lease = grant["id"]
            up, down = counters.get("u_" + lease, 0), counters.get("d_" + lease, 0)
            uncertain = 0
            if quotas.get("q_" + lease, 0) >= grant["bytes"]:
                # A whole IP packet cannot consume only a fractional final budget.
                uncertain = max(0, grant["bytes"] - up - down)
            reports.append(
                {
                    "id": lease,
                    "upload_bytes": up,
                    "download_bytes": down,
                    "unconfirmed_bytes": uncertain,
                }
            )
        return reports

    def install(self, grants, *, retain=(), snapshot=None):
        table = self.table
        retained = set(retain)
        if any(not re.fullmatch(r"[a-f0-9]{32}", value) for value in retained):
            raise ValueError("Invalid retained grant identity")
        if retained.intersection(grant["id"] for grant in grants):
            raise ValueError("A retained quota must never be recreated")
        objects = self.snapshot() if snapshot is None else snapshot
        limits = {item["limit"]["name"] for item in objects if "limit" in item}
        script = f"flush chain inet {table} forward\nflush set inet {table} active\n"
        for item in objects:
            for kind in ("quota", "counter"):
                if kind in item and item[kind]["name"][2:] not in retained:
                    script += f"delete {kind} inet {table} {item[kind]['name']}\n"
        script += (
            f'add rule inet {table} forward iifname "{self.interface}" '
            f'oifname "{self.interface}" drop\n'
        )
        if not self.allow_private:
            ranges = (
                "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, "
                "169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 192.0.0.0/24, "
                "192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 }"
            )
            script += (
                f'add rule inet {table} forward iifname "{self.interface}" ip daddr {ranges} drop\n'
            )
        needed_limits = set()
        installed = set()
        for grant in grants:
            lease, user = grant["id"], grant["user_id"]
            if not re.fullmatch(r"[a-f0-9]{32}", lease) or not re.fullmatch(r"[0-9]+", user):
                raise ValueError("Invalid grant identity")
            amount, rate = grant["bytes"], grant["rate_limit_kbps"] * 125
            if (
                type(amount) is not int
                or not 0 < amount <= 1024 * 1024
                or not 1 <= rate <= 1250000000
            ):
                raise ValueError("Invalid grant budget/rate")
            ttl = min(3000, int((grant["deadline"] - time.time() - 2) * 1000))
            if ttl <= 0:
                continue
            installed.add(lease)
            limiter = f"r_{user}_{rate}"
            needed_limits.add(limiter)
            if limiter not in limits:
                script += (
                    f"add limit inet {table} {limiter} "
                    f"{{ rate {rate} bytes/second burst 1500 bytes; }}\n"
                )
                limits.add(limiter)
            script += (
                f"add quota inet {table} q_{lease} {{ {amount} bytes; }}\n"
                f"add counter inet {table} u_{lease}\nadd counter inet {table} d_{lease}\n"
            )
            for peer in grant["peers"]:
                address = str(ipaddress.IPv4Address(peer["address"]))
                if ipaddress.IPv4Address(address) not in ipaddress.IPv4Network(self.network):
                    raise ValueError("Peer address outside VPN network")
                script += f"add element inet {table} active {{ {address} timeout {ttl}ms }}\n"
                prefix = f"add rule inet {table} forward "
                budget = f'limit name "{limiter}" quota name "q_{lease}"'
                script += (
                    prefix + f'iifname "{self.interface}" oifname "{self.egress}" '
                    f"ip saddr {address} ip saddr @active {budget} "
                    f'counter name "u_{lease}" accept\n'
                )
                script += (
                    prefix + f'iifname "{self.egress}" oifname "{self.interface}" '
                    f"ip daddr {address} ip daddr @active ct state established,related "
                    f'{budget} counter name "d_{lease}" accept\n'
                )
        for limiter in limits - needed_limits:
            script += f"delete limit inet {table} {limiter}\n"
        script += f'add rule inet {table} forward iifname "{self.interface}" drop\n'
        script += f'add rule inet {table} forward oifname "{self.interface}" drop\n'
        self.apply(script)
        return installed

    def remove(self):
        self.apply(f"delete table inet {self.table}\n")
