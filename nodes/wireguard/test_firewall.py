"""Exercise nftables syntax and kernel timed sets inside a disposable namespace."""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from firewall import Firewall, command


def child():
    firewall = Firewall("mpwg0", "eth0", "10.77.0.0/24", True)
    firewall.create(nat=True)
    grant = {
        "id": secrets.token_hex(16),
        "user_id": "1",
        "bytes": 1024,
        "rate_limit_kbps": 32,
        "deadline": time.time() + 30,
        "peers": [{"address": "10.77.0.2"}],
    }
    firewall.install([grant])
    snapshot = firewall.freeze()
    report = firewall.reports([grant], snapshot)[0]
    assert report["upload_bytes"] == report["download_bytes"] == 0
    # Initialize an unreferenced retired grant with known nonzero counters;
    # atomic rotation must retain these values instead of recreating the objects.
    retired = dict(grant, id=secrets.token_hex(16))
    identity = retired["id"]
    firewall.apply(
        f"add quota inet {firewall.table} q_{identity} {{ 1024 bytes; }}\n"
        f"add counter inet {firewall.table} u_{identity} {{ packets 2 bytes 321; }}\n"
        f"add counter inet {firewall.table} d_{identity} {{ packets 3 bytes 456; }}\n"
    )
    before = command(["nft", "list", "tables"])
    firewall.quiesce()
    assert command(["nft", "list", "tables"]) == before, "Owner fence table leaked"
    frozen = firewall.snapshot()
    firewall.install([grant], retain=[identity], snapshot=frozen)
    firewall.quiesce()
    saved = firewall.reports([retired], firewall.snapshot())[0]
    assert saved["upload_bytes"] == 321 and saved["download_bytes"] == 456
    firewall.install([grant])
    time.sleep(3.3)
    value = json.loads(command(["nft", "-j", "list", "set", "inet", firewall.table, "active"]))
    active = next(item["set"] for item in value["nftables"] if "set" in item)
    assert not active.get("elem"), active
    firewall.remove()


@unittest.skipUnless(sys.platform == "linux", "Linux ownership/locking semantics required")
class AgentOwnershipTests(unittest.TestCase):
    def setUp(self):
        from agent import Agent

        self.agent_type = Agent
        self.directory = tempfile.TemporaryDirectory(prefix="maskproxy-agent-owner-")
        self.addCleanup(self.directory.cleanup)
        folder = Path(self.directory.name)
        key = folder / "server.key"
        key.write_text(command(["wg", "genkey"]))
        key.chmod(0o600)
        self.config = folder / "agent.json"
        self.config.write_text(
            json.dumps(
                {
                    "private_key_file": str(key),
                    "egress_interface": "eth0",
                    "control_url": "http://127.0.0.1:8080",
                    "node_token": "x" * 64,
                }
            )
        )
        self.config.chmod(0o600)

    def test_exclusive_lock_and_durable_private_identity_journal(self):
        first = self.agent_type(self.config)
        self.addCleanup(first.lock.close)
        first.journal()
        self.assertEqual(first.state_path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(BlockingIOError):
            self.agent_type(self.config)
        first.lock.close()
        second = self.agent_type(self.config)
        self.addCleanup(second.lock.close)
        self.assertEqual(second.state["instance_id"], first.state["instance_id"])
        self.assertEqual(second.public_key, first.public_key)

    def test_lock_symlink_never_changes_an_unrelated_file(self):
        target = self.config.parent / "unrelated"
        target.write_text("unchanged")
        target.chmod(0o600)
        self.config.with_suffix(".json.lock").symlink_to(target)
        with self.assertRaises(OSError):
            self.agent_type(self.config)
        self.assertEqual(target.read_text(), "unchanged")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)


class FirewallTests(unittest.TestCase):
    @unittest.skipUnless(
        sys.platform == "linux" and os.geteuid() == 0, "Linux CAP_NET_ADMIN required"
    )
    def test_real_nft_quota_limit_and_expiring_permit_objects(self):
        name = "mpft-" + secrets.token_hex(4)
        command(["ip", "netns", "add", name])
        try:
            subprocess.run(
                [
                    "ip",
                    "netns",
                    "exec",
                    name,
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--child",
                ],
                check=True,
                timeout=30,
            )
        finally:
            command(["ip", "netns", "del", name])


if __name__ == "__main__":
    if "--child" in sys.argv:
        child()
    else:
        unittest.main(verbosity=2)
