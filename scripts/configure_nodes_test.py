"""Real private configuration generation and rejection boundaries, no network mutation."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="maskproxy-config-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.pki = self.directory / "pki"
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "manager/manage.py"),
                "init_openvpn_pki",
                "--directory",
                str(self.pki),
            ],
            env={**os.environ, "MASKPROXY_DATA_DIR": str(self.directory / "data")},
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def generate(self, *options):
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/configure_nodes.py"),
                "--output",
                str(self.directory / "node"),
                *map(str, options),
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_proxy_tls_preserves_source_and_refuses_overwrite(self):
        result = self.generate("--proxy-endpoint", "proxy.example.com:4433", "--proxy-tls")
        self.assertEqual(result.returncode, 0, result.stderr)
        node = self.directory / "node"
        config = json.loads((node / "proxy.json").read_text())
        self.assertTrue(config["proxy_protocol"])
        self.assertTrue(config["tls_terminated"])
        self.assertEqual(config["host"], "127.0.0.1")
        before = (node / "manager.env").read_bytes()
        self.assertNotIn(config["node_token"], result.stdout)
        self.assertNotEqual(self.generate().returncode, 0)
        self.assertEqual(before, (node / "manager.env").read_bytes())
        if os.name != "nt":
            self.assertEqual((node / "proxy.json").stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "Linux native VPN configuration")
    def test_openvpn_server_files_and_original_signing_directory(self):
        result = self.generate(
            "--vpn-endpoint",
            "vpn.example.com:1194",
            "--egress",
            "eth0",
            "--pki-dir",
            self.pki,
            "--vpn-protocol",
            "tcp",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        node = self.directory / "node"
        config = json.loads((node / "openvpn.json").read_text())
        self.assertEqual(config["interface"], "mpov0")
        self.assertEqual(config["protocol"], "tcp")
        for name in ("ca.crt", "server.crt", "server.key"):
            self.assertEqual((node / name).read_bytes(), (self.pki / name).read_bytes())
            self.assertEqual((node / name).stat().st_mode & 0o777, 0o600)
        self.assertFalse((node / "ca.key").exists())
        self.assertFalse((node / "wireguard.json").exists())
        self.assertIn(
            "MASKPROXY_OPENVPN_PKI_DIR=" + str(self.pki), (node / "manager.env").read_text()
        )

    def test_invalid_remote_cleartext_and_missing_pki_leave_no_output(self):
        self.assertNotEqual(
            self.generate("--proxy-endpoint", "proxy.example.com:4433").returncode, 0
        )
        self.assertNotEqual(
            self.generate("--vpn-endpoint", "vpn.example.com:1194", "--egress", "eth0").returncode,
            0,
        )
        self.assertFalse((self.directory / "node").exists())

    @unittest.skipIf(os.name == "nt", "Linux private file validation")
    def test_mismatched_key_and_public_permissions_rejected_before_output(self):
        options = (
            "--vpn-endpoint",
            "vpn.example.com:1194",
            "--egress",
            "eth0",
            "--pki-dir",
            self.pki,
        )
        key = self.pki / "server.key"
        original = key.read_bytes()
        key.write_bytes((self.pki / "ca.key").read_bytes())
        self.assertNotEqual(self.generate(*options).returncode, 0)
        key.write_bytes(original)
        key.chmod(0o644)
        self.assertNotEqual(self.generate(*options).returncode, 0)
        self.assertFalse((self.directory / "node").exists())

    @unittest.skipUnless(
        sys.platform == "linux" and os.geteuid() == 0, "Linux root service ownership"
    )
    def test_service_user_retains_ca_while_root_node_gets_server_identity_only(self):
        import pwd

        service = pwd.getpwnam("nobody")
        proxy = pwd.getpwnam("daemon")
        for path in [*self.pki.iterdir(), self.pki]:
            os.chown(path, service.pw_uid, service.pw_gid)
        result = self.generate(
            "--vpn-endpoint",
            "vpn.example.com:1194",
            "--egress",
            "eth0",
            "--pki-dir",
            self.pki,
            "--service-user",
            service.pw_name,
            "--proxy-user",
            proxy.pw_name,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        node = self.directory / "node"
        self.assertEqual((node / "proxy.json").stat().st_uid, proxy.pw_uid)
        self.assertEqual((node / "server.key").stat().st_uid, 0)
        self.assertEqual((node / "manager.env").stat().st_uid, 0)
        self.assertEqual(node.stat().st_gid, service.pw_gid)
        self.assertEqual(node.stat().st_mode & 0o777, 0o750)
        self.assertEqual((self.pki / "ca.key").stat().st_uid, service.pw_uid)
        self.assertFalse((node / "ca.key").exists())
        self.directory.chmod(0o711)  # Permit fixture traversal, not access to private children.
        data = self.directory / "management-data"
        data.mkdir(mode=0o700)
        database = data / "control.sqlite3"
        database.write_bytes(b"private database fixture")
        database.chmod(0o600)
        for path in (database, data):
            os.chown(path, service.pw_uid, service.pw_gid)
        checker = (
            "import json,sys;from pathlib import Path;"
            "cases=json.loads(sys.argv[1]);"
            "\nfor path,expected in cases:\n"
            " try:\n"
            "  with open(path,'rb') as source:source.read(1)\n"
            "  actual=True\n"
            " except PermissionError:actual=False\n"
            " assert actual==expected,'Unexpected file access: '+Path(path).name\n"
        )
        common_denied = [(str(node / name), False) for name in ("manager.env", "server.key")]
        cases = (
            (
                proxy,
                [
                    (str(node / "proxy.json"), True),
                    (str(self.pki / "ca.key"), False),
                    (str(database), False),
                ],
            ),
            (
                service,
                [
                    (str(self.pki / "ca.key"), True),
                    (str(database), True),
                    (str(node / "proxy.json"), False),
                ],
            ),
        )
        for account, permissions in cases:
            result = subprocess.run(
                ["/usr/bin/python3", "-c", checker, json.dumps(permissions + common_denied)],
                user=account.pw_uid,
                group=service.pw_gid,
                extra_groups=[],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(
        sys.platform == "linux" and os.geteuid() == 0, "Linux root service identity validation"
    )
    def test_missing_same_root_or_unknown_service_identities_leave_no_output(self):
        options = (
            ("--service-user", "nobody"),
            ("--proxy-user", "daemon"),
            ("--service-user", "nobody", "--proxy-user", "nobody"),
            ("--service-user", "root", "--proxy-user", "daemon"),
            ("--service-user", "nobody", "--proxy-user", "root"),
            ("--service-user", "nobody", "--proxy-user", "maskproxy-missing-fixture"),
        )
        for arguments in options:
            with self.subTest(arguments=arguments):
                result = self.generate(*arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Configuration failed:", result.stderr)
                self.assertFalse((self.directory / "node").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
