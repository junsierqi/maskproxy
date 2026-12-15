import base64
import importlib.util
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import skipUnless
from unittest.mock import patch

from django.test import Client, LiveServerTestCase, SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from control.models import ProxyNode, VpnNode, VpnSyncReceipt
from control.node_service import heartbeat_proxy, runtime_status
from control.security import ApiError
from control.vpn_service import sync_node

NODE = Path(__file__).resolve().parents[3] / "build/linux/backend/maskproxy-node"
ROOT = Path(__file__).resolve().parents[3]


class RuntimeTests(TestCase):
    def setUp(self):
        self.key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.instance = secrets.token_hex(16)

    def sync(self, **changes):
        data = dict(
            request_id=secrets.token_hex(16),
            instance_id=self.instance,
            public_key=self.key,
            endpoint="vpn.example.com:51820",
            server_address="10.77.0.1/24",
            dns="1.1.1.1",
            settlements=[],
        )
        data.update(changes)
        return data["request_id"], sync_node(data)

    def test_contact_without_applied_policy_is_not_ready_and_stale_contact_expires(self):
        request, _ = self.sync()
        self.assertFalse(runtime_status()["vpn"]["online"])
        self.sync(applied_request_id=request)
        self.assertTrue(runtime_status()["vpn"]["online"])
        VpnNode.objects.update(updated_at=timezone.now() - timedelta(seconds=9))
        self.assertFalse(runtime_status()["vpn"]["online"])

    def test_duplicate_ack_cannot_extend_readiness_but_new_applied_request_can(self):
        first, _ = self.sync()
        second, _ = self.sync(applied_request_id=first)
        VpnNode.objects.update(ready_at=timezone.now() - timedelta(seconds=9))
        self.sync(applied_request_id=first)
        self.assertFalse(runtime_status()["vpn"]["online"])
        self.sync(applied_request_id=second)
        self.assertTrue(runtime_status()["vpn"]["online"])

    def test_old_unknown_or_different_key_acknowledgement_cannot_fake_ready(self):
        first, _ = self.sync()
        VpnSyncReceipt.objects.filter(pk=first).update(
            created_at=timezone.now() - timedelta(seconds=6)
        )
        self.sync(applied_request_id=first)
        self.assertFalse(runtime_status()["vpn"]["online"])
        self.sync(applied_request_id="a" * 32)
        self.assertFalse(runtime_status()["vpn"]["online"])
        fresh, _ = self.sync()
        self.key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.sync(applied_request_id=fresh)
        self.assertFalse(runtime_status()["vpn"]["online"])

    def test_proxy_heartbeat_validation_liveness_and_no_remote_cleartext_claim(self):
        self.assertFalse(runtime_status()["proxy"]["online"])
        heartbeat_proxy(dict(endpoint="127.0.0.1:1080", transport="loopback"))
        self.assertTrue(runtime_status()["proxy"]["online"])
        for invalid in (
            dict(endpoint="proxy.example.com:1080", transport="loopback"),
            dict(endpoint="127.0.0.1:99999", transport="loopback"),
            dict(endpoint="127.0.0.1:1080\n", transport="loopback"),
        ):
            with self.assertRaises(ApiError):
                heartbeat_proxy(invalid)
        heartbeat_proxy(dict(endpoint="proxy.example.com:4433", transport="tls_tunnel"))
        self.assertEqual(runtime_status()["proxy"]["transport"], "tls_tunnel")
        ProxyNode.objects.update(updated_at=timezone.now() - timedelta(seconds=9))
        self.assertFalse(runtime_status()["proxy"]["online"])

    @override_settings(NODE_TOKEN="isolated-runtime-secret-at-least-32-characters")
    def test_heartbeat_requires_node_secret_and_health_reflects_runtime(self):
        client = Client()
        path = "/api/v1/internal/proxy/heartbeat"
        data = json.dumps(dict(endpoint="127.0.0.1:1080", transport="loopback"))
        intent = dict(HTTP_X_MASKPROXY_REQUEST="1")
        self.assertEqual(
            client.post(path, data, content_type="application/json", **intent).status_code, 403
        )
        intent["HTTP_AUTHORIZATION"] = "Bearer isolated-runtime-secret-at-least-32-characters"
        self.assertEqual(
            client.post(path, data, content_type="application/json", **intent).status_code, 200
        )
        self.assertTrue(client.get("/api/v1/health").json()["capabilities"]["proxy"])
        intent["HTTP_AUTHORIZATION"] = "Bearer 非法"
        self.assertEqual(
            client.post(path, data, content_type="application/json", **intent).status_code, 403
        )
        self.assertEqual(client.get("/api/v1/nodes").status_code, 401)


@skipUnless(
    sys.platform == "linux" and NODE.is_file(), "Requires the built native Linux Proxy node"
)
@override_settings(
    NODE_TOKEN="isolated-live-node-secret-at-least-32-characters", STATIC_URL="/static/"
)
class NativeProxyLivenessTests(LiveServerTestCase):
    def test_actual_node_heartbeat_appears_and_expires_after_process_stops(self):
        with tempfile.TemporaryDirectory(prefix="maskproxy-heartbeat-") as folder:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            path = Path(folder) / "node.json"
            path.write_text(
                json.dumps(
                    dict(
                        port=port,
                        control_url=self.live_server_url,
                        node_token="isolated-live-node-secret-at-least-32-characters",
                    )
                )
            )
            path.chmod(0o600)
            process = subprocess.Popen(
                [str(NODE), str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and not runtime_status()["proxy"]["online"]:
                    self.assertIsNone(process.poll(), "Native node exited before heartbeat")
                    time.sleep(0.1)
                self.assertTrue(runtime_status()["proxy"]["online"])
                self.assertEqual(runtime_status()["proxy"]["endpoint"], f"127.0.0.1:{port}")
                process.terminate()
                process.wait(timeout=10)
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and runtime_status()["proxy"]["online"]:
                    time.sleep(0.1)
                self.assertFalse(runtime_status()["proxy"]["online"])
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=10)


class PrivateSetupTests(SimpleTestCase):
    def test_config_creation_matches_secrets_and_refuses_overwrite_or_remote_cleartext(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary) / "nodes"
            args = [
                sys.executable,
                str(ROOT / "scripts/configure_nodes.py"),
                "--output",
                str(folder),
                "--data-dir",
                str(Path(temporary) / "persistent"),
            ]
            result = subprocess.run(args, check=True, capture_output=True, text=True)
            proxy = json.loads((folder / "proxy.json").read_text())
            token = proxy["node_token"]
            self.assertEqual(len(token), 64)
            self.assertIn("MASKPROXY_NODE_TOKEN=" + token, (folder / "manager.env").read_text())
            self.assertNotIn(token, result.stdout)
            self.assertIn(
                "MASKPROXY_DATA_DIR=" + str((Path(temporary) / "persistent").resolve()),
                (folder / "manager.env").read_text(),
            )
            repeat = subprocess.run(args, capture_output=True, text=True)
            self.assertNotEqual(repeat.returncode, 0)
            self.assertEqual(json.loads((folder / "proxy.json").read_text())["node_token"], token)
            if os.name != "nt":
                self.assertEqual((folder / "proxy.json").stat().st_mode & 0o777, 0o600)
            other = Path(temporary) / "invalid"
            invalid = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/configure_nodes.py"),
                    "--output",
                    str(other),
                    "--proxy-endpoint",
                    "proxy.example.com:4433",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(invalid.returncode, 0)
            self.assertFalse(other.exists())

    def test_data_directory_holds_database_and_secret_without_source_tree_writes(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary) / "persistent"
            env = {
                key: value for key, value in os.environ.items() if not key.startswith("MASKPROXY_")
            }
            env["MASKPROXY_DATA_DIR"] = str(folder)
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "manager/manage.py"),
                    "shell",
                    "-c",
                    "from django.conf import settings; "
                    "assert str(settings.DATA_DIR) == " + repr(str(folder.resolve())) + "; "
                    "assert settings.DATABASES['default']['NAME'] == "
                    + repr(str(folder.resolve() / "control.sqlite3")),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            secret = folder / "control.secret-key"
            self.assertGreaterEqual(len(secret.read_text()), 48)
            if os.name != "nt":
                self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
                self.assertEqual(secret.stat().st_mode & 0o777, 0o600)

    def test_env_file_is_literal_bounded_and_preserves_explicit_process_environment(self):
        spec = importlib.util.spec_from_file_location(
            "maskproxy_manage_cli", ROOT / "manager/manage.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manager.env"
            path.write_text("MASKPROXY_NODE_TOKEN=from-file\nMASKPROXY_COOKIE_SECURE=1\n")
            path.chmod(0o600)
            with patch.dict(os.environ, {"MASKPROXY_NODE_TOKEN": "explicit"}, clear=True):
                module.load_environment(path)
                self.assertEqual(os.environ["MASKPROXY_NODE_TOKEN"], "explicit")
                self.assertEqual(os.environ["MASKPROXY_COOKIE_SECURE"], "1")
            path.write_text("PYTHONPATH=untrusted\n")
            with self.assertRaises(ValueError):
                module.load_environment(path)
            path.write_text("x" * 8193)
            with self.assertRaises(ValueError):
                module.load_environment(path)
