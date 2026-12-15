"""Actual TLS/HTTP/process boundaries against explicit fixture servers."""

import base64
import ipaddress
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from http_fixture import Server
from maskproxy_device.errors import ClientError
from maskproxy_device.key_process import MAX_INPUT, run_bounded
from maskproxy_device.transport import MAX_BODY, ControlClient

HERE = Path(__file__).resolve().parent


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        directory = Path(cls.temporary.name)
        now = datetime.now(UTC)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Transport fixture CA")])
        ca = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, True, True, False, False), True
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA256())
        )
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Transport fixture")]))
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, False, False, False, False), True
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
            )
            .sign(ca_key, hashes.SHA256())
        )
        cls.ca_pem = ca.public_bytes(serialization.Encoding.PEM).decode()
        cls.ca, cls.ca_key = ca, ca_key
        cert_path, key_path = directory / "tls.crt", directory / "tls.key"
        cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key_path.chmod(0o600)
        cls.tls, cls.plain, cls.target = (
            Server(certificate=cert_path, key=key_path),
            Server(),
            Server(),
        )
        cls.tls_origin = f"https://127.0.0.1:{cls.tls.server_port}"
        cls.http_origin = f"http://127.0.0.1:{cls.plain.server_port}"

    @classmethod
    def tearDownClass(cls):
        for server in (cls.tls, cls.plain, cls.target):
            server.close()
        cls.temporary.cleanup()

    def setUp(self):
        for server in (self.tls, self.plain, self.target):
            server.mode = "valid"
            server.business_code = "device_already_bound"
            server.requests.clear()

    def client(self, *, timeout=6):
        return ControlClient(self.tls_origin, ca_pem=self.ca_pem, timeout=timeout)

    def error(self, code, action):
        with self.assertRaises(ClientError) as result:
            action()
        self.assertEqual(result.exception.code, code)
        self.assertNotIn("secret-sentinel", str(result.exception))
        self.assertNotIn("CERTIFICATE", str(result.exception))

    def test_verified_tls_sends_only_known_route_intent_and_json(self):
        for operation in ("challenge", "enroll", "ticket"):
            self.assertEqual(
                self.client().post(operation, {"label": "中文 label"}), {"valid": True}
            )
            path, headers, body = self.tls.requests[-1]
            self.assertEqual(path, "/api/v1/device-auth/" + operation)
            self.assertEqual(headers["X-Maskproxy-Request"], "1")
            self.assertNotIn("Cookie", headers)
            self.assertEqual(json.loads(body)["label"], "中文 label")

    def test_numeric_loopback_http_and_chunked_json(self):
        self.assertEqual(ControlClient(self.http_origin).post("challenge", {}), {"valid": True})
        self.tls.mode = "chunked"
        self.assertEqual(self.client().post("challenge", {}), {"valid": True})

    def test_unknown_tls_ca_is_rejected_without_http_fallback(self):
        self.error(
            "control_tls_failed", lambda: ControlClient(self.tls_origin).post("challenge", {})
        )
        self.assertEqual(len(self.tls.requests), 0)
        self.assertEqual(len(self.plain.requests), 0)

    def test_trusted_ca_does_not_disable_hostname_verification(self):
        origin = f"https://localhost:{self.tls.server_port}"
        self.error(
            "control_tls_failed",
            lambda: ControlClient(origin, ca_pem=self.ca_pem).post("challenge", {}),
        )
        self.assertEqual(len(self.tls.requests), 0)

    def test_redirect_never_contacts_second_origin(self):
        self.tls.mode = "redirect"
        self.tls.redirect = f"http://127.0.0.1:{self.target.server_port}/steal"
        self.error(
            "control_redirect_refused",
            lambda: self.client().post("enroll", {"proof": "secret-sentinel"}),
        )
        self.assertEqual(len(self.target.requests), 0)

    def test_proxy_environment_is_ignored(self):
        proxy = f"http://127.0.0.1:{self.target.server_port}"
        with tempfile.TemporaryDirectory() as temp:
            keylog = Path(temp) / "tls-keys"
            with patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": proxy,
                    "HTTPS_PROXY": proxy,
                    "ALL_PROXY": proxy,
                    "NO_PROXY": "",
                    "SSLKEYLOGFILE": str(keylog),
                },
            ):
                self.assertEqual(self.client().post("challenge", {}), {"valid": True})
            self.assertFalse(keylog.exists(), "TLS key logging environment was inherited")
        self.assertEqual(len(self.target.requests), 0)

    def test_malformed_json_unicode_and_depth_rejected(self):
        for mode in ("bad-json", "duplicate-json", "nan", "surrogate", "deep", "bad-utf8", "array"):
            with self.subTest(mode=mode):
                self.tls.mode = mode
                self.error("control_invalid_response", lambda: self.client().post("ticket", {}))

    def test_ambiguous_framing_truncated_encoded_and_oversized_rejected(self):
        for mode in (
            "duplicate-length",
            "negative-length",
            "large-length",
            "truncated",
            "ambiguous-length",
            "bad-transfer",
            "gzip",
            "large-close",
            "content-type",
            "duplicate-encoding",
        ):
            with self.subTest(mode=mode):
                self.tls.mode = mode
                self.error("control_invalid_response", lambda: self.client().post("ticket", {}))

    def test_known_business_error_is_safe_and_does_not_trigger_retry(self):
        self.tls.mode = "business-error"
        client = self.client()
        for count, code in enumerate(
            (
                "device_already_bound",
                "vpn_node_unavailable",
                "device_ticket_limit",
                "invalid_certificate",
            ),
            1,
        ):
            self.tls.business_code = code
            self.error(code, lambda: client.post("enroll", {}))
            self.assertFalse(client.poisoned)
            self.assertEqual(len(self.tls.requests), count)

    def test_incomplete_invalid_or_unsupported_chunk_frames_are_rejected(self):
        for mode in (
            "chunk-missing-terminator",
            "chunk-bad-delimiter",
            "chunk-missing-zero",
            "chunk-extension",
            "chunk-trailer",
            "chunk-signed-size",
            "chunk-oversize",
            "chunk-count",
            "chunk-http10",
        ):
            with self.subTest(mode=mode):
                self.tls.mode = mode
                client = self.client()
                self.error(
                    "control_invalid_response", lambda client=client: client.post("ticket", {})
                )
                self.assertTrue(client.poisoned)

    def test_unknown_server_error_never_echoes_raw_body(self):
        self.tls.mode = "unknown-error"
        self.error("control_request_rejected", lambda: self.client().post("enroll", {}))

    def test_slow_headers_body_or_worker_have_deadline_and_poison(self):
        for mode in ("slow-headers", "slow-body"):
            self.tls.mode = mode
            before = len(self.tls.requests)
            client = self.client(timeout=0.8)
            started = time.monotonic()
            self.error("control_timeout", lambda client=client: client.post("ticket", {}))
            self.assertLess(time.monotonic() - started, 2.5)
            self.assertEqual(
                len(self.tls.requests), before + 1, "Slow HTTP boundary was not reached"
            )
            self.error("control_client_unusable", lambda client=client: client.post("ticket", {}))
        worker = [sys.executable, str(HERE / "http_fixture.py"), str(os.getpid())]
        client = ControlClient(self.http_origin, timeout=0.3, _command=worker)
        self.error("control_timeout", lambda: client.post("challenge", {}))
        self.assertTrue(client.poisoned)

    def test_invalid_local_request_never_starts_network(self):
        client = self.client()
        for operation, payload in (
            ("../steal", {}),
            ("challenge", []),
            ("challenge", {"x": float("nan")}),
            ("challenge", {"x": "\ud800"}),
            ("challenge", {"x": "a" * MAX_BODY}),
        ):
            self.error(
                "invalid_control_request",
                lambda operation=operation, payload=payload: client.post(operation, payload),
            )
        self.assertEqual(len(self.tls.requests), 0)

    def test_complete_api_body_larger_than_key_worker_default_is_supported(self):
        payload = {"marker": "x" * 7700}
        self.assertGreater(
            len(json.dumps(dict(payload=payload, ca_pem=self.ca_pem, origin=self.tls_origin))),
            MAX_INPUT,
        )
        self.assertEqual(self.client().post("challenge", payload), {"valid": True})
        self.assertEqual(json.loads(self.tls.requests[0][2]), payload)

    def test_worker_eof_has_no_network_effect(self):
        command = [
            sys.executable,
            "-I",
            str(HERE / "maskproxy_device/http_worker.py"),
            str(os.getpid()),
        ]
        self.error("key_operation_failed", lambda: run_bounded(command, b"", timeout=3))
        self.assertEqual(len(self.tls.requests), 0)

    def test_explicit_ca_requires_one_valid_ca_without_raw_parser_errors(self):
        for ca in (
            "secret-sentinel",
            self.ca_pem + self.ca_pem,
            self.ca_pem.replace("CERTIFICATE", "PRIVATE KEY"),
        ):
            self.error(
                "invalid_control_request", lambda ca=ca: ControlClient(self.tls_origin, ca_pem=ca)
            )
        der = self.ca.public_bytes(serialization.Encoding.DER)
        altered = der.replace(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x03", 1)
        encoded = base64.b64encode(altered).decode()
        bad_version = (
            "-----BEGIN CERTIFICATE-----\n"
            + "\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64))
            + "\n-----END CERTIFICATE-----\n"
        )
        self.error(
            "invalid_control_request", lambda: ControlClient(self.tls_origin, ca_pem=bad_version)
        )
        self.assertEqual(len(self.tls.requests), 0)

    def test_concurrent_request_is_refused_before_network(self):
        client = self.client()
        client.lock.acquire()
        try:
            self.error("control_busy", lambda: client.post("challenge", {}))
        finally:
            client.lock.release()
        self.assertEqual(len(self.tls.requests), 0)

    def test_interrupted_request_remains_uncertain_and_cannot_be_reused(self):
        client = self.client()
        with patch(
            "maskproxy_device.transport.run_bounded", side_effect=KeyboardInterrupt
        ) as worker:
            with self.assertRaises(KeyboardInterrupt):
                client.post("enroll", {})
            self.assertTrue(client.poisoned)
            self.error("control_client_unusable", lambda: client.post("enroll", {}))
            self.assertEqual(worker.call_count, 1)

    def test_safe_http_error_mapping_preserves_exact_pending_worker_owner(self):
        from maskproxy_device.key_process import BoundedWorker

        owner = BoundedWorker()
        original = ClientError("key_operation_timeout", "Owned fixture timeout")
        original.cleanup_owner = owner
        client = self.client()
        with patch("maskproxy_device.transport.run_bounded", side_effect=original) as worker:
            with self.assertRaises(ClientError) as result:
                client.post("challenge", {})
            self.assertEqual(result.exception.code, "control_timeout")
            self.assertIs(result.exception.cleanup_owner, owner)
            self.assertTrue(client.poisoned)
            self.error("control_client_unusable", lambda: client.post("challenge", {}))
            self.assertEqual(worker.call_count, 1)
        self.assertEqual(len(self.tls.requests), 0)


if __name__ == "__main__":
    unittest.main()
