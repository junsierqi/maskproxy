"""Real local HTTP transport boundaries using fake credentials, no privileged networking."""

import http.server
import json
import threading
import time
import unittest
import urllib.error
from unittest.mock import patch

from node_http import MAX_CONTROL_RESPONSE, ControlTransport, control_origin

TOKEN = "isolated-test-token-" + "x" * 45


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append(self.path)
        if self.path.startswith("/redirect/"):
            self.send_response(int(self.path.rsplit("/", 1)[1]))
            self.send_header("Location", self.server.redirect_target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path in ("/large", "/unknown-large"):
            body = json.dumps({"padding": "x" * (MAX_CONTROL_RESPONSE + 1)}).encode()
        elif self.path == "/truncated":
            body = b'{"ok":true}'
        elif self.path == "/array":
            body = b"[]"
        else:
            body = json.dumps(
                {
                    "ok": True,
                    "authenticated": self.headers.get("Authorization") == "Bearer " + TOKEN,
                }
            ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if self.path != "/unknown-large":
            self.send_header(
                "Content-Length", str(len(body) + (100 if self.path == "/truncated" else 0))
            )
        self.end_headers()
        try:
            if self.path == "/slow":
                for value in body:
                    self.wfile.write(bytes([value]))
                    self.wfile.flush()
                    time.sleep(0.15)
            else:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass  # Expected when the client rejects size or deadline.


class ControlHttpTests(unittest.TestCase):
    def server(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.addCleanup(close)
        return server

    def test_valid_origins_and_canonical_trailing_slash(self):
        for value in (
            "http://localhost:8080/",
            "http://127.0.0.1:8080",
            "http://[::1]:8080/",
            "https://control.example.com",
            "https://[2001:db8::1]:8443/",
        ):
            with self.subTest(origin=value):
                self.assertEqual(control_origin(value), value.rstrip("/"))

    def test_invalid_authorities_paths_ports_and_plaintext_remote_rejected(self):
        for value in (
            "http://127.0.0.1:8080@remote.invalid:8080",
            "http://user@localhost:8080",
            "http://@localhost:8080",
            "http://localhost.evil:8080",
            "http://10.20.11.99:8080",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:abc",
            "http://localhost:8080/api",
            "http://localhost:8080?",
            "http://localhost:8080#",
            "http://localhost:\n8080",
            " http://localhost:8080",
            "file:///etc/passwd",
            "http://[invalid]:8080",
            "https://",
            "http://localhost:8080//",
        ):
            with self.subTest(origin=value), self.assertRaises(ValueError):
                ControlTransport(value, TOKEN)

    def test_invalid_header_token_rejected_without_network(self):
        for token in (
            "short",
            "x" * 513,
            "x" * 32 + "\r\nInjected: yes",
            "x" * 32 + " ",
            "密" * 32,
        ):
            with self.subTest(length=len(token)), self.assertRaises(ValueError):
                ControlTransport("http://localhost:8080", token)

    def test_actual_localhost_post_uses_same_origin_and_authentication(self):
        server = self.server()
        control = ControlTransport(f"http://localhost:{server.server_port}/", TOKEN)
        self.assertEqual(control.post("/normal", {}), {"ok": True, "authenticated": True})
        self.assertEqual(server.requests, ["/normal"])

    def test_redirect_cannot_forward_private_header_to_second_origin(self):
        target, source = self.server(), self.server()
        source.redirect_target = f"http://127.0.0.1:{target.server_port}/unrelated"
        control = ControlTransport(f"http://127.0.0.1:{source.server_port}", TOKEN)
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status), self.assertRaises(urllib.error.HTTPError) as raised:
                control.post(f"/redirect/{status}", {})
            self.assertEqual(raised.exception.code, status)
        self.assertEqual(target.requests, [])

    def test_truncated_valid_json_is_not_a_complete_response(self):
        server = self.server()
        control = ControlTransport(f"http://127.0.0.1:{server.server_port}", TOKEN)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            control.post("/truncated", {})

    def test_successful_connection_setup_does_not_use_body_transfer_deadline(self):
        server = self.server()
        control = ControlTransport(f"http://127.0.0.1:{server.server_port}", TOKEN)
        original_open = control.opener.open

        def delayed_open(*args, **kwargs):
            time.sleep(0.3)  # Fixture: successful address fallback before response headers.
            return original_open(*args, **kwargs)

        with (
            patch("node_http.CONTROL_TIMEOUT", 0.2),
            patch.object(control.opener, "open", side_effect=delayed_open),
        ):
            self.assertEqual(control.post("/normal", {})["authenticated"], True)

    def test_announced_and_unannounced_oversized_bodies_rejected(self):
        server = self.server()
        control = ControlTransport(f"http://127.0.0.1:{server.server_port}", TOKEN)
        for path in ("/large", "/unknown-large"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "too large"):
                control.post(path, {})

    def test_slow_progressing_body_exceeds_deadline_without_hanging_forever(self):
        server = self.server()
        control = ControlTransport(f"http://127.0.0.1:{server.server_port}", TOKEN)
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            control.post("/slow", {})
        self.assertLess(time.monotonic() - started, 5)

    def test_nonobject_control_response_is_not_success(self):
        server = self.server()
        control = ControlTransport(f"http://127.0.0.1:{server.server_port}", TOKEN)
        with self.assertRaisesRegex(ValueError, "JSON object"):
            control.post("/array", {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
