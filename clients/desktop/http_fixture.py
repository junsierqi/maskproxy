"""Hostile HTTP fixture endpoints, not management-service or VPN acceptance."""

import json
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_POST(self):
        try:
            self.respond()
        except (OSError, ConnectionError):
            pass  # Expected client cancellation/timeout, no raw secret logs.

    def respond(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.requests.append((self.path, dict(self.headers), body))
        mode = self.server.mode
        if mode == "chunk-http10":
            self.protocol_version = "HTTP/1.0"
        payload, status, headers = b'{"valid":true}', 200, []
        if mode == "redirect":
            status = 302
            headers.append(("Location", self.server.redirect))
        elif mode == "slow-headers":
            time.sleep(1.5)
        elif mode == "bad-json":
            payload = b"secret-sentinel not-json"
        elif mode == "duplicate-json":
            payload = b'{"valid":true,"valid":false}'
        elif mode == "nan":
            payload = b'{"value":NaN}'
        elif mode == "surrogate":
            payload = b'{"value":"\\ud800"}'
        elif mode == "deep":
            payload = b'{"value":' + b"[" * 40 + b"0" + b"]" * 40 + b"}"
        elif mode == "bad-utf8":
            payload = b'{"value":"\xff"}'
        elif mode == "array":
            payload = b"[]"
        elif mode == "large-close":
            payload = b"x" * 8193
        elif mode in ("business-error", "unknown-error", "html-error"):
            status = 409
            code = self.server.business_code if mode == "business-error" else "secret-sentinel"
            payload = json.dumps({"error": {"code": code, "message": "secret-sentinel"}}).encode()
        if mode == "content-type":
            content_type = "text/html"
        else:
            content_type = "application/json; charset=utf-8"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Connection", "close")
        for key, value in headers:
            self.send_header(key, value)
        if mode == "duplicate-length":
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Length", str(len(payload)))
        elif mode == "negative-length":
            self.send_header("Content-Length", "-1")
        elif mode == "large-length":
            self.send_header("Content-Length", "8193")
        elif mode == "truncated":
            self.send_header("Content-Length", "100")
        elif mode == "slow-body":
            self.send_header("Content-Length", "100")
        elif mode in ("chunked", "ambiguous-length", "bad-transfer") or mode.startswith("chunk-"):
            self.send_header("Transfer-Encoding", "gzip" if mode == "bad-transfer" else "chunked")
            if mode == "ambiguous-length":
                self.send_header("Content-Length", str(len(payload)))
        elif mode != "large-close":
            self.send_header("Content-Length", str(len(payload)))
        if mode == "gzip":
            self.send_header("Content-Encoding", "gzip")
        elif mode == "duplicate-encoding":
            self.send_header("Content-Encoding", "identity")
            self.send_header("Content-Encoding", "identity")
        self.end_headers()
        if mode == "slow-body":
            for _ in range(100):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.05)
        elif mode in ("chunked", "chunk-http10"):
            self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n")
        elif mode.startswith("chunk-"):
            prefix = f"{len(payload):x}\r\n".encode()
            if mode == "chunk-missing-terminator":
                self.wfile.write(prefix + payload + b"\r\n0\r\n")
            elif mode == "chunk-bad-delimiter":
                self.wfile.write(prefix + payload + b"XX0\r\n\r\n")
            elif mode == "chunk-missing-zero":
                self.wfile.write(prefix + payload + b"\r\n")
            elif mode == "chunk-extension":
                self.wfile.write(
                    f"{len(payload):x};extra=1\r\n".encode() + payload + b"\r\n0\r\n\r\n"
                )
            elif mode == "chunk-trailer":
                self.wfile.write(prefix + payload + b"\r\n0\r\nExtra: 1\r\n\r\n")
            elif mode == "chunk-signed-size":
                self.wfile.write(b"+" + prefix + payload + b"\r\n0\r\n\r\n")
            elif mode == "chunk-oversize":
                self.wfile.write(b"2001\r\n" + b"x" * 8193 + b"\r\n0\r\n\r\n")
            elif mode == "chunk-count":
                payload = b'{"x":"' + b"x" * 1100 + b'"}'
                self.wfile.write(
                    b"".join(b"1\r\n" + bytes((c,)) + b"\r\n" for c in payload) + b"0\r\n\r\n"
                )
        else:
            self.wfile.write(payload)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *, certificate=None, key=None):
        super().__init__(("127.0.0.1", 0), Handler)
        self.mode, self.requests, self.redirect = "valid", [], ""
        self.business_code = "device_already_bound"
        if certificate is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            self.socket = context.wrap_socket(self.socket, server_side=True)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def handle_error(self, *_args):
        pass

    def close(self):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=2)


if __name__ == "__main__":
    from maskproxy_device.key_process import MAX_INPUT, parent_death

    parent_death(int(sys.argv[1]))
    if sys.stdin.buffer.read(MAX_INPUT + 1):
        time.sleep(30)  # Explicit stalled-worker/DNS-boundary simulation.
