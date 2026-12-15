"""Real HTTP integration, using a disposable server and database; no extra Python packages."""

import http.cookiejar
import hashlib
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="maskproxy-test-")
        cls.database = str(Path(cls.temp.name) / "test.db")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            cls.port = sock.getsockname()[1]
        cls.base = f"http://127.0.0.1:{cls.port}/api/v1"
        cls.start()

    @classmethod
    def start(cls, registration=True):
        env = os.environ.copy()
        env.update(
            MASKPROXY_ADMIN_EMAIL="operator@example.com",
            MASKPROXY_ADMIN_PASSWORD="operator test password",
            MASKPROXY_COOKIE_SECURE="0",
            MASKPROXY_REGISTRATION="1" if registration else "0",
        )
        cls.log = open(Path(cls.temp.name) / "server.log", "a", encoding="utf-8")
        cls.process = subprocess.Popen(
            [
                sys.argv[1],
                "--port",
                str(cls.port),
                "--db",
                cls.database,
                "--api-only",
            ],
            env=env,
            stdout=cls.log,
            stderr=cls.log,
        )
        for _ in range(200):
            if cls.process.poll() is not None:
                cls.log.flush()
                raise RuntimeError((Path(cls.temp.name) / "server.log").read_text())
            try:
                urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                    cls.base + "/health", timeout=1
                ).close()
                return
            except (OSError, urllib.error.URLError):
                time.sleep(0.05)
        raise RuntimeError("Server startup timed out")

    @classmethod
    def stop(cls):
        cls.process.terminate()
        cls.process.wait(timeout=10)
        cls.log.close()

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        cls.temp.cleanup()

    def client(self):
        jar = http.cookiejar.CookieJar()
        client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar)
        )
        client.cookie_jar = jar
        return client

    def request(self, client, path, method="GET", body=None, status=200, intent=True):
        headers = {"Content-Type": "application/json"}
        if intent:
            headers["X-Maskproxy-Request"] = "1"
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        try:
            response = client.open(request, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        self.assertEqual(
            response.status,
            status,
            response.read().decode() if response.status != status else "",
        )
        raw = response.read()
        return json.loads(raw) if raw else None

    def test_complete_account_resource_and_admin_lifecycle(self):
        alice, bob, admin = self.client(), self.client(), self.client()
        account = {"email": "alice@example.com", "password": "alice testing password"}
        self.request(alice, "/me", status=401)
        health = self.request(alice, "/health")
        self.assertFalse(health["capabilities"]["vpn"])
        self.assertFalse(health["capabilities"]["proxy"])
        self.request(alice, "/auth/register", "POST", account, status=403, intent=False)
        user = self.request(
            alice, "/auth/register", "POST", {**account, "role": "admin"}, status=201
        )["user"]
        self.assertEqual(user["role"], "user")
        self.request(alice, "/auth/register", "POST", account, status=409)
        self.request(
            alice,
            "/auth/login",
            "POST",
            {**account, "password": "incorrect password"},
            status=401,
        )
        self.request(alice, "/auth/login", "POST", account)
        cookie = next(iter(alice.cookie_jar))
        self.assertTrue(cookie.has_nonstandard_attr("HttpOnly"))
        self.assertEqual(cookie.get_nonstandard_attr("SameSite"), "Strict")
        self.assertEqual(len(cookie.value), 64)
        self.request(alice, "/admin/users", status=403)
        self.request(
            bob,
            "/auth/register",
            "POST",
            {"email": "bob@example.com", "password": "bob testing password"},
            status=201,
        )
        self.request(
            bob,
            "/auth/login",
            "POST",
            {"email": "bob@example.com", "password": "bob testing password"},
        )
        self.request(alice, "/devices", "POST", {"name": "   "}, status=422)
        device = self.request(
            alice, "/devices", "POST", {"name": "Work laptop"}, status=201
        )
        self.request(bob, f"/devices/{device['id']}", "DELETE", status=404)
        self.assertEqual(self.request(bob, "/devices")["items"], [])
        credential = self.request(
            alice, "/credentials", "POST", {"name": "Browser"}, status=201
        )
        self.assertEqual(len(credential["secret"]), 64)
        self.assertNotIn("secret", self.request(alice, "/credentials")["items"][0])
        self.request(bob, f"/credentials/{credential['id']}", "DELETE", status=404)
        with closing(sqlite3.connect(self.database)) as db:
            stored_password = db.execute(
                "SELECT password_hash FROM users WHERE email=?", (account["email"],)
            ).fetchone()[0]
            algorithm, rounds, salt, digest = stored_password.split("$")
            self.assertEqual(algorithm, "pbkdf2-sha256")
            self.assertEqual(
                hashlib.pbkdf2_hmac(
                    "sha256", account["password"].encode(), salt.encode(), int(rounds)
                ).hex(),
                digest,
            )
            self.assertNotEqual(
                credential["secret"],
                db.execute("SELECT secret_hash FROM credentials").fetchone()[0],
            )
            self.assertTrue(
                all(
                    len(row[0]) == 64
                    for row in db.execute("SELECT token_hash FROM sessions")
                )
            )
            self.assertEqual(
                db.execute(
                    "SELECT token_hash FROM sessions WHERE user_id=?", (user["id"],)
                ).fetchone()[0],
                hashlib.sha256(cookie.value.encode()).hexdigest(),
            )
        # Same browser cookies and all records survive process restart.
        self.stop()
        self.start()
        self.assertEqual(self.request(alice, "/me")["user"]["id"], user["id"])
        self.assertEqual(
            self.request(alice, "/devices")["items"][0]["id"], device["id"]
        )
        self.request(
            admin,
            "/auth/login",
            "POST",
            {"email": "operator@example.com", "password": "operator test password"},
        )
        users = self.request(admin, "/admin/users")
        self.assertEqual(users["total"], 3)
        self.request(admin, "/admin/users?offset=-1", status=422)
        self.request(
            admin,
            f"/admin/users/{user['id']}",
            "PATCH",
            {"enabled": "false"},
            status=422,
        )
        operator = next(entry for entry in users["items"] if entry["role"] == "admin")
        self.request(
            admin,
            f"/admin/users/{operator['id']}",
            "PATCH",
            {"enabled": False},
            status=409,
        )
        self.request(admin, f"/admin/users/{user['id']}", "PATCH", {"enabled": False})
        self.request(alice, "/me", status=401)
        self.request(alice, "/auth/login", "POST", account, status=401)
        self.request(admin, f"/admin/users/{user['id']}", "PATCH", {"enabled": True})
        self.request(alice, "/auth/login", "POST", account)
        self.request(alice, f"/credentials/{credential['id']}", "DELETE", status=204)
        self.request(alice, f"/devices/{device['id']}", "DELETE", status=204)
        for index in range(20):
            self.request(
                alice, "/devices", "POST", {"name": f"Device {index}"}, status=201
            )
        self.request(alice, "/devices", "POST", {"name": "Excess"}, status=409)
        self.request(alice, "/auth/logout", "POST", status=204)
        self.request(alice, "/me", status=401)

    def test_invalid_json_and_http_errors(self):
        client = self.client()
        self.request(client, "/missing", status=404)
        self.request(client, "/auth/register", "POST", ["not", "object"], status=400)
        self.request(client, "/auth/register", "POST", {"email": 123}, status=422)
        self.request(
            client,
            "/auth/register",
            "POST",
            {"email": "bad", "password": "short"},
            status=422,
        )
        self.request(
            client, "/auth/register", "POST", {"email": "x" * 9000}, status=413
        )

    def test_registration_closed_and_session_expiration(self):
        self.stop()
        self.start(registration=False)
        client = self.client()
        self.assertFalse(
            self.request(client, "/health")["capabilities"]["registration"]
        )
        self.request(
            client,
            "/auth/register",
            "POST",
            {"email": "closed@example.com", "password": "closed testing password"},
            status=403,
        )
        self.request(
            client,
            "/auth/login",
            "POST",
            {"email": "operator@example.com", "password": "operator test password"},
        )
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE sessions SET expires_at=0")
            db.commit()
        self.request(client, "/me", status=401)
        self.request(client, "/auth/logout", "POST", status=204)

    def test_z_authentication_limiter(self):
        self.stop()
        self.start()
        client = self.client()
        for _ in range(20):
            self.request(client, "/auth/login", "POST", [], status=400)
        self.request(client, "/auth/login", "POST", [], status=429)
        self.request(client, "/health")


class WebStartupTests(unittest.TestCase):
    """Fixture assets isolate launch-path behavior; browser tests cover the actual Vue build."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-web-startup-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        package = self.root / "package"
        package.mkdir()
        self.executable = package / Path(sys.argv[1]).name
        shutil.copy2(Path(sys.argv[1]).resolve(), self.executable)
        self.cwd = self.root / "unrelated-working-directory"
        self.cwd.mkdir()
        self.database = self.root / "test.db"
        self.env = os.environ.copy()
        self.env.pop("MASKPROXY_ADMIN_EMAIL", None)
        self.env.pop("MASKPROXY_ADMIN_PASSWORD", None)
        self.env["MASKPROXY_COOKIE_SECURE"] = "0"

    def make_assets(self, directory):
        (directory / "assets").mkdir(parents=True)
        (directory / "index.html").write_text(
            "<!doctype html><title>startup-fixture</title>", encoding="utf-8"
        )
        (directory / "assets/app.js").write_text("// startup-fixture", encoding="utf-8")

    def start_server(self, extra):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        process = subprocess.Popen(
            [
                str(self.executable),
                "--port",
                str(port),
                "--db",
                str(self.database),
                *extra,
            ],
            cwd=self.cwd,
            env=self.env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def stop():
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)

        self.addCleanup(stop)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        base = f"http://127.0.0.1:{port}"
        for _ in range(100):
            if process.poll() is not None:
                self.fail("Website server exited before becoming ready")
            try:
                opener.open(base + "/api/v1/health", timeout=1).close()
                return opener, base
            except (OSError, urllib.error.URLError):
                time.sleep(0.05)
        self.fail("Website server startup timed out")

    def verify_pages(self, extra):
        opener, base = self.start_server(extra)
        for path in [
            "/",
            "/login",
            "/register",
            "/console",
            "/console/devices",
            "/admin",
        ]:
            with opener.open(base + path, timeout=3) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(b"startup-fixture", response.read())
                self.assertIn("text/html", response.headers["Content-Type"])
        with opener.open(base + "/assets/app.js", timeout=3) as response:
            self.assertIn(b"startup-fixture", response.read())
        for path in ["/assets/missing.js", "/api/v1/missing"]:
            with self.assertRaises(urllib.error.HTTPError) as error:
                opener.open(base + path, timeout=3)
            self.assertEqual(error.exception.code, 404)

    def test_packaged_default_from_unrelated_working_directory(self):
        self.make_assets(self.executable.parent / "web/dist")
        self.verify_pages([])

    def test_explicit_relative_web_root_from_working_directory(self):
        self.make_assets(self.cwd / "custom-site")
        self.verify_pages(["--web-root", "custom-site"])

    def test_invalid_explicit_web_root_fails_without_creating_database(self):
        result = subprocess.run(
            [str(self.executable), "--db", str(self.database), "--web-root", "missing"],
            cwd=self.cwd,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Frontend index.html not found", result.stderr)
        self.assertIn("--api-only", result.stderr)
        self.assertFalse(self.database.exists())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python tests/api_test.py <maskproxy executable>")
    unittest.main(argv=[sys.argv[0]], verbosity=2)
