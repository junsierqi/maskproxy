import hashlib
import sqlite3
import tempfile
import time
from io import StringIO
from pathlib import Path

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from control.models import Device, PortalSession, ProxyCredential, User
from control.security import digest


class LegacyImportTests(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "legacy.db"
        password = "legacy sufficiently long password"
        salt = "0123456789abcdef" * 2
        encoded = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 600000).hex()
        self.password = password
        self.token = "a" * 64
        source = sqlite3.connect(self.source)
        try:
            source.executescript("""
                PRAGMA user_version=1;
                CREATE TABLE users(id INTEGER PRIMARY KEY,email TEXT,password_hash TEXT,
                    role TEXT,enabled INTEGER,created_at INTEGER);
                CREATE TABLE devices(id TEXT PRIMARY KEY,user_id INTEGER,
                    name TEXT,created_at INTEGER);
                CREATE TABLE credentials(id TEXT PRIMARY KEY,user_id INTEGER,name TEXT,
                    username TEXT,secret_hash TEXT,created_at INTEGER);
                CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,
                    user_id INTEGER,expires_at INTEGER);
            """)
            source.execute(
                "INSERT INTO users VALUES(?,?,?,?,?,?)",
                (
                    12,
                    "legacy@example.com",
                    f"pbkdf2-sha256$600000${salt}${encoded}",
                    "user",
                    1,
                    1700000000,
                ),
            )
            source.execute(
                "INSERT INTO devices VALUES(?,?,?,?)", ("b" * 32, 12, "Legacy laptop", 1700000000)
            )
            source.execute(
                "INSERT INTO credentials VALUES(?,?,?,?,?,?)",
                (
                    "c" * 32,
                    12,
                    "Legacy browser",
                    "mp_legacy",
                    digest("legacy random secret"),
                    1700000000,
                ),
            )
            source.execute(
                "INSERT INTO sessions VALUES(?,?,?)",
                (digest(self.token), 12, int(time.time()) + 86400),
            )
            source.commit()
        finally:
            source.close()

    def import_source(self, **options):
        call_command("import_legacy", str(self.source), stdout=StringIO(), **options)

    def test_password_resource_and_session_continuity_without_source_mutation(self):
        before = self.source.read_bytes()
        self.import_source()
        self.import_source()
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(User.objects.count(), 1)
        self.assertEqual(Device.objects.get().pk, "b" * 32)
        self.assertEqual(ProxyCredential.objects.get().username, "mp_legacy")
        self.assertEqual(PortalSession.objects.get().token_hash, digest(self.token))
        self.client.cookies["mp_session"] = self.token
        response = self.client.get("/api/v1/me")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user"]["id"], "12")
        self.assertTrue(User.objects.get(pk=12).check_password(self.password))
        self.assertEqual(self.source.read_bytes(), before)

    def test_dry_run_retains_destination_and_source(self):
        before = self.source.read_bytes()
        self.import_source(dry_run=True)
        self.assertFalse(User.objects.exists())
        self.assertEqual(self.source.read_bytes(), before)

    def test_conflict_rolls_back_instead_of_overwriting(self):
        User.objects.create_user("other@example.com", self.password, id=12)
        with self.assertRaises(CommandError):
            self.import_source()
        self.assertEqual(User.objects.get(pk=12).email, "other@example.com")
        self.assertFalse(Device.objects.exists())

    def test_invalid_schema_rejected(self):
        source = sqlite3.connect(self.source)
        try:
            source.execute("PRAGMA user_version=2")
        finally:
            source.close()
        with self.assertRaises(CommandError):
            self.import_source()
