"""Read-only import of the C++ v0.1 schema. No plaintext password is required."""

import base64
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from control.models import Device, PortalSession, ProxyCredential, User


def timestamp(value):
    return datetime.fromtimestamp(value, UTC)


def password_representation(value):
    try:
        algorithm, iterations, salt, digest = value.split("$")
        if (
            algorithm != "pbkdf2-sha256"
            or iterations != "600000"
            or len(salt) != 32
            or len(digest) != 64
        ):
            raise ValueError("Unsupported legacy hash")
        encoded = base64.b64encode(bytes.fromhex(digest)).decode("ascii")
        return f"pbkdf2_sha256${iterations}${salt}${encoded}"
    except (ValueError, TypeError) as error:
        raise CommandError("Legacy password hash is malformed or unsupported") from error


def preserve(model, key, defaults):
    item, created = model.objects.get_or_create(pk=key, defaults=defaults)
    if not created:
        for name, value in defaults.items():
            if getattr(item, name) != value:
                raise CommandError(f"Conflicting {model.__name__} {key}; refusing overwrite")
    return created


class Command(BaseCommand):
    help = (
        "Import a legacy C++ database read-only; use a fresh manager database for the first import."
    )

    def add_arguments(self, parser):
        parser.add_argument("source")
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, **options):
        path = Path(options["source"]).resolve()
        if not path.is_file():
            raise CommandError("Legacy database not found")
        counts = {"users": 0, "devices": 0, "credentials": 0, "sessions": 0}
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source:
                source.row_factory = sqlite3.Row
                if source.execute("PRAGMA user_version").fetchone()[0] != 1:
                    raise CommandError("Expected legacy schema version 1")
                with transaction.atomic():
                    for row in source.execute("SELECT * FROM users ORDER BY id"):
                        counts["users"] += preserve(
                            User,
                            row["id"],
                            {
                                "email": row["email"],
                                "password": password_representation(row["password_hash"]),
                                "is_staff": row["role"] == "admin",
                                "is_superuser": row["role"] == "admin",
                                "is_active": bool(row["enabled"]),
                                "created_at": timestamp(row["created_at"]),
                            },
                        )
                    for row in source.execute("SELECT * FROM devices"):
                        counts["devices"] += preserve(
                            Device,
                            row["id"],
                            {
                                "user_id": row["user_id"],
                                "name": row["name"],
                                "created_at": timestamp(row["created_at"]),
                            },
                        )
                    for row in source.execute("SELECT * FROM credentials"):
                        counts["credentials"] += preserve(
                            ProxyCredential,
                            row["id"],
                            {
                                "user_id": row["user_id"],
                                "name": row["name"],
                                "username": row["username"],
                                "secret_hash": row["secret_hash"],
                                "created_at": timestamp(row["created_at"]),
                            },
                        )
                    for row in source.execute("SELECT * FROM sessions"):
                        counts["sessions"] += preserve(
                            PortalSession,
                            row["token_hash"],
                            {
                                "user_id": row["user_id"],
                                "expires_at": timestamp(row["expires_at"]),
                                "created_at": timestamp(0),
                            },
                        )
                    if options["dry_run"]:
                        transaction.set_rollback(True)
        except sqlite3.Error as error:
            raise CommandError("Legacy database schema could not be read") from error
        self.stdout.write(f"{'Dry run' if options['dry_run'] else 'Imported'} records: {counts}")
