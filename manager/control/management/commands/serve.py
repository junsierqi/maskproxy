import os
from pathlib import Path

from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Run the Python management API and Vue build using Waitress."

    def add_arguments(self, parser):
        parser.add_argument("--host", default="127.0.0.1")
        parser.add_argument("--port", type=int, default=8080)
        parser.add_argument("--db")
        parser.add_argument("--web-root")
        parser.add_argument("--api-only", action="store_true")

    def handle(self, *args, **options):
        if not 1 <= options["port"] <= 65535:
            raise CommandError("Port must be between 1 and 65535")
        if options["host"] not in ("127.0.0.1", "::1") and not settings.PORTAL_COOKIE_SECURE:
            raise CommandError(
                "Non-loopback binding requires MASKPROXY_COOKIE_SECURE=1 and HTTPS reverse proxy"
            )
        if not settings.API_ONLY and not (settings.WEB_ROOT / "index.html").is_file():
            raise CommandError("Frontend index.html not found; build web or use --api-only")
        Path(settings.DATABASES["default"]["NAME"]).parent.mkdir(parents=True, exist_ok=True)
        call_command("migrate", interactive=False, verbosity=0)
        email = os.environ.get("MASKPROXY_ADMIN_EMAIL")
        password = os.environ.get("MASKPROXY_ADMIN_PASSWORD")
        if bool(email) != bool(password):
            raise CommandError("Set both administrator bootstrap variables or neither")
        if email and password:
            call_command("bootstrap_admin", no_input=True, verbosity=0)
        from waitress import serve

        from maskproxy_manager.wsgi import application

        self.stdout.write(
            f"MaskProxy Python management: http://{options['host']}:{options['port']}"
        )
        self.stdout.write(f"Database: {settings.DATABASES['default']['NAME']}")
        self.stdout.write(
            f"Frontend: {'disabled (--api-only)' if settings.API_ONLY else settings.WEB_ROOT}"
        )
        serve(
            application,
            host=options["host"],
            port=options["port"],
            threads=8,
            # Portal parser remains 8 KiB; authenticated node sync permits bounded batches.
            max_request_body_size=256 * 1024,
            channel_timeout=15,
            connection_limit=256,
            clear_untrusted_proxy_headers=True,
            ident="MaskProxy",
        )
