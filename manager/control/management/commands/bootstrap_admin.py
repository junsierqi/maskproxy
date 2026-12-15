import getpass
import os

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from control.models import User
from control.security import ApiError, account_fields


class Command(BaseCommand):
    help = "Create an administrator without default passwords, promotion or password reset."

    def add_arguments(self, parser):
        parser.add_argument("--email")
        parser.add_argument("--no-input", action="store_true")

    def handle(self, *args, **options):
        email = options["email"] or os.environ.get("MASKPROXY_ADMIN_EMAIL")
        password = os.environ.get("MASKPROXY_ADMIN_PASSWORD")
        if not options["no_input"]:
            email = email or input("Administrator email: ")
            password = password or getpass.getpass("Administrator password: ")
        try:
            email, password = account_fields({"email": email, "password": password})
        except ApiError as error:
            raise CommandError(str(error)) from error
        with transaction.atomic():
            existing = User.objects.filter(email=email).first()
            if existing:
                if not existing.is_staff or not existing.is_active:
                    raise CommandError(
                        "Account exists but is not an active administrator; refusing promotion"
                    )
                self.stdout.write("Administrator already exists; password unchanged")
                return
            User.objects.create_superuser(email, password)
        self.stdout.write("Administrator created")
