from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from control.pki import initialize, pki_directory


class Command(BaseCommand):
    help = "Initialize a private OpenVPN CA and server certificate; never overwrite files"

    def add_arguments(self, parser):
        parser.add_argument("--directory", type=Path)

    def handle(self, *args, **options):
        try:
            directory = options["directory"] or pki_directory()
            initialize(directory)
        except (OSError, ValueError) as error:
            raise CommandError("PKI initialization failed: " + str(error)) from error
        self.stdout.write("Created private OpenVPN PKI: " + str(directory.resolve()))
