"""Keep the deterministic on-disk lifecycle race in the regular business gate."""

import subprocess
import sys

from django.conf import settings
from django.test import SimpleTestCase


class DeviceLifecycleRaceTests(SimpleTestCase):
    def test_deletion_serializes_competing_real_certificate_issuance(self):
        # A fresh process uses its own actual file database, not Django's shared
        # in-memory test DB whose table-lock behavior differs from deployment.
        result = subprocess.run(
            [
                sys.executable,
                str(settings.ROOT_DIR / "tests/accounting_test.py"),
                "AccountingTests.test_delete_first_racing_profile_cannot_escape_atomic_deletion",
            ],
            cwd=settings.ROOT_DIR,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
