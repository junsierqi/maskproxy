"""Explicit canonical installer component, not a VPN/controller activation path."""

import hashlib
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

from .driver_stage_journal import canonical, decode, validate_report
from .errors import ClientError
from .private_storage import (
    WindowsSecurity,
    local_windows_path,
    present,
    private_directory,
    private_file,
)
from .session_lock import SessionLock
from .tap_provision_journal import IMMUTABLE, TapProvisionJournal, fail
from .vpn_process import GuardedProcess
from .vpn_runtime_windows import defer_interrupt
from .windows_driver_selection import ApprovedStagedDriver, _supported
from .windows_tap_provision_native import NativeTapApi

INSTALLER = ".maskproxy-tap-installer"
LEASE = hashlib.sha256(b"maskproxy-tap-installer-lease-v1").hexdigest()


def _trusted_profile():
    if not _supported():
        fail()
    security = WindowsSecurity(with_profile=True)
    profile = Path(local_windows_path(security.profile))
    # Validate parents before looking at either compiled child name.
    for item in (*reversed(profile.parents), profile):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            fail()
        if item == profile:
            security.check(item, directory=True, ancestor=True)
    return profile, security


def reject_client_root():
    profile, _security = _trusted_profile()
    if present(profile / ".maskproxy-device"):
        raise ClientError(
            "tap_legacy_client_present",
            "Existing client state requires explicit installation review.",
        ) from None


def canonical_root(*, create=False):
    if type(create) is not bool:
        fail()
    profile, security = _trusted_profile()
    root = profile / INSTALLER
    exists = present(root)
    if not exists:
        if not create:
            fail()
        reject_client_root()  # No new installer write before this check.
        root = private_directory(root, create=True)
        marker = dict(
            v=1,
            purpose="tap-installer",
            owner_sha256=hashlib.sha256(security.sid.encode("utf8")).hexdigest(),
        )
        with (root / "ownership.json").open("xb") as stream:
            stream.write(canonical(marker))
            stream.flush()
            os.fsync(stream.fileno())
    else:
        root = private_directory(root)
    marker_path = root / "ownership.json"
    private_file(marker_path)
    with marker_path.open("rb") as stream:
        marker = decode(stream.read(4097))
    if marker != dict(
        v=1,
        purpose="tap-installer",
        owner_sha256=hashlib.sha256(security.sid.encode("utf8")).hexdigest(),
    ):
        fail()
    return root


def sdk_fingerprint():
    root = Path(__file__).resolve().parent
    paths = sorted([*root.glob("*.py"), root / "openvpn-windows-amd64.json"])
    if not 1 <= len(paths) <= 128:
        fail()
    facts, size = {}, 0
    for path in paths:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & 0x400
            or not 0 < info.st_size <= 1048576
        ):
            fail()
        with path.open("rb") as stream:
            raw = stream.read(1048577)
        if len(raw) != info.st_size:
            fail()
        size += len(raw)
        if size > 16 * 1048576:
            fail()
        facts[path.name] = hashlib.sha256(raw).hexdigest()
    return hashlib.sha256(canonical(facts)).hexdigest()


class TapProvisioner:
    def __init__(self, source=None, package=None, *, timeout=90, _worker_command=None):
        self._lock = threading.RLock()
        self.closed = self.closing = self.sent = False
        self.lock = self.approval = self.child = self.native = self.entry = None
        if not _supported() or type(timeout) not in (int, float) or not 0 < timeout <= 90:
            fail()
        self.timeout, self.worker_command = timeout, _worker_command
        self.source, self.package = source, package
        try:
            self.root = canonical_root(create=True)
            with defer_interrupt():
                self.lock = SessionLock.__new__(SessionLock)
                SessionLock.__init__(self.lock, self.root, LEASE)
            allowed = {
                "ownership.json",
                TapProvisionJournal.filename,
                TapProvisionJournal.filename + "-journal",
                LEASE + ".session.lock",
            }
            from .tap_provision_journal import DATABASE_LOCK

            allowed.add(DATABASE_LOCK + ".session.lock")
            for index, item in enumerate(self.root.iterdir()):
                if index >= len(allowed) or item.name not in allowed:
                    fail()
            self.journal = TapProvisionJournal.open(self.root, create=True)
            self.entry = self.journal.load()
            if self.entry is not None and not (
                self.entry.ready or self.entry.permits_new_operation
            ):
                fail("tap_provision_pending")
        except BaseException as error:
            self._cleanup_error(error)
            raise

    def receipt(self):
        with self._lock:
            if self.closed or self.closing:
                fail()
            return self.entry  # Historical data; no current device/adoption grant.

    def provision(self):
        with self._lock:
            return self._provision()

    def _provision(self):
        if self.closed or self.closing:
            fail()
        if self.entry is not None and self.entry.ready:
            return self.entry
        if self.sent:
            fail("tap_provision_pending")  # A new explicit operation needs a fresh owned context.
        try:
            reject_client_root()
            with defer_interrupt():
                self.native = NativeTapApi.__new__(NativeTapApi)
                NativeTapApi.__init__(self.native)
            self.native.ensure_clean()
            package = validate_report(self.package)
            with defer_interrupt():
                self.approval = ApprovedStagedDriver.__new__(ApprovedStagedDriver)
                ApprovedStagedDriver.__init__(self.approval, self.source, package)
            fingerprint = sdk_fingerprint()
            self.entry = self.journal.begin(
                str(self.approval.package.inf.parent), package, fingerprint
            )
            request = dict(v=1, token=self.entry.value()["token"])
            command = (
                self.worker_command(request)
                if self.worker_command is not None
                else [
                    sys._base_executable,
                    "-I",
                    str(Path(__file__).with_name("windows_tap_provision_worker.py")),
                ]
            )
            with defer_interrupt():
                self.child = GuardedProcess.__new__(GuardedProcess)
                GuardedProcess.__init__(self.child, command)
            self.entry = self.journal.attach(self.entry, self.child)
            self.sent = True  # A partial input is never assumed undelivered.
            self.child.write_input(json.dumps(request, ensure_ascii=True).encode("ascii"))
            deadline = time.monotonic() + self.timeout
            while (code := self.child.poll()) is None:
                if time.monotonic() >= deadline:
                    fail("tap_provision_pending")
                time.sleep(0.01)
            self.child.close()
            current = self.journal.load()
            if (
                code != 0
                or current is None
                or current.value()["phase"] != "reported"
                or any(current.value()[k] != self.entry.value()[k] for k in (*IMMUTABLE, "worker"))
            ):
                fail("tap_provision_pending")
            self.entry = self.journal.retire(current, self.child)
            return self.entry  # Callers must inspect ready; failure is an immutable result too.
        except BaseException as error:
            self._cleanup_error(error)
            raise

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closing = True
            try:
                if self.child is not None:
                    self.child.close()
                if self.sent:
                    current = self.journal.load()
                    if (
                        current is None
                        or current.value()["phase"] != "retired"
                        or any(
                            current.value()[k] != self.entry.value()[k]
                            for k in (*IMMUTABLE, "worker")
                        )
                    ):
                        fail("tap_provision_pending")
                if self.native is not None:
                    self.native.close()
                if self.approval is not None:
                    self.approval.close()
                if self.lock is not None:
                    self.lock.close()
            except BaseException as error:
                error.tap_provision_owner = self
                raise
            self.closed = True

    def _cleanup_error(self, error):
        try:
            self.close()
        except BaseException:
            error.add_note("TAP preparation cleanup remains uncertain.")
        if not self.closed:
            error.tap_provision_owner = self

    def __enter__(self):
        with self._lock:
            if self.closed or self.closing:
                fail()
            return self

    def __exit__(self, _kind, error, _traceback):
        if error is None:
            self.close()
        else:
            self._cleanup_error(error)
