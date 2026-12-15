"""Explicit one-package preinstallation; no device startup or global cleanup."""

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

from .driver_stage_journal import DriverStageJournal, available, fail
from .private_storage import private_directory
from .session_lock import SessionLock
from .vpn_process import GuardedProcess
from .vpn_runtime_windows import defer_interrupt
from .windows_driver_package import ApprovedTapPackage
from .windows_driver_store import WindowsDriverStore

LEASE = hashlib.sha256(b"maskproxy-driver-stage-operation-v1").hexdigest()


class WindowsDriverStage:
    def __init__(self, directory, source, *, timeout=45, _worker_command=None):
        self._lock = threading.RLock()
        self.closed = self.closing = False
        self.child = self.package = self.lock = self.entry = None
        self.sent = False
        self.worker_command = _worker_command
        if (
            type(timeout) not in (int, float)
            or not 0 < timeout <= 45
            or (os.name != "nt" and _worker_command is None)
        ):
            fail()
        self.timeout = timeout
        try:
            self.root = private_directory(directory)
            with defer_interrupt():
                self.lock = SessionLock.__new__(SessionLock)
                SessionLock.__init__(self.lock, self.root, LEASE)
            with defer_interrupt():
                self.package = ApprovedTapPackage.__new__(ApprovedTapPackage)
                ApprovedTapPackage.__init__(self.package, source)
            self.journal = DriverStageJournal.open(self.root, create=True)
            self.entry = self.journal.load()
            if self.entry is not None:
                if self.entry.revision != 4 or not available(self.entry.value()["report"]):
                    fail("driver_stage_pending")
            elif _worker_command is None:
                WindowsDriverStore().preflight(self.package)
        except BaseException as error:
            self._cleanup_error(error)
            raise

    def prepare(self):
        with self._lock:
            return self._prepare()

    def _prepare(self):
        if self.closed or self.closing:
            fail()
        if self.entry is not None:
            return self.entry  # Historical exact replay, not current use authority.
        try:
            self.entry = self.journal.begin(str(self.package.inf.parent))
            request = dict(v=1, directory=str(self.root), token=self.entry.value()["token"])
            command = (
                self.worker_command(request)
                if self.worker_command is not None
                else [
                    sys._base_executable,
                    "-I",
                    str(Path(__file__).with_name("windows_driver_stage_worker.py")),
                ]
            )
            with defer_interrupt():
                self.child = GuardedProcess.__new__(GuardedProcess)
                GuardedProcess.__init__(self.child, command)
            self.entry = self.journal.attach(self.entry, self.child)
            self.sent = True  # Any uncertain partial send is conservatively treated as delivered.
            self.child.write_input(json.dumps(request, ensure_ascii=True).encode("ascii"))
            deadline = time.monotonic() + self.timeout
            while (code := self.child.poll()) is None:
                if time.monotonic() >= deadline:
                    fail("driver_stage_pending")
                time.sleep(0.01)
            self.child.close()
            current = self.journal.load()
            if (
                code != 0
                or current is None
                or current.revision != 3
                or any(
                    current.value()[k] != self.entry.value()[k]
                    for k in ("v", "token", "controller", "worker", "source")
                )
            ):
                fail("driver_stage_pending")
            self.entry = self.journal.retire(current, self.child)
            return self.entry  # The caller must check available and freshly verify before use.
        except BaseException as error:
            self._cleanup_error(error)
            raise

    def close(self):
        with self._lock:
            self._close()

    def _close(self):
        if self.closed:
            return
        self.closing = True
        try:
            if self.child is not None:
                self.child.close()
            # An owned Job exit alone does not establish completion of an
            # unreported native preinstallation. Keep the original source pins.
            if self.sent and self.entry is not None:
                current = self.journal.load()
                if current is None or current.revision == 2:
                    fail("driver_stage_pending")
            if self.package is not None:
                self.package.close()
            if self.lock is not None:
                self.lock.close()
        except BaseException as error:
            error.driver_stage_owner = self
            raise
        self.closed = True

    def _cleanup_error(self, error):
        try:
            self.close()
        except BaseException:
            error.add_note("Driver preparation cleanup remains uncertain.")
        if not self.closed:
            error.driver_stage_owner = self

    def __enter__(self):
        if self.closed or self.closing:
            fail()
        return self

    def __exit__(self, _kind, error, _traceback):
        if error is None:
            self.close()
        else:
            self._cleanup_error(error)
