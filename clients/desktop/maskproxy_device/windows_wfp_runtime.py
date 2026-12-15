"""Explicit vendor-archive approval and native pins; no process creation.

The future fixed supervisor must retire its original child before closing this
context. Hash approval establishes exact distribution bytes, not live security.
"""

import hashlib
import io
import os
import platform
import re
import stat
import threading
import zipfile

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import local_windows_path, private_directory, private_file
from .vpn_runtime_windows import PinnedPath

VERSION = "3.14.11"
ARCHIVE_NAME = "python-3.14.11-embed-amd64.zip"
ARCHIVE_SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
_OWNERS = set()
_LOCK = threading.RLock()


def invalid():
    raise ClientError(
        "unapproved_worker_runtime", "Use an approved private worker runtime."
    ) from None


def _manifest(raw):
    """Derive inventory only from the exact archive approved in bundled code."""
    if (
        type(raw) is not bytes
        or not 0 < len(raw) <= MAX_ARCHIVE
        or hashlib.sha256(raw).hexdigest() != ARCHIVE_SHA256
    ):
        invalid()
    try:
        result, folded, total = {}, set(), 0
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if not 1 <= len(entries) <= 128:
                invalid()
            for entry in entries:
                name = entry.filename
                kind = stat.S_IFMT(entry.external_attr >> 16)
                if (
                    re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", name) is None
                    or name.endswith(".")
                    or name.casefold() in folded
                    or name.casefold() == ARCHIVE_NAME.casefold()
                    or entry.is_dir()
                    or kind not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1
                    or not 0 < entry.file_size <= MAX_ARCHIVE
                    or not 0 < entry.compress_size <= MAX_ARCHIVE
                ):
                    invalid()
                local_windows_path("C:/" + name)
                total += entry.file_size
                if total > MAX_TOTAL:
                    invalid()
                source = archive.read(entry)
                if len(source) != entry.file_size:
                    invalid()
                folded.add(name.casefold())
                result[name] = dict(size=len(source), sha256=hashlib.sha256(source).hexdigest())
            required = {
                "python.exe",
                "python314.dll",
                "python314.zip",
                "python314._pth",
                "LICENSE.txt",
            }
            if not required <= result.keys():
                invalid()
            paths = [
                line.strip()
                for line in archive.read("python314._pth").decode("ascii").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            if paths != ["python314.zip", "."]:
                invalid()
        return result
    except (OSError, ValueError, KeyError, UnicodeError, zipfile.BadZipFile, RuntimeError):
        invalid()


class ApprovedWorkerRuntime:
    """One explicit private distribution and its original native read handles.

    Close only after the enclosing original child owner confirms retirement.
    No saved path, receipt, caller file map or arbitrary child can be adopted.
    """

    def __init__(self, value):
        if type(self) is not ApprovedWorkerRuntime or hasattr(self, "pins"):
            invalid()
        if (
            os.name != "nt"
            or platform.machine().lower() not in {"amd64", "x86_64"}
            or threading.current_thread() is not threading.main_thread()
        ):
            invalid()
        self.pid, self.thread = os.getpid(), threading.current_thread()
        self.closed = self.closing = False
        self.pins, self._nested = [], []
        self._resource_failure = None
        self._executable = None
        try:
            with defer_worker_interrupt(), _LOCK:
                _OWNERS.add(self)
            self._open(value)
        except BaseException as error:
            self._remember(error)
            try:
                self.close()
            except BaseException:
                error.add_note("Original worker-runtime resources remain retained.")
            if not self.closed:
                error.runtime_owner = self
            raise

    def _remember(self, error):
        if self._resource_failure is None:
            self._resource_failure = error
        for owner in getattr(error, "security_owners", ()):
            if all(owner is not held for held in self._nested):
                self._nested.append(owner)

    def _check_owner(self):
        if (
            type(self) is not ApprovedWorkerRuntime
            or self not in _OWNERS
            or os.getpid() != self.pid
            or threading.current_thread() is not self.thread
        ):
            invalid()

    def _pin(self, path, **arguments):
        with defer_worker_interrupt():
            pin = PinnedPath.__new__(PinnedPath)
            self.pins.append(pin)
            PinnedPath.__init__(pin, path, **arguments)
            if pin.handle is None:
                invalid()

    def _open(self, value):
        # This function performs lexical/profile/ancestor checks before probing
        # the target; never resolve/stat the caller's value beforehand.
        root = private_directory(value)
        for parent in reversed(root.parents):
            self._pin(parent, directory=True)
        self._pin(root, directory=True)
        private_directory(root)  # Recheck ACL/path after all rename-denying pins.
        distribution = root / ARCHIVE_NAME
        private_file(distribution)
        size = distribution.stat().st_size
        if not 0 < size <= MAX_ARCHIVE:
            invalid()
        self._pin(distribution, size=size, sha256=ARCHIVE_SHA256)
        with distribution.open("rb") as stream:
            manifest = _manifest(stream.read(MAX_ARCHIVE + 1))
        if {item.name for item in root.iterdir()} != set(manifest) | {ARCHIVE_NAME}:
            invalid()
        for name, facts in sorted(manifest.items()):
            path = root / name
            private_file(path)
            self._pin(path, **facts)
        private_directory(root)
        self._executable = root / "python.exe"
        self.version, self.file_count = VERSION, len(manifest)

    @property
    def executable(self):
        with _LOCK:
            self._check_owner()
            if self.closed or self.closing or not self.pins or self._executable is None:
                invalid()
            if any(getattr(pin, "handle", None) is None for pin in self.pins):
                invalid()
            return self._executable

    def close(self):
        with defer_worker_interrupt(), _LOCK:
            if self.closed:
                return
            self._check_owner()
            self.closing = True
            first, remaining = None, []
            for pin in reversed(self.pins):
                try:
                    pin.close()
                    if getattr(pin, "handle", None) is not None:
                        invalid()
                except BaseException as error:
                    self._remember(error)
                    if getattr(pin, "handle", object()) is not None:
                        remaining.append(pin)
                    if first is None:
                        first = error
            self.pins = list(reversed(remaining))
            pending = any(getattr(owner, "pending", None) is not False for owner in self._nested)
            self.closed = not self.pins and not pending
            if self.closed:
                _OWNERS.discard(self)
            if first is not None:
                first.runtime_owner = self
                raise first
            if not self.closed:
                error = ClientError(
                    "unapproved_worker_runtime", "Original worker-runtime cleanup is unconfirmed."
                )
                error.runtime_owner = self
                raise error

    def __enter__(self):
        _ = self.executable
        return self

    def __exit__(self, _kind, error, _traceback):
        try:
            self.close()
        except BaseException:
            if error is None:
                raise
            error.runtime_owner = self
            error.add_note("Original worker-runtime resources remain retained.")
