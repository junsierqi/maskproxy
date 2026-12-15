"""Inactive approved TAP sources. No installation, selection or device authority."""

import os
import platform
import sys
import threading
from pathlib import Path
from types import MappingProxyType

from .errors import ClientError
from .private_storage import private_directory
from .vpn_runtime_windows import PinnedPath, defer_interrupt

VERSION = "9.27.0.0"
ARCHIVE_SHA256 = "36e2609b7ceefedcb978ce5c48caf9e0e5af83423717c4e2e3c1d7ebca8f62a5"
FILES = MappingProxyType(
    {
        "OemVista.inf": (
            7630,
            "1327ab3a8c50691f04bea8e2ca356c5b604092a719e219464f8cc4b42e192de9",
        ),
        "tap0901.cat": (
            11882,
            "ee062e5ef2743ceab10c64830e4cefe52e35cc1ece85947ac4e61ddd1c0b05f7",
        ),
        "tap0901.sys": (
            41000,
            "581dcaace05d5c1ac9512457ff50565aca5d904d2c209bd3fc369ca4d4a0d2b1",
        ),
    }
)


def invalid():
    raise ClientError(
        "unapproved_driver_package", "Use an approved private TAP driver package."
    ) from None


def public_error(error):
    if isinstance(error, (OSError, ValueError, TypeError, ClientError)):
        return ClientError(
            "unapproved_driver_package", "Use an approved private TAP driver package."
        )
    return error


class ApprovedTapPackage:
    """Hold original read handles until an eventual caller finishes using them."""

    def __init__(self, value):
        self._lock = threading.RLock()
        self.pins = []
        self.closed = self.closing = False
        try:
            if (
                os.name != "nt"
                or platform.machine().lower() not in {"amd64", "x86_64"}
                or sys.maxsize <= 2**32
                or not isinstance(value, (str, Path))
            ):
                invalid()
            root = private_directory(value)
            self._pin(root, directory=True)
            if {p.name for p in root.iterdir()} != set(FILES):
                invalid()
            for name, (size, digest) in FILES.items():
                self._pin(root / name, size=size, sha256=digest)
            self._inf = root / "OemVista.inf"
        except BaseException as error:
            converted = public_error(error)
            self._cleanup_error(converted)
            raise converted from None

    def _pin(self, path, **arguments):
        # Registration precedes native initialization, including its failure
        # cleanup. A constructor close failure must not lose the original handle.
        with defer_interrupt():
            pin = PinnedPath.__new__(PinnedPath)
            self.pins.append(pin)
            PinnedPath.__init__(pin, path, **arguments)

    @property
    def inf(self):
        with self._lock:
            if self.closed or self.closing:
                invalid()
            return self._inf

    def close(self):
        with self._lock:
            self._close()

    def _close(self):
        if self.closed:
            return
        self.closing = True
        first, remaining = None, []
        for pin in reversed(self.pins):
            try:
                pin.close()
            except BaseException as error:
                remaining.append(pin)
                if first is None:
                    first = error
        self.pins = list(reversed(remaining))
        self.closed = not self.pins
        if first is not None:
            error = public_error(first)
            error.driver_package_owner = self
            raise error from None

    def _cleanup_error(self, error):
        try:
            self.close()
        except BaseException:
            error.add_note("Driver package handle cleanup remains uncertain.")
        if not self.closed:
            error.driver_package_owner = self

    def __enter__(self):
        with self._lock:
            if self.closed or self.closing:
                invalid()
            return self

    def __exit__(self, _kind, error, _traceback):
        if error is None:
            self.close()
        else:
            self._cleanup_error(error)

    def __repr__(self):
        return "<ApprovedTapPackage closed>" if self.closed else "<ApprovedTapPackage open>"
