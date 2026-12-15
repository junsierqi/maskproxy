"""Publish a complete private startup secret without replacing existing identity."""

import os
import secrets
import stat
import tempfile
from pathlib import Path


def _existing_secret(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Persistent secret must be a regular file, not a link or directory")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Persistent secret must be a regular file")
        raw = source.read(4097)
    try:
        key = raw.decode("utf-8").strip()
    except UnicodeError:
        key = ""
    if len(raw) > 4096 or len(key.encode("utf-8")) < 32:
        raise ValueError(
            "Invalid persistent secret; restore its private backup or explicitly configure "
            "MASKPROXY_SECRET_KEY. Existing files are never replaced automatically."
        )
    return key


def load_or_create_secret(path):
    """The caller supplies an existing private directory on NTFS or Linux storage."""
    path = Path(path)
    existing = _existing_secret(path)
    if existing is not None:
        return existing
    descriptor, temporary = tempfile.mkstemp(prefix=".control-secret-", dir=path.parent)
    temporary = Path(temporary)
    try:
        key = secrets.token_urlsafe(48)
        output = os.fdopen(descriptor, "w", encoding="utf-8")
        descriptor = None  # The file object owns the descriptor after successful fdopen.
        with output:
            output.write(key)
            output.flush()
            os.fsync(output.fileno())
        try:
            # Atomic and no-overwrite: readers see no final path or a complete file.
            os.link(temporary, path)
        except FileExistsError:
            winner = _existing_secret(path)
            if winner is None:
                raise RuntimeError(
                    "Persistent secret disappeared during publication; retry"
                ) from None
            return winner
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return key
    finally:
        if descriptor is not None:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
