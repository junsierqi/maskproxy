"""Prepare an absent checked builtin companion in an explicit Linux root prefix."""

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

from maskproxy_device.dns_helper import (
    CHECKED_SHA256,
    CHECKED_SIZE,
    UPSTREAM_SHA256,
    UPSTREAM_SIZE,
    checked_helper,
    invalid,
)


def path(value):
    if not isinstance(value, (str, Path)):
        invalid()
    result = Path(value)
    if not result.is_absolute() or ".." in result.parts or "\0" in str(result):
        invalid()
    for parent in reversed(result.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            invalid()
    return result


def _prepare(source, output, *, transform, checked_size, checked_sha256):
    if sys.platform != "linux" or os.geteuid() != 0:
        invalid()
    if (
        not callable(transform)
        or type(checked_size) is not int
        or not 1 <= checked_size <= 16384
        or not isinstance(checked_sha256, str)
        or not re.fullmatch("[a-f0-9]{64}", checked_sha256)
    ):
        invalid()
    try:
        source, output = path(source), path(output)
        before = source.lstat()
        if not stat.S_ISREG(before.st_mode):
            invalid()
        with open(
            source,
            "rb",
            opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
        ) as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)
                or info.st_uid != 0
                or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                or info.st_nlink != 1
                or info.st_size != UPSTREAM_SIZE
            ):
                invalid()
            try:
                capabilities = os.getxattr(stream.fileno(), "security.capability")
            except OSError as error:
                if error.errno != errno.ENODATA:
                    raise
                capabilities = b""
            if capabilities:
                invalid()
            original = stream.read(UPSTREAM_SIZE + 1)
            if (
                len(original) != UPSTREAM_SIZE
                or hashlib.sha256(original).hexdigest() != UPSTREAM_SHA256
            ):
                invalid()
            data = transform(original)
            if (
                type(data) is not bytes
                or len(data) != checked_size
                or hashlib.sha256(data).hexdigest() != checked_sha256
            ):
                invalid()
        # Exclusive output: an existing helper, symlink or partial result is never replaced.
        # Failure retains the owned incomplete file, which runtime approval rejects.
        with open(
            output,
            "xb",
            opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600),
        ) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o755)
        return dict(
            output=str(output),
            upstream_sha256=UPSTREAM_SHA256,
            size=checked_size,
            sha256=hashlib.sha256(data).hexdigest(),
        )
    except (OSError, TypeError, ValueError):
        invalid()


def prepare(source, output):
    return _prepare(
        source,
        output,
        transform=checked_helper,
        checked_size=CHECKED_SIZE,
        checked_sha256=CHECKED_SHA256,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Absolute pinned upstream helper file")
    parser.add_argument(
        "--output", required=True, help="Absent output in a new trusted Linux prefix"
    )
    options = parser.parse_args()
    try:
        result = prepare(options.source, options.output)
    except ValueError:
        print("Checked DNS companion preparation refused", file=sys.stderr)
        return 1
    if result["sha256"] != CHECKED_SHA256:
        invalid()
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
