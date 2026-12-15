"""OpenSSL3 TPM2 wrapper. No software provider for key generation, no TPM reset."""

import base64
import hashlib
import os
import re
import secrets
import stat
import time
from pathlib import Path

from .errors import ClientError
from .key_process import run_bounded


def validate_wrapped(blob):
    """Check the fixed provider envelope, not general ASN.1 or cryptography.

    Schema/OID and public attributes follow upstream tpm2-provider-pkey.c and
    tpm2-provider-keymgmt-ec.c. Actual loading/signing stays in OpenSSL/TPM.
    Reject extra PEMs and migratable keys before invoking any decoder.
    """
    try:
        if not isinstance(blob, bytes) or not 1 <= len(blob) <= 16384:
            raise ValueError
        match = re.fullmatch(
            rb"-----BEGIN TSS2 PRIVATE KEY-----\n([A-Za-z0-9+/=\n]+)"
            rb"-----END TSS2 PRIVATE KEY-----\n",
            blob,
        )
        if match is None:
            raise ValueError
        encoded = match[1].replace(b"\n", b"")
        der = base64.b64decode(encoded, validate=True)
        if base64.b64encode(der) != encoded:
            raise ValueError

        def item(data, offset, tag):
            if offset + 2 > len(data) or data[offset] != tag:
                raise ValueError
            length, start = data[offset + 1], offset + 2
            if length & 128:
                count = length & 127
                if count not in (1, 2) or start + count > len(data) or data[start] == 0:
                    raise ValueError
                length = int.from_bytes(data[start : start + count], "big")
                if length < 128 or (count == 2 and length < 256):
                    raise ValueError
                start += count
            end = start + length
            if end > len(data):
                raise ValueError
            return data[start:end], end

        sequence, end = item(der, 0, 0x30)
        if end != len(der):
            raise ValueError
        oid, offset = item(sequence, 0, 6)
        auth, offset = item(sequence, offset, 0xA0)
        parent, offset = item(sequence, offset, 2)
        public, offset = item(sequence, offset, 4)
        private, offset = item(sequence, offset, 4)
        if (
            offset != len(sequence)
            or oid != b"\x67\x81\x05\x0a\x01\x03"
            # OpenSSL's upstream TSSPRIVKEY writer emits BOOLEAN 01; also
            # accept canonical DER TRUE ff. Both mean empty key auth.
            or auth not in (b"\x01\x01\x01", b"\x01\x01\xff")
            or parent != b"\x40\x00\x00\x01"
            or len(public) < 12
            or int.from_bytes(public[:2], "big") != len(public) - 2
            or public[2:6] != b"\x00\x23\x00\x0b"
            or int.from_bytes(public[6:10], "big") != 0x60072
            or len(private) < 3
            or int.from_bytes(private[:2], "big") != len(private) - 2
        ):
            raise ValueError
    except (ValueError, TypeError):
        raise ClientError(
            "key_not_protected",
            "A single fixed-TPM device key is required; it will not be replaced.",
        ) from None


def private_directory(value):
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ClientError("unsafe_key_storage", "Use an existing private device-key directory.")
    for item in (path, *path.parents):
        info = item.lstat()
        sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX) and item != path
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, os.geteuid())
            or (info.st_mode & 0o022 and not sticky_root)
        ):
            raise ClientError("unsafe_key_storage", "Device-key directory permissions are unsafe.")
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ClientError(
            "unsafe_key_storage", "Device-key directory must belong only to its user."
        )
    return path


class TpmKey:
    def __init__(self, alias, directory, *, create=False):
        self.fd, self.lock_fd = None, None
        try:
            self._initialize(alias, directory, create=create)
        except BaseException:
            self.close()
            raise

    def _initialize(self, alias, directory, *, create):
        self.directory = private_directory(directory)
        self.path = self.directory / (alias + ".tss2")
        self._lock(alias)
        binary = Path("/usr/bin/openssl").resolve(strict=True)
        for item in (binary, *binary.parents):
            info = item.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ClientError(
                    "key_provider_unavailable", "Use the trusted system OpenSSL TPM2 provider."
                )
        if not stat.S_ISREG(binary.stat().st_mode) or binary.stat().st_mode & 0o6000:
            raise ClientError(
                "key_provider_unavailable", "Use the trusted system OpenSSL TPM2 provider."
            )
        try:
            capabilities = os.getxattr(binary, "security.capability")
        except OSError as error:
            if error.errno not in (61, 95):
                raise
            capabilities = b""
        if capabilities:
            raise ClientError(
                "key_provider_unavailable",
                "OpenSSL capabilities invalidate parent-death protection.",
            )
        self.binary = str(binary)
        if create:
            if os.path.lexists(self.path):
                raise ClientError(
                    "device_key_exists",
                    "Device key already exists; open it instead of replacing it.",
                )
            blob = self.command(
                ["genpkey", "-provider", "tpm2", "-algorithm", "EC", "-pkeyopt", "group:P-256"]
            )
            validate_wrapped(blob)
            temporary = self.directory / (".key-" + secrets.token_hex(16))
            try:
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as output:
                    output.write(blob)
                    output.flush()
                    os.fsync(output.fileno())
                try:
                    os.link(temporary, self.path, follow_symlinks=False)
                except FileExistsError:
                    raise ClientError(
                        "device_key_exists",
                        "Device key already exists; open it instead of replacing it.",
                    ) from None
                parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
            finally:
                temporary.unlink(missing_ok=True)
        try:
            self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise ClientError(
                "device_key_missing",
                "Device key is missing; it will not be regenerated automatically.",
            ) from None
        try:
            info = os.fstat(self.fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or not 1 <= info.st_size <= 16384
            ):
                raise ClientError(
                    "unsafe_key_storage", "Device key must be a private regular file."
                )
            blob = os.read(self.fd, 16385)
            os.lseek(self.fd, 0, os.SEEK_SET)
            validate_wrapped(blob)
        except BaseException:
            self.close()
            raise

    def _lock(self, alias):
        import fcntl

        # Never unlink this lock during runtime: another process can already
        # be waiting on its inode. Key deletion only removes the wrapped key.
        self.lock_fd = os.open(
            self.directory / (alias + ".lock"),
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        info = os.fstat(self.lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ClientError(
                "unsafe_key_storage", "Device key lock must be a private regular file."
            )
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ClientError(
                        "key_operation_timeout",
                        "Device key operation could not obtain an exclusive lock.",
                    ) from None
                time.sleep(0.01)

    def command(self, args, message=b""):
        return run_bounded(
            [self.binary, *args],
            message,
            timeout=12,
            pass_fds=(self.fd,) if self.fd is not None else (),
            death_guard=True,
        )

    def key_args(self):
        # Pinned open nofollow FD survives pathname replacement; never read a URI.
        os.lseek(self.fd, 0, os.SEEK_SET)
        return [
            "-provider",
            "tpm2",
            "-provider",
            "base",
            "-passin",
            "pass:",
            "-in",
            f"/proc/self/fd/{self.fd}",
        ]

    def public(self):
        return self.command(["pkey", *self.key_args(), "-pubout"]).decode("ascii")

    def sign(self, message):
        args = self.key_args()
        args[args.index("-in")] = "-inkey"
        return self.command(
            ["pkeyutl", *args, "-sign", "-pkeyopt", "digest:sha256"],
            hashlib.sha256(message).digest(),
        )

    def export_rejected(self):
        try:
            # SEC1 private export needs the private scalar, unlike TSS2 rewrapping.
            self.command(["ec", *self.key_args(), "-outform", "DER"])
        except ClientError as error:
            if error.code == "key_operation_failed":
                return True
            raise
        return False

    def delete(self):
        current = self.path.lstat()
        opened = os.fstat(self.fd)
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
            raise ClientError(
                "unsafe_key_storage", "Device key changed; refusing to delete another file."
            )
        self.path.unlink()
        parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None
