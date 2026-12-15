"""Explicit offline approved runtime context. Close its child before this context."""

import errno
import hashlib
import json
import os
import platform
import re
import signal
import stat
import sys
from pathlib import Path

from .dns_helper import CHECKED_SHA256 as LINUX_DNS_SHA256
from .dns_helper import CHECKED_SIZE as LINUX_DNS_SIZE
from .dns_service_helper import SERVICE_CHECKED_SHA256, SERVICE_CHECKED_SIZE
from .errors import ClientError
from .private_storage import private_directory
from .vpn_process import GuardedProcess, single_threaded

VERSION = "2.7.10"
WINDOWS_FILES = frozenset(
    {
        "openvpn.exe",
        "libcrypto-3-x64.dll",
        "libssl-3-x64.dll",
        "libpkcs11-helper-1.dll",
        "vcruntime140.dll",
        "license.txt",
    }
)


def invalid():
    raise ClientError(
        "unapproved_vpn_runtime", "Use an approved private OpenVPN runtime."
    ) from None


def approved_manifest():
    """This bundled approval is code, never a user-supplied trust manifest."""
    try:
        with Path(__file__).with_name("openvpn-windows-amd64.json").open("rb") as stream:
            raw = stream.read(32769)
        if len(raw) > 32768:
            invalid()
        data = json.loads(raw)
        if (
            data["schema"] != 1
            or data["version"] != VERSION
            or data["platform"] != "windows-amd64"
            or set(data["files"]) != WINDOWS_FILES
        ):
            invalid()
        for item in data["files"].values():
            if (
                set(item) != {"size", "sha256"}
                or type(item["size"]) is not int
                or not 0 < item["size"] <= 32 * 1024 * 1024
                or not isinstance(item["sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", item["sha256"])
            ):
                invalid()
        return data
    except (OSError, ValueError, KeyError, TypeError):
        invalid()


def check_version(output):
    try:
        if not isinstance(output, bytes) or not 0 < len(output) <= 16384:
            invalid()
        line = output.split(b"\n", 1)[0].decode("ascii")
        if not re.fullmatch(r"OpenVPN 2\.7\.10 x86_64-[A-Za-z0-9_.-]+ \[SSL \(OpenSSL\)\].*", line):
            invalid()
        return VERSION
    except (UnicodeError, ValueError):
        invalid()


class ApprovedRuntime:
    def __init__(self, value):
        self.closed, self.closing, self.pins, self.descriptor = False, False, [], None
        self._pending_child = None
        self._pending_channel = None
        try:
            if (
                not isinstance(value, (str, Path))
                or platform.machine().lower() not in {"amd64", "x86_64"}
                or sys.maxsize <= 2**32
            ):
                invalid()
            if os.name == "nt":
                self._windows(value)
            elif sys.platform == "linux":
                self._linux(value)
            else:
                invalid()
            self.version = VERSION
        except BaseException as error:
            self._cleanup_error(error)
            if isinstance(error, (OSError, ValueError, TypeError, ClientError)):
                converted = ClientError(
                    "unapproved_vpn_runtime", "Use an approved private OpenVPN runtime."
                )
                if not self.closed:
                    converted.runtime_owner = self
                    if self._pending_child is not None:
                        converted.cleanup_owner = self._pending_child
                raise converted from None
            raise

    def _windows(self, value):
        from .vpn_runtime_windows import PinnedPath, defer_interrupt

        root = private_directory(value)
        manifest = approved_manifest()

        def own_pin(path, **arguments):
            # Initialization can acquire a handle and fail to close it. Register
            # the original object first so existing cleanup can retain/retry it.
            with defer_interrupt():
                pin = PinnedPath.__new__(PinnedPath)
                self.pins.append(pin)
                PinnedPath.__init__(pin, path, **arguments)

        own_pin(root, directory=True)
        if {item.name for item in root.iterdir()} != WINDOWS_FILES:
            invalid()
        for name, item in manifest["files"].items():
            own_pin(root / name, **item)
        self._executable = root / "openvpn.exe"
        self.sha256 = manifest["files"]["openvpn.exe"]["sha256"]

    def _linux(self, value):
        path = Path(value)
        if not path.is_absolute() or ".." in path.parts:
            invalid()
        for parent in reversed(path.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                invalid()
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            invalid()
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        try:
            self.descriptor = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        descriptor = self.descriptor
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)
            or info.st_uid != 0
            or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
            or not info.st_mode & 0o111
            or info.st_nlink != 1
            or not 64 <= info.st_size <= 32 * 1024 * 1024
        ):
            invalid()
        try:
            capabilities = os.getxattr(descriptor, "security.capability")
        except OSError as error:
            if error.errno != errno.ENODATA:
                raise
            capabilities = b""
        if capabilities:
            invalid()
        header = os.read(descriptor, 64)
        # Supported QA runtime is Linux x86_64 ELF, executable or PIE.
        if (
            header[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(header[16:18], "little") not in (2, 3)
            or header[18:20] != b"\x3e\x00"
        ):
            invalid()
        os.lseek(descriptor, 0, os.SEEK_SET)
        digest, total = hashlib.sha256(), 0
        while chunk := os.read(descriptor, 65536):
            total += len(chunk)
            if total > info.st_size:
                invalid()
            digest.update(chunk)
        if total != info.st_size or path.resolve(strict=True) != path:
            invalid()
        with GuardedProcess([str(path), "--version"], capture_output=True) as process:
            check_version(process.read_output())
        self._executable, self.sha256 = path, digest.hexdigest()

    @property
    def executable(self):
        if self.closed or self.closing:
            invalid()
        return self._executable

    def require_network_support(self):
        """Check the compiled-default companion under existing Linux root trust.

        Path literal presence checks the supported layout, not control flow or
        immutable FD execution. The trusted root administrator controls both.
        """
        executable = self.executable
        if os.name == "nt":
            return
        try:
            if sys.platform != "linux" or executable.parent.name not in {"bin", "sbin"}:
                invalid()
            helper = executable.parent.parent / "libexec" / "openvpn" / "dns-updown"
            for parent in reversed(helper.parents):
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    invalid()
            before = helper.lstat()
            if not stat.S_ISREG(before.st_mode):
                invalid()
            with open(
                helper,
                "rb",
                opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
            ) as source:
                info = os.fstat(source.fileno())
                if (
                    (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)
                    or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != 0
                    or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                    or not info.st_mode & 0o111
                    or info.st_nlink != 1
                    or info.st_size not in {LINUX_DNS_SIZE, SERVICE_CHECKED_SIZE}
                ):
                    invalid()
                try:
                    capabilities = os.getxattr(source.fileno(), "security.capability")
                except OSError as error:
                    if error.errno != errno.ENODATA:
                        raise
                    capabilities = b""
                if capabilities:
                    invalid()
                data = source.read(max(LINUX_DNS_SIZE, SERVICE_CHECKED_SIZE) + 1)
            capabilities = {
                (LINUX_DNS_SIZE, LINUX_DNS_SHA256): "regular-file",
                (SERVICE_CHECKED_SIZE, SERVICE_CHECKED_SHA256): "systemd-resolved",
            }
            capability = capabilities.get((len(data), hashlib.sha256(data).hexdigest()))
            if capability is None or len(data) != info.st_size:
                invalid()
            needle = b"\0" + os.fsencode(helper) + b"\0"
            if len(needle) > 4096:
                invalid()
            image = os.pread(self.descriptor, 32 * 1024 * 1024 + 1, 0)
            if len(image) > 32 * 1024 * 1024 or needle not in image:
                invalid()
            return capability
        except (OSError, ValueError, TypeError):
            invalid()

    def retain_windows_child(self, child, channel):
        """One original resource affiliation, never execution or peer authorization."""
        from .key_process import defer_worker_interrupt
        from .vpn_process_windows import NativeWindowsProcess
        from .windows_message_pipe import MessagePipe

        if (
            type(self) is not ApprovedRuntime
            or self.closed
            or self.closing
            or self.descriptor is not None
            or not self.pins
            or not single_threaded()
            or self._pending_child is not None
            or self._pending_channel is not None
            or type(child) is not NativeWindowsProcess
            or type(channel) is not MessagePipe
            or child.closed
            or child.closing
            or not child.handle
            or not child.job
            or not child.primary_thread
            or child.suspended is not True
            or child.resume_attempted is not False
            or child.auxiliary
            or child._identity_allocations
            or child.message_pipe is not channel
            or channel._child_owner is not child
            or channel.closed
            or channel._failed
            or channel._for_child is not True
            or channel._launch_attempted is not True
            or not channel._server
            or channel._client is not None
            or channel._pending is not None
            or getattr(child, "_approved_runtime_owner", None) is not None
        ):
            invalid()
        with defer_worker_interrupt():
            self._pending_child, self._pending_channel = child, channel
            child._approved_runtime_owner = self

    def close(self):
        from .key_process import defer_worker_interrupt

        if self.closed:
            return
        self.closing = True  # Terminal for use even if cleanup needs an explicit retry.
        try:
            with defer_worker_interrupt():
                for name in ("_pending_child", "_pending_channel"):
                    owned = getattr(self, name, None)
                    if owned is not None:
                        owned.close()
                        if not owned.closed:
                            invalid()
                        setattr(self, name, None)
        except BaseException as error:
            error.runtime_owner = self
            raise
        first, remaining = None, []
        for pin in reversed(self.pins):
            try:
                pin.close()
            except BaseException as error:
                remaining.append(pin)
                if first is None:
                    first = error
        self.pins = list(reversed(remaining))
        if self.descriptor is not None:
            try:
                mask = (
                    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
                    if sys.platform == "linux"
                    else None
                )
                try:
                    # Linux close errors can already have released the FD.
                    # Never retry its numeric value and close a reused file.
                    descriptor, self.descriptor = self.descriptor, None
                    os.close(descriptor)
                finally:
                    if mask is not None:
                        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            except BaseException as error:
                if first is None:
                    first = error
        self.closed = not self.pins and self.descriptor is None
        if first is not None:
            raise first

    def __enter__(self):
        if self.closed or self.closing:
            invalid()
        return self

    def _cleanup_error(self, error):
        child = getattr(error, "cleanup_owner", None)
        if child is not None and isinstance(child, GuardedProcess) and not child.closed:
            self._pending_child = child
        try:
            self.close()
        except BaseException:
            error.add_note("Approved runtime cleanup could not be confirmed.")
        if not self.closed:
            error.runtime_owner = self

    def __exit__(self, _kind, error, _traceback):
        if error is None:
            try:
                self.close()
            except BaseException as failure:
                if not self.closed:
                    failure.runtime_owner = self
                raise
        else:
            self._cleanup_error(error)
