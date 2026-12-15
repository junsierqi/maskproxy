"""Create-only approved runtime staging; no deletion, recovery or launcher."""

import ctypes
import hashlib
import os
import secrets
import shutil
from itertools import islice
from pathlib import Path

from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import (
    WindowsSecurity,
    _security_ready,
    local_windows_path,
    private_directory,
    private_file,
)
from .vpn_process import single_threaded
from .vpn_runtime import WINDOWS_FILES, ApprovedRuntime, approved_manifest
from .vpn_runtime_windows import PinnedPath

MAX_ENTRIES = 32
MAX_COPY = 64 * 1024 * 1024
RESERVE = 256 * 1024 * 1024
_OWNERS = set()  # One original stage survives partial initialization/unknown close.


def _error(owner=None):
    result = ClientError(
        "windows_runtime_stage_unavailable", "The private approved runtime stage is unavailable."
    )
    if owner in _OWNERS:
        result.stage_owner = owner
        if owner._first_error is not None:
            result.original_error = owner._first_error
        if owner._nested_error is not None:
            result.security_error = owner._nested_error
    return result


def _require(value):
    if not value:
        raise _error() from None


def _paths(source, parent):
    _require(
        type(source) is str
        and type(parent) is str
        and 1 <= len(source) <= 512
        and 1 <= len(parent) <= 512
    )
    try:
        source.encode("utf8")
        parent.encode("utf8")
        first, second = local_windows_path(source), local_windows_path(parent)
    except (ClientError, UnicodeError):
        raise _error() from None
    _require(
        str(first) == source
        and str(second) == parent
        and not first.is_relative_to(second)
        and not second.is_relative_to(first)
        and len(str(second / ("runtime-" + "0" * 32) / "openvpn.exe")) <= 512
        and all(
            sum(2 if ord(char) > 0xFFFF else 1 for char in part) <= 255
            for path in (first, second)
            for part in path.parts[1:]
        )
    )
    return first, second


class RuntimeStage:
    """Own one fresh six-file copy and its original approval/resources.

    Paths/approval are observations, not a hostile same-account sandbox or
    general execution authority. No failed or retired files are deleted/adopted.
    Free-space checks are finite observations, not an OS reservation/deadline.
    """

    def __init__(self, source_root, parent_root):
        _require(
            type(self) is RuntimeStage
            and os.name == "nt"
            and ctypes.sizeof(ctypes.c_void_p) == 8
            and single_threaded()
            and not _OWNERS
        )
        source, parent = map(Path, _paths(source_root, parent_root))  # Lexical before probes.
        self.closed = self.closing = self._close_attempted = False
        self._first_error = None
        self._nested_error = self._security = None
        self._source = self._runtime = None
        self._reader = self._writer = self._scanner = None
        self._attempts, self._pins = set(), []
        self._child_pair = None
        self._udp_policy_owner = None
        self._child_retirement_started = self._child_retired = False
        self._root = None
        self._copied = 0
        try:
            with defer_worker_interrupt():
                _require(not _OWNERS)
                _OWNERS.add(self)
            with defer_worker_interrupt():
                self._security = WindowsSecurity.__new__(WindowsSecurity)
                self._security.__init__(with_profile=True)
            profile = self._security.profile
            _require(
                source != profile
                and parent != profile
                and source.is_relative_to(profile)
                and parent.is_relative_to(profile)
            )
            private_directory(parent, create=False)
            for path in sorted(
                {*parent.parents, parent, *source.parents}, key=lambda p: (len(p.parts), str(p))
            ):
                self._pin(path)
            with defer_worker_interrupt():
                self._scanner = os.scandir(parent)
            try:
                _require(sum(1 for _ in islice(self._scanner, MAX_ENTRIES)) < MAX_ENTRIES)
            finally:
                self._retire_io("_scanner")
            self._approve("_source", source)
            manifest = approved_manifest()
            _require(set(manifest["files"]) == WINDOWS_FILES)
            total = sum(item["size"] for item in manifest["files"].values())
            _require(type(total) is int and 0 < total <= MAX_COPY)
            self._space(parent, extra=total)
            token = secrets.token_hex(16)
            _require(
                type(token) is str
                and len(token) == 32
                and all(char in "0123456789abcdef" for char in token)
            )
            self._root = parent / ("runtime-" + token)
            private_directory(self._root, create=True)
            self._pin(self._root)
            self._copy(source, manifest)
            _require(self._copied == total)
            self._approve("_runtime", self._root)
        except BaseException as error:
            self._first_error = error
            try:
                _security_ready()  # Pure original resource registry; no native release/retry.
            except BaseException as nested:
                self._nested_error = nested
            try:
                self.close()
            except BaseException as cleanup:
                error.add_note("Original stage cleanup remains unconfirmed.")
                error.cleanup_error = cleanup
            self._raise(error)

    def _pin(self, path):
        with defer_worker_interrupt():
            pin = PinnedPath.__new__(PinnedPath)
            self._pins.append(pin)
            pin.__init__(path, directory=True)

    def _approve(self, name, path):
        with defer_worker_interrupt():
            runtime = ApprovedRuntime.__new__(ApprovedRuntime)
            setattr(self, name, runtime)
            runtime.__init__(path)

    def _space(self, path, *, extra=0):
        free = shutil.disk_usage(path).free
        _require(type(free) is int and free >= RESERVE + extra)

    def _open(self, name, path, mode):
        _require(getattr(self, name) is None)
        with defer_worker_interrupt():
            self._attempts.discard(name)
            setattr(self, name, path.open(mode))

    def _retire_io(self, name):
        original = getattr(self, name)
        if original is None:
            return
        _require(name not in self._attempts)
        with defer_worker_interrupt():
            self._attempts.add(name)
            original.close()
            if name != "_scanner":
                _require(original.closed is True)
            setattr(self, name, None)

    def _copy(self, source, manifest):
        for name, item in sorted(manifest["files"].items()):
            private_file(source / name)
            self._open("_reader", source / name, "rb")
            self._open("_writer", self._root / name, "xb")
            digest, count = hashlib.sha256(), 0
            while True:
                self._space(self._root)
                chunk = self._reader.read(65536)
                _require(type(chunk) is bytes)
                if not chunk:
                    break
                count += len(chunk)
                self._copied += len(chunk)
                _require(count <= item["size"] and self._copied <= MAX_COPY)
                written = self._writer.write(chunk)
                _require(type(written) is int and written == len(chunk))
                digest.update(chunk)
            _require(count == item["size"] and digest.hexdigest() == item["sha256"])
            self._retire_io("_reader")
            self._writer.flush()
            os.fsync(self._writer.fileno())
            self._retire_io("_writer")
            private_file(self._root / name)

    def _live(self):
        _require(type(self) is RuntimeStage and self in _OWNERS)
        if self.closed or self.closing or self._first_error is not None or not single_threaded():
            raise _error(self) from None

    @property
    def root(self):
        self._live()
        return self._root

    @property
    def executable(self):
        self._live()
        return self._runtime.executable

    @property
    def version(self):
        self._live()
        return self._runtime.version

    @property
    def sha256(self):
        self._live()
        return self._runtime.sha256

    def retain_windows_child(self, child, channel):
        """Affiliate exactly the original suspended child using existing approval."""
        self._live()
        _require(self._child_pair is None and self._child_retirement_started is False)
        try:
            self._runtime.retain_windows_child(child, channel)
            self._child_pair = (child, channel)  # Original resources, never reconstructed data.
            child.observe_identity(self._runtime.executable)
        except BaseException as error:
            self._first_error = error
            self._raise(error)

    def _retired_windows_state(self):
        _require(
            self._child_retirement_started is True
            and self._child_retired is True
            and type(self._child_pair) is tuple
            and len(self._child_pair) == 2
        )
        child, channel = self._child_pair
        _require(
            child.closed is True
            and child.exit_confirmed is True
            and child.job_drained is True
            and channel.closed is True
            and child._approved_runtime_owner is self._runtime
            and child.message_pipe is channel
            and channel._child_owner is None
            and self._runtime._pending_child is None
            and self._runtime._pending_channel is None
        )

    @property
    def windows_child_retired(self):
        """Data observation only; never permission to remove a policy or release pins."""
        self._live()
        _require(type(self._child_retired) is bool)
        if self._child_retired:
            self._retired_windows_state()
        return self._child_retired

    def retire_windows_child(self):
        """Retire the original child/channel while keeping every runtime pin.

        A policy owner must separately confirm its original policy closure before
        final stage.close(). An uncertain attempt cannot be repeated or adopted.
        """
        from .vpn_process_windows import NativeWindowsProcess
        from .windows_message_pipe import MessagePipe

        self._live()
        if self._child_retired is True:
            self._retired_windows_state()
            return
        _require(self._child_retirement_started is False and self._child_pair is not None)
        try:
            with defer_worker_interrupt():
                self._child_retirement_started = True  # Consumed before any native uncertainty.
                _require(type(self._child_pair) is tuple and len(self._child_pair) == 2)
                child, channel = self._child_pair
                runtime = self._runtime
                _require(
                    type(runtime) is ApprovedRuntime
                    and runtime.closed is False
                    and type(child) is NativeWindowsProcess
                    and type(channel) is MessagePipe
                    and runtime._pending_child is child
                    and runtime._pending_channel is channel
                    and child._approved_runtime_owner is runtime
                    and child.message_pipe is channel
                    and (child.closing is False or child.closed is True)
                    and (channel._failed is False or channel.closed is True)
                    and (
                        channel._child_owner is child
                        or (
                            channel._child_owner is None
                            and child.closed is True
                            and channel.closed is True
                        )
                    )
                )
                if child.closed is not True:
                    child.close()
                _require(
                    child.closed is True
                    and child.exit_confirmed is True
                    and child.job_drained is True
                )
                if channel.closed is not True:
                    channel.close()
                _require(channel.closed is True)
                # Transfer only known-retired aliases; the Stage keeps the originals.
                runtime._pending_child = runtime._pending_channel = None
                self._child_retired = True
                self._retired_windows_state()
        except BaseException as error:
            if self._first_error is None:
                self._first_error = error
            self._raise(error)

    def _raise(self, error):
        if isinstance(error, Exception):
            raise _error(self) from None
        if self in _OWNERS:
            error.stage_owner = self
        raise error

    def close(self):
        _require(type(self) is RuntimeStage)
        if getattr(self, "closed", None) is True:
            return
        _require(self in _OWNERS)
        owner = getattr(self, "_udp_policy_owner", None)
        if owner is not None:
            from .windows_wfp_udp_parent import _permit_stage_close

            _permit_stage_close(self, owner)
        if self._child_retirement_started is True and self._child_retired is not True:
            raise _error(self) from None  # Never retry an uncertain original child/channel.
        if self._close_attempted or self._nested_error is not None or not single_threaded():
            raise _error(self) from None
        self.closing = self._close_attempted = True
        try:
            with defer_worker_interrupt():
                if self._child_retired is True:
                    self._retired_windows_state()  # Recheck before any approval or pin release.
                for name in ("_scanner", "_reader", "_writer"):
                    self._retire_io(name)
                # Existing approval closes its affiliated original child/channel
                # before pins; uncertainty must retain all remaining dependencies.
                for runtime in (self._runtime, self._source):
                    if runtime is not None:
                        if runtime.closed is not True:
                            runtime.close()
                        _require(runtime.closed is True)
                for pin in reversed(self._pins):
                    if pin.handle is not None:
                        pin.close()
                    _require(pin.handle is None)
                self.closed = True
                _OWNERS.discard(self)
        except BaseException as error:
            if self._first_error is None:
                self._first_error = error
            self._raise(error)
