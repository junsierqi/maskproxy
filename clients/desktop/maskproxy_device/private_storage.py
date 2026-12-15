"""Private state paths and current-user DPAPI; never repairs unsafe permissions."""

import ctypes
import os
import re
import stat
import threading
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path, PureWindowsPath

from .errors import ClientError


def unsafe():
    raise ClientError("unsafe_state_storage", "Use private local device-state storage.") from None


def present(path):
    """Only ENOENT proves absence; permission and I/O failures are uncertain."""
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        unsafe()


_SECURITY_LOCK = threading.RLock()
_SECURITY_RESOURCES = set()


def _security_ready():
    with _SECURITY_LOCK:
        if any(owner.pending for owner in _SECURITY_RESOURCES):
            unsafe()


class _SecurityResource:
    """One original WindowsSecurity output, retained before its allocating call."""

    def __init__(self, kernel, kind, *, wide=False):
        if kind not in ("local", "handle") or (wide and kind != "local"):
            unsafe()
        self.kernel, self.kind = kernel, kind
        self.release = kernel.LocalFree if kind == "local" else kernel.CloseHandle
        self.slot_type = wintypes.LPWSTR if wide else ctypes.c_void_p
        self.output = self.slot_type()
        self.closed = self.pending = self.operated = self.acquiring = False
        self.release_unknown = False
        self.release_result = None
        _SECURITY_RESOURCES.add(self)

    def acquire(self, operation):
        if self.closed or self.operated or self not in _SECURITY_RESOURCES:
            unsafe()
        self.operated = self.acquiring = True
        try:
            return operation(self.output)
        finally:
            self.acquiring = False

    def close(self):
        from .key_process import defer_worker_interrupt

        with defer_worker_interrupt(), _SECURITY_LOCK:
            if self.closed:
                return
            if self.acquiring or self.release_unknown:
                unsafe()
            # Cast the pointer itself; LPWSTR.value would dereference freed memory.
            pointer = ctypes.cast(self.output, ctypes.c_void_p).value
            if pointer:
                self.pending = self.release_unknown = True
                self.release_result = self.release(pointer)
                self.release_unknown = False  # A defined return, not a guessed failure.
                success = (
                    not self.release_result if self.kind == "local" else bool(self.release_result)
                )
                if not success:
                    unsafe()
            self.output = self.slot_type()
            self.closed, self.pending = True, False
            _SECURITY_RESOURCES.discard(self)


@contextmanager
def _security_resource(kernel, kind, *, wide=False):
    from .key_process import defer_worker_interrupt

    # Release the reentrant lock before replaying a supported signal handler.
    with defer_worker_interrupt(), _SECURITY_LOCK:
        _security_ready()
        owner = _SecurityResource(kernel, kind, wide=wide)
        primary = None
        try:
            yield owner
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                owner.close()
            except BaseException as error:
                retained = tuple(item for item in _SECURITY_RESOURCES if item.pending)
                if primary is None:
                    error.security_owners = retained
                    raise
                primary.security_owners = retained
                primary.add_note("Original Windows security resource cleanup remains unconfirmed.")


class WindowsSecurity:
    def __init__(self, *, with_profile=False):
        _security_ready()
        self.api = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
        self.kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        self.pointer = p = ctypes.c_void_p
        d, h = wintypes.DWORD, wintypes.HANDLE
        self.kernel.GetCurrentProcess.argtypes = []
        self.kernel.GetCurrentProcess.restype = h
        self.kernel.CloseHandle.argtypes = [h]
        self.kernel.CloseHandle.restype = wintypes.BOOL
        self.kernel.LocalFree.argtypes = [p]
        self.kernel.LocalFree.restype = p
        self.api.OpenProcessToken.argtypes = [h, d, ctypes.POINTER(h)]
        self.api.OpenProcessToken.restype = wintypes.BOOL
        self.api.GetTokenInformation.argtypes = [h, d, p, d, ctypes.POINTER(d)]
        self.api.GetTokenInformation.restype = wintypes.BOOL
        self.api.ConvertSidToStringSidW.argtypes = [p, ctypes.POINTER(wintypes.LPWSTR)]
        self.api.ConvertSidToStringSidW.restype = wintypes.BOOL
        self.api.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            d,
            ctypes.POINTER(p),
            p,
        ]
        self.api.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        self.api.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR,
            d,
            d,
            ctypes.POINTER(p),
            p,
            ctypes.POINTER(p),
            p,
            ctypes.POINTER(p),
        ]
        self.api.GetNamedSecurityInfoW.restype = d
        self.api.GetSecurityDescriptorControl.argtypes = [
            p,
            ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(d),
        ]
        self.api.GetSecurityDescriptorControl.restype = wintypes.BOOL
        self.api.GetAce.argtypes = [p, d, ctypes.POINTER(p)]
        self.api.GetAce.restype = wintypes.BOOL
        self.kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, p]
        self.kernel.CreateDirectoryW.restype = wintypes.BOOL
        with _security_resource(self.kernel, "handle") as resource:
            token = resource.output
            if (
                not resource.acquire(
                    lambda output: self.api.OpenProcessToken(
                        self.kernel.GetCurrentProcess(), 8, ctypes.byref(output)
                    )
                )
                or not token
            ):
                unsafe()
            data, needed = ctypes.create_string_buffer(4096), d()
            if not self.api.GetTokenInformation(token, 1, data, len(data), ctypes.byref(needed)):
                unsafe()
            self.sid = self.sid_text(ctypes.cast(data, ctypes.POINTER(p)).contents)
            if with_profile:
                api = ctypes.WinDLL("userenv.dll", use_last_error=True, winmode=0x800)
                api.GetUserProfileDirectoryW.argtypes = [
                    h,
                    wintypes.LPWSTR,
                    ctypes.POINTER(d),
                ]
                api.GetUserProfileDirectoryW.restype = wintypes.BOOL
                size = d()
                if api.GetUserProfileDirectoryW(token, None, ctypes.byref(size)):
                    unsafe()
                if ctypes.get_last_error() != 122 or not 1 < size.value <= 32768:
                    unsafe()
                buffer = ctypes.create_unicode_buffer(size.value)
                if not api.GetUserProfileDirectoryW(token, buffer, ctypes.byref(size)):
                    unsafe()
                self.profile = Path(local_windows_path(buffer.value))
                self.kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
                self.kernel.GetDriveTypeW.restype = wintypes.UINT
                if self.kernel.GetDriveTypeW(self.profile.anchor) != 3:
                    unsafe()

    def sid_text(self, pointer):
        with _security_resource(self.kernel, "local", wide=True) as resource:
            if (
                not resource.acquire(
                    lambda output: self.api.ConvertSidToStringSidW(pointer, ctypes.byref(output))
                )
                or not resource.output
            ):
                unsafe()
            return resource.output.value

    def create_directory(self, path):
        # Inheritance protects SQLite's own DB and transient journal files too.
        sddl = f"O:{self.sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{self.sid})"
        with _security_resource(self.kernel, "local") as resource:
            descriptor = resource.output
            if (
                not resource.acquire(
                    lambda output: self.api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl, 1, ctypes.byref(output), None
                    )
                )
                or not descriptor
            ):
                unsafe()

            class Attributes(ctypes.Structure):
                _fields_ = [
                    ("length", wintypes.DWORD),
                    ("descriptor", ctypes.c_void_p),
                    ("inherit", wintypes.BOOL),
                ]

            attributes = Attributes(ctypes.sizeof(Attributes), descriptor, False)
            if not self.kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
                unsafe()

    def check(self, path, *, directory, ancestor=False):
        with _security_resource(self.kernel, "local") as resource:
            owner, acl, descriptor = self.pointer(), self.pointer(), resource.output
            if (
                resource.acquire(
                    lambda output: self.api.GetNamedSecurityInfoW(
                        str(path),
                        1,
                        5,
                        ctypes.byref(owner),
                        None,
                        ctypes.byref(acl),
                        None,
                        ctypes.byref(output),
                    )
                )
                or not descriptor
            ):
                unsafe()
            control, revision = wintypes.WORD(), wintypes.DWORD()
            # Elevated Windows tokens commonly create files owned by BA.
            # This grants no additional DACL access: local Administrators and
            # SYSTEM are already outside the unprivileged-user threat boundary.
            owners = (
                {self.sid} if directory and not ancestor else {self.sid, "S-1-5-18", "S-1-5-32-544"}
            )
            if (
                self.sid_text(owner) not in owners
                or not acl
                or not self.api.GetSecurityDescriptorControl(
                    descriptor, ctypes.byref(control), ctypes.byref(revision)
                )
                or (directory and not ancestor and not control.value & 0x1000)
            ):
                unsafe()
            # ACL header AceCount at byte4; accept exactly two ordinary full
            # control ACEs for this user and SYSTEM, including inherited flags.
            count = wintypes.WORD.from_address(acl.value + 4).value
            if (not ancestor and count != 2) or not 1 <= count <= 32:
                unsafe()
            principals = set()
            for index in range(count):
                ace = self.pointer()
                if not self.api.GetAce(acl, index, ctypes.byref(ace)):
                    unsafe()
                kind, flags = ctypes.string_at(ace, 2)
                mask = wintypes.DWORD.from_address(ace.value + 4).value
                if (
                    kind != 0
                    or flags & ~(0x1F if ancestor else 0x13)
                    or (not ancestor and mask != 0x1F01FF)
                ):
                    unsafe()
                principal = self.sid_text(self.pointer(ace.value + 8))
                # Ancestors may legitimately grant read/traverse to Windows
                # capabilities. They must grant no write/delete/ACL/owner
                # rights to any principal outside user/SYSTEM/Administrators.
                if ancestor and principal not in {
                    self.sid,
                    "S-1-5-18",
                    "S-1-5-32-544",
                    "S-1-3-4",
                }:
                    if mask & ~0x1200A9:
                        unsafe()
                principals.add(principal)
            if not ancestor and principals != {self.sid, "S-1-5-18"}:
                unsafe()


def local_windows_path(value):
    """Lexical only: never resolve, stat or create an untrusted target."""
    if not isinstance(value, (str, Path)):
        unsafe()
    text = str(value).replace("/", "\\")
    if (
        not 3 <= len(text) <= 32760
        or not re.match(r"^[A-Za-z]:\\", text)
        or any(ord(char) < 32 or ord(char) == 127 for char in text)
    ):
        unsafe()
    for part in text[3:].split("\\"):
        if not part:
            continue
        base = part.partition(".")[0].rstrip(" ")
        if (
            part in {".", ".."}
            or part.endswith((" ", "."))
            or any(char in '<>:"|?*' for char in part)
            or re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³]", base, re.I)
        ):
            unsafe()
    return PureWindowsPath(text)


def windows_directory(value, *, create):
    # Syntax and token-profile scope precede *all* target filesystem probes.
    path = Path(local_windows_path(value))
    security = WindowsSecurity(with_profile=True)
    home = security.profile
    if path == home or not path.is_relative_to(home):
        unsafe()
    # Parent components are checked before touching their descendants. In
    # particular, lstat a junction itself, never resolve or probe its child.
    chain = (*reversed(path.parents), path)
    for item in chain:
        if item == path and create:
            security.create_directory(path)
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            unsafe()
        if item == home or item.is_relative_to(home):
            security.check(item, directory=True, ancestor=item != path)
    if path.resolve(strict=True) != path:
        unsafe()
    return path


def private_directory(value, *, create=False):
    try:
        if os.name == "nt":
            return windows_directory(value, create=create)
        if not isinstance(value, (str, Path)):
            unsafe()
        path = Path(value)
        if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
            unsafe()
        if create:
            path.mkdir(mode=0o700)
        if path.resolve(strict=True) != path:
            unsafe()
        for item in (path, *path.parents):
            info = item.lstat()
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                unsafe()
        from .tpm2 import private_directory as check_posix

        check_posix(path)
        return path
    except (OSError, ValueError, TypeError):
        unsafe()


def private_file(path):
    try:
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x400
            or info.st_nlink != 1
            or info.st_size > 16 * 1024 * 1024
        ):
            unsafe()
        if os.name == "nt":
            WindowsSecurity().check(path, directory=False)
        elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
            unsafe()
    except OSError:
        unsafe()


_DPAPI_LOCK = threading.RLock()
_DPAPI_PENDING = None


class _DpapiBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def _dpapi_error(owner):
    error = ClientError("unsafe_state_storage", "Use private local device-state storage.")
    error.dpapi_owner = owner
    return error


class _DpapiOwner:
    """Original native output; strong process registry survives consumer error remapping."""

    def __init__(self, data, context, decrypt):
        self.closed = self.calling = False
        self.operated = self.release_unknown = False
        self.free_result = None
        self.output = _DpapiBlob()
        self.source_buffer = ctypes.create_string_buffer(data)
        self.entropy_buffer = ctypes.create_string_buffer(context)
        self.source = _DpapiBlob(len(data), ctypes.cast(self.source_buffer, ctypes.c_void_p))
        self.entropy = _DpapiBlob(len(context), ctypes.cast(self.entropy_buffer, ctypes.c_void_p))
        self.api = ctypes.WinDLL("crypt32.dll", use_last_error=True, winmode=0x800)
        self.kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        self.operation = self.api.CryptUnprotectData if decrypt else self.api.CryptProtectData
        self.operation.argtypes = [
            ctypes.POINTER(_DpapiBlob),
            ctypes.c_void_p,
            ctypes.POINTER(_DpapiBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DpapiBlob),
        ]
        self.operation.restype = wintypes.BOOL
        self.kernel.LocalFree.argtypes = [ctypes.c_void_p]
        self.kernel.LocalFree.restype = ctypes.c_void_p

    def run(self):
        with _DPAPI_LOCK:
            if self.closed or self.calling or self.operated or _DPAPI_PENDING is not self:
                raise _dpapi_error(self) from None
            self.calling = self.operated = True
            try:
                ok = self.operation(
                    ctypes.byref(self.source),
                    None,
                    ctypes.byref(self.entropy),
                    None,
                    None,
                    1,
                    ctypes.byref(self.output),
                )
            finally:
                self.calling = False
            if not ok or not 0 < self.output.size <= 256 * 1024 or not self.output.data:
                unsafe()
            return ctypes.string_at(self.output.data, self.output.size)

    def close(self):
        from .key_process import defer_worker_interrupt

        global _DPAPI_PENDING
        # Release the provider lock before replaying a user signal handler.
        with defer_worker_interrupt(), _DPAPI_LOCK:
            if self.closed:
                return
            if self.calling or self.release_unknown:
                raise _dpapi_error(self) from None
            if self.output.data:
                self.release_unknown = True
                self.free_result = self.kernel.LocalFree(self.output.data)
                self.release_unknown = False  # Only a returned value resolves the release attempt.
                if self.free_result:
                    raise _dpapi_error(self) from None
            self.output.data, self.output.size = None, 0
            self.source.data = self.entropy.data = None
            self.source_buffer = self.entropy_buffer = None
            self.closed = True
            if _DPAPI_PENDING is self:
                _DPAPI_PENDING = None


def dpapi(data, context, *, decrypt=False):
    """Current-user, UI-forbidden protection; original output closes before result."""
    from .key_process import defer_worker_interrupt

    global _DPAPI_PENDING
    if not isinstance(data, bytes) or not 0 < len(data) <= 256 * 1024:
        unsafe()
    owner = None
    try:
        with defer_worker_interrupt(), _DPAPI_LOCK:
            if _DPAPI_PENDING is not None:
                owner = _DPAPI_PENDING
                raise _dpapi_error(owner) from None
            owner = _DpapiOwner(data, context, decrypt)
            _DPAPI_PENDING = owner  # Registered before the first native output allocation.
            result, primary = None, None
            try:
                result = owner.run()
            except BaseException as error:
                primary = error
            try:
                owner.close()
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note("Original DPAPI output cleanup remains unconfirmed.")
            if primary is not None:
                raise primary
            return result
    except BaseException as error:
        if owner is not None and not owner.closed:
            error.dpapi_owner = owner
        raise
