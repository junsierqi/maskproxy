"""Microsoft Platform Crypto Provider. Invoke only inside the bounded worker."""

import ctypes
import hashlib
import struct
from ctypes import wintypes

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .errors import ClientError

SILENT = 0x40


class CngMutex:
    """Serialize this user's alias across workers before CreatePersistedKey.

    PCP does not reserve a name atomically at CreatePersistedKey: two new
    handles can both finalize. Use a user/SYSTEM-only kernel mutex, and still
    omit OVERWRITE on creation. Kernel cleanup handles a terminated worker.
    """

    def __init__(self, alias):
        self.handle, self.acquired = None, False
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        security = ctypes.WinDLL("advapi32", use_last_error=True)
        pointer, handle, dword = ctypes.c_void_p, wintypes.HANDLE, wintypes.DWORD
        self.kernel.GetCurrentProcess.restype = handle
        self.kernel.CloseHandle.argtypes = [handle]
        self.kernel.LocalFree.argtypes = [pointer]
        self.kernel.LocalFree.restype = pointer
        self.kernel.CreateMutexW.argtypes = [pointer, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel.CreateMutexW.restype = handle
        self.kernel.WaitForSingleObject.argtypes = [handle, dword]
        self.kernel.WaitForSingleObject.restype = dword
        self.kernel.ReleaseMutex.argtypes = [handle]
        security.OpenProcessToken.argtypes = [handle, dword, ctypes.POINTER(handle)]
        security.GetTokenInformation.argtypes = [
            handle,
            ctypes.c_int,
            pointer,
            dword,
            ctypes.POINTER(dword),
        ]
        security.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(wintypes.LPWSTR)]
        security.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            dword,
            ctypes.POINTER(pointer),
            pointer,
        ]
        token, descriptor = handle(), pointer()
        try:
            if not security.OpenProcessToken(
                self.kernel.GetCurrentProcess(), 8, ctypes.byref(token)
            ):
                raise OSError
            info, size = ctypes.create_string_buffer(4096), dword()
            if not security.GetTokenInformation(token, 1, info, len(info), ctypes.byref(size)):
                raise OSError
            sid_pointer = ctypes.cast(info, ctypes.POINTER(pointer)).contents
            sid_string = wintypes.LPWSTR()
            if not security.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid_string)):
                raise OSError
            try:
                sid = sid_string.value
            finally:
                self.kernel.LocalFree(ctypes.cast(sid_string, pointer))
            sddl = f"D:P(A;;GA;;;SY)(A;;GA;;;{sid})"
            if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None
            ):
                raise OSError

            class Attributes(ctypes.Structure):
                _fields_ = [("length", dword), ("descriptor", pointer), ("inherit", wintypes.BOOL)]

            attributes = Attributes(ctypes.sizeof(Attributes), descriptor, False)
            self.handle = self.kernel.CreateMutexW(
                ctypes.byref(attributes), False, f"Global\\MaskProxyDeviceKey-v1-{sid}-{alias}"
            )
            if not self.handle:
                raise OSError
            result = self.kernel.WaitForSingleObject(self.handle, 10000)
            self.acquired = result in (0, 128)
            if result != 0:
                # Abandonment means the preceding result is unknown; an
                # explicit open may recover later, never create implicitly.
                raise ClientError(
                    "key_operation_failed",
                    "Device key operation could not obtain a clean exclusive lock.",
                )
        except BaseException:
            self.close()
            raise
        finally:
            if token:
                self.kernel.CloseHandle(token)
            if descriptor:
                self.kernel.LocalFree(descriptor)

    def close(self):
        if self.handle:
            if self.acquired:
                self.kernel.ReleaseMutex(self.handle)
                self.acquired = False
            self.kernel.CloseHandle(self.handle)
            self.handle = None


class CngKey:
    def __init__(self, alias, *, create=False):
        self.provider, self.key = ctypes.c_size_t(), ctypes.c_size_t()
        self.mutex = None
        self.api = ctypes.WinDLL("ncrypt")
        handle = ctypes.c_size_t
        pointer = ctypes.c_void_p
        dword = wintypes.DWORD
        definitions = {
            "NCryptOpenStorageProvider": [ctypes.POINTER(handle), wintypes.LPCWSTR, dword],
            "NCryptOpenKey": [handle, ctypes.POINTER(handle), wintypes.LPCWSTR, dword, dword],
            "NCryptCreatePersistedKey": [
                handle,
                ctypes.POINTER(handle),
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                dword,
                dword,
            ],
            "NCryptSetProperty": [handle, wintypes.LPCWSTR, pointer, dword, dword],
            "NCryptGetProperty": [
                handle,
                wintypes.LPCWSTR,
                pointer,
                dword,
                ctypes.POINTER(dword),
                dword,
            ],
            "NCryptFinalizeKey": [handle, dword],
            "NCryptExportKey": [
                handle,
                handle,
                wintypes.LPCWSTR,
                pointer,
                pointer,
                dword,
                ctypes.POINTER(dword),
                dword,
            ],
            "NCryptSignHash": [
                handle,
                pointer,
                pointer,
                dword,
                pointer,
                dword,
                ctypes.POINTER(dword),
                dword,
            ],
            "NCryptFreeObject": [handle],
            "NCryptDeleteKey": [handle, dword],
        }
        for name, types in definitions.items():
            getattr(self.api, name).argtypes = types
            getattr(self.api, name).restype = ctypes.c_long
        try:
            self.mutex = CngMutex(alias)
            self.check(
                self.api.NCryptOpenStorageProvider(
                    ctypes.byref(self.provider), "Microsoft Platform Crypto Provider", 0
                )
            )
            if not self.property(self.provider, "Impl Type") & 1:
                raise ClientError(
                    "key_not_protected", "A hardware device key provider is required."
                )
            if create:
                status = self.api.NCryptCreatePersistedKey(
                    self.provider, ctypes.byref(self.key), "ECDSA_P256", alias, 0, 0
                )
                if status & 0xFFFFFFFF == 0x8009000F:
                    raise ClientError(
                        "device_key_exists",
                        "Device key already exists; open it instead of replacing it.",
                    )
                self.check(status)
                for name, value in (("Export Policy", 0), ("Key Usage", 2)):
                    item = dword(value)
                    self.check(
                        self.api.NCryptSetProperty(
                            self.key, name, ctypes.byref(item), ctypes.sizeof(item), 0
                        )
                    )
                self.check(self.api.NCryptFinalizeKey(self.key, SILENT))
            else:
                status = self.api.NCryptOpenKey(
                    self.provider, ctypes.byref(self.key), alias, 0, SILENT
                )
                if status & 0xFFFFFFFF in (0x80090016, 0x80090011):
                    raise ClientError(
                        "device_key_missing",
                        "Device key is missing; it will not be regenerated automatically.",
                    )
                self.check(status)
            if self.property(self.key, "Export Policy") != 0:
                raise ClientError(
                    "key_not_protected", "A non-exportable P256 device key is required."
                )
            # PCP can report Length=0 for a valid ECC key. The authoritative
            # ECCPUBLICBLOB magic/coordinate length and P256 point validation
            # below establish the curve, rather than trusting that property.
            self.public()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def check(status):
        if status:
            raise ClientError(
                "key_provider_unavailable",
                "The TPM device key provider is unavailable or denied this operation.",
            )

    def property(self, handle, name):
        item, size = wintypes.DWORD(), wintypes.DWORD()
        self.check(
            self.api.NCryptGetProperty(
                handle, name, ctypes.byref(item), ctypes.sizeof(item), ctypes.byref(size), 0
            )
        )
        if size.value != 4:
            raise ClientError("key_provider_unavailable", "Invalid device key provider property.")
        return item.value

    def public(self):
        blob, size = ctypes.create_string_buffer(72), wintypes.DWORD()
        self.check(
            self.api.NCryptExportKey(
                self.key, 0, "ECCPUBLICBLOB", None, blob, 72, ctypes.byref(size), SILENT
            )
        )
        if size.value != 72 or struct.unpack("<II", blob.raw[:8]) != (0x31534345, 32):
            raise ClientError("key_not_protected", "A P256 signing device key is required.")
        key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(blob.raw[8:40], "big"),
            int.from_bytes(blob.raw[40:72], "big"),
            ec.SECP256R1(),
        ).public_key()
        return key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")

    def sign(self, message):
        digest = hashlib.sha256(message).digest()
        signature, size = ctypes.create_string_buffer(64), wintypes.DWORD()
        self.check(
            self.api.NCryptSignHash(
                self.key, None, digest, len(digest), signature, 64, ctypes.byref(size), SILENT
            )
        )
        if size.value != 64:
            raise ClientError("key_provider_unavailable", "Invalid device key signature.")
        return utils.encode_dss_signature(
            int.from_bytes(signature.raw[:32], "big"), int.from_bytes(signature.raw[32:], "big")
        )

    def export_rejected(self):
        size, forbidden = wintypes.DWORD(), ctypes.create_string_buffer(104)
        status = self.api.NCryptExportKey(
            self.key, 0, "ECCPRIVATEBLOB", None, forbidden, 104, ctypes.byref(size), SILENT
        )
        # Invalid flags, size errors or provider failures do not prove the
        # private scalar is protected. Require an explicit policy/capability
        # refusal using a valid, full-sized export request.
        return status & 0xFFFFFFFF in (0x80090010, 0x80090029, 0x8009000A)

    def delete(self):
        # PCP rejects SILENT on deletion with NTE_BAD_FLAGS. Zero is its
        # documented provider-specific form; only explicitly owned, no-PIN
        # keys are deleted, inside the same bounded worker as all operations.
        self.check(self.api.NCryptDeleteKey(self.key, 0))
        self.key.value = 0  # Delete frees the handle; do not FreeObject twice.

    def close(self):
        for handle in (self.key, self.provider):
            if handle.value:
                self.api.NCryptFreeObject(handle)
                handle.value = 0
        if self.mutex is not None:
            self.mutex.close()
            self.mutex = None
