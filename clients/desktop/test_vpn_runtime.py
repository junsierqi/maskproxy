"""Runtime integrity components; optional actual vendor runtime, no tunnel/dial."""

import argparse
import base64
import ctypes
import errno
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import test_profiles as profile_fixture
import test_vpn_process as process_fixture
import vpn_process_fixture as child_fixture
from maskproxy_device.controller import Controller
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.profiles import parse_profile
from maskproxy_device.vpn_management import ManagementListener
from maskproxy_device.vpn_process import GuardedProcess
from maskproxy_device.vpn_runtime import (
    LINUX_DNS_SIZE,
    VERSION,
    WINDOWS_FILES,
    ApprovedRuntime,
    approved_manifest,
    check_version,
)
from test_state import windows_environment_safe
from test_vpn_management import events_until

RUNTIME = None
UNCHECKED_RUNTIME = None


class ContractTests(unittest.TestCase):
    def test_context_retains_pins_and_original_failure_until_child_retry_completes(self):
        for original in (RuntimeError("operation fixture"), KeyboardInterrupt()):
            with self.subTest(kind=type(original).__name__), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp).resolve()
                child = GuardedProcess(child_fixture.command("block", directory))
                watcher = process_fixture.Watch(child.pid)
                pin = (directory / "pin").open("wb")
                runtime = ApprovedRuntime.__new__(ApprovedRuntime)
                runtime.closed, runtime.closing = False, False
                runtime.pins, runtime.descriptor = [pin], None
                try:
                    with process_fixture.ProcessTests.cleanup_fault(self, child):
                        with self.assertRaises(type(original)) as result:
                            with runtime, child:
                                raise original
                        self.assertIs(result.exception, original)
                        self.assertIs(original.cleanup_owner, child)
                        self.assertIs(original.runtime_owner, runtime)
                        self.assertFalse(watcher.exited())
                        self.assertFalse(pin.closed)
                        with self.assertRaises(ClientError):
                            runtime.close()
                        self.assertFalse(pin.closed)
                        with self.assertRaises(ClientError):
                            _ = runtime.executable
                    runtime.close()
                    self.assertTrue(watcher.wait())
                    self.assertTrue(pin.closed)
                    self.assertTrue(runtime.closed)
                finally:
                    child.close()
                    watcher.close()
                    pin.close()

    def test_runtime_constructor_keeps_child_and_pins_when_version_probe_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            child = GuardedProcess(child_fixture.command("block", directory))
            watcher = process_fixture.Watch(child.pid)
            pin = (directory / "pin").open("wb")
            failure = ClientError("vpn_process_failed", "probe fixture")
            failure.cleanup_owner = child

            def interrupted(runtime, _value):
                runtime.pins = [pin]
                raise failure

            try:
                with (
                    process_fixture.ProcessTests.cleanup_fault(self, child),
                    patch.object(
                        ApprovedRuntime, "_windows" if os.name == "nt" else "_linux", interrupted
                    ),
                    self.assertRaises(ClientError) as result,
                ):
                    ApprovedRuntime(directory)
                runtime = result.exception.runtime_owner
                self.assertIs(result.exception.cleanup_owner, child)
                self.assertFalse(watcher.exited())
                self.assertFalse(pin.closed)
                runtime.close()
                self.assertTrue(watcher.wait())
                self.assertTrue(pin.closed)
                self.assertTrue(runtime.closed)
            finally:
                child.close()
                watcher.close()
                pin.close()

    @unittest.skipUnless(
        sys.platform == "linux", "Linux native close cancellation critical section"
    )
    def test_sigint_is_delivered_after_native_descriptor_ownership_is_retired(self):
        with tempfile.TemporaryDirectory(prefix="maskproxy-close-signal-") as temp:
            descriptor = os.open(Path(temp) / "fixture", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            runtime = ApprovedRuntime.__new__(ApprovedRuntime)
            runtime.closed, runtime.pins, runtime.descriptor = False, [], descriptor
            native = os.close

            def interrupted(value):
                signal.raise_signal(signal.SIGINT)
                native(value)

            with patch("maskproxy_device.vpn_runtime.os.close", side_effect=interrupted):
                with self.assertRaises(KeyboardInterrupt):
                    runtime.close()
            self.assertIsNone(runtime.descriptor)
            with self.assertRaises(OSError) as result:
                os.fstat(descriptor)
            self.assertEqual(result.exception.errno, errno.EBADF)
            runtime.close()

    @unittest.skipUnless(sys.platform == "linux", "Linux close error does not permit FD retry")
    def test_close_error_never_retries_a_reused_native_descriptor(self):
        with tempfile.TemporaryDirectory(prefix="maskproxy-close-") as temp:
            first, second = Path(temp) / "first", Path(temp) / "second"
            descriptor = os.open(first, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            runtime = ApprovedRuntime.__new__(ApprovedRuntime)
            runtime.closed, runtime.pins, runtime.descriptor = False, [], descriptor
            native = os.close

            def released_with_error(value):
                native(value)  # Controlled real release, not a real disk failure.
                raise OSError(errno.EIO, "close error fixture")

            with patch("maskproxy_device.vpn_runtime.os.close", side_effect=released_with_error):
                with self.assertRaises(OSError):
                    runtime.close()
            self.assertIsNone(runtime.descriptor)
            reused = os.open(second, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            try:
                self.assertEqual(reused, descriptor)
                runtime.close()
                self.assertTrue(os.fstat(reused))
            finally:
                native(reused)

    def test_cleanup_attempts_all_resources_preserves_error_and_allows_explicit_retry(self):
        runtime = ApprovedRuntime.__new__(ApprovedRuntime)
        cancellation = KeyboardInterrupt()
        failed = Mock()
        failed.close.side_effect = [cancellation, None]
        other = Mock()
        runtime.closed, runtime.pins, runtime.descriptor = False, [failed, other], 123456
        with patch("maskproxy_device.vpn_runtime.os.close") as close:
            with self.assertRaises(KeyboardInterrupt) as result:
                runtime.close()
            self.assertIs(result.exception, cancellation)
            other.close.assert_called_once()
            close.assert_called_once_with(123456)  # Fake FD, no native close.
            self.assertIsNone(runtime.descriptor)
            self.assertEqual(runtime.pins, [failed])
            self.assertFalse(runtime.closed)
            with self.assertRaises(ClientError):
                runtime.__enter__()
            with self.assertRaises(ClientError):
                _ = runtime.executable
            runtime.close()
            self.assertTrue(runtime.closed)
            self.assertEqual(failed.close.call_count, 2)
            runtime.close()
            self.assertEqual(failed.close.call_count, 2)

    def test_cleanup_failure_does_not_mask_original_constructor_cancellation(self):
        cancellation = KeyboardInterrupt()
        with (
            patch.object(ApprovedRuntime, "_windows", side_effect=cancellation),
            patch.object(ApprovedRuntime, "_linux", side_effect=cancellation),
            patch.object(ApprovedRuntime, "close", side_effect=OSError("cleanup fixture")),
        ):
            with self.assertRaises(KeyboardInterrupt) as result:
                ApprovedRuntime(Path.cwd())
        self.assertIs(result.exception, cancellation)
        self.assertIn("cleanup", result.exception.__notes__[0])

    def test_builtin_manifest_is_exact_public_vendor_core(self):
        data = approved_manifest()
        self.assertEqual(data["version"], VERSION)
        self.assertEqual(set(data["files"]), WINDOWS_FILES)
        self.assertEqual(data["archive"]["size"], 5906432)
        self.assertEqual(
            data["archive"]["sha256"],
            "77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3",
        )
        self.assertEqual(
            data["verification"]["primary_fingerprint"],
            "F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7",
        )
        self.assertNotIn("PRIVATE KEY", json.dumps(data))

    def test_version_requires_exact_approved_linux_header(self):
        good = b"OpenVPN 2.7.10 x86_64-pc-linux-gnu [SSL (OpenSSL)] [AEAD]\n"
        self.assertEqual(check_version(good), VERSION)
        for bad in (
            good.replace(b"2.7.10", b"2.6.19"),
            good.replace(b"2.7.10", b"2.7.10.1"),
            good.replace(b"OpenSSL", b"mbed TLS"),
            b"",
            b"x" * 16385,
            b"\xff",
            "OpenVPN 2.7.10",
        ):
            with self.assertRaises(ClientError):
                check_version(bad)

    def test_invalid_types_and_relative_paths_never_launch(self):
        with patch("maskproxy_device.vpn_runtime.GuardedProcess") as spawn:
            for value in (None, b"/bin/openvpn", 1, "openvpn"):
                with self.assertRaises(ClientError):
                    ApprovedRuntime(value)
            spawn.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux untrusted parent policy")
    def test_owned_writable_parent_is_refused_before_any_probe(self):
        with tempfile.TemporaryDirectory(prefix="maskproxy-untrusted-") as temp:
            root = Path(temp)
            root.chmod(0o777)
            path = root / "fixture"
            path.write_bytes(b"public-untrusted-fixture" * 4)
            path.chmod(0o700)
            with patch("maskproxy_device.vpn_runtime.GuardedProcess") as spawn:
                with self.assertRaises(ClientError):
                    ApprovedRuntime(path)
                spawn.assert_not_called()


@unittest.skipUnless(os.name == "nt", "Windows native file pins")
class WindowsPinTests(unittest.TestCase):
    def setUp(self):
        if not windows_environment_safe():
            self.skipTest("Existing host profile/temp ancestors are unsafe; no ACL repair")
        self.temp = tempfile.TemporaryDirectory(prefix="maskproxy-runtime-")
        self.addCleanup(self.temp.cleanup)
        self.directory = private_directory(Path(self.temp.name).resolve() / "private", create=True)

    def pin(self, path, data):
        from maskproxy_device.vpn_runtime_windows import PinnedPath

        pin = PinnedPath(path, size=len(data), sha256=hashlib.sha256(data).hexdigest())
        self.addCleanup(pin.close)
        return pin

    def test_native_acquire_sigint_registers_handle_before_delivery_and_cleanup(self):
        from maskproxy_device import vpn_runtime_windows as native_module

        path, data = self.directory / "fixture.bin", b"public-acquire-fixture"
        path.write_bytes(data)
        probe = self.pin(path, data)
        api, create = probe.api, probe.api.CreateFileW
        probe.close()
        opened = []

        def interrupted(*args):
            handle = create(*args)
            opened.append(handle)
            signal.raise_signal(signal.SIGINT)
            return handle

        with (
            patch.object(native_module.ctypes, "WinDLL", return_value=api),
            patch.object(api, "CreateFileW", side_effect=interrupted),
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.pin(path, data)
        self.assertEqual(len(opened), 1)
        api.GetHandleInformation.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.POINTER(ctypes.wintypes.DWORD),
        ]
        flags = ctypes.wintypes.DWORD()
        self.assertFalse(api.GetHandleInformation(opened[0], ctypes.byref(flags)))
        self.assertEqual(ctypes.get_last_error(), 6)
        with path.open("r+b"):
            pass

    def test_runtime_registers_completed_pin_before_delivering_sigint(self):
        from maskproxy_device import vpn_runtime_windows as native_module

        original = native_module.PinnedPath.__init__

        def interrupted(pin, *args, **kwargs):
            original(pin, *args, **kwargs)
            signal.raise_signal(signal.SIGINT)

        with patch.object(native_module.PinnedPath, "__init__", new=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                ApprovedRuntime(self.directory)
        target = self.directory.with_name("renamed")
        self.directory.rename(target)
        target.rename(self.directory)

    def test_native_pin_denies_existing_writer_and_later_overwrite_delete(self):
        path, data = self.directory / "fixture.bin", b"public-integrity-fixture"
        path.write_bytes(data)
        with path.open("r+b"):
            with self.assertRaises(ClientError):
                self.pin(path, data)
        pin = self.pin(path, data)
        with self.assertRaises(OSError):
            path.write_bytes(b"changed")
        with self.assertRaises(OSError):
            path.unlink()
        with self.assertRaises(OSError):
            path.rename(path.with_name("replacement"))
        self.assertEqual(path.read_bytes(), data)
        pin.close()
        pin.close()
        path.unlink()

    def test_native_close_cancellation_keeps_or_retires_correct_handle(self):
        path, data = self.directory / "fixture.bin", b"public-close-fixture"
        path.write_bytes(data)
        for when in ("before", "after"):
            with self.subTest(when=when):
                pin = self.pin(path, data)
                native, original = pin.api.CloseHandle, pin.handle
                cancellation = KeyboardInterrupt()

                def close(handle, when=when, cancellation=cancellation, native=native):
                    if when == "before":
                        raise cancellation  # No native close occurred.
                    result = native(handle)
                    signal.raise_signal(signal.SIGINT)  # After real kernel close.
                    return result

                with patch.object(pin.api, "CloseHandle", side_effect=close):
                    with self.assertRaises(KeyboardInterrupt):
                        pin.close()
                self.assertEqual(pin.handle, original if when == "before" else None)
                pin.close()
                self.assertIsNone(pin.handle)
                with path.open("r+b"):
                    pass

    def test_hash_size_hardlink_and_directory_substitution_are_rejected(self):
        from maskproxy_device.vpn_runtime_windows import PinnedPath

        path = self.directory / "fixture.bin"
        path.write_bytes(b"public-original")
        for size, digest in (
            (14, "0" * 64),
            (1, hashlib.sha256(b"public-original").hexdigest()),
        ):
            with self.assertRaises(ClientError):
                PinnedPath(path, size=size, sha256=digest)
            # Failure must have released the read pin.
            with path.open("r+b"):
                pass
        link = self.directory / "hardlink"
        os.link(path, link)
        with self.assertRaises(ClientError):
            self.pin(path, b"public-original")
        link.unlink()
        with self.assertRaises(ClientError):
            self.pin(self.directory, b"public-original")

    def test_directory_pin_refuses_rename_until_context_closed(self):
        from maskproxy_device.vpn_runtime_windows import PinnedPath

        pin = PinnedPath(self.directory, directory=True)
        self.addCleanup(pin.close)
        target = self.directory.with_name("renamed")
        with self.assertRaises(OSError):
            self.directory.rename(target)
        pin.close()
        self.directory.rename(target)
        target.rename(self.directory)

    def test_native_reparse_junction_is_refused_without_resolving_target(self):
        from maskproxy_device.vpn_runtime_windows import PinnedPath

        target, junction = self.directory / "target", self.directory / "junction"
        target.mkdir()
        code = (
            "$ErrorActionPreference='Stop'; "
            "$data=[Console]::In.ReadToEnd()|ConvertFrom-Json; "
            "New-Item -ItemType Junction -Path $data.link -Target $data.target|Out-Null"
        )
        subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-EncodedCommand",
                base64.b64encode(code.encode("utf-16le")).decode(),
            ],
            input=json.dumps({"link": str(junction), "target": str(target)}),
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )
        with patch.object(Path, "resolve", side_effect=AssertionError("resolve")):
            with self.assertRaises(ClientError):
                PinnedPath(junction, directory=True)
        junction.rmdir()  # Failure must have released only its owned native pin.
        self.assertTrue(target.is_dir())

    def test_missing_manifest_files_and_extra_items_never_launch(self):
        with patch("maskproxy_device.vpn_runtime.GuardedProcess") as spawn:
            with self.assertRaises(ClientError):
                ApprovedRuntime(self.directory)
            (self.directory / "unexpected.dll").write_bytes(b"fixture")
            with self.assertRaises(ClientError):
                ApprovedRuntime(self.directory)
            spawn.assert_not_called()
        # Failed runtime verification must not leave a directory pin.
        target = self.directory.with_name("renamed")
        self.directory.rename(target)
        target.rename(self.directory)


@unittest.skipUnless(sys.platform == "linux", "Linux trusted executable policy")
class LinuxPolicyTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("Root-owned fixture required; unprivileged path refusal remains tested")
        base = Path.cwd().resolve() / "build"
        for parent in (base, *base.parents):
            info = parent.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                self.skipTest("Fixture build path is not root-controlled; no permission repair")
        self.temp = tempfile.TemporaryDirectory(prefix="runtime-policy-", dir=base)
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.path = self.directory / "fixture"
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[16:20] = b"\x02\x00\x3e\x00"
        self.path.write_bytes(header)
        self.path.chmod(0o700)

    def assert_rejected_without_launch(self):
        with patch("maskproxy_device.vpn_runtime.GuardedProcess") as spawn:
            with self.assertRaises(ClientError):
                ApprovedRuntime(self.path)
            spawn.assert_not_called()

    def test_native_open_sigint_is_registered_then_closed_before_cancellation_escapes(self):
        native, opened = os.open, []

        def interrupted(*args, **kwargs):
            descriptor = native(*args, **kwargs)
            opened.append(descriptor)
            signal.raise_signal(signal.SIGINT)
            return descriptor

        with patch("maskproxy_device.vpn_runtime.os.open", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                ApprovedRuntime(self.path)
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError) as result:
            os.fstat(opened[0])
        self.assertEqual(result.exception.errno, errno.EBADF)

    def test_script_suid_group_write_and_nonexecutables_refused_before_probe(self):
        for mode in (0o4700, 0o2700, 0o720, 0o600):
            self.path.chmod(mode)
            self.assert_rejected_without_launch()
        self.path.chmod(0o700)
        self.path.write_bytes(b"#!/bin/sh\n" + b"x" * 64)
        self.assert_rejected_without_launch()

    def test_fifo_refused_before_open_or_version_probe(self):
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        with patch("maskproxy_device.vpn_runtime.os.open") as opened:
            self.assert_rejected_without_launch()
            opened.assert_not_called()

    def test_unsafe_ancestor_symlink_and_hardlink_refused_before_probe(self):
        self.directory.chmod(0o777)
        self.assert_rejected_without_launch()
        self.directory.chmod(0o700)
        link = self.directory / "link"
        os.link(self.path, link)
        self.assert_rejected_without_launch()
        link.unlink()
        self.path.rename(link)
        self.path.symlink_to(link)
        self.assert_rejected_without_launch()

    def test_file_capability_and_unknown_xattr_result_are_failclosed(self):
        for value in (b"capability-fixture", PermissionError("fixture")):
            with patch("maskproxy_device.vpn_runtime.os.getxattr") as read:
                if isinstance(value, Exception):
                    read.side_effect = value
                else:
                    read.return_value = value
                self.assert_rejected_without_launch()

    def dns_fixture(self, name, *, literal=True, layout="sbin"):
        """Owned files/synthetic ELF; fixture hash approval, never vendor approval."""
        prefix = self.directory / name
        executable = prefix / layout / "openvpn"
        helper = prefix / "libexec" / "openvpn" / "dns-updown"
        executable.parent.mkdir(parents=True, mode=0o700)
        helper.parent.mkdir(parents=True, mode=0o700)
        data = b"public nonexecuted DNS fixture\n".ljust(LINUX_DNS_SIZE, b"#")
        helper.write_bytes(data)
        helper.chmod(0o700)
        executable.write_bytes(
            b"fixture ELF\0" + (os.fsencode(helper) if literal else b"wrong") + b"\0"
        )
        runtime = ApprovedRuntime.__new__(ApprovedRuntime)
        runtime.closed, runtime.closing, runtime.pins = False, False, []
        runtime._pending_child = None
        runtime._executable = executable
        runtime.descriptor = os.open(executable, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(runtime.close)
        return runtime, helper, data

    def test_exact_service_companion_grants_explicit_capability_without_fallback(self):
        from maskproxy_device import vpn_runtime as module

        runtime, helper, data = self.dns_fixture("service")
        service_data = data.ljust(module.SERVICE_CHECKED_SIZE, b"#")
        helper.write_bytes(service_data)
        with patch.object(
            module, "SERVICE_CHECKED_SHA256", hashlib.sha256(service_data).hexdigest()
        ):
            self.assertEqual(runtime.require_network_support(), "systemd-resolved")
            helper.write_bytes(service_data[:-1] + b"!")
            with self.assertRaises(ClientError):
                runtime.require_network_support()
        helper.write_bytes(data)
        with patch.object(module, "LINUX_DNS_SHA256", hashlib.sha256(data).hexdigest()):
            self.assertEqual(runtime.require_network_support(), "regular-file")

    def test_dns_fixture_hash_size_layout_literal_and_closed_context_refuse(self):
        for mode in ("valid", "hash", "size", "literal", "layout"):
            with self.subTest(mode=mode):
                runtime, helper, data = self.dns_fixture(
                    mode, literal=mode != "literal", layout="core" if mode == "layout" else "sbin"
                )
                if mode == "hash":
                    helper.write_bytes(b"x" + data[1:])
                elif mode == "size":
                    helper.write_bytes(data + b"x")
                with patch(
                    "maskproxy_device.vpn_runtime.LINUX_DNS_SHA256",
                    hashlib.sha256(data).hexdigest(),
                ):
                    if mode == "valid":
                        runtime.require_network_support()
                        runtime.close()
                        with self.assertRaises(ClientError):
                            runtime.require_network_support()
                    else:
                        with self.assertRaises(ClientError):
                            runtime.require_network_support()

    def test_dns_fixture_unsafe_file_parent_owner_links_and_type_refuse(self):
        for mode in (
            "writable",
            "suid",
            "nonexec",
            "parent",
            "owner",
            "symlink",
            "hardlink",
            "missing",
            "fifo",
        ):
            with self.subTest(mode=mode):
                runtime, helper, data = self.dns_fixture(mode)
                if mode in ("writable", "suid", "nonexec"):
                    helper.chmod({"writable": 0o720, "suid": 0o4700, "nonexec": 0o600}[mode])
                elif mode == "parent":
                    helper.parent.chmod(0o777)
                elif mode == "owner":
                    os.chown(helper, 65534, -1)
                elif mode == "symlink":
                    target = helper.with_suffix(".target")
                    helper.rename(target)
                    helper.symlink_to(target)
                elif mode == "hardlink":
                    os.link(helper, helper.with_suffix(".link"))
                else:
                    helper.unlink()
                    if mode == "fifo":
                        os.mkfifo(helper, 0o600)
                with (
                    patch(
                        "maskproxy_device.vpn_runtime.LINUX_DNS_SHA256",
                        hashlib.sha256(data).hexdigest(),
                    ),
                    self.assertRaises(ClientError),
                ):
                    runtime.require_network_support()

    def test_dns_fixture_capability_or_unknown_xattr_never_becomes_approval(self):
        runtime, _helper, data = self.dns_fixture("capability")
        for value in (b"capability fixture", PermissionError("fixture")):
            with (
                patch(
                    "maskproxy_device.vpn_runtime.LINUX_DNS_SHA256",
                    hashlib.sha256(data).hexdigest(),
                ),
                patch("maskproxy_device.vpn_runtime.os.getxattr") as read,
            ):
                if isinstance(value, Exception):
                    read.side_effect = value
                else:
                    read.return_value = value
                with self.assertRaises(ClientError):
                    runtime.require_network_support()


class ApprovedTargetTests(unittest.TestCase):
    def setUp(self):
        if not RUNTIME:
            self.skipTest("Supply --runtime for actual approved runtime; no PATH discovery")

    def test_actual_runtime_identity_and_idempotent_close(self):
        runtime = ApprovedRuntime(RUNTIME)
        self.addCleanup(runtime.close)
        with runtime:
            self.assertEqual(runtime.version, VERSION)
            self.assertTrue(runtime.executable.is_absolute())
            self.assertRegex(runtime.sha256, r"^[0-9a-f]{64}$")
        runtime.close()
        with self.assertRaises(ClientError):
            runtime.__enter__()

    def test_actual_network_support_requires_approved_companion_and_alive_context(self):
        with ApprovedRuntime(RUNTIME) as runtime:
            runtime.require_network_support()
            self.assertFalse(runtime.closed)
        with self.assertRaises(ClientError):
            runtime.require_network_support()

    @unittest.skipUnless(sys.platform == "linux", "Unchecked Linux companion refusal")
    def test_actual_unchecked_companion_is_refused_for_active_network_support(self):
        if not UNCHECKED_RUNTIME:
            self.skipTest("Supply --unchecked-runtime for explicit preserved original context")
        with ApprovedRuntime(UNCHECKED_RUNTIME) as runtime:
            with self.assertRaises(ClientError) as result:
                runtime.require_network_support()
            self.assertEqual(result.exception.code, "unapproved_vpn_runtime")
            self.assertFalse(runtime.closed)
        with self.assertRaises(ClientError):
            runtime.require_network_support()

    def test_actual_approved_context_guards_verified_held_openvpn(self):
        self.held_core_stop(terminal=False)

    def test_actual_terminal_management_eof_exits_before_forced_owner_close(self):
        self.held_core_stop(terminal=True)

    def held_core_stop(self, *, terminal):
        profile_fixture.ProfileTests.setUpClass()
        profile = replace(
            parse_profile(profile_fixture.ProfileTests.data), host="127.0.0.1", port=9
        )
        with tempfile.TemporaryDirectory(prefix="mp-runtime-held-") as temp:
            directory = Path(temp).resolve()
            if os.name != "nt":
                directory.chmod(0o700)
            listener = ManagementListener(directory)  # No binding: cannot release HOLD.
            self.addCleanup(listener.close)
            with ApprovedRuntime(RUNTIME) as runtime:
                command = [
                    str(runtime.executable),
                    "--config",
                    "stdin",
                    "--dev",
                    "null",
                    "--disable-dco",
                    "--route-noexec",
                    "--ifconfig-noexec",
                    "--script-security",
                    "0",
                    "--auth-user-pass",
                    "--auth-nocache",
                    *listener.arguments,
                ]
                with GuardedProcess(command) as child:
                    child.write_input(profile.configuration().encode())
                    with listener.accept(child) as stream:
                        self.assertTrue(any(x.kind == "hold" for x in events_until(stream, "hold")))
                        self.assertTrue(stream.hold_pending)
                        self.assertFalse(stream.auth_pending)
                        self.assertFalse(runtime.closed)
                        if os.name == "nt":
                            with self.assertRaises(OSError):
                                runtime.executable.open("r+b")
                        if terminal:
                            close = child.close
                            observed = []

                            def retire():
                                # Actual exit before exact owner closure can force it.
                                observed.append(child.poll())
                                self.assertEqual(observed, [0])
                                self.assertFalse(child.closed)
                                self.assertFalse(runtime.closed)
                                close()

                            request_stop = stream.request_stop

                            def terminal_request():
                                # Inject terminal closure at the stop boundary so
                                # exit cannot race the initial real child.poll().
                                stream.close()
                                request_stop()

                            with (
                                patch.object(stream, "request_stop", side_effect=terminal_request),
                                patch.object(child, "close", side_effect=retire),
                            ):
                                with self.assertRaises(ClientError) as result:
                                    Controller.stop_core(child, stream)
                            self.assertEqual(result.exception.code, "vpn_management_failed")
                            self.assertEqual(observed, [0])
                        else:
                            stream.request_stop()
                            deadline = time.monotonic() + 5
                            while child.poll() is None and time.monotonic() < deadline:
                                time.sleep(0.01)
                            self.assertEqual(child.poll(), 0)
                            self.assertFalse(child.closed)
                            self.assertTrue(stream.stopping)
                        self.assertFalse(runtime.closed)
                # Child has been stopped before approved file pins are released.
                self.assertTrue(child.closed)

    def test_actual_held_core_cleanup_fault_retains_approved_pins_until_retry(self):
        profile_fixture.ProfileTests.setUpClass()
        profile = replace(
            parse_profile(profile_fixture.ProfileTests.data), host="127.0.0.1", port=9
        )
        with tempfile.TemporaryDirectory(prefix="mp-runtime-retry-") as temp:
            directory = Path(temp).resolve()
            if os.name != "nt":
                directory.chmod(0o700)
            listener = ManagementListener(directory)
            runtime = ApprovedRuntime(RUNTIME)
            executable = runtime.executable
            child = None
            watcher = None
            stream = None
            try:
                child = GuardedProcess(
                    [
                        str(executable),
                        "--config",
                        "stdin",
                        "--dev",
                        "null",
                        "--disable-dco",
                        "--route-noexec",
                        "--ifconfig-noexec",
                        "--script-security",
                        "0",
                        "--auth-user-pass",
                        "--auth-nocache",
                        *listener.arguments,
                    ]
                )
                watcher = process_fixture.Watch(child.pid)
                child.write_input(profile.configuration().encode())
                stream = listener.accept(child)
                self.assertTrue(any(x.kind == "hold" for x in events_until(stream, "hold")))
                original = RuntimeError("approved core cleanup fixture")
                with process_fixture.ProcessTests.cleanup_fault(self, child):
                    with self.assertRaises(RuntimeError) as result:
                        with runtime, child:
                            raise original
                    self.assertIs(result.exception, original)
                    self.assertIs(original.runtime_owner, runtime)
                    self.assertIs(original.cleanup_owner, child)
                    self.assertFalse(watcher.exited())
                    self.assertFalse(runtime.closed)
                    if os.name == "nt":
                        self.assertTrue(runtime.pins)
                        with self.assertRaises(OSError):
                            executable.open("r+b")
                    else:
                        self.assertGreater(os.fstat(runtime.descriptor).st_size, 0)
                runtime.close()
                self.assertTrue(watcher.wait())
                self.assertTrue(child.closed)
                self.assertTrue(runtime.closed)
            finally:
                if child is not None:
                    child.close()
                runtime.close()
                if stream is not None:
                    stream.close()
                listener.close()
                if watcher is not None:
                    watcher.close()

    @unittest.skipUnless(os.name == "nt", "Windows actual vendor core tampering")
    def test_actual_core_hash_tamper_missing_and_extra_refused(self):
        if not windows_environment_safe():
            self.skipTest("Unsafe host fixture ancestors")
        with tempfile.TemporaryDirectory(prefix="maskproxy-core-") as temp:
            root = private_directory(Path(temp).resolve() / "private", create=True)
            for name in WINDOWS_FILES:
                shutil.copyfile(Path(RUNTIME) / name, root / name)
            with ApprovedRuntime(root) as runtime:
                with self.assertRaises(OSError):
                    (root / "openvpn.exe").write_bytes(b"changed")
                self.assertEqual(runtime.version, VERSION)
            path = root / "libcrypto-3-x64.dll"
            with path.open("r+b") as stream:
                stream.seek(1024)
                stream.write(b"tamper")
            with self.assertRaises(ClientError):
                ApprovedRuntime(root)
            shutil.copyfile(Path(RUNTIME) / path.name, path)
            path.unlink()
            with self.assertRaises(ClientError):
                ApprovedRuntime(root)
            shutil.copyfile(Path(RUNTIME) / path.name, path)
            (root / "unexpected.dll").write_bytes(b"fixture")
            with self.assertRaises(ClientError):
                ApprovedRuntime(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--runtime")
    parser.add_argument("--unchecked-runtime")
    options, remaining = parser.parse_known_args()
    RUNTIME = options.runtime
    UNCHECKED_RUNTIME = options.unchecked_runtime
    unittest.main(argv=[sys.argv[0], *remaining])
