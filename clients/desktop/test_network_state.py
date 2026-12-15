"""Safe verifier models; real mutations require acknowledged private parent."""

import argparse
import hashlib
import json
import os
import stat
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from maskproxy_device import network_state as module
from maskproxy_device.errors import ClientError

OWNED_CONTEXT = None


def baseline():
    return dict(
        v=1,
        backend="linux-regular-file",
        namespaces=dict(mnt=[1, 2], net=[1, 3]),
        routes4=['{"dev":"lo","dst":"127.0.0.0/8","table":"local"}'],
        routes6=[],
        dns=dict(sha256="a" * 64, mode=0o644, gid=0),
    )


def baseline_v2():
    value = baseline()
    value["v"] = 2
    value["namespaces"]["pid"] = [1, 4]
    return value


class SafeTests(unittest.TestCase):
    def test_strict_bounded_baseline_schema_and_independent_copy(self):
        value = baseline()
        decoded = module.validate(value)
        self.assertEqual(decoded, value)
        self.assertIsNot(decoded, value)
        variants = [
            None,
            {},
            {**value, "extra": 1},
            {**value, "v": True},
            {**value, "backend": "service"},
        ]
        for field, values in {
            "namespaces": [{}, dict(mnt=[1, True], net=[1, 3]), dict(mnt=[0, 2], net=[1, 3])],
            "routes4": [
                None,
                [1],
                ["{}"] * 257,
                ['{"a":1,"a":2}'],
                ['{"a": NaN}'],
                ['{"a":1.0e999}'],
                ['{"a":9223372036854775808}'],
                ["{" + "a" * 17000],
            ],
            "dns": [
                {},
                dict(sha256="a" * 63, mode=0o644, gid=0),
                dict(sha256="a" * 64, mode=0o666, gid=0),
                dict(sha256="a" * 64, mode=0o755, gid=0),
                dict(sha256="a" * 64, mode=0o644, gid=True),
            ],
        }.items():
            variants.extend({**baseline(), field: v} for v in values)
        for candidate in variants:
            with self.subTest(value=candidate), self.assertRaises(ClientError) as error:
                module.validate(candidate)
            self.assertEqual(error.exception.code, "invalid_network_baseline")

    def test_total_size_depth_unicode_and_noncanonical_route_order_refuse(self):
        variants = []
        value = baseline()
        value["routes4"] = ['{"b":1}', '{"a":1}']
        variants.append(value)
        value = baseline()
        value["routes4"] = ['{"a": 1}']
        variants.append(value)
        value = baseline()
        value["routes4"] = ['{"a":"\\ud800"}']
        variants.append(value)
        value = baseline()
        value["routes4"] = [module.canonical(dict(a="x" * 1000))] * 60
        variants.append(value)
        nested = {}
        cursor = nested
        for _ in range(20):
            cursor["a"] = {}
            cursor = cursor["a"]
        value = baseline()
        value["routes4"] = [module.canonical(nested)]
        variants.append(value)
        for value in variants:
            with self.assertRaises(ClientError):
                module.validate(value)

    def test_invalid_saved_baseline_never_reads_current_system(self):
        with patch.object(module, "capture") as capture:
            with self.assertRaises(ClientError):
                module.verify({})
            capture.assert_not_called()

    def test_oversized_python_shape_is_refused_before_any_json_serialization(self):
        candidates = [
            {**baseline(), "extra": 1},
            {**baseline(), "routes4": ["{}"] * 257},
            {**baseline(), "routes4": ["x" * 17000]},
            {**baseline(), "routes4": ["x" * 16384] * 3},
        ]
        for value in candidates:
            with patch.object(module, "canonical") as serialize, self.assertRaises(ClientError):
                module.validate(value)
            serialize.assert_not_called()

    def test_every_namespace_route_dns_mode_and_group_change_is_not_retired(self):
        with patch.object(module, "capture", return_value=baseline()):
            module.verify(baseline())
        for field, value in (
            ("routes4", []),
            ("routes6", ['{"dst":"::/0"}']),
            ("namespaces", dict(mnt=[1, 9], net=[1, 3])),
            ("dns", dict(sha256="b" * 64, mode=0o644, gid=0)),
            ("dns", dict(sha256="a" * 64, mode=0o600, gid=0)),
            ("dns", dict(sha256="a" * 64, mode=0o644, gid=1)),
        ):
            changed = {**baseline(), field: value}
            with (
                patch.object(module, "capture", return_value=changed),
                self.assertRaises(ClientError) as error,
            ):
                module.verify(baseline())
            self.assertEqual(error.exception.code, "network_state_changed")

    def test_explicit_verified_boot_namespace_allowance_never_waives_dns_or_routes(self):
        expected = baseline()
        actual = {**baseline(), "namespaces": dict(mnt=[1, 8], net=[1, 9])}
        with patch.object(module, "capture", return_value=actual):
            with self.assertRaises(ClientError):
                module.verify(expected)
            module.verify(expected, allow_new_namespace=True)
        self.assertEqual(expected, baseline())
        for field, value in (("routes4", []), ("dns", dict(sha256="b" * 64, mode=0o644, gid=0))):
            with (
                patch.object(module, "capture", return_value={**actual, field: value}),
                self.assertRaises(ClientError),
            ):
                module.verify(expected, allow_new_namespace=True)
        for value in (1, None, "true"):
            with patch.object(module, "capture") as capture, self.assertRaises(ClientError):
                module.verify(expected, allow_new_namespace=value)
            capture.assert_not_called()

    def test_fixed_bounded_route_command_preserves_all_fields_and_duplicates(self):
        raw = b'[{"expires":12,"dst":"::/0"},{"dst":"::/0","expires":12}]'
        with patch.object(module, "run_bounded", return_value=raw) as run:
            rows = module.route_rows("/trusted/ip", "-6")
        run.assert_called_once_with(
            ["/trusted/ip", "-j", "-6", "route", "show", "table", "all"],
            b"",
            timeout=3,
            death_guard=True,
        )
        self.assertEqual(rows, ['{"dst":"::/0","expires":12}'] * 2)

    def test_route_overflow_duplicate_deep_nonfinite_wrong_types_refuse(self):
        for raw in (
            b"",
            b"x" * 16385,
            b"{}",
            b"[1]",
            b'[{"a":1,"a":2}]',
            b'[{"a":NaN}]',
            b'[{"a":1e999}]',
            b"[" + b"{}," * 256 + b"{}]",
        ):
            with (
                patch.object(module, "run_bounded", return_value=raw),
                self.assertRaises((ValueError, ClientError)),
            ):
                module.route_rows("/trusted/ip", "-4")

    def capture_patches(self):
        from contextlib import ExitStack

        stack = ExitStack()
        stack.enter_context(patch.object(module.sys, "platform", "linux"))
        stack.enter_context(patch.object(module.os, "geteuid", return_value=0, create=True))
        stack.enter_context(patch.object(module, "single_threaded", return_value=True))
        stack.enter_context(patch.object(module, "file_backend"))
        ns = stack.enter_context(
            patch.object(module, "namespaces", return_value=baseline_v2()["namespaces"])
        )
        dns = stack.enter_context(
            patch.object(module, "dns_snapshot", return_value=baseline()["dns"])
        )
        stack.enter_context(patch.object(module, "trusted_ip", return_value="/trusted/ip"))
        routes = stack.enter_context(
            patch.object(module, "route_rows", side_effect=[baseline()["routes4"], []])
        )
        self.addCleanup(stack.close)
        return ns, dns, routes

    def test_stable_capture_and_changed_dns_or_namespace_refuse(self):
        ns, dns, routes = self.capture_patches()
        self.assertEqual(module.capture(), baseline_v2())
        routes.side_effect = [baseline()["routes4"], []]
        dns.side_effect = [baseline()["dns"], {**baseline()["dns"], "sha256": "b" * 64}]
        with self.assertRaises(ClientError):
            module.capture()
        routes.side_effect = [baseline()["routes4"], []]
        dns.side_effect = None
        ns.side_effect = [baseline()["namespaces"], dict(mnt=[1, 4], net=[1, 3])]
        with self.assertRaises(ClientError):
            module.capture()

    def test_unsupported_platform_nonroot_or_threads_never_reads_files(self):
        for platform, uid, threaded in (
            ("win32", 0, True),
            ("linux", 1, True),
            ("linux", 0, False),
        ):
            with (
                patch.object(module.sys, "platform", platform),
                patch.object(module.os, "geteuid", return_value=uid, create=True),
                patch.object(module, "single_threaded", return_value=threaded),
                patch.object(module, "file_backend") as backend,
            ):
                with self.assertRaises(ClientError):
                    module.capture()
                backend.assert_not_called()

    def test_bounded_execution_failure_retains_exact_cleanup_owner(self):
        _, _, routes = self.capture_patches()
        error = ClientError("key_operation_timeout", "fixed fixture error")
        error.cleanup_owner = object()
        routes.side_effect = error
        with self.assertRaises(ClientError) as caught:
            module.capture()
        self.assertIs(caught.exception, error)
        self.assertIs(caught.exception.cleanup_owner, error.cleanup_owner)

    def test_file_backend_refuses_symlink_any_resolvconf_and_unknown_access(self):
        regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o644)
        for second in (regular, PermissionError("unknown")):
            with (
                patch.object(module.Path, "lstat", side_effect=[regular, second]),
                self.assertRaises((OSError, ClientError)),
            ):
                module.file_backend()
        with (
            patch.object(
                module.Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
            ),
            self.assertRaises(ClientError),
        ):
            module.file_backend()
        with patch.object(module.Path, "lstat", side_effect=[regular, FileNotFoundError()]):
            module.file_backend()

    def test_dns_metadata_or_path_substitution_never_returns_hash_and_closes_fd(self):
        info = dict(
            st_mode=stat.S_IFREG | 0o644,
            st_uid=0,
            st_gid=0,
            st_nlink=1,
            st_dev=1,
            st_ino=2,
            st_size=3,
            st_mtime_ns=1,
            st_ctime_ns=1,
        )
        for name, value in (
            ("st_uid", 1),
            ("st_nlink", 2),
            ("st_mode", stat.S_IFREG | 0o666),
            ("st_size", 16385),
            ("st_ino", 9),
        ):
            changed = {**info, name: value}
            with (
                patch.object(module, "trusted_directories"),
                patch.object(module.Path, "lstat", return_value=SimpleNamespace(**info)),
                patch.object(module.os, "open", return_value=7),
                patch.object(module.os, "fstat", return_value=SimpleNamespace(**changed)),
                patch.object(module.os, "close") as close,
                patch.object(module.os, "O_NOFOLLOW", 0x20000, create=True),
                patch.object(module.os, "O_CLOEXEC", 0x80000, create=True),
                patch.object(module.os, "O_NONBLOCK", 0x800, create=True),
            ):
                with self.assertRaises(ClientError):
                    module.dns_snapshot()
                close.assert_called_once_with(7)

    def test_trusted_ip_refuses_owner_mode_links_capabilities_and_unknown_xattr(self):
        info = dict(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_nlink=1, st_size=1024)
        variants = [(info, b"")]
        variants.extend(
            ({**info, key: value}, b"")
            for key, value in (
                ("st_uid", 1),
                ("st_nlink", 2),
                ("st_mode", stat.S_IFREG | 0o777),
                ("st_mode", stat.S_IFREG | 0o644),
                ("st_mode", stat.S_IFLNK | 0o755),
                ("st_size", 17 * 1024 * 1024),
            )
        )
        variants.extend([(info, b"capability"), (info, PermissionError("unknown"))])
        for index, (metadata, attribute) in enumerate(variants):
            with (
                patch.object(module.Path, "resolve", return_value=Path("/owned/ip")),
                patch.object(module, "trusted_directories"),
                patch.object(module.Path, "lstat", return_value=SimpleNamespace(**metadata)),
                patch.object(module.os, "getxattr", return_value=attribute, create=True) as xattr,
            ):
                if isinstance(attribute, OSError):
                    xattr.side_effect = attribute
                if index == 0:
                    self.assertEqual(module.trusted_ip(), str(Path("/owned/ip")))
                else:
                    with self.assertRaises((ClientError, OSError)):
                        module.trusted_ip()
        with (
            patch.object(
                module.Path,
                "lstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0),
            ),
            self.assertRaises(ClientError),
        ):
            module.trusted_directories(Path("/owned/ip"))

    def test_stable_dns_read_returns_hash_only_and_changed_metadata_refuses(self):
        info = dict(
            st_mode=stat.S_IFREG | 0o644,
            st_uid=0,
            st_gid=0,
            st_nlink=1,
            st_dev=1,
            st_ino=2,
            st_size=3,
            st_mtime_ns=1,
            st_ctime_ns=1,
        )
        for changed in (False, True):
            after = {**info, "st_mtime_ns": 2 if changed else 1}
            with (
                patch.object(module, "trusted_directories"),
                patch.object(module.Path, "lstat", return_value=SimpleNamespace(**info)),
                patch.object(module.os, "open", return_value=7),
                patch.object(
                    module.os,
                    "fstat",
                    side_effect=[SimpleNamespace(**info), SimpleNamespace(**after)],
                ),
                patch.object(module.os, "read", return_value=b"abc"),
                patch.object(module.os, "close") as close,
                patch.object(module.os, "O_NOFOLLOW", 0x20000, create=True),
                patch.object(module.os, "O_CLOEXEC", 0x80000, create=True),
                patch.object(module.os, "O_NONBLOCK", 0x800, create=True),
            ):
                if changed:
                    with self.assertRaises(ClientError):
                        module.dns_snapshot()
                else:
                    self.assertEqual(
                        module.dns_snapshot(),
                        dict(sha256=hashlib.sha256(b"abc").hexdigest(), mode=0o644, gid=0),
                    )
                close.assert_called_once_with(7)


class ServiceBaselineTests(unittest.TestCase):
    def baseline(self):
        from test_resolved_observer import observation

        value = baseline_v2()
        value["backend"] = "linux-systemd-resolved"
        value["dns"] = observation()
        value["namespaces"].update(value["dns"]["caller"])
        return value

    def test_lossless_service_baseline_requires_pid_context_and_typed_envelope(self):
        import copy

        value = self.baseline()
        self.assertEqual(module.validate(value), value)
        self.assertIn(str(2**64 - 1), module.validate(value)["dns"]["configured"])
        for field, bad in (
            ("v", 1),
            ("namespaces", baseline()["namespaces"]),
            ("dns", {}),
            ("backend", "resolvconf"),
        ):
            with self.subTest(field=field), self.assertRaises(ClientError):
                module.validate(dict(value, **{field: bad}))
        changed = copy.deepcopy(value)
        changed["namespaces"]["net"] = [5, 999]
        with self.assertRaises(ClientError):
            module.validate(changed)

    def test_service_capture_requires_explicit_capability_and_never_reads_file_backend(self):
        value = self.baseline()
        with (
            patch.object(module.sys, "platform", "linux"),
            patch.object(module.os, "geteuid", return_value=0, create=True),
            patch.object(module, "single_threaded", return_value=True),
            patch.object(module, "namespaces", return_value=value["namespaces"]),
            patch.object(module.Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK)),
            patch.object(module.resolved_observer, "observe", return_value=value["dns"]) as observe,
            patch.object(module, "dns_snapshot") as file_dns,
            patch.object(module, "file_backend") as file_backend,
            patch.object(module, "trusted_ip", return_value="/trusted/ip"),
            patch.object(module, "route_rows", side_effect=[value["routes4"], []]),
        ):
            self.assertEqual(module.capture(allow_resolved=True), value)
            self.assertEqual(observe.call_count, 2)
            file_dns.assert_not_called()
            file_backend.assert_not_called()

    def test_new_boot_replaces_only_ephemeral_context_not_configuration_or_routes(self):
        import copy

        expected = self.baseline()
        actual = copy.deepcopy(expected)
        actual["dns"]["bus"]["id"] = "d" * 32
        with patch.object(module, "capture", return_value=actual) as capture:
            with self.assertRaises(ClientError):
                module.verify(expected)
            module.verify(expected, allow_new_namespace=True)
            capture.assert_called_with(allow_resolved=True)
        for field, bad in (("routes4", []), ("routes6", ['{"dst":"::/0"}'])):
            with (
                patch.object(module, "capture", return_value=dict(actual, **{field: bad})),
                self.assertRaises(ClientError),
            ):
                module.verify(expected, allow_new_namespace=True)
        changed = copy.deepcopy(actual)
        changed["dns"]["service"]["executable"]["sha256"] = "e" * 64
        with patch.object(module, "capture", return_value=changed), self.assertRaises(ClientError):
            module.verify(expected, allow_new_namespace=True)


@unittest.skipUnless(
    OWNED_CONTEXT, "Supply explicit --owned-context from acknowledged Linux parent"
)
class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("Linux root parent required")
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
        import desktop_dns_sandbox as sandbox
        from maskproxy_device.process_identity import ProcessReference

        cls.directory = sandbox.trusted(OWNED_CONTEXT, directory=True)
        if stat.S_IMODE(cls.directory.stat().st_mode) != 0o700:
            raise RuntimeError("Private parent required")
        ready = json.loads((cls.directory / "ready.json").read_bytes())
        if (
            ready != json.loads((cls.directory / "ack.json").read_bytes())
            or ready["namespaces"] != module.namespaces()
        ):
            raise RuntimeError("Parent acknowledgment mismatch")
        owner = json.loads((cls.directory / "owner.json").read_bytes())
        with ProcessReference(os.getppid()) as reference:
            if reference.exited() or reference.identity != owner["identity"]:
                raise RuntimeError("Parent birth mismatch")
        for name in ("etc", "run"):
            real = Path("/" + name).stat()
            backing = (cls.directory / name).stat()
            if (real.st_dev, real.st_ino) != (backing.st_dev, backing.st_ino):
                raise RuntimeError("Private parent view mismatch")
        cls.initial = module.capture()
        cls.resolver = Path("/etc/resolv.conf")
        cls.original = cls.resolver.read_bytes()

    def tearDown(self):
        module.verify(self.initial)

    def test_actual_clean_capture_and_fresh_verification(self):
        self.assertEqual(module.capture(), self.initial)
        module.verify(self.initial)

    def test_actual_private_dns_change_is_refused_then_owned_file_restored(self):
        try:
            self.resolver.write_bytes(self.original + b"# owned mutation\n")
            with self.assertRaises(ClientError) as error:
                module.verify(self.initial)
            self.assertEqual(error.exception.code, "network_state_changed")
        finally:
            self.resolver.write_bytes(self.original)

    def test_actual_owned_route_change_is_refused_then_exact_route_retired(self):
        import subprocess

        arguments = ["blackhole", "198.51.100.254/32", "proto", "static"]
        self.assertFalse(any("198.51.100.254" in row for row in self.initial["routes4"]))
        subprocess.run(["/usr/bin/ip", "-4", "route", "add", *arguments], check=True, timeout=3)
        try:
            with self.assertRaises(ClientError) as error:
                module.verify(self.initial)
            self.assertEqual(error.exception.code, "network_state_changed")
        finally:
            subprocess.run(["/usr/bin/ip", "-4", "route", "del", *arguments], check=True, timeout=3)

    def test_actual_private_resolvconf_entry_is_unsupported_and_only_owned_entry_removed(self):
        path = Path("/sbin/resolvconf")
        self.assertFalse(path.exists())
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        info = os.fstat(descriptor)
        os.close(descriptor)
        try:
            with self.assertRaises(ClientError) as error:
                module.capture()
            self.assertEqual(error.exception.code, "unsupported_network_backend")
        finally:
            current = path.lstat()
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise RuntimeError("Owned backend entry changed")
            path.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--owned-context")
    options, remaining = parser.parse_known_args()
    OWNED_CONTEXT = options.owned_context
    # unittest decorators were evaluated at import; enable only this explicit
    # root parent class after parsing, never merely because the host is Linux.
    if OWNED_CONTEXT:
        NativeTests.__unittest_skip__ = False
    unittest.main(argv=[sys.argv[0], *remaining])
