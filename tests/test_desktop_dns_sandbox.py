"""REQ-40 project-native-test: default safe fixtures; explicit native Linux only."""

import hashlib
import json
import os
import signal
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import desktop_dns_sandbox as module

HELPER = DIGEST = None
if "--dns-helper" in sys.argv:
    index = sys.argv.index("--dns-helper")
    HELPER = sys.argv[index + 1]
    del sys.argv[index : index + 2]
if "--helper-sha256" in sys.argv:
    index = sys.argv.index("--helper-sha256")
    DIGEST = sys.argv[index + 1]
    del sys.argv[index : index + 2]
if bool(HELPER) != bool(DIGEST):
    raise ValueError("Explicit helper path and hash must be supplied together")


def context():
    return dict(
        directory="/owned/fixture",
        helper="/trusted/dns-updown",
        helper_sha256="ab" * 32,
        parent={"mnt": [1, 2], "net": [1, 3]},
        mode="normal",
    )


class BoundsTests(unittest.TestCase):
    def test_context_has_only_bounded_explicit_paths_hash_namespaces_and_modes(self):
        self.assertEqual(module.validate(context()), context())
        variants = [None, {**context(), "extra": 1}]
        for field, values in {
            "directory": ["/", "relative", "/a/../b", "/a/./b", "/a//b", "/a\n", "C:/a", True],
            "helper": ["/a\\b", "/" + "x" * 513],
            "helper_sha256": ["a" * 63, "Z" * 64, None],
            "parent": [{}, {"mnt": [1, True], "net": [1, 3]}, {"mnt": [1, 0], "net": [1, 3]}],
            "mode": ["host", True, None],
        }.items():
            variants.extend({**context(), field: value} for value in values)
        for value in variants:
            with self.subTest(value=value), self.assertRaises(ValueError):
                module.validate(value)

    def native(self):
        native = Mock()
        native.admin = ["/usr/sbin"]
        native.identities.side_effect = [
            context()["parent"],
            {"mnt": [1, 4], "net": [1, 5]},
            {"mnt": [1, 4], "net": [1, 5]},
        ]
        return native

    def test_both_namespace_changes_and_private_propagation_precede_every_bind(self):
        native = self.native()
        self.assertEqual(
            module.enter_isolation(Path("/owned/fixture"), context()["parent"], native),
            {"mnt": [1, 4], "net": [1, 5]},
        )
        self.assertEqual(
            [call[0] for call in native.mock_calls],
            [
                "identities",
                "unshare",
                "identities",
                "private",
                "bind",
                "bind",
                "bind",
                "identities",
            ],
        )
        self.assertEqual(native.bind.call_args_list[0].args, (Path("/owned/fixture/etc"), "/etc"))
        self.assertEqual(native.bind.call_args_list[1].args, (Path("/owned/fixture/run"), "/run"))

    def test_parent_mismatch_or_partial_unshare_cannot_reach_any_mount(self):
        for identity in ({"mnt": [1, 2], "net": [1, 5]}, {"mnt": [1, 4], "net": [1, 3]}):
            native = self.native()
            native.identities.side_effect = [context()["parent"], identity]
            with self.assertRaises(ValueError):
                module.enter_isolation(Path("/owned/fixture"), context()["parent"], native)
            native.private.assert_not_called()
            native.bind.assert_not_called()
        native = self.native()
        native.identities.side_effect = [{"mnt": [1, 99], "net": [1, 3]}]
        with self.assertRaises(ValueError):
            module.enter_isolation(Path("/owned/fixture"), context()["parent"], native)
        native.unshare.assert_not_called()

    def test_unshare_or_propagation_failure_never_reaches_bind(self):
        for method in ("unshare", "private"):
            native = self.native()
            getattr(native, method).side_effect = OSError("fixture")
            with self.assertRaises(OSError):
                module.enter_isolation(Path("/owned/fixture"), context()["parent"], native)
            native.bind.assert_not_called()

    def test_first_bind_failure_cannot_continue_to_other_views(self):
        native = self.native()
        native.bind.side_effect = OSError("fixture")
        with self.assertRaises(OSError):
            module.enter_isolation(Path("/owned/fixture"), context()["parent"], native)
        self.assertEqual(native.bind.call_count, 1)

    def test_shared_slave_malformed_or_oversized_mountinfo_is_not_private_proof(self):
        row = b"1 2 0:3 / / rw - ext4 /dev/fixture rw\n"
        module.private_mounts(row)
        for data in (
            b"",
            b"bad",
            b"x" * (2 * 1024 * 1024 + 1),
            row.replace(b"rw -", b"rw shared:3 -"),
            row.replace(b"rw -", b"rw master:4 -"),
            row.replace(b"rw -", b"rw propagate_from:5 -"),
        ):
            with self.assertRaises(ValueError):
                module.private_mounts(data)

    def test_fixed_owned_question_returns_same_id_question_and_expected_address(self):
        name = "unique.maskproxy.test"
        labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
        packet = struct.pack("!6H", 123, 0x100, 1, 0, 0, 0) + labels + b"\0\1\0\1"
        response = module.dns_reply(packet, name)
        self.assertEqual(response[:2], packet[:2])
        self.assertIn(packet[12:], response)
        self.assertEqual(socket.inet_ntoa(response[-4:]), module.ADDRESS)
        for bad in (
            b"",
            packet[:14],
            packet + b"x",
            b"x" * 513,
            packet[:12] + b"\xc0\x0c\0\1\0\1",
            packet[:2] + b"\x81\x00" + packet[4:],
        ):
            with self.assertRaises((ValueError, UnicodeError)):
                module.dns_reply(bad, name)
        with self.assertRaises(ValueError):
            module.dns_reply(packet, "other.maskproxy.test")

    @unittest.skipUnless(sys.platform == "linux", "Linux root-owned path tests")
    def test_untrusted_helper_or_hash_refuses_before_namespace_constructor(self):
        value = context()
        with (
            patch.object(module, "trusted", side_effect=ValueError("unsafe fixture")),
            patch.object(module, "NativeIsolation") as native,
            patch.object(os, "geteuid", return_value=0),
        ):
            with self.assertRaises(ValueError):
                module.worker(value)
            native.assert_not_called()
        directory, helper = Mock(), Mock()
        directory.stat.return_value.st_mode = 0o40700
        directory.iterdir.return_value = []
        helper.read_bytes.return_value = b"wrong fixture hash"
        with (
            patch.object(module, "trusted", side_effect=[directory, helper]),
            patch.object(module, "NativeIsolation") as native,
            patch.object(os, "geteuid", return_value=0),
        ):
            with self.assertRaises(ValueError):
                module.worker(value)
            native.assert_not_called()


@unittest.skipUnless(HELPER, "Supply explicit --dns-helper and --helper-sha256 for native Linux")
class NativeTests(unittest.TestCase):
    def setUp(self):
        if sys.platform != "linux" or os.geteuid() != 0:
            self.fail("Explicit native DNS fixture requires Linux root")
        module.trusted(HELPER)
        self.assertEqual(hashlib.sha256(Path(HELPER).read_bytes()).hexdigest(), DIGEST)
        build = module.trusted(module.ROOT / "build", directory=True)
        self.temp = tempfile.TemporaryDirectory(prefix="dns-sandbox-", dir=build)
        self.temp._finalizer.detach()  # Retain private fixture evidence, especially on failure.
        self.directory = Path(self.temp.name)
        self.pending_owner = None
        self.before = self.host_snapshot()
        self.addCleanup(self.verify_host)

    @staticmethod
    def host_snapshot():
        import subprocess

        import desktop_physical_server as physical

        routes = json.loads(
            subprocess.check_output(["/usr/bin/ip", "-j", "route", "show", "table", "all"])
        )
        routes += json.loads(
            subprocess.check_output(["/usr/bin/ip", "-j", "-6", "route", "show", "table", "all"])
        )
        interfaces = json.loads(
            subprocess.check_output(["/usr/bin/ip", "-j", "-6", "address", "show"])
        )
        resolver = Path("/etc/resolv.conf")
        return dict(
            routes=routes,
            dns=hashlib.sha256(resolver.read_bytes()).hexdigest(),
            observed=time.monotonic(),
            refreshable=sorted(physical.refreshable_routes(routes, interfaces)),
            link=os.readlink(resolver) if resolver.is_symlink() else None,
            namespaces=module.identities(),
            mountinfo=hashlib.sha256(Path("/proc/self/mountinfo").read_bytes()).hexdigest(),
        )

    def verify_host(self):
        import desktop_physical_server as physical

        after = self.host_snapshot()
        self.assertEqual(after["link"], self.before["link"])
        self.assertEqual(after["namespaces"], self.before["namespaces"])
        self.assertEqual(after["mountinfo"], self.before["mountinfo"])
        self.assertIsNone(self.pending_owner, "Exact cleanup owner retained; no evidence deletion")
        self.assertTrue(
            physical.host_preserved(self.before, after),
            "Host snapshot changed; no automatic host repair",
        )
        owned = []
        for record in self.directory.rglob("isolated.json"):
            expected = json.loads(record.read_text())
            for process in Path("/proc").iterdir():
                if not process.name.isdigit():
                    continue
                for name in ("mnt", "net"):
                    try:
                        info = (process / "ns" / name).stat()
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                    if [info.st_dev, info.st_ino] == expected[name]:
                        owned.append(int(process.name))
        self.assertEqual(owned, [], "Owned namespace still has processes; evidence retained")

    def run_owned(self, directory=None, *, helper=None, digest=None, **kwargs):
        try:
            return module.run(
                directory or self.directory, helper or HELPER, digest or DIGEST, **kwargs
            )
        except BaseException as error:
            self.pending_owner = getattr(error, "cleanup_owner", None)
            raise

    def test_actual_explicit_helper_private_file_unique_lookup_and_exact_restore(self):
        result = self.run_owned()
        self.assertTrue(
            result["applied"] and result["unique_lookup"] and result["restored_exactly"]
        )
        self.assertGreaterEqual(result["dns_queries"], 1)
        self.assertLessEqual(result["dns_queries"], 8)
        for name in ("mnt", "net"):
            self.assertNotEqual(result["isolated"][name], self.before["namespaces"][name])
        self.assertEqual((self.directory / "etc/resolv.conf").read_bytes(), module.BASELINE)
        print(
            json.dumps(dict(native_dns_sandbox=result, host_mutation_permitted=False)), flush=True
        )

    def test_post_isolation_failure_and_timeout_retire_owned_worker_without_host_restore(self):
        sys.path.insert(0, str(module.ROOT / "clients/desktop"))
        from maskproxy_device.errors import ClientError

        for mode in ("fail-after-isolation", "wait-after-isolation"):
            directory = self.directory / mode
            directory.mkdir(mode=0o700)
            with self.subTest(mode=mode), self.assertRaises(ClientError) as result:
                self.run_owned(directory, mode=mode, timeout=1)
            self.assertFalse(hasattr(result.exception, "cleanup_owner"))
            self.assertTrue((directory / "isolated.json").is_file())
            self.assertEqual((directory / "etc/resolv.conf").read_bytes(), module.BASELINE)

    def test_real_parent_cancellation_closes_isolated_worker(self):
        original = KeyboardInterrupt()
        previous = signal.getsignal(signal.SIGALRM)
        deadline = time.monotonic() + 3

        def interrupt(_signum, _frame):
            if (self.directory / "isolated.json").exists():
                signal.setitimer(signal.ITIMER_REAL, 0)
                raise original
            if time.monotonic() >= deadline:
                raise TimeoutError("Isolation readiness fixture deadline")
            signal.setitimer(signal.ITIMER_REAL, 0.05)

        signal.signal(signal.SIGALRM, interrupt)
        signal.setitimer(signal.ITIMER_REAL, 0.05)
        try:
            with self.assertRaises(KeyboardInterrupt) as result:
                self.run_owned(mode="wait-after-isolation")
            self.assertIs(result.exception, original)
            self.assertFalse(hasattr(original, "cleanup_owner"))
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def test_helper_exit_zero_without_dns_or_nonzero_never_counts_as_application(self):
        sys.path.insert(0, str(module.ROOT / "clients/desktop"))
        from maskproxy_device.errors import ClientError

        for name in ("true", "false"):
            directory = self.directory / name
            directory.mkdir(mode=0o700)
            helper = module.trusted(Path("/usr/bin") / name)
            digest = hashlib.sha256(helper.read_bytes()).hexdigest()
            with self.subTest(helper=name), self.assertRaises(ClientError) as result:
                self.run_owned(directory, helper=helper, digest=digest)
            self.assertFalse(hasattr(result.exception, "cleanup_owner"))
            self.assertTrue((directory / "isolated.json").is_file())
            self.assertEqual((directory / "etc/resolv.conf").read_bytes(), module.BASELINE)


if __name__ == "__main__":
    unittest.main()
