"""REQ-41 project-native safe fixture tests; no actual namespace entry here."""

import contextlib
import errno
import io
import stat
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import desktop_routed_vpn_test as module


def context():
    return dict(
        namespace="mopcabcdef",
        namespace_identity=[1, 3],
        log="/owned/fixture/log",
        log_identity=[1, 2],
        arguments=["/usr/bin/python3", "/owned/program.py"],
        environment={"MASKPROXY_SECRET_KEY": "private fixture value"},
        private_input={"test": 1},
    )


class BoundsTests(unittest.TestCase):
    def setUp(self):
        # Explicit Linux syscall constants for Windows mock-only ordering cases.
        for name, value in (
            ("O_NOFOLLOW", 0x20000),
            ("O_CLOEXEC", 0x80000),
            ("O_NONBLOCK", 0x800),
            ("ST_RDONLY", 1),
        ):
            if not hasattr(module.os, name):
                fixture = patch.object(module.os, name, value, create=True)
                fixture.start()
                self.addCleanup(fixture.stop)

    def test_bootstrap_rejects_unsafe_extra_or_oversized_context_before_os_calls(self):
        self.assertEqual(module.validate_bootstrap(context()), context())
        variants = [None, {}, {**context(), "extra": 1}]
        for name, values in {
            "namespace": ["mopcwrong", "../mopcabcdef", False, None],
            "namespace_identity": [[1, True], [1, 0], None],
            "log": ["relative", "/a/../b", "/a//b", "/a\n", "/"],
            "log_identity": [[False, 1], [1], None],
            "arguments": [[], ["/a", "\n"], ["/a"] * 33, ["relative"], ["/a", "x" * 4097]],
            "environment": [{"LD_PRELOAD": "/bad"}, {"PATH": "/bad"}, {"MASKPROXY_SECRET_KEY": 1}],
            "private_input": [[], "bad"],
        }.items():
            variants += [{**context(), name: value} for value in values]
        with patch.object(module.os, "open", side_effect=AssertionError("Unexpected I/O")):
            for value in variants:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    module.validate_bootstrap(value)

    def test_fixture_server_tools_use_fixed_system_directories_without_caller_path(self):
        with patch.dict(module.os.environ, {"PATH": "/untrusted-fixture-path"}):
            environment = module.fixture_environment({"MASKPROXY_SECRET_KEY": "private fixture"})
            self.assertEqual(environment["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin")
            self.assertEqual(environment["MASKPROXY_SECRET_KEY"], "private fixture")
            self.assertEqual(module.os.environ["PATH"], "/untrusted-fixture-path")

    def test_host_network_bootstrap_is_only_the_explicit_isolated_client_entry(self):
        value = {
            **context(),
            "namespace": None,
            "namespace_identity": None,
            "arguments": [
                "/usr/bin/python3",
                str(Path(module.__file__).resolve()),
                "--isolated-client",
            ],
        }
        self.assertEqual(module.validate_bootstrap(value), value)
        value["arguments"][-1] = "--fd-probe"
        with self.assertRaises(ValueError):
            module.validate_bootstrap(value)

    def test_installed_bootstrap_requires_isolated_exact_prefix_before_io(self):
        root = "/owned/install"
        value = {
            **context(),
            "namespace": None,
            "namespace_identity": None,
            "arguments": [
                root + "/venv/bin/python",
                "-I",
                str(module.ROOT / "tests/desktop_installed_client.py"),
                "--isolated-client",
            ],
            "private_input": {"installed_root": root},
        }
        with patch.object(module.os, "open", side_effect=AssertionError("Unexpected I/O")):
            self.assertEqual(module.validate_bootstrap(value), value)
            variants = [
                {**value, "arguments": ["/manager/python", *value["arguments"][1:]]},
                {**value, "arguments": [value["arguments"][0], *value["arguments"][2:]]},
                {**value, "private_input": {}},
                {**value, "private_input": {"installed_root": "/foreign/install"}},
                {**value, "private_input": {"installed_root": "/a/../install"}},
            ]
            for changed in variants:
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    module.validate_bootstrap(changed)

    def test_wrong_installed_manifest_refuses_before_native_suite_setup(self):
        options = SimpleNamespace(
            installed_root="/owned/install",
            runtime="/owned/core",
            dns_write_denied=False,
            expect_dns_rejection=False,
            resolved_backend=False,
        )
        with (
            patch.object(module.sys, "platform", "linux"),
            patch.object(module.os, "geteuid", return_value=0, create=True),
            patch.object(
                module.installed_client, "client_arguments", side_effect=ValueError("manifest")
            ),
            patch.object(module.sandbox, "trusted") as trusted,
        ):
            with self.assertRaises(ValueError):
                module.native_suite(options)
            trusted.assert_not_called()

    def test_invalid_or_changed_namespace_cannot_call_setns_and_closes_own_fd(self):
        with patch.object(module.os, "open") as opened, patch.object(module, "setns") as entered:
            with self.assertRaises(ValueError):
                module.join_network("foreign", [1, 2])
            opened.assert_not_called()
            entered.assert_not_called()
        with (
            patch.object(module.os, "open", return_value=77),
            patch.object(module.os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=99)),
            patch.object(module.os, "close") as closed,
            patch.object(module, "setns") as entered,
        ):
            with self.assertRaises(ValueError):
                module.join_network("mopcabcdef", [1, 3])
            entered.assert_not_called()
            closed.assert_called_once_with(77)

    def test_same_original_network_namespace_is_never_an_isolated_target(self):
        with (
            patch.object(module.os, "open", return_value=77),
            patch.object(module.os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=3)),
            patch.object(module.sandbox, "identities", return_value={"mnt": [1, 2], "net": [1, 3]}),
            patch.object(module.os, "close"),
            patch.object(module, "setns") as entered,
        ):
            with self.assertRaises(ValueError):
                module.join_network("mopcabcdef", [1, 3])
            entered.assert_not_called()

    def test_log_or_namespace_refusal_precedes_dup_private_stdin_or_exec(self):
        log = SimpleNamespace(
            st_dev=1, st_ino=2, st_uid=0, st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_size=0
        )
        for changed_log in (False, True):
            first = deepcopy(log)
            if changed_log:
                first.st_ino = 99
            with (
                patch.object(module.sys, "platform", "linux"),
                patch.object(module.os, "geteuid", return_value=0, create=True),
                patch.object(module, "program", return_value="/usr/bin/python3"),
                patch.object(module.sandbox, "trusted"),
                patch.object(module.os, "open", return_value=77),
                patch.object(
                    module.os, "fstat", side_effect=[first, SimpleNamespace(st_dev=1, st_ino=99)]
                ),
                patch.object(module.os, "close"),
                patch.object(module.os, "dup2") as duplicate,
                patch.object(module.os, "memfd_create", create=True) as private,
                patch.object(module.os, "execve") as execute,
            ):
                with self.assertRaises(ValueError):
                    module.owned_bootstrap(context())
                duplicate.assert_not_called()
                private.assert_not_called()
                execute.assert_not_called()

    def test_both_inherited_namespace_fds_match_before_any_entry_or_probe(self):
        value = dict(
            fds=[77, 78],
            expected={"mnt": [1, 4], "net": [1, 5]},
            parent={"mnt": [1, 2], "net": [1, 3]},
            action="snapshot",
            name="routed-" + "ab" * 8 + ".maskproxy.test",
        )
        variants = [
            {**value, "fds": [77, 77]},
            {**value, "fds": [True, 78]},
            {**value, "expected": value["parent"]},
        ]
        for changed in variants:
            with (
                patch.object(module.sandbox, "identities", return_value=value["parent"]),
                patch.object(module.os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=4)),
                patch.object(module, "setns") as entered,
            ):
                with self.assertRaises(ValueError):
                    module.fd_probe(changed)
                entered.assert_not_called()
        with (
            patch.object(module.sandbox, "identities", return_value=value["parent"]),
            patch.object(
                module.os,
                "fstat",
                side_effect=[
                    SimpleNamespace(st_dev=1, st_ino=4),
                    SimpleNamespace(st_dev=1, st_ino=99),
                ],
            ),
            patch.object(module, "setns") as entered,
            patch.object(module, "snapshot") as probe,
        ):
            with self.assertRaises(ValueError):
                module.fd_probe(value)
            entered.assert_not_called()
            probe.assert_not_called()

    def test_failed_ownership_receipt_never_delivers_private_input_and_retains_failed_close(self):
        from maskproxy_device import process_identity, vpn_process

        for refuse in (False, True):
            original = OSError("receipt fixture")
            fake = Mock(pid=23, closed=False)

            def close(fixture=fake, refuse_close=refuse):
                if refuse_close:
                    raise OSError("close fixture")
                fixture.closed = True

            fake.close.side_effect = close

            class FakeOwner:
                fixture = fake

                def __new__(cls, *_args):
                    return cls.fixture

            process = module.FixtureProcess(Path("/owned/log"))
            with (
                patch.object(vpn_process, "GuardedProcess", FakeOwner),
                patch.object(process_identity, "process_identity", return_value={"pid": 23}),
            ):
                with self.assertRaises(OSError) as result:
                    process.start(context(), Mock(side_effect=original))
            self.assertIs(result.exception, original)
            fake.write_input.assert_not_called()
            self.assertEqual(process.closed, not refuse)
            if refuse:
                self.assertIs(original.fixture_owner, process)

    def test_closed_guarded_owner_keeps_real_exit_status_without_polling_again(self):
        process = module.FixtureProcess(Path("/owned/log"))
        process.owner = Mock(closed=True, process=SimpleNamespace(returncode=130))
        self.assertEqual(process.wait(timeout=0), 130)
        process.owner.poll.assert_not_called()

    def test_dns_fault_flag_accepts_only_explicit_booleans(self):
        self.assertIs(module.fault_flag(False), False)
        self.assertIs(module.fault_flag(True), True)
        for value in (None, 0, 1, "true", [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                module.fault_flag(value)

    def test_expected_rejection_is_a_separate_case_and_requires_explicit_fault(self):
        healthy = "test_full_source_routes_dns_reauth_normal_stop_and_ledger"
        self.assertEqual(module.native_test_name(False, False), healthy)
        self.assertEqual(module.native_test_name(True, False), healthy)
        self.assertEqual(
            module.native_test_name(True, True), "test_denied_dns_stops_before_connected"
        )
        for arguments in ((False, True), (1, True), (True, "yes"), (None, False)):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                module.native_test_name(*arguments)

    @contextlib.contextmanager
    def dns_fault_fixture(self, *, changed_backing=False, shared=False):
        expected = {"mnt": [1, 4], "net": [1, 5]}
        native = Mock()
        native.api.mount.return_value = 0

        def info(path):
            file = path.name == "resolv.conf"
            inode = 11 if file else 10
            if changed_backing and "owned" in path.parts:
                inode += 1
            return SimpleNamespace(
                st_mode=(stat.S_IFREG if file else stat.S_IFDIR) | 0o700,
                st_uid=0,
                st_dev=1,
                st_ino=inode,
            )

        def opened(path, *_args, **_kwargs):
            if path.name == "mountinfo":
                optional = b" shared:2" if shared else b""
                return io.BytesIO(b"1 0 0:1 / / rw" + optional + b" - ext4 /dev/x rw\n")
            return io.BytesIO(module.sandbox.BASELINE)

        with (
            patch.object(module.sandbox, "identities", return_value=expected) as identities,
            patch.object(module.sandbox, "trusted", return_value=Path("/owned/private")),
            patch.object(module.Path, "lstat", autospec=True, side_effect=info),
            patch.object(module.Path, "open", autospec=True, side_effect=opened),
            patch.object(module.sandbox, "NativeIsolation", return_value=native) as factory,
            patch.object(
                module.os, "statvfs", return_value=SimpleNamespace(f_flag=1), create=True
            ) as readonly,
            patch.object(module.os, "open", side_effect=OSError(errno.EROFS, "fixture")) as write,
            patch.object(module.os, "close") as close,
        ):
            yield SimpleNamespace(
                expected=expected,
                parent={"mnt": [1, 2], "net": [1, 3]},
                native=native,
                factory=factory,
                readonly=readonly,
                write=write,
                close=close,
                identities=identities,
            )

    def test_dns_fault_original_or_changed_namespace_refuses_before_mount(self):
        with self.dns_fault_fixture() as fixture:
            for value in (
                fixture.parent,
                {"mnt": [1, 4], "net": [1, 3]},
                {"mnt": [True, 4], "net": [1, 5]},
            ):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    module.deny_private_dns_write(Path("/owned/private"), fixture.parent, value)
            fixture.factory.assert_not_called()
            fixture.write.assert_not_called()

    def test_dns_fault_changed_backing_or_shared_mount_refuses_before_remount(self):
        for changed, shared in ((True, False), (False, True)):
            with self.dns_fault_fixture(changed_backing=changed, shared=shared) as fixture:
                with self.assertRaises(ValueError):
                    module.deny_private_dns_write(
                        Path("/owned/private"), fixture.parent, fixture.expected
                    )
                fixture.factory.assert_not_called()
                fixture.write.assert_not_called()

    def test_dns_fault_remount_failure_or_missing_readonly_never_opens_for_write(self):
        for failed_mount in (True, False):
            with self.dns_fault_fixture() as fixture:
                if failed_mount:
                    fixture.native.api.mount.return_value = -1
                else:
                    fixture.readonly.return_value.f_flag = 0
                with self.assertRaises((OSError, ValueError)):
                    module.deny_private_dns_write(
                        Path("/owned/private"), fixture.parent, fixture.expected
                    )
                fixture.write.assert_not_called()

    def test_dns_fault_other_error_or_successful_open_cannot_be_erofs_proof(self):
        for code in (errno.EACCES, errno.EINTR, None):
            with self.dns_fault_fixture() as fixture:
                fixture.write.side_effect = OSError(code, "fixture") if code is not None else None
                fixture.write.return_value = 77
                with self.assertRaises((OSError, ValueError)):
                    module.deny_private_dns_write(
                        Path("/owned/private"), fixture.parent, fixture.expected
                    )
                if code is None:
                    fixture.close.assert_called_once_with(77)
                else:
                    fixture.close.assert_not_called()

    def test_dns_fault_only_erofs_and_same_final_view_produce_public_proof(self):
        with self.dns_fault_fixture() as fixture:
            result = module.deny_private_dns_write(
                Path("/owned/private"), fixture.parent, fixture.expected
            )
            self.assertEqual(result["open_errno"], errno.EROFS)
            self.assertEqual(result["backing"], [[1, 10], [1, 11]])
            fixture.native.api.mount.assert_called_once_with(None, b"/etc", None, 0x1021, None)
            self.assertNotIn("PRIVATE", str(result))
            fixture.identities.side_effect = [fixture.expected, fixture.parent]
            with self.assertRaises(ValueError):
                module.deny_private_dns_write(
                    Path("/owned/private"), fixture.parent, fixture.expected
                )


if __name__ == "__main__":
    unittest.main()
