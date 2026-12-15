"""Inactive service companion; actual authenticated input requires --upstream.

Project-native tests. Patched intermediate models never authorize real source.
"""

import argparse
import hashlib
import io
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import prepare_dns_helper as original_preparation
import prepare_dns_service_helper as preparation
from maskproxy_device import dns_helper
from maskproxy_device import dns_service_helper as module

UPSTREAM = None


class SafeTests(unittest.TestCase):
    def intermediate(self):
        return (
            b"#!/bin/bash\n# Public nonexecuted model; preserve this header.\n"
            + b"".join(module.SERVICE_OPERATIONS)
            + module.ORIGINAL_DISPATCH
        )

    def test_unapproved_input_types_hash_size_and_encoding_never_produce_a_helper(self):
        for source in (None, "text", bytearray(b"x"), b"", b"x" * 6761, b"x" * 6762):
            with self.subTest(kind=type(source).__name__), self.assertRaises(ValueError):
                module.checked_service_helper(source)

    def test_every_missing_or_duplicate_service_operation_refuses(self):
        valid = self.intermediate()
        for operation in module.SERVICE_OPERATIONS:
            for data in (valid.replace(operation, b"# missing\n"), operation + valid):
                with (
                    self.subTest(operation=operation, duplicate=data.startswith(operation)),
                    patch.object(dns_helper, "checked_helper", return_value=data),
                    self.assertRaises(ValueError),
                ):
                    module.checked_service_helper(b"nonexecuted patched intermediate")

    def test_missing_duplicate_or_nonterminal_dispatch_refuses(self):
        data = self.intermediate()
        for candidate in (
            data.replace(module.ORIGINAL_DISPATCH, b"# missing\n"),
            module.ORIGINAL_DISPATCH + data,
            data + b"echo unapproved trailing command\n",
        ):
            with (
                patch.object(dns_helper, "checked_helper", return_value=candidate),
                self.assertRaises(ValueError),
            ):
                module.checked_service_helper(b"nonexecuted patched intermediate")

    def test_valid_model_still_cannot_bypass_real_output_size_or_hash_pin(self):
        with (
            patch.object(dns_helper, "checked_helper", return_value=self.intermediate()),
            self.assertRaises(ValueError),
        ):
            module.checked_service_helper(b"nonexecuted patched intermediate")

    def test_nonroot_or_nonlinux_refuses_without_filesystem_probe(self):
        for platform, uid in (("win32", 0), ("linux", 1000)):
            with (
                patch.object(original_preparation.sys, "platform", platform),
                patch.object(original_preparation.os, "geteuid", return_value=uid, create=True),
                patch.object(original_preparation.Path, "lstat") as lookup,
                self.assertRaises(ValueError),
            ):
                preparation.prepare("/source", "/output")
            lookup.assert_not_called()

    def test_invalid_internal_output_specification_refuses_before_path_access(self):
        for transform, size, digest in (
            (None, 1, "0" * 64),
            (lambda _: b"", False, "0" * 64),
            (lambda _: b"", 0, "0" * 64),
            (lambda _: b"", 16385, "0" * 64),
            (lambda _: b"", 1, None),
            (lambda _: b"", 1, "G" * 64),
        ):
            with (
                patch.object(original_preparation.sys, "platform", "linux"),
                patch.object(original_preparation.os, "geteuid", return_value=0, create=True),
                patch.object(original_preparation.Path, "lstat") as lookup,
                self.assertRaises(ValueError),
            ):
                original_preparation._prepare(
                    "/source",
                    "/output",
                    transform=transform,
                    checked_size=size,
                    checked_sha256=digest,
                )
            lookup.assert_not_called()

    def test_cli_error_never_echoes_low_level_error_or_user_arguments(self):
        output = io.StringIO()
        with (
            patch.object(
                sys,
                "argv",
                ["prepare", "--source", "/dummy-private-input", "--output", "/dummy-output"],
            ),
            patch.object(preparation, "prepare", side_effect=ValueError("must-not-echo")),
            patch.object(sys, "stderr", output),
        ):
            self.assertEqual(preparation.main(), 1)
        self.assertEqual(output.getvalue(), "Checked service companion preparation refused\n")


class ActualSourceTests(unittest.TestCase):
    def setUp(self):
        if not UPSTREAM:
            self.skipTest("Supply --upstream authenticated original; no runtime download")
        self.source = Path(UPSTREAM)
        self.data = self.source.read_bytes()

    def owned_directory(self):
        if sys.platform != "linux" or os.geteuid() != 0:
            self.skipTest("Explicit Linux root preparation fixture")
        base = Path.cwd().resolve() / "build"
        for parent in (base, *base.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                self.skipTest("Unsafe fixture ancestors; no permission repair")
        temporary = tempfile.TemporaryDirectory(prefix="dns-service-prepare-", dir=base)
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def test_actual_exact_output_and_only_declared_line_changes_preserve_upstream(self):
        result = module.checked_service_helper(self.data)
        self.assertEqual(len(result), 7198)
        self.assertEqual(
            hashlib.sha256(result).hexdigest(),
            "2bf8c9fe32e61d804ba10dfae6862546b2097bf83f63e6b9adb9a52971f75036",
        )
        before = self.data[: -len(module.ORIGINAL_DISPATCH)].splitlines(True)
        after = result[: -len(module.CHECKED_DISPATCH)].splitlines(True)
        changes = [(a, b) for a, b in zip(before, after, strict=True) if a != b]
        self.assertEqual(len(changes), 16)
        self.assertEqual(
            {a for a, _ in changes}, set(dns_helper.FILE_OPERATIONS + module.SERVICE_OPERATIONS)
        )
        self.assertTrue(all(b == a[:-1] + b" || return 1\n" for a, b in changes))
        self.assertEqual(result.splitlines()[:20], self.data.splitlines()[:20])
        self.assertEqual(result[-len(module.CHECKED_DISPATCH) :], module.CHECKED_DISPATCH)
        self.assertNotIn(b"do_resolved || do_resolvconf", result)
        self.assertEqual(
            dns_helper.CHECKED_SHA256,
            "d51e18a2c06f27a7247a0aa976f1660308672433a356040d36677296c2ff9e12",
        )
        self.assertEqual(
            hashlib.sha256(dns_helper.checked_helper(self.data)).hexdigest(),
            dns_helper.CHECKED_SHA256,
        )

    def test_actual_root_new_and_original_preparation_are_exclusive_and_unchanged(self):
        directory = self.owned_directory()
        output = directory / "new-helper"
        result = preparation.prepare(self.source, output)
        self.assertEqual(result["sha256"], module.SERVICE_CHECKED_SHA256)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, output)
        old_output = directory / "original-helper"
        old = original_preparation.prepare(self.source, old_output)
        self.assertEqual(old["sha256"], dns_helper.CHECKED_SHA256)
        self.assertEqual(old["size"], 6785)
        self.assertEqual(self.source.read_bytes(), self.data)

    def test_actual_internal_wrong_output_or_input_cannot_create_output(self):
        directory = self.owned_directory()
        for index, data in enumerate((None, bytearray(b"x"), b"x", b"x" * 7198)):
            output = directory / ("wrong-" + str(index))
            with self.assertRaises(ValueError):
                original_preparation._prepare(
                    self.source,
                    output,
                    transform=lambda _source, value=data: value,
                    checked_size=module.SERVICE_CHECKED_SIZE,
                    checked_sha256=module.SERVICE_CHECKED_SHA256,
                )
            self.assertFalse(output.exists())
        invalid = directory / "invalid-input"
        invalid.write_bytes(b"x" * len(self.data))
        invalid.chmod(0o600)
        transform = Mock(return_value=b"x")
        with self.assertRaises(ValueError):
            original_preparation._prepare(
                invalid,
                directory / "wrong-source",
                transform=transform,
                checked_size=1,
                checked_sha256=hashlib.sha256(b"x").hexdigest(),
            )
        transform.assert_not_called()
        self.assertFalse((directory / "wrong-source").exists())

    def test_actual_unsafe_directory_and_symlink_cannot_receive_output(self):
        directory = self.owned_directory()
        unsafe = directory / "unsafe"
        unsafe.mkdir(mode=0o700)
        unsafe.chmod(0o777)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, unsafe / "helper")
        self.assertFalse((unsafe / "helper").exists())
        foreign = directory / "preserved-owned-fixture"
        foreign.write_bytes(b"preserved")
        link = directory / "link"
        link.symlink_to(foreign)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, link)
        self.assertEqual(foreign.read_bytes(), b"preserved")

    def test_actual_failed_fsync_retains_unpublished_file_and_cannot_overwrite(self):
        directory = self.owned_directory()
        output = directory / "failed-helper"
        with patch.object(original_preparation.os, "fsync", side_effect=OSError("disk failure")):
            with self.assertRaises(ValueError):
                preparation.prepare(self.source, output)
        self.assertTrue(output.is_file())
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        retained = output.read_bytes()
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, output)
        self.assertEqual(output.read_bytes(), retained)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--upstream")
    options, arguments = parser.parse_known_args()
    UPSTREAM = options.upstream
    unittest.main(argv=[sys.argv[0], *arguments])
