"""Checked companion transform/paths; real upstream/root files require --upstream."""

import argparse
import hashlib
import os
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import prepare_dns_helper as preparation
from maskproxy_device import dns_helper as module

UPSTREAM = None


class TransformTests(unittest.TestCase):
    def fixture(self):
        header = b"#!/bin/bash\n# Public nonexecuted fixture || return 1\n"
        source = header + b"".join(module.FILE_OPERATIONS)
        source = source.ljust(module.UPSTREAM_SIZE, b"#")
        expected = source
        for operation in module.FILE_OPERATIONS:
            expected = expected.replace(operation, operation[:-1] + b" || return 1\n")
        stack = ExitStack()
        stack.enter_context(
            patch.object(module, "UPSTREAM_SHA256", hashlib.sha256(source).hexdigest())
        )
        stack.enter_context(
            patch.object(module, "CHECKED_SHA256", hashlib.sha256(expected).hexdigest())
        )
        return source, expected, stack

    def test_exact_two_guards_and_every_other_fixture_byte_preserved(self):
        source, expected, stack = self.fixture()
        with stack:
            result = module.checked_helper(source)
        self.assertEqual(result, expected)
        self.assertEqual(len(result), module.CHECKED_SIZE)
        self.assertEqual(result.count(b" || return 1\n"), source.count(b" || return 1\n") + 2)
        changes = [
            (a, b)
            for a, b in zip(source.splitlines(True), result.splitlines(True), strict=True)
            if a != b
        ]
        self.assertEqual(changes, [(a, a[:-1] + b" || return 1\n") for a in module.FILE_OPERATIONS])

    def test_types_size_hash_and_crlf_refuse(self):
        source, _expected, stack = self.fixture()
        with stack:
            for data in (
                None,
                bytearray(source),
                source.decode(),
                source[:-1],
                source + b"x",
                b"x" + source[1:],
                source.replace(b"\n", b"\r\n"),
            ):
                with self.subTest(kind=type(data).__name__), self.assertRaises(ValueError):
                    module.checked_helper(data)

    def test_missing_or_duplicate_target_and_wrong_output_pin_refuse(self):
        source, _expected, stack = self.fixture()
        variants = [
            source.replace(module.FILE_OPERATIONS[0], b"missing\n"),
            source + module.FILE_OPERATIONS[0],
        ]
        with stack:
            for data in variants:
                with (
                    patch.object(module, "UPSTREAM_SIZE", len(data)),
                    patch.object(module, "UPSTREAM_SHA256", hashlib.sha256(data).hexdigest()),
                    self.assertRaises(ValueError),
                ):
                    module.checked_helper(data)
            with patch.object(module, "CHECKED_SHA256", "0" * 64), self.assertRaises(ValueError):
                module.checked_helper(source)

    def test_nonroot_or_unsupported_platform_refuses_before_any_file_access(self):
        for platform, user in (("win32", 0), ("linux", 1000)):
            with (
                patch.object(preparation.sys, "platform", platform),
                patch.object(preparation.os, "geteuid", return_value=user, create=True),
                patch.object(preparation.Path, "lstat") as opened,
            ):
                with self.assertRaises(ValueError):
                    preparation.prepare("/source", "/output")
                opened.assert_not_called()

    def test_relative_parent_traversal_and_bad_type_refuse_without_lookup(self):
        with patch.object(preparation.Path, "lstat") as lookup:
            for value in (None, 1, "relative", "relative/../bad", "\0bad"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    preparation.path(value)
            lookup.assert_not_called()


class ActualSourceTests(unittest.TestCase):
    def setUp(self):
        if not UPSTREAM:
            self.skipTest("Supply --upstream for exact authenticated upstream input; no download")
        self.source = Path(UPSTREAM)
        self.data = self.source.read_bytes()

    def test_actual_upstream_transform_matches_pinned_checked_bytes(self):
        result = module.checked_helper(self.data)
        self.assertEqual(hashlib.sha256(result).hexdigest(), module.CHECKED_SHA256)
        self.assertEqual(result.splitlines()[:8], self.data.splitlines()[:8])
        changes = [
            (a, b)
            for a, b in zip(self.data.splitlines(True), result.splitlines(True), strict=True)
            if a != b
        ]
        self.assertEqual(changes, [(a, a[:-1] + b" || return 1\n") for a in module.FILE_OPERATIONS])

    def owned_directory(self):
        if sys.platform != "linux" or os.geteuid() != 0:
            self.skipTest("Explicit Linux root preparation fixture")
        base = Path.cwd().resolve() / "build"
        for path in (base, *base.parents):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                self.skipTest("Fixture ancestors not root-controlled; no permission repair")
        temporary = tempfile.TemporaryDirectory(prefix="dns-prepare-", dir=base)
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def test_actual_root_output_is_checked_exclusive_and_input_unchanged(self):
        directory = self.owned_directory()
        output = directory / "dns-updown"
        before = self.source.read_bytes()
        result = preparation.prepare(self.source, output)
        self.assertEqual(result["sha256"], module.CHECKED_SHA256)
        self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(), module.CHECKED_SHA256)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, output)
        self.assertEqual(self.source.read_bytes(), before)

    def test_actual_unsafe_parent_and_existing_symlink_cannot_receive_output(self):
        directory = self.owned_directory()
        parent = directory / "unsafe"
        parent.mkdir(mode=0o700)
        parent.chmod(0o777)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, parent / "helper")
        self.assertFalse((parent / "helper").exists())
        target = directory / "foreign-fixture"
        target.write_bytes(b"preserved owned fixture")
        link = directory / "link"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, link)
        self.assertEqual(target.read_bytes(), b"preserved owned fixture")

    def test_actual_unsafe_source_hash_write_mode_owner_type_or_links_refuses(self):
        directory = self.owned_directory()
        for mode in ("hash", "writable", "suid", "owner", "symlink", "hardlink", "fifo"):
            source, output = directory / (mode + "-source"), directory / (mode + "-output")
            source.write_bytes(self.data)
            source.chmod(0o600)
            if mode == "hash":
                source.write_bytes(b"x" + self.data[1:])
            elif mode == "writable":
                source.chmod(0o622)
            elif mode == "suid":
                source.chmod(0o4600)
            elif mode == "owner":
                os.chown(source, 65534, -1)
            elif mode == "symlink":
                source.unlink()
                source.symlink_to(self.source)
            elif mode == "hardlink":
                os.link(source, directory / "source-link")
            else:
                source.unlink()
                os.mkfifo(source, 0o600)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                preparation.prepare(source, output)
            self.assertFalse(output.exists())

    def test_actual_source_capability_or_unknown_query_refuses_output(self):
        directory = self.owned_directory()
        for count, value in enumerate((b"capability fixture", PermissionError("fixture"))):
            output = directory / ("capability-" + str(count))
            with patch.object(preparation.os, "getxattr") as query:
                if isinstance(value, Exception):
                    query.side_effect = value
                else:
                    query.return_value = value
                with self.assertRaises(ValueError):
                    preparation.prepare(self.source, output)
            self.assertFalse(output.exists())

    def test_actual_output_fsync_failure_retains_unapproved_nonexecuting_file(self):
        directory = self.owned_directory()
        output = directory / "incomplete"
        with patch.object(preparation.os, "fsync", side_effect=OSError("fixture")):
            with self.assertRaises(ValueError):
                preparation.prepare(self.source, output)
        self.assertTrue(output.exists())
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            preparation.prepare(self.source, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--upstream")
    options, remaining = parser.parse_known_args()
    UPSTREAM = options.upstream
    unittest.main(argv=[sys.argv[0], *remaining])
