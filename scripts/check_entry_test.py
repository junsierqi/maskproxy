"""Portable source checks; actual POSIX orchestration uses explicit QA fixtures."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LF_RULE = "/scripts/check.sh text eol=lf"


def validate_entry(raw):
    if (
        type(raw) is not bytes
        or not 1 <= len(raw) <= 65536
        or not raw.startswith(b"#!/bin/sh\nset -eu\n")
        or not raw.endswith(b"\n")
        or b"\r" in raw
    ):
        raise ValueError("The POSIX check entry must use LF and its fixed safe header.")
    raw.decode("utf8")


def validate_attributes(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= 4096:
        raise ValueError("The scoped Git byte policy is invalid.")
    lines = [
        line.strip()
        for line in raw.decode("utf8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if lines != ["* -text", "*.png binary", LF_RULE]:
        raise ValueError("Preserve raw inputs and the one explicit POSIX LF exception.")


class CheckEntryTests(unittest.TestCase):
    def test_repository_posix_entry_is_lf_utf8_without_bom(self):
        validate_entry((ROOT / "scripts/check.sh").read_bytes())

    def test_crlf_bom_invalid_encoding_header_and_input_types_refuse(self):
        valid = b"#!/bin/sh\nset -eu\nprintf ok\n"
        validate_entry(valid)
        for invalid in (
            valid.replace(b"\n", b"\r\n"),
            b"\xef\xbb\xbf" + valid,
            valid + b"\r",
            valid[:-1],
            valid.replace(b"/bin/sh", b"/bin/bash"),
            valid.replace(b"set -eu", b"set +e"),
            valid + b"\xff\n",
            b"",
            b" " * 65537,
            valid.decode(),
            bytearray(valid),
        ):
            with self.subTest(kind=type(invalid).__name__), self.assertRaises(ValueError):
                validate_entry(invalid)

    def test_repository_policy_preserves_other_raw_inputs(self):
        validate_attributes((ROOT / ".gitattributes").read_bytes())

    def test_missing_broad_duplicate_or_reordered_attribute_rules_refuse(self):
        valid = b"# Raw by default\r\n* -text\r\n*.png binary\r\n" + LF_RULE.encode() + b"\r\n"
        validate_attributes(valid)
        for invalid in (
            valid.replace(b"* -text", b"* text"),
            valid.replace(LF_RULE.encode(), b"*.sh text eol=lf"),
            valid.replace(b"eol=lf", b"eol=crlf"),
            valid + LF_RULE.encode() + b"\n",
            valid + b"*.py text eol=lf\n",
            LF_RULE.encode() + b"\n* -text\n*.png binary\n",
            b"",
            None,
        ):
            with self.assertRaises(ValueError):
                validate_attributes(invalid)

    def test_both_roots_run_regression_before_native_tools_and_lint_it(self):
        bash = (ROOT / "scripts/check.sh").read_text(encoding="utf8")
        ps = (ROOT / "scripts/check.ps1").read_text(encoding="utf8")
        invocation = '"$manager_python" scripts/check_entry_test.py\n'
        self.assertEqual(bash.count(invocation), 1)
        self.assertLess(bash.index(invocation), bash.index("find backend"))
        invocation = "Invoke-Check -Program $Python -Arguments @('scripts/check_entry_test.py')\n"
        self.assertEqual(ps.count(invocation), 1)
        self.assertLess(ps.index(invocation), ps.index("$formatter ="))
        self.assertEqual(bash.count("scripts/check_entry_test.py"), 3)
        self.assertEqual(ps.count("scripts/check_entry_test.py"), 3)


if __name__ == "__main__":
    unittest.main()
