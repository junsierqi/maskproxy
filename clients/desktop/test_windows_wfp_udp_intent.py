"""Fixed policy data tests; no native filtering or host configuration changes."""

import builtins
import ctypes
import dataclasses
import json
import os
import socket
import sqlite3
import subprocess
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from maskproxy_device import windows_wfp_udp_intent as policy  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.windows_wfp_journal import validate_intent as old_intent  # noqa: E402

PATH = r"C:\Users\test\owned\openvpn.exe"
HASH = "1" * 64


def candidate(**changed):
    values = dict(
        application_path=PATH,
        application_sha256=HASH,
        remote_address="10.20.11.99",
        remote_port=1194,
    )
    values.update(changed)
    return policy.UdpBlockCandidate(**values)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


class CandidateTests(unittest.TestCase):
    def refused(self, action):
        with self.assertRaises(ClientError) as caught:
            action()
        self.assertEqual(caught.exception.code, "invalid_wfp_udp_candidate")
        self.assertEqual(str(caught.exception), "The fixed UDP filtering candidate is invalid.")

    def test_fixed_block_policy_and_exact_roundtrip(self):
        value = candidate()
        expected = dict(
            v=1,
            kind="dynamic-wfp-app-udp-block-candidate",
            layer="ale-auth-connect-v4",
            action="block",
            protocol=17,
            condition_count=4,
            dynamic=True,
            filter_flags=0,
            provider_key=None,
            application=dict(path=PATH, sha256=HASH),
            remote=dict(address="10.20.11.99", port=1194),
        )
        self.assertEqual(value.value(), expected)
        self.assertEqual(value.intent, encode(expected))
        self.assertEqual(policy.UdpBlockCandidate.from_intent(value.intent), value)

    def test_unicode_spaces_and_case_are_data_without_casefolding_identity(self):
        paths = [
            r"C:\Users\测试\owned core\openvpn.exe",
            r"c:\Users\test\owned\CORE.EXE",
            "C:\\" + "🙂" * 100 + "\\" + "🙂" * 100 + ".exe",
        ]
        for path in paths:
            with self.subTest(path=path):
                value = candidate(application_path=path)
                self.assertTrue(value.intent.isascii())
                self.assertEqual(
                    policy.UdpBlockCandidate.from_intent(value.intent).application_path, path
                )
        self.assertNotEqual(candidate(), candidate(application_path=PATH.lower()))

    def test_expected_hash_is_data_not_an_executable_or_process_probe(self):
        value = candidate(application_sha256="f" * 64)
        self.assertEqual(policy.UdpBlockCandidate.from_intent(value.intent), value)
        for name in ("add", "execute", "close", "delete", "adopt", "engine", "process"):
            self.assertFalse(hasattr(value, name))

    def test_frozen_slots_hidden_repr_and_detached_nested_values(self):
        value = candidate()
        self.assertFalse(hasattr(value, "__dict__"))
        self.assertNotIn(PATH, repr(value))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            value.remote_port = 1
        before = value.intent
        detached = value.value()
        detached["application"]["path"] = r"C:\foreign.exe"
        detached["remote"]["port"] = 1
        detached["action"] = "permit"
        self.assertEqual(value.intent, before)

    def test_scalar_exact_types_no_coercion(self):
        for name in ("application_path", "application_sha256", "remote_address"):
            for wrong in (None, False, 1, 1.0, b"value", [], {}):
                with self.subTest(name=name, wrong=wrong):
                    self.refused(lambda name=name, wrong=wrong: candidate(**{name: wrong}))
        for wrong in (True, False, None, "1194", 1194.0, [], {}):
            self.refused(lambda wrong=wrong: candidate(remote_port=wrong))

    def test_path_objects_and_str_subclasses_do_not_dispatch_user_hooks(self):
        class Hostile:
            def __fspath__(self):
                raise AssertionError("Untrusted filesystem hook")

            def __str__(self):
                raise AssertionError("Untrusted conversion")

        class Text(str):
            pass

        for path in (Hostile(), Path("C:/owned/core.exe"), Text(PATH)):
            self.refused(lambda path=path: candidate(application_path=path))
        self.refused(lambda: candidate(application_sha256=Text(HASH)))

    def test_paths_reject_remote_device_relative_stream_and_noncanonical_spellings(self):
        paths = [
            "",
            "core.exe",
            r"C:core.exe",
            r"\core.exe",
            r"\\server\share\core.exe",
            r"\\?\C:\owned\core.exe",
            r"\\.\pipe\owned",
            "C:/owned/core.exe",
            r"C:\owned\..\core.exe",
            r"C:\owned\.\core.exe",
            r"C:\\owned\core.exe",
            r"C:\owned\core.exe:stream",
            r"C:\owned\core.exe.",
            r"C:\owned\core.exe ",
            r"C:\NUL.exe",
            r"C:\COM1\core.exe",
            r"C:\owned\CONOUT$.exe",
            r"C:\owned\core.dll",
            r"C:\owned\core",
            "C:\\owned\\line\ncore.exe",
            "C:\\owned\\\ud800.exe",
            "C:\\owned\\a\x7f.exe",
            r"C:\owned\bad?.exe",
        ]
        for path in paths:
            with self.subTest(path=ascii(path)):
                self.refused(lambda path=path: candidate(application_path=path))

    def test_path_length_component_units_and_encoded_intent_caps(self):
        path = "C:\\" + "a" * 255 + "\\" + "b" * 249 + ".exe"
        self.assertEqual(len(path), policy.MAX_PATH)
        self.assertEqual(candidate(application_path=path).application_path, path)
        self.refused(lambda: candidate(application_path=path.replace("b", "bb", 1)))
        self.refused(lambda: candidate(application_path="C:\\" + "a" * 256 + "\\core.exe"))
        self.refused(lambda: candidate(application_path="C:\\" + "🙂" * 128 + "\\core.exe"))
        # Four legal-length UTF16 components still exceed the canonical JSON byte cap.
        path = "C:\\" + "\\".join(["🙂" * 100] * 4) + ".exe"
        self.assertLess(len(path), policy.MAX_PATH)
        self.refused(lambda: candidate(application_path=path))
        self.refused(lambda: policy.UdpBlockCandidate.from_intent(b" " * (policy.MAX_INTENT + 1)))

    def test_ipv4_numeric_unicast_and_canonical_spelling(self):
        for address in ("1.1.1.1", "10.20.11.99", "192.0.2.9", "198.18.0.2", "203.0.113.9"):
            self.assertEqual(candidate(remote_address=address).remote_address, address)
        for address in (
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "169.254.1.1",
            "224.1.2.3",
            "240.1.2.3",
            "255.255.255.255",
            "::1",
            "::ffff:10.20.11.99",
            "010.20.11.99",
            "10.20.11",
            "10.20.11.99/32",
            "example.com",
            "10.20.11.99 ",
            " 10.20.11.99",
        ):
            self.refused(lambda address=address: candidate(remote_address=address))

    def test_port_and_hash_boundaries(self):
        for port in (1, 65535):
            self.assertEqual(candidate(remote_port=port).remote_port, port)
        for port in (0, -1, 65536, 2**63):
            self.refused(lambda port=port: candidate(remote_port=port))
        for digest in ("0" * 64, "A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 63 + "\n", ""):
            self.refused(lambda digest=digest: candidate(application_sha256=digest))

    def test_subclasses_cannot_construct_or_parse(self):
        class Derived(policy.UdpBlockCandidate):
            pass

        values = (PATH, HASH, "10.20.11.99", 1194)
        self.refused(lambda: Derived(*values))
        self.refused(lambda: Derived.from_intent(candidate().intent))

    def test_forged_or_tampered_fields_are_revalidated_on_every_output(self):
        forged = policy.UdpBlockCandidate.__new__(policy.UdpBlockCandidate)
        self.refused(lambda: forged.value())
        self.refused(lambda: forged.intent)
        deleted = candidate()
        object.__delattr__(deleted, "application_sha256")
        self.refused(lambda: deleted.value())
        self.refused(lambda: deleted.intent)
        for field, wrong in (
            ("application_path", r"C:\NUL.exe"),
            ("application_sha256", "0" * 64),
            ("remote_port", True),
            ("remote_address", "127.0.0.1"),
        ):
            value = candidate()
            object.__setattr__(value, field, wrong)
            self.refused(lambda value=value: value.value())
            self.refused(lambda value=value: value.intent)

    def test_policy_fields_cannot_widen_or_change_semantics(self):
        changes = [
            ("v", True),
            ("v", 2),
            ("kind", "execute"),
            ("layer", "ale-auth-connect-v6"),
            ("action", "permit"),
            ("protocol", 6),
            ("protocol", 17.0),
            ("condition_count", 3),
            ("dynamic", 1),
            ("dynamic", False),
            ("filter_flags", True),
            ("filter_flags", 1),
            ("provider_key", "a" * 32),
        ]
        for field, wrong in changes:
            value = candidate().value()
            value[field] = wrong
            with self.subTest(field=field, wrong=wrong):
                self.refused(
                    lambda value=value: policy.UdpBlockCandidate.from_intent(encode(value))
                )

    def test_exact_root_and_nested_schema(self):
        for field in candidate().value():
            value = candidate().value()
            del value[field]
            self.refused(lambda value=value: policy.UdpBlockCandidate.from_intent(encode(value)))
        for change in (
            lambda v: v.update(extra=True),
            lambda v: v["application"].update(pid=1),
            lambda v: v["remote"].update(interface=1),
            lambda v: v.update(application=[]),
            lambda v: v.update(remote=None),
            lambda v: v["application"].pop("sha256"),
            lambda v: v["remote"].update(port=True),
        ):
            value = candidate().value()
            change(value)
            self.refused(lambda value=value: policy.UdpBlockCandidate.from_intent(encode(value)))

    def test_strict_bytes_duplicate_fields_and_canonical_encoding(self):
        raw = candidate().intent
        invalid = [
            raw + b"\n",
            b" " + raw,
            b"\xef\xbb\xbf" + raw,
            raw[:-1],
            b"[]",
            b"null",
            raw.replace(b'"v":1', b'"v":1,"v":1'),
            raw.replace(b'"port":1194', b'"port":1194,"port":1194'),
            raw.replace(b'"block"', b'"bl\\u006fck"'),
            json.dumps(candidate().value(), indent=2).encode(),
            json.dumps(candidate().value()).encode(),
            b'{"v":NaN}',
            b'{"v":Infinity}',
            b'{"extra":' + b"[" * 18 + b"0" + b"]" * 18 + b"}",
            b'{"v":9223372036854775808}',
        ]
        for value in invalid:
            self.refused(lambda value=value: policy.UdpBlockCandidate.from_intent(value))
        for value in (raw.decode(), bytearray(raw), memoryview(raw), None):
            self.refused(lambda value=value: policy.UdpBlockCandidate.from_intent(value))

    def test_old_empty_journal_refuses_candidate_without_migration(self):
        with self.assertRaises(ClientError) as caught:
            old_intent(candidate().intent)
        self.assertEqual(caught.exception.code, "invalid_wfp_history")

    def test_real_data_operations_do_not_probe_or_create_resources(self):
        active, events = [False], []

        def audit(event, _args):
            if active[0] and (
                event == "open"
                or event.startswith(("ctypes.", "socket.", "subprocess.", "sqlite3.", "winreg."))
                or event in ("os.mkdir", "os.remove", "os.rmdir", "os.rename")
            ):
                events.append(event)
                raise AssertionError("Data operation attempted an external effect")

        sys.addaudithook(audit)
        targets = [
            (builtins, "open"),
            (socket, "socket"),
            (subprocess, "Popen"),
            (sqlite3, "connect"),
            (Path, "stat"),
            (Path, "lstat"),
            (Path, "resolve"),
            (Path, "exists"),
            (os, "stat"),
            (os, "lstat"),
        ]
        if hasattr(ctypes, "WinDLL"):
            targets.append((ctypes, "WinDLL"))
        with ExitStack() as stack:
            traps = [
                stack.enter_context(patch.object(obj, name, side_effect=AssertionError(name)))
                for obj, name in targets
            ]
            active[0] = True
            try:
                value = candidate()
                decoded = policy.UdpBlockCandidate.from_intent(value.intent)
                self.assertEqual(decoded.value(), value.value())
                self.refused(lambda: candidate(application_path=r"\\server\share\core.exe"))
                self.refused(lambda: policy.UdpBlockCandidate.from_intent(b"{}"))
                with self.assertRaises(ClientError):
                    old_intent(value.intent)
            finally:
                active[0] = False
            self.assertTrue(all(trap.call_count == 0 for trap in traps))
        self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
