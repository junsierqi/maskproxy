"""Fixed capsule data and framing counterexamples; no engine or process creation."""

import ast
import base64
import hashlib
import io
import json
import types
import unittest
from unittest.mock import patch

from maskproxy_device import windows_wfp_capsule as capsule
from maskproxy_device.errors import ClientError


def definitions():
    # Fixture only: execute the actual standalone definitions, excluding its entry.
    tree = ast.parse(capsule.BOOTSTRAP)
    assert isinstance(tree.body[-2], ast.Try) and isinstance(tree.body[-1], ast.Raise)
    namespace = {}
    exec(
        compile(ast.Module(body=tree.body[:-2], type_ignores=[]), "<capsule-fixture>", "exec"),
        namespace,
    )
    return namespace


class CapsuleTests(unittest.TestCase):
    def setUp(self):
        self.ns = definitions()
        self.frame = capsule.source_capsule()
        self.value = json.loads(self.frame[9:])

    def encode(self, value):
        return json.dumps(value, separators=(",", ":")).encode("ascii")

    def reject(self, raw):
        with self.assertRaises((ValueError, TypeError, UnicodeError)):
            self.ns["decode"](raw)

    def test_fixed_thirteen_sources_and_full_byte_hashes(self):
        self.assertEqual(int(self.frame[:8], 16), len(self.frame) - 9)
        sources = self.ns["decode"](self.frame[9:])
        self.assertEqual(len(sources), 13)
        for name, digest in capsule._APPROVED.items():
            module = "maskproxy_device" + ("" if name == "__init__.py" else "." + name[:-3])
            self.assertEqual(hashlib.sha256(sources[module]).hexdigest(), digest)
            compile(sources[module], "<approved-source>", "exec")

    def test_version_aliases_and_schema_reject(self):
        for version in (True, False, 1.0, "1", None, 0, 2):
            with self.subTest(version=version):
                self.reject(self.encode(dict(self.value, v=version)))
        for value in ([], {}, dict(self.value, entry="os")):
            self.reject(self.encode(value))

    def test_duplicate_top_and_module_keys_reject(self):
        raw = self.frame[9:]
        self.reject(raw[:-1] + b',"v":1}')
        sources = self.value["sources"]
        name = next(iter(sources))
        marker = json.dumps(name).encode() + b":" + json.dumps(sources[name]).encode()
        self.reject(raw.replace(marker, marker + b"," + marker, 1))

    def test_missing_extra_and_path_modules_reject(self):
        for replacement in ("other.py", "../errors.py", "errors.py/extra"):
            value = json.loads(self.frame[9:])
            value["sources"][replacement] = value["sources"].pop("errors.py")
            self.reject(self.encode(value))
        value = json.loads(self.frame[9:])
        del value["sources"]["errors.py"]
        self.reject(self.encode(value))

    def test_changed_source_and_invalid_base64_reject(self):
        for encoded in (None, [], "!", "Zg===", base64.b64encode(b"raise SystemExit(0)").decode()):
            value = json.loads(self.frame[9:])
            value["sources"]["errors.py"] = encoded
            self.reject(self.encode(value))

    def test_payload_bounds_and_encodings_reject(self):
        for raw in (b"", b" " * (capsule.MAX_PAYLOAD + 1), b"\xff", b"{}x", "{}", b"null"):
            self.reject(raw)

    def read(self, data, chunk=7):
        remaining = bytearray(data)

        def read(fd, size):
            self.assertEqual(fd, 99)
            self.assertLessEqual(size, 4096)
            amount = min(size, chunk, len(remaining))
            value = bytes(remaining[:amount])
            del remaining[:amount]
            return value

        with patch.object(self.ns["os"], "read", read):
            result = self.ns["read_frame"](99)
        return result, bytes(remaining)

    def test_partial_reads_leave_worker_request_and_control_unread(self):
        suffix = b'{"v":1,"run":"next","hold_ms":1000}\nq'
        result, remaining = self.read(self.frame + suffix, chunk=127)
        self.assertEqual(result, self.frame[9:])
        self.assertEqual(remaining, suffix)

    def test_truncated_and_oversized_frames_reject(self):
        for data in (
            b"",
            self.frame[:8],
            self.frame[:-1],
            b"00000000\n",
            b"00030001\n",
            b"0000000A\n",
            b"00000001xA",
        ):
            with self.subTest(prefix=data[:9]), self.assertRaises(ValueError):
                self.read(data, chunk=4096)

    def test_importer_blocks_unknown_modules_without_disk_fallback(self):
        loader = self.ns["Memory"](self.ns["decode"](self.frame[9:]))
        self.assertIsNone(loader.find_spec("stdlib_unrelated"))
        self.assertTrue(loader.find_spec("maskproxy_device").submodule_search_locations == [])
        for name in (
            "maskproxy_device.controller",
            "maskproxy_device.other",
            "maskproxy_device.errors.other",
        ):
            with self.assertRaises(ModuleNotFoundError):
                loader.find_spec(name)
        module = types.ModuleType("maskproxy_device.errors")
        loader.exec_module(module)
        self.assertTrue(module.__file__.startswith("<maskproxy-fixed-memory/"))
        self.assertTrue(issubclass(module.ClientError, Exception))

    def test_packager_refuses_tampered_bundled_source(self):
        reads = []

        class Bounded(io.BytesIO):
            def read(self, size=-1):
                reads.append(size)
                self.assert_bound(size)
                return super().read(size)

            def assert_bound(self, size):
                if size != capsule.MAX_PAYLOAD + 1:
                    raise AssertionError("Source read must have a finite bound")

        for raw in (b"wrong", b"x" * (capsule.MAX_PAYLOAD + 2)):
            resource = types.SimpleNamespace(
                joinpath=lambda name, source=raw: types.SimpleNamespace(
                    open=lambda mode: Bounded(source)
                )
            )
            with (
                patch.object(capsule, "files", return_value=resource),
                self.assertRaises(ClientError) as raised,
            ):
                capsule.source_capsule()
            self.assertEqual(raised.exception.code, "windows_wfp_capsule_refused")
        self.assertEqual(reads, [capsule.MAX_PAYLOAD + 1] * 2)

    def test_all_sources_verified_before_importer_exists(self):
        value = json.loads(self.frame[9:])
        value["sources"]["windows_wfp_worker.py"] = base64.b64encode(b"print('unsafe')").decode()
        with patch.object(
            self.ns["Memory"], "__init__", side_effect=AssertionError("Importer created")
        ):
            self.reject(self.encode(value))


if __name__ == "__main__":
    unittest.main()
