"""Fixed compressed source boundary, bomb/stream rejection and bounded framing."""

import ast
import base64
import hashlib
import io
import json
import subprocess
import sys
import unittest
import zlib
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_wfp_udp_query_capsule as capsule
from maskproxy_device.errors import ClientError


def definitions():
    tree = ast.parse(capsule.BOOTSTRAP)
    assert isinstance(tree.body[-2], ast.Try) and isinstance(tree.body[-1], ast.Raise)
    namespace = {}
    exec(
        compile(ast.Module(body=tree.body[:-2], type_ignores=[]), "<capsule-fixture>", "exec"),
        namespace,
    )
    return namespace


class Models(unittest.TestCase):
    def setUp(self):
        self.ns = definitions()
        self.frame = capsule.source_capsule()
        self.value = json.loads(self.frame[9:])
        self.first = next(iter(capsule._APPROVED))

    def encode(self, value):
        return json.dumps(value, separators=(",", ":")).encode("ascii")

    def reject(self, raw):
        with self.assertRaises((ValueError, TypeError, UnicodeError, zlib.error)):
            self.ns["decode"](raw)

    def replacement(self, compressed, name=None):
        value = json.loads(self.frame[9:])
        value["sources"][name or self.first] = base64.b64encode(compressed).decode("ascii")
        return self.encode(value)

    def test_complete_fourteen_exact_lengths_hashes_and_total_under_original_bound(self):
        self.assertEqual(len(capsule._APPROVED), 14)
        self.assertEqual(capsule.MAX_PAYLOAD, 196608)
        self.assertEqual(int(self.frame[:8], 16), len(self.frame) - 9)
        self.assertLessEqual(len(self.frame) - 9, capsule.MAX_PAYLOAD)
        sources = self.ns["decode"](self.frame[9:])
        self.assertEqual(sum(map(len, sources.values())), capsule.RAW_TOTAL)
        for name, (digest, size) in capsule._APPROVED.items():
            module = "maskproxy_device" + ("" if name == "__init__.py" else "." + name[:-3])
            self.assertEqual(len(sources[module]), size)
            self.assertEqual(hashlib.sha256(sources[module]).hexdigest(), digest)
            compile(sources[module], "<approved-source>", "exec")

    def test_version_aliases_and_schema_refuse(self):
        for version in (True, False, 2.0, "2", None, 0, 1, 3):
            self.reject(self.encode(dict(self.value, v=version)))
        for value in ([], {}, dict(self.value, entry="os"), dict(self.value, sizes={})):
            self.reject(self.encode(value))

    def test_duplicate_top_and_source_keys_refuse(self):
        raw = self.frame[9:]
        self.reject(raw[:-1] + b',"v":2}')
        marker = (
            json.dumps(self.first).encode()
            + b":"
            + json.dumps(self.value["sources"][self.first]).encode()
        )
        self.reject(raw.replace(marker, marker + b"," + marker, 1))

    def test_missing_extra_path_and_wrong_case_names_refuse(self):
        for name in ("extra.py", "../errors.py", "ERRORS.py", "maskproxy_device/errors.py"):
            value = json.loads(self.frame[9:])
            value["sources"][name] = value["sources"].pop(self.first)
            self.reject(self.encode(value))
        value = json.loads(self.frame[9:])
        del value["sources"][self.first]
        self.reject(self.encode(value))

    def test_noncanonical_base64_types_and_invalid_stream_refuse(self):
        for other in (None, [], "!", "Zg===", base64.b64encode(b"invalid").decode()):
            value = json.loads(self.frame[9:])
            value["sources"][self.first] = other
            self.reject(self.encode(value))

    def test_changed_plaintext_hash_or_size_refuses(self):
        size = capsule._APPROVED[self.first][1]
        for data in (b"x" * size, b"x" * (size - 1), b"x" * (size + 1)):
            self.reject(self.replacement(zlib.compress(data)))

    def test_truncated_appended_and_multiple_streams_refuse(self):
        compressed = base64.b64decode(self.value["sources"][self.first])
        for data in (compressed[:-1], compressed + b"x", compressed + zlib.compress(b"next")):
            self.reject(self.replacement(data))

    def test_bomb_is_capped_by_original_exact_size_plus_one_without_flush(self):
        real = zlib.decompressobj
        observed = []

        class Decoder:
            def __init__(self, *args):
                self.original = real(*args)

            def decompress(self, data, limit):
                result = self.original.decompress(data, limit)
                observed.append((limit, len(result)))
                return result

            def flush(self, *args):
                raise AssertionError("Unbounded flush forbidden")

            def __getattr__(self, name):
                return getattr(self.original, name)

        raw = self.replacement(zlib.compress(b"x" * 1000000))
        with patch.object(self.ns["zlib"], "decompressobj", Decoder):
            self.reject(raw)
        size = capsule._APPROVED[self.first][1]
        self.assertEqual(observed, [(size + 1, size + 1)])

    def test_bad_last_source_cannot_reach_memory_loader_or_compile(self):
        value = json.loads(self.frame[9:])
        last = next(reversed(value["sources"]))
        value["sources"][last] = base64.b64encode(zlib.compress(b"wrong")).decode()
        fake_sys = SimpleNamespace(
            flags=SimpleNamespace(isolated=True, ignore_environment=True, no_site=True),
            dont_write_bytecode=True,
            modules={},
            stdin=SimpleNamespace(fileno=lambda: 99),
            meta_path=[],
        )
        memory = Mock(side_effect=AssertionError("No loader before full verification"))
        with patch.dict(
            self.ns, dict(sys=fake_sys, read_frame=lambda _: self.encode(value), Memory=memory)
        ):
            with patch(
                "builtins.compile", side_effect=AssertionError("No early compile")
            ) as compiler:
                with self.assertRaises(ValueError):
                    self.ns["main"]()
        memory.assert_not_called()
        compiler.assert_not_called()

    def read(self, data, chunk=7):
        remaining = bytearray(data)

        def read(fd, size):
            self.assertEqual(fd, 99)
            self.assertLessEqual(size, 4096)
            amount = min(size, chunk, len(remaining))
            result = bytes(remaining[:amount])
            del remaining[:amount]
            return result

        with patch.object(self.ns["os"], "read", read):
            result = self.ns["read_frame"](99)
        return result, bytes(remaining)

    def test_partial_framing_leaves_startup_and_control_unread(self):
        suffix = b'{"root":"private"}\nq'
        payload, remaining = self.read(self.frame + suffix)
        self.assertEqual(payload, self.frame[9:])
        self.assertEqual(remaining, suffix)

    def test_bad_prefix_truncation_and_oversize_frame_refuse(self):
        for raw in (b"", b"00000000\n", b"00030001\n", b"0000000A\n", self.frame[:-1], b"x" * 9):
            with self.subTest(raw=raw[:10]), self.assertRaises(ValueError):
                self.read(raw)

    def test_payload_empty_oversize_invalid_ascii_and_constants_refuse(self):
        for raw in (
            b"",
            b" " * (capsule.MAX_PAYLOAD + 1),
            b"\xff",
            b"null",
            b"{}x",
            "{}",
            b'{"v":NaN,"sources":{}}',
        ):
            self.reject(raw)

    def test_memory_loader_refuses_unknown_sdk_instead_of_disk_fallback(self):
        sources = self.ns["decode"](self.frame[9:])
        loader = self.ns["Memory"](sources)
        self.assertEqual(loader.find_spec("maskproxy_device").submodule_search_locations, [])
        for name in (
            "maskproxy_device.tpm2",
            "maskproxy_device.vpn_process_windows",
            "maskproxy_device.extra",
        ):
            with self.assertRaises(ModuleNotFoundError):
                loader.find_spec(name)
        self.assertIsNone(loader.find_spec("json"))

    def test_parent_reads_exact_fixed_size_plus_one_and_rejects_changed_source(self):
        size = capsule._APPROVED[self.first][1]
        reads = []

        class Stream(io.BytesIO):
            def read(self, limit):
                reads.append(limit)
                return super().read(limit)

        for data in (b"wrong", b"x" * (size + 2)):
            resource = SimpleNamespace(
                joinpath=lambda _, source=data: SimpleNamespace(open=lambda _: Stream(source))
            )
            with (
                patch.object(capsule, "files", return_value=resource),
                self.assertRaises(ClientError),
            ):
                capsule.source_capsule()
        self.assertEqual(reads, [size + 1, size + 1])

    def test_fixed_import_dependency_closure_and_only_udp_entrypoint(self):
        sources = self.ns["decode"](self.frame[9:])
        allowed = {name.split(".")[-1] for name in sources}
        optional = set()
        for name, raw in sources.items():
            for node in ast.walk(ast.parse(raw)):
                if isinstance(node, ast.ImportFrom) and node.level:
                    if node.module:
                        dependency = node.module.split(".")[0]
                        if dependency not in allowed:
                            optional.add((name, dependency))
                    else:
                        for alias in node.names:
                            self.assertIn(alias.name, allowed, (name, alias.name))
        self.assertEqual(
            optional,
            {
                ("maskproxy_device.key_process", "vpn_process_windows"),
                ("maskproxy_device.private_storage", "tpm2"),
            },
        )
        private_tree = ast.parse(sources["maskproxy_device.private_storage"])
        function = next(
            n
            for n in private_tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "private_directory"
        )
        branch = function.body[0].body[0]
        self.assertEqual(ast.unparse(branch.test), "os.name == 'nt'")
        self.assertIsInstance(branch.body[0], ast.Return)
        key_tree = ast.parse(sources["maskproxy_device.key_process"])
        owner = next(
            n for n in key_tree.body if isinstance(n, ast.ClassDef) and n.name == "BoundedWorker"
        )
        start = next(n for n in owner.body if isinstance(n, ast.FunctionDef) and n.name == "start")
        self.assertTrue(
            any(
                isinstance(n, ast.ImportFrom) and n.module == "vpn_process_windows"
                for n in ast.walk(start)
            )
        )
        worker_tree = ast.parse(sources["maskproxy_device.windows_wfp_udp_query_worker"])
        self.assertFalse(
            any(
                isinstance(n, ast.Name) and n.id in {"BoundedWorker", "run_bounded", "parent_death"}
                for n in ast.walk(worker_tree)
            )
        )
        for absent in (
            "windows_wfp_history",
            "windows_wfp_journal",
            "windows_wfp_writer",
            "windows_wfp_durable_worker",
        ):
            self.assertNotIn("maskproxy_device." + absent, sources)
        self.assertIn(
            "from maskproxy_device.windows_wfp_udp_query_worker import main as worker",
            capsule.BOOTSTRAP,
        )
        self.assertIn("maskproxy_device.windows_wfp_udp_query_worker", sources)

    def test_actual_isolated_cold_import_uses_only_memory_sources_and_no_native_calls(self):
        tree = ast.parse(capsule.BOOTSTRAP)
        definitions = ast.unparse(ast.Module(tree.body[:-2], []))
        code = (
            """
import ctypes,subprocess,sys,json
effects=[]
def denied(*args,**kwargs):
 effects.append(True)
 raise AssertionError('No native DLL or child from fixed import')
ctypes.WinDLL=denied
subprocess.Popen=denied
"""
            + definitions
            + """
sources=decode(read_frame(sys.stdin.fileno()))
sys.meta_path.insert(0,Memory(sources))
import maskproxy_device.windows_wfp_udp_query_worker as worker
assert callable(worker.main) and worker._State().owner is None
for name,module in tuple(sys.modules.items()):
 if name=='maskproxy_device' or name.startswith('maskproxy_device.'):
  assert name in sources and module.__file__=='<maskproxy-udp-query-memory/'+name+'>'
assert not effects
print(json.dumps(dict(cold_import=True,native_calls=0,source_count=len(sources))))
"""
        )
        original = subprocess.run(
            [sys.executable, "-I", "-B", "-S", "-c", code],
            input=self.frame,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(original.returncode, 0, original.stderr.decode(errors="replace"))
        self.assertEqual(
            json.loads(original.stdout), dict(cold_import=True, native_calls=0, source_count=14)
        )


if __name__ == "__main__":
    unittest.main()
