"""Strict data and isolated dependency-boundary evidence, no network/native acceptance."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

from maskproxy_device.json_contract import MAX_BODY, decode_json


class JsonContractTests(unittest.TestCase):
    def test_valid_unicode_nested_values_and_exact_signed64_boundaries(self):
        value = dict(text="中文🙂", values=[None, True, False, 1.25, -(2**63), 2**63 - 1])
        self.assertEqual(decode_json(json.dumps(value, ensure_ascii=False).encode()), value)
        self.assertEqual(decode_json(b"{}"), {})

    def test_duplicate_top_and_nested_keys_are_never_last_writer_wins(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":{"a":1,"a":2}}', b'{"x":[{"a":1,"a":2}]}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_json(raw)

    def test_top_level_type_immutable_bytes_and_exact_size_boundaries(self):
        for raw in (None, "", b"", bytearray(b"{}"), b"[]", b"null", b"1", b"true", b'"x"'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_json(raw)
        raw = b'{"x":"' + b"a" * (8192 - len(b'{"x":""}')) + b'"}'
        self.assertEqual(len(raw), 8192)
        self.assertEqual(MAX_BODY, 8192)
        self.assertEqual(len(decode_json(raw)["x"]), 8184)
        with self.assertRaises(ValueError):
            decode_json(raw + b" ")
        self.assertEqual(decode_json(raw + b" ", limit=8193), decode_json(raw))

    def test_invalid_utf8_and_escaped_unpaired_surrogates_refuse(self):
        for raw in (b'{"x":"\xff"}', b'{"x":"\\ud800"}', b'{"\\udfff":1}', b'{"x":["\\ud800"]}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_json(raw)
        self.assertEqual(decode_json(b'{"x":"\\ud83d\\ude00"}'), {"x": "😀"})

    def test_out_of_range_int_and_nonfinite_floats_refuse(self):
        for number in (str(2**63), str(-(2**63) - 1), "NaN", "Infinity", "-Infinity", "1e400"):
            with self.subTest(number=number), self.assertRaises(ValueError):
                decode_json(('{"x":' + number + "}").encode())

    def test_depth16_limit_and_extreme_parser_depth_both_reject_excess(self):
        raw = b'{"x":' * 16 + b"0" + b"}" * 16
        self.assertIsInstance(decode_json(raw), dict)
        for raw in (
            b'{"x":' * 17 + b"0" + b"}" * 17,
            b'{"x":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}",
        ):
            # Preserve the original parser contract, including interpreter recursion refusal.
            with self.assertRaises((ValueError, RecursionError)):
                decode_json(raw)

    def isolated(self, code):
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", code, str(Path(__file__).resolve().parent)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"OK\n")

    def test_decode_has_no_io_native_or_process_effects(self):
        self.isolated(
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from maskproxy_device.json_contract import decode_json\n"
            "def deny(event,args):\n"
            " if event in {'open','socket.__new__','subprocess.Popen','ctypes.dlopen',"
            "'sqlite3.connect'}:raise AssertionError('Unexpected decode effect')\n"
            "sys.addaudithook(deny);assert decode_json(b'{\"x\":1}')=={'x':1};"
            "sys.stdout.buffer.write(b'OK\\n')\n"
        )

    def test_windows_operation_import_requires_no_http_crypto_account_or_native_effects(self):
        self.isolated(
            "import sys,os,ctypes,importlib.abc;sys.path.insert(0,sys.argv[1])\n"
            "class Blocker(importlib.abc.MetaPathFinder):\n"
            " def find_spec(self,name,path=None,target=None):\n"
            "  if name.split('.')[0] in {'cryptography','django'}:"
            "raise AssertionError('Unrelated dependency imported')\n"
            "sys.meta_path.insert(0,Blocker())\n"
            "def deny(event,args):\n"
            " if event in {'ctypes.dlopen','socket.__new__','subprocess.Popen',"
            "'sqlite3.connect','os.system'}:raise AssertionError('Unexpected import effect')\n"
            " if event=='open' and args[2] & "
            "(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):"
            "raise AssertionError('Unexpected import write')\n"
            "sys.addaudithook(deny)\n"
            "from maskproxy_device import windows_network_operations as operations\n"
            "from maskproxy_device import private_store,json_contract\n"
            "assert operations._PrivateStore is private_store._PrivateStore\n"
            "assert operations.MAX_PAYLOAD==private_store.MAX_PAYLOAD\n"
            "assert operations.decode_json is json_contract.decode_json\n"
            "assert 'maskproxy_device.transport' not in sys.modules\n"
            "assert 'maskproxy_device.state' not in sys.modules\n"
            "assert operations.decode_json(b'{\"x\":1}')=={'x':1};"
            "sys.stdout.buffer.write(b'OK\\n')\n"
        )


if __name__ == "__main__":
    unittest.main()
