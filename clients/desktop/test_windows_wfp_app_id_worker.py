"""Fixed AppID protocol with explicit original helper/pipe/clock substitutes."""

import ctypes
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_wfp_app_id_worker as module
from maskproxy_device.errors import ClientError

PATH = r"C:\Users\test\runtime\openvpn.exe"
RUN = "a" * 32


def header(**changes):
    value = dict(v=1, run=RUN, path=PATH)
    value.update(changes)
    return (json.dumps(value) + "\n").encode()


class Clock:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, amount):
        self.now += max(amount, 0.05)


class Reader:
    def __init__(self, values):
        self.values, self.reads = list(values), []

    def read(self, size):
        if type(size) is not int or not 0 < size <= 4096:
            raise AssertionError("Real native pipe4096 contract")
        self.reads.append(size)
        value = self.values.pop(0) if self.values else None
        if isinstance(value, BaseException):
            raise value
        return value


class Models(unittest.TestCase):
    def setUp(self):
        self.instances, self.behavior, self.expected_state = [], {}, None
        outer = self

        class AppID:
            def __init__(self, path):
                if outer.expected_state is not None:
                    outer.assertIs(outer.expected_state.owner, self)
                outer.instances.append(self)
                self.closed = True
                self._retired = module._Output(
                    attempted=True, owned=True, free_attempted=True, freed=True
                )
                self.observation = module.ApplicationId(
                    path, outer.behavior.get("data", b"a\0b\xff")
                )
                if "error" in outer.behavior:
                    error = outer.behavior["error"]
                    error.wfp_app_id_owner = object()
                    raise error
                for name, value in outer.behavior.get("flags", {}).items():
                    setattr(self, name, value)
                for name, value in outer.behavior.get("output", {}).items():
                    setattr(self._retired, name, value)
                if outer.behavior.get("bad_observation"):
                    self.observation = object()
                if outer.behavior.get("wrong_path"):
                    self.observation = module.ApplicationId(r"C:\different.exe", b"x")

        for name, value in (("ApplicationIdFromPath", AppID), ("time", Clock())):
            context = patch.object(module, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.dll = patch("ctypes.WinDLL", side_effect=AssertionError("No DLL"), create=True)
        self.dll_mock = self.dll.start()
        self.addCleanup(self.dll.stop)
        self.child = patch("subprocess.Popen", side_effect=AssertionError("No child"))
        self.child_mock = self.child.start()
        self.addCleanup(self.child.stop)
        self.addCleanup(self.effects)

    def effects(self):
        self.dll_mock.assert_not_called()
        self.child_mock.assert_not_called()

    def serve(self, values):
        self.state = module._State()
        self.expected_state = self.state
        self.sink = io.BytesIO()
        self.reader = Reader(values)
        code = module._serve(self.reader, module._Emitter(self.sink), self.state)
        return code, [json.loads(line) for line in self.sink.getvalue().splitlines()]

    def main(self, values, sink=None):
        self.expected_state = None
        sink = sink if sink is not None else io.BytesIO()
        with (
            patch.object(
                module,
                "sys",
                SimpleNamespace(
                    stdin=SimpleNamespace(buffer=object()), stdout=SimpleNamespace(buffer=sink)
                ),
            ),
            patch.object(module, "NativeReadPipe", return_value=Reader(values)),
        ):
            code = module.main()
        return code, sink

    def test_only_exact_v_run_path_request_is_accepted(self):
        self.assertEqual(module._request(header()), dict(v=1, run=RUN, path=PATH))
        self.assertFalse(self.instances)

    def test_schema_aliases_and_arbitrary_authority_refuse_before_allocation(self):
        for changes in (
            dict(v=True),
            dict(v=1.0),
            dict(run="A" * 32),
            dict(run=None),
            dict(path="relative.exe"),
            dict(path=1),
            dict(command="x"),
            dict(source="x"),
            dict(root="x"),
            dict(timeout=10),
            dict(handle=2),
        ):
            with self.assertRaises((ClientError, ValueError)):
                module._request(header(**changes))
        self.assertFalse(self.instances)

    def test_duplicate_constants_types_trailing_and_oversized_request_refuse(self):
        for raw in (
            b'{"v":1,"v":1}\n',
            b'{"v":NaN}\n',
            b"null\n",
            b"{}\n",
            header() + b"x",
            header() + b"\n",
            b"x" * 8193,
            "{}",
        ):
            with self.assertRaises((ClientError, ValueError)):
                module._request(raw)

    def test_fragmented_startup_uses_real_adapter_chunk_cap(self):
        raw = header()
        code, records = self.serve([raw[:7], None, raw[7:]])
        self.assertEqual(code, 0)
        self.assertEqual(len(records), 1)
        self.assertTrue(all(0 < n <= 4096 for n in self.reader.reads))

    def test_valid_large_request_and_worst_output_fit_new_independent_profile(self):
        path = "C:\\" + "\\".join(["\U0001f600" * 127] * 3 + ["\U0001f600" * 121]) + ".exe"
        self.assertEqual(len(path), 512)
        raw = header(path=path)
        self.assertGreater(len(raw), 4096)
        self.assertLessEqual(len(raw), module.MAX_REQUEST)
        self.behavior["data"] = b"\xff" * 2048
        code, records = self.serve([raw[:4096], raw[4096:]])
        self.assertEqual(code, 0)
        self.assertLessEqual(len(self.sink.getvalue()), module.MAX_OUTPUT)
        self.assertGreater(len(self.sink.getvalue()), 8192)
        self.assertEqual(records[0]["path"], path)
        self.assertEqual(records[0]["app_id_hex"], "ff" * 2048)

    def test_exact8193_input_refuses_after4096_4096_1_reads(self):
        with self.assertRaises(ClientError):
            self.serve([b"x" * 4096, b"x" * 4096, b"x"])
        self.assertEqual(self.reader.reads, [4096, 4096, 1])
        self.assertFalse(self.instances)

    def test_cold_eof_has_no_owner_or_allocation_free_witness(self):
        self.assertEqual(self.serve([b""]), (0, []))
        self.assertIsNone(self.state.owner)
        self.assertFalse(self.instances)

    def test_timeout_partial_eof_and_invalid_reader_refuse_before_allocation(self):
        for values in ([], [b"{", b""], [1]):
            with self.assertRaises(ClientError):
                self.serve(values)
        self.assertFalse(self.instances)

    def test_original_owner_registered_before_init_and_exact_binary_result(self):
        code, records = self.serve([header()])
        self.assertEqual(code, 0)
        self.assertIs(self.state.owner, self.instances[0])
        self.assertEqual(
            records,
            [
                dict(
                    v=1,
                    stage="observed",
                    run=RUN,
                    path=PATH,
                    app_id_hex="610062ff",
                    allocation_freed=True,
                )
            ],
        )

    def test_original_init_error_owner_is_retained_not_exception_owner(self):
        error = OSError("private")
        self.behavior["error"] = error
        with self.assertRaises(OSError):
            self.serve([header()])
        self.assertIs(self.state.owner, self.instances[0])
        self.assertIsNot(self.state.owner, error.wfp_app_id_owner)

    def test_every_original_release_flag_requires_true_bool_and_null_original_slot(self):
        changes = [
            dict(output={name: value})
            for name in ("attempted", "owned", "free_attempted", "freed")
            for value in (False, 1, None)
        ]
        changes += [
            dict(flags={"closed": 1}),
            dict(flags={"_retired": object()}),
            dict(output={"pointer": ctypes.c_void_p(123)}),
            dict(output={"pointer": SimpleNamespace(value=None)}),
        ]
        for change in changes:
            self.behavior.clear()
            self.behavior.update(change)
            with self.assertRaises(ClientError):
                self.serve([header()])
            self.assertEqual(self.sink.getvalue(), b"")

    def test_wrong_observation_type_or_path_has_no_success_record(self):
        for change in (dict(bad_observation=True), dict(wrong_path=True)):
            self.behavior.clear()
            self.behavior.update(change)
            with self.assertRaises(ClientError):
                self.serve([header()])
            self.assertEqual(self.sink.getvalue(), b"")

    def test_state_reuse_refuses_before_new_owner(self):
        self.serve([header()])
        count = len(self.instances)
        with self.assertRaises(ClientError):
            module._serve(Reader([header()]), module._Emitter(io.BytesIO()), self.state)
        self.assertEqual(len(self.instances), count)

    def test_one_output_attempt_requires_exact_int_full_write_and_size_bound(self):
        for count in (True, None, 0, 1):
            sink = SimpleNamespace(write=Mock(return_value=count), flush=Mock())
            emitter = module._Emitter(sink)
            with self.assertRaises(ClientError):
                emitter.send(dict(v=1))
            self.assertTrue(emitter.attempted)
            with self.assertRaises(ClientError):
                emitter.send(dict(v=1))
            self.assertEqual(sink.write.call_count, 1)
            sink.flush.assert_not_called()
        with self.assertRaises(ClientError):
            module._Emitter(io.BytesIO()).send("x" * module.MAX_OUTPUT)

    def test_main_error_is_redacted_no_cleanup_retry_or_second_owner(self):
        self.behavior["error"] = OSError("private native details")
        code, sink = self.main([header()])
        self.assertEqual(code, 2)
        self.assertEqual(
            json.loads(sink.getvalue()), dict(v=1, stage="error", code="app_id_uncertain")
        )
        self.assertNotIn(b"private", sink.getvalue())
        self.assertEqual(len(self.instances), 1)

    def test_main_interrupt_before_allocation_has_no_free_witness(self):
        code, sink = self.main([KeyboardInterrupt()])
        self.assertEqual(code, 130)
        self.assertFalse(self.instances)
        self.assertEqual(json.loads(sink.getvalue())["stage"], "error")

    def test_partial_write_and_flush_error_never_emit_second_record(self):
        for sink in (
            SimpleNamespace(write=Mock(return_value=1), flush=Mock()),
            SimpleNamespace(
                write=Mock(side_effect=lambda data: len(data)),
                flush=Mock(side_effect=OSError("flush")),
            ),
        ):
            code, _ = self.main([header()], sink)
            self.assertEqual(code, 2)
            self.assertEqual(sink.write.call_count, 1)

    def test_failed_error_output_is_once_and_does_not_create_new_owner(self):
        self.behavior["error"] = OSError("native")
        sink = SimpleNamespace(write=Mock(side_effect=OSError("pipe")), flush=Mock())
        code, _ = self.main([header()], sink)
        self.assertEqual(code, 2)
        self.assertEqual(sink.write.call_count, 1)
        self.assertEqual(len(self.instances), 1)


if __name__ == "__main__":
    unittest.main()
