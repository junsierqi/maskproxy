"""One-shot read-only worker protocol with explicit query/pipe/clock substitutes."""

import io
import json
import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import windows_wfp_udp_query_worker as module
from maskproxy_device.errors import ClientError

FILTER = "a" * 32
SUBLAYER = "b" * 32
RUN = "c" * 32


def header(**changes):
    value = dict(v=1, run=RUN, filter_key_le=FILTER, sublayer_key_le=SUBLAYER)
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
        self.values = list(values)

    def read(self, size):
        if type(size) is not int or not 0 < size <= 4096:
            raise AssertionError("Real pipe adapter limit")
        value = self.values.pop(0) if self.values else None
        if isinstance(value, BaseException):
            raise value
        return value


class Models(unittest.TestCase):
    def setUp(self):
        self.instances, self.behavior = [], {}
        outer = self

        class Query:
            def __init__(self, left, right):
                outer.assertEqual((left, right), (FILTER, SUBLAYER))
                self.closed = self.engine_close_confirmed = True
                self.observation = module.UdpKeyObservation(
                    left,
                    right,
                    outer.behavior.get("filter_absent", True),
                    outer.behavior.get("sublayer_absent", True),
                    True,
                )
                outer.instances.append(self)
                if "error" in outer.behavior:
                    error = outer.behavior["error"]
                    error.wfp_udp_query_owner = object()
                    raise error
                for name, value in outer.behavior.get("flags", {}).items():
                    setattr(self, name, value)
                if outer.behavior.get("bad_observation"):
                    self.observation = object()
                if outer.behavior.get("wrong_keys"):
                    self.observation = module.UdpKeyObservation("e" * 32, right, True, True, True)

        for name, value in (("ReadOnlyUdpKeys", Query), ("time", Clock())):
            context = patch.object(module, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.dll = patch("ctypes.WinDLL", side_effect=AssertionError("No native DLL"), create=True)
        self.dll_mock = self.dll.start()
        self.addCleanup(self.dll.stop)
        self.process = patch("subprocess.Popen", side_effect=AssertionError("No child"))
        self.process_mock = self.process.start()
        self.addCleanup(self.process.stop)
        self.addCleanup(self.effects)

    def effects(self):
        self.dll_mock.assert_not_called()
        self.process_mock.assert_not_called()

    def serve(self, values):
        self.state = module._State()
        self.sink = io.BytesIO()
        code = module._serve(Reader(values), module._Emitter(self.sink), self.state)
        return code, [json.loads(line) for line in self.sink.getvalue().splitlines()]

    def main(self, values, sink=None):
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

    def test_exact_request_is_only_run_and_key_data(self):
        value = module._request(header())
        self.assertEqual(value, dict(v=1, run=RUN, filter_key_le=FILTER, sublayer_key_le=SUBLAYER))
        self.assertFalse(self.instances)

    def test_aliases_unknown_authority_and_bad_keys_refuse_before_query(self):
        for changes in (
            dict(v=True),
            dict(v=1.0),
            dict(run="A" * 32),
            dict(filter_key_le="0" * 32),
            dict(sublayer_key_le=None),
            dict(root="private"),
            dict(source="code"),
            dict(timeout=30),
            dict(handle=1),
        ):
            with self.assertRaises((ClientError, ValueError)):
                module._request(header(**changes))
        self.assertFalse(self.instances)

    def test_duplicate_constants_nonbytes_trailing_and_size_refuse(self):
        for raw in (
            b'{"v":1,"v":1}\n',
            b'{"v":NaN}\n',
            b"null\n",
            header() + b"a",
            header() + b"\n",
            b"x" * 1025,
            "{}",
            b"{}\n",
        ):
            with self.assertRaises((ClientError, ValueError)):
                module._request(raw)

    def test_startup_fragmentation_obeys_real_adapter_cap(self):
        raw = header()
        code, records = self.serve([raw[:20], None, raw[20:]])
        self.assertEqual(code, 0)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["stage"], "observed")

    def test_cold_eof_has_no_observation_or_engine_witness(self):
        self.assertEqual(self.serve([b""]), (0, []))
        self.assertIsNone(self.state.owner)
        self.assertFalse(self.instances)

    def test_timeout_partial_eof_oversize_and_invalid_reader_never_query(self):
        for values in ([], [b"{", b""], [b"x" * 1025], [1]):
            with self.assertRaises(ClientError):
                self.serve(values)
        self.assertFalse(self.instances)

    def test_all_found_absent_combinations_are_typed_observations(self):
        for left, right in ((True, True), (False, True), (True, False), (False, False)):
            self.behavior.update(filter_absent=left, sublayer_absent=right)
            code, records = self.serve([header()])
            self.assertEqual(code, 0)
            self.assertEqual(
                records,
                [
                    dict(
                        v=1,
                        stage="observed",
                        run=RUN,
                        filter_key_le=FILTER,
                        sublayer_key_le=SUBLAYER,
                        filter_absent=left,
                        sublayer_absent=right,
                        query_engine_closed=True,
                    )
                ],
            )

    def test_original_query_is_retained_before_constructor_error_not_adopted(self):
        error = OSError("private native details")
        self.behavior["error"] = error
        with self.assertRaises(OSError):
            self.serve([header()])
        self.assertIs(self.state.owner, self.instances[-1])
        self.assertIsNot(self.state.owner, error.wfp_udp_query_owner)

    def test_bad_close_flags_observation_type_and_keys_never_emit_success(self):
        for changes in (
            dict(flags={"closed": 1}),
            dict(flags={"engine_close_confirmed": False}),
            dict(bad_observation=True),
            dict(wrong_keys=True),
        ):
            self.behavior.clear()
            self.behavior.update(changes)
            with self.assertRaises(ClientError):
                self.serve([header()])
            self.assertEqual(self.sink.getvalue(), b"")

    def test_reusing_original_state_refuses_before_new_query(self):
        self.serve([header()])
        count = len(self.instances)
        with self.assertRaises(ClientError):
            module._serve(Reader([header()]), module._Emitter(io.BytesIO()), self.state)
        self.assertEqual(len(self.instances), count)

    def test_observation_types_cannot_alias_and_data_is_immutable(self):
        for flag in (0, 1, None):
            with self.assertRaises(ClientError):
                module.UdpKeyObservation(FILTER, SUBLAYER, flag, True, True)
        observation = module.UdpKeyObservation(FILTER, SUBLAYER, True, False, True)
        with self.assertRaises(FrozenInstanceError):
            observation.filter_absent = False

    def test_emitter_one_attempt_exact_count_and_size(self):
        emitter = module._Emitter(SimpleNamespace(write=lambda _: True, flush=lambda: None))
        with self.assertRaises(ClientError):
            emitter.send(dict(v=1))
        self.assertTrue(emitter.attempted)
        with self.assertRaises(ClientError):
            emitter.send(dict(v=1))
        with self.assertRaises(ClientError):
            module._Emitter(io.BytesIO()).send("x" * 1024)

    def test_main_error_is_fixed_redacted_and_no_original_cleanup_retry(self):
        self.behavior["error"] = OSError("private secret details")
        code, sink = self.main([header()])
        self.assertEqual(code, 2)
        self.assertEqual(
            json.loads(sink.getvalue()), dict(v=1, stage="error", code="udp_query_uncertain")
        )
        self.assertNotIn(b"private", sink.getvalue())
        self.assertEqual(len(self.instances), 1)

    def test_main_interrupt_before_query_has_no_owner_or_close_witness(self):
        code, sink = self.main([KeyboardInterrupt()])
        self.assertEqual(code, 130)
        self.assertFalse(self.instances)
        self.assertEqual(json.loads(sink.getvalue())["stage"], "error")

    def test_partial_result_output_consumes_attempt_without_error_or_cleanup_retry(self):
        sink = SimpleNamespace(write=Mock(return_value=1), flush=Mock())
        code, _ = self.main([header()], sink)
        self.assertEqual(code, 2)
        self.assertEqual(sink.write.call_count, 1)
        sink.flush.assert_not_called()

    def test_query_failure_and_failed_error_output_do_not_create_second_owner(self):
        self.behavior["error"] = OSError("native")
        sink = SimpleNamespace(write=Mock(side_effect=OSError("pipe")), flush=Mock())
        code, _ = self.main([header()], sink)
        self.assertEqual(code, 2)
        self.assertEqual(sink.write.call_count, 1)
        self.assertEqual(len(self.instances), 1)


if __name__ == "__main__":
    unittest.main()
