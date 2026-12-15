"""Finite fixed worker records and strict original durable-owner failure models."""

import io
import json
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

import test_windows_wfp_journal as fixture
from maskproxy_device import windows_wfp_durable_worker as module
from maskproxy_device.errors import ClientError

RUN = "a" * 32
ROOT = "C:/Users/test/owned-wfp"


def header(**changes):
    value = dict(v=1, run=RUN, root=ROOT, hold_ms=1000)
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

    def read(self, limit):
        if not self.values:
            return None
        value = self.values.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value


class Models(unittest.TestCase):
    def setUp(self):
        self.instances, self.behavior = [], {}
        self.clock = Clock()
        outer = self

        class Writer:
            def __init__(self, root, *, retained):
                outer.assertIs(retained, True)
                self.root = root
                self.calls = 0
                self.closed = self.resources_retired = self.durable_closed = False
                self.engine_close_confirmed = False
                self.ready = True
                self.key_le_hex = "b" * 32
                self.raw = fixture.intent(key=self.key_le_hex)
                self.entry = fixture.entry(
                    self.raw,
                    phase="active",
                    revision=1,
                    report=dict(status=0, engine_key="c" * 32),
                )
                outer.instances.append(self)
                if outer.behavior.get("constructor"):
                    error = outer.behavior["constructor"]
                    error.wfp_writer_owner = self
                    raise error
                if outer.behavior.get("ready_alias"):
                    self.ready = 1
                if outer.behavior.get("bad_entry"):
                    self.entry = replace(self.entry, payload=b"{}")

            def close(self):
                self.calls += 1
                if outer.behavior.get("close"):
                    raise OSError("private close details")
                self.ready = False
                self.closed = self.resources_retired = self.durable_closed = True
                self.engine_close_confirmed = True
                for name in (
                    "closed",
                    "resources_retired",
                    "durable_closed",
                    "engine_close_confirmed",
                ):
                    if outer.behavior.get("false_" + name):
                        setattr(self, name, False)
                self.entry = fixture.entry(
                    self.raw,
                    phase="closed",
                    revision=3,
                    report=dict(status=0, engine_key="c" * 32),
                    closure=dict(original_closed=True, engine_close_confirmed=True),
                )

        for name, value in (("DurableWfpSublayer", Writer), ("time", self.clock)):
            p = patch.object(module, name, value)
            p.start()
            self.addCleanup(p.stop)

    def serve(self, values):
        sink = io.BytesIO()
        code = module._serve(Reader(values), module._Emitter(sink))
        return code, [json.loads(line) for line in sink.getvalue().splitlines()]

    def main(self, values):
        sink = io.BytesIO()
        reader = Reader(values)
        with (
            patch.object(
                module,
                "sys",
                SimpleNamespace(
                    stdin=SimpleNamespace(buffer=object()), stdout=SimpleNamespace(buffer=sink)
                ),
            ),
            patch.object(module, "NativeReadPipe", return_value=reader),
        ):
            code = module.main()
        return code, sink.getvalue()

    def test_fixed_schema_and_lexical_root_without_effects(self):
        self.assertEqual(module._request(header())["root"], ROOT)
        self.assertEqual(module._request(header(hold_ms=60000))["hold_ms"], 60000)
        self.assertFalse(self.instances)

    def test_boolean_float_and_extra_fields_cannot_alias_protocol(self):
        for changes in (
            dict(v=True),
            dict(v=1.0),
            dict(hold_ms=True),
            dict(hold_ms=1000.0),
            dict(hold_ms=999),
            dict(run="A" * 32),
            dict(root=None),
            dict(extra=1),
        ):
            with self.subTest(changes=changes), self.assertRaises((ClientError, ValueError)):
                module._request(header(**changes))

    def test_duplicate_nonfinite_oversize_and_trailing_control_refuse(self):
        for raw in (
            b'{"v":1,"v":1}\n',
            b'{"v":NaN}\n',
            header() + b"q",
            b"x" * 1025,
            header() + b"\n",
            "{}",
            b"null\n",
        ):
            with self.subTest(raw=str(raw)[:20]), self.assertRaises((ClientError, ValueError)):
                module._request(raw)

    def test_unsupported_roots_refuse_before_any_resolve_or_constructor(self):
        with patch(
            "pathlib.Path.resolve", side_effect=AssertionError("No target probe")
        ) as resolve:
            for root in (
                r"\\example.invalid\private",
                r"\\?\C:\private",
                "relative",
                "C:/Users/test/NUL",
                "C:/Users/test/../other",
                "C:/bad\0path",
            ):
                with self.subTest(root=root), self.assertRaises(ClientError):
                    module._request(header(root=root))
        resolve.assert_not_called()
        self.assertFalse(self.instances)

    def test_cold_eof_has_no_writer_records_or_closure_claim(self):
        code, records = self.serve([b""])
        self.assertEqual((code, records), (0, []))
        self.assertFalse(self.instances)

    def test_partial_header_timeout_nonbytes_and_eof_refuse_before_writer(self):
        for values in ([header()[:10], b""], [None], [False], ["bad"], [b"x" * 1025]):
            self.clock.now = 0
            with self.subTest(values=values), self.assertRaises((ClientError, ValueError)):
                self.serve(values)
        self.assertFalse(self.instances)

    def test_release_requires_committed_active_ready_and_full_durable_close(self):
        code, records = self.serve([header(), b"q"])
        self.assertEqual(code, 0)
        self.assertEqual([r["stage"] for r in records], ["ready", "closed"])
        self.assertEqual(records[0]["revision"], 1)
        self.assertEqual(records[0]["key_le_hex"], "b" * 32)
        self.assertTrue(records[1]["normal"] and records[1]["durable_closed"])
        self.assertTrue(records[1]["engine_close_confirmed"])
        self.assertNotIn(ROOT, json.dumps(records))
        self.assertEqual(self.instances[0].calls, 1)

    def test_peer_eof_known_close_is_not_normal_release(self):
        code, records = self.serve([header(), b""])
        self.assertEqual(code, 0)
        self.assertEqual(records[1]["reason"], "peer_eof")
        self.assertFalse(records[1]["normal"])

    def test_hold_timeout_is_finite_and_not_normal_release(self):
        code, records = self.serve([header()])
        self.assertEqual(code, 0)
        self.assertGreaterEqual(self.clock.now, 1)
        self.assertLess(self.clock.now, 2)
        self.assertEqual(records[1]["reason"], "timeout")
        self.assertFalse(records[1]["normal"])

    def test_invalid_control_still_closes_original_and_returns_two(self):
        for raw in (b"x", b"qq", b"\n", False):
            with self.subTest(raw=raw):
                code, records = self.serve([header(), raw])
                self.assertEqual(code, 2)
                self.assertEqual(records[1]["reason"], "invalid_control")
                self.assertFalse(records[1]["normal"])
                self.assertEqual(self.instances[-1].calls, 1)

    def test_constructor_failure_recovers_only_exact_original_and_hides_details(self):
        self.behavior["constructor"] = OSError("private constructor details")
        code, raw = self.main([header()])
        self.assertEqual(code, 2)
        self.assertEqual(self.instances[0].calls, 1)
        self.assertEqual(json.loads(raw), dict(v=1, stage="error", code="durable_worker_uncertain"))
        self.assertNotIn(b"private", raw)

    def test_unknown_close_outputs_error_without_positive_terminal(self):
        self.behavior["close"] = True
        code, raw = self.main([header(), b"q"])
        self.assertEqual(code, 2)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual([r["stage"] for r in records], ["ready", "error"])
        self.assertNotIn(b"private close", raw)

    def test_any_unconfirmed_resource_data_or_engine_flag_blocks_terminal(self):
        for flag in ("closed", "resources_retired", "durable_closed", "engine_close_confirmed"):
            self.behavior.clear()
            self.behavior["false_" + flag] = True
            code, raw = self.main([header(), b"q"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(raw.splitlines()[-1])["stage"], "error")

    def test_ready_alias_or_invalid_entry_cannot_emit_ready(self):
        for flag in ("ready_alias", "bad_entry"):
            self.behavior.clear()
            self.behavior[flag] = True
            code, raw = self.main([header()])
            self.assertEqual(code, 2)
            self.assertEqual(len(raw.splitlines()), 1)
            self.assertEqual(json.loads(raw)["stage"], "error")

    def test_emitter_attempt_and_byte_caps_do_not_retry(self):
        class Partial(io.BytesIO):
            def write(self, data):
                return len(data) - 1

        emitter = module._Emitter(Partial())
        for expected in (1, 2):
            with self.assertRaises(ClientError):
                emitter.send(dict(v=1))
            self.assertEqual(emitter.records, expected)
        with self.assertRaises(ClientError):
            emitter.send(dict(v=1))
        self.assertEqual(emitter.records, 2)
        full = module._Emitter(io.BytesIO())
        with self.assertRaises(ClientError):
            full.send(dict(value="x" * 1024))
        self.assertEqual(full.records, 0)

    def test_keyboard_interrupt_uses_original_cleanup_and_returns_130(self):
        self.behavior["constructor"] = KeyboardInterrupt()
        code, raw = self.main([header()])
        self.assertEqual(code, 130)
        self.assertEqual(self.instances[0].calls, 1)
        self.assertEqual(json.loads(raw)["stage"], "error")


if __name__ == "__main__":
    unittest.main()
