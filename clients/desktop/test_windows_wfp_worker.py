"""Fixed empty-worker protocol and truthful original-session closure models."""

import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from maskproxy_device import windows_wfp_worker as module

RUN = "a" * 32


def header(**changes):
    return (json.dumps(dict(v=1, run=RUN, hold_ms=1000, **changes)) + "\n").encode()


class Clock:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, value):
        self.now += max(value, 0.05)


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
        self.clock = Clock()
        self.instances = []
        self.behavior = {}
        outer = self

        class FakeSession:
            def __init__(self):
                self.closed = False
                self.calls = 0
                self._session = SimpleNamespace(sessionKey=bytes(range(16)))
                outer.instances.append(self)
                if outer.behavior.get("constructor"):
                    error = OSError("private constructor details")
                    error.wfp_session_owner = self
                    raise error

            def close(self):
                self.calls += 1
                if outer.behavior.get("close"):
                    raise OSError("private close details")
                if not outer.behavior.get("false_close"):
                    self.closed = True

        for p in (
            patch.object(module, "time", self.clock),
            patch.object(module, "WfpSession", FakeSession),
        ):
            p.start()
            self.addCleanup(p.stop)

    def exercise(self, values, sink=None):
        sink = io.BytesIO() if sink is None else sink
        fake = SimpleNamespace(
            stdin=SimpleNamespace(buffer=object()), stdout=SimpleNamespace(buffer=sink)
        )
        with (
            patch.object(module, "sys", fake),
            patch.object(module, "NativeReadPipe", return_value=Reader(values)),
        ):
            code = module.main()
        rows = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertLessEqual(len(rows), 2)
        self.assertLessEqual(len(sink.getvalue()), 2048)
        return code, rows

    def test_01_strict_request_unknown_types_and_profiles(self):
        valid = dict(v=1, run=RUN, hold_ms=1000)
        self.assertEqual(module._request(header()), valid)
        for key, value in (
            ("v", True),
            ("v", 2),
            ("run", "A" * 32),
            ("run", "a" * 31),
            ("hold_ms", True),
            ("hold_ms", 999),
            ("hold_ms", 60001),
            ("extra", "secret"),
        ):
            changed = dict(valid)
            changed[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(module.ClientError):
                module._request((json.dumps(changed) + "\n").encode())

    def test_02_duplicate_malformed_oversized_and_trailing_control_refuse(self):
        for raw in (
            b"{}\n",
            b'{"v":1,"v":1}\n',
            b"x" * 1025,
            header() + b"q",
            header() + b"\n",
            b"\xff\n",
        ):
            code, rows = self.exercise([raw])
            self.assertEqual(code, 2)
            self.assertEqual(rows[0]["stage"], "error")
        self.assertFalse(self.instances)

    def test_03_empty_startup_eof_has_no_engine_or_attestation(self):
        code, rows = self.exercise([b""])
        self.assertEqual((code, rows), (0, []))
        self.assertFalse(self.instances)

    def test_04_partial_startup_eof_refuses_without_engine(self):
        code, rows = self.exercise([b"{", b""])
        self.assertEqual(code, 2)
        self.assertEqual(rows[0]["stage"], "error")
        self.assertFalse(self.instances)

    def test_05_startup_idle_deadline_never_opens_session(self):
        code, rows = self.exercise([])
        self.assertEqual(code, 2)
        self.assertGreaterEqual(self.clock.now, 5)
        self.assertFalse(self.instances)

    def test_06_normal_release_original_session_and_two_exact_records(self):
        code, rows = self.exercise([header(), b"q"])
        self.assertEqual(code, 0)
        self.assertEqual([r["stage"] for r in rows], ["ready", "closed"])
        self.assertEqual(
            rows[1],
            dict(v=1, stage="closed", run=RUN, reason="released", normal=True, engine_closed=True),
        )
        self.assertEqual(rows[0]["session_key_le_hex"], bytes(range(16)).hex())
        self.assertEqual(self.instances[0].calls, 1)
        self.assertTrue(self.instances[0].closed)

    def test_07_peer_eof_closes_and_is_not_normal_release(self):
        code, rows = self.exercise([header(), b""])
        self.assertEqual(code, 0)
        self.assertEqual(rows[-1]["reason"], "peer_eof")
        self.assertFalse(rows[-1]["normal"])
        self.assertTrue(rows[-1]["engine_closed"])

    def test_08_fixed_hold_timeout_closes_without_renewal(self):
        code, rows = self.exercise([header()])
        self.assertEqual(code, 0)
        self.assertEqual(rows[-1]["reason"], "timeout")
        self.assertFalse(rows[-1]["normal"])
        self.assertGreaterEqual(self.clock.now, 1)

    def test_09_unknown_or_repeated_control_is_negative_after_close(self):
        for control in (b"x", b"qq", b"qx"):
            code, rows = self.exercise([header(), control])
            self.assertEqual(code, 2)
            self.assertEqual(rows[-1]["reason"], "invalid_control")
            self.assertTrue(rows[-1]["engine_closed"])
            self.assertFalse(rows[-1]["normal"])

    def test_10_read_or_output_failure_closes_without_success_attestation(self):
        code, rows = self.exercise([header(), OSError("private read details")])
        self.assertEqual(code, 2)
        self.assertEqual(rows[-1]["stage"], "error")
        self.assertNotIn("private", json.dumps(rows))
        self.assertTrue(self.instances[-1].closed)

        class Partial(io.BytesIO):
            first = True

            def write(self, raw):
                if self.first:
                    self.first = False
                    return 0
                return super().write(raw)

        code, rows = self.exercise([header(), b"q"], Partial())
        self.assertEqual(code, 2)
        self.assertEqual(rows[-1]["stage"], "error")
        self.assertTrue(self.instances[-1].closed)

    def test_11_constructor_error_preserves_and_closes_original_pending_owner(self):
        self.behavior["constructor"] = True
        code, rows = self.exercise([header()])
        self.assertEqual(code, 2)
        self.assertEqual(rows[-1]["stage"], "error")
        self.assertEqual(self.instances[0].calls, 1)
        self.assertTrue(self.instances[0].closed)

    def test_12_uncertain_or_false_close_never_claims_engine_closed(self):
        for field in ("close", "false_close"):
            self.behavior.clear()
            self.behavior[field] = True
            code, rows = self.exercise([header(), b"q"])
            self.assertEqual(code, 2)
            self.assertEqual(rows[-1]["stage"], "error")
            self.assertFalse(any(r.get("engine_closed") for r in rows))
            self.assertFalse(self.instances[-1].closed)


if __name__ == "__main__":
    unittest.main()
