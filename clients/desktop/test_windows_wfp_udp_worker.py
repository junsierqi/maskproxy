"""Fixed worker protocol with explicit writer/clock/pipe/native substitutes."""

import ast
import gc
import io
import json
import unittest
import weakref
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_windows_udp_filter_journal as fixture
from maskproxy_device import windows_udp_filter_journal as journal
from maskproxy_device import windows_wfp_udp_worker as module
from maskproxy_device.errors import ClientError

RUN = "a" * 32
ROOT = r"C:\Users\test\owned-udp-worker"


def header(**changes):
    value = dict(
        v=1,
        run=RUN,
        root=ROOT,
        hold_ms=1000,
        candidate=fixture.UdpBlockCandidate(
            r"C:\Users\test\owned\openvpn.exe", "a" * 64, "192.0.2.20", 1194
        ).value(),
        application_id="0123",
    )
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
            raise AssertionError("NativeReadPipe permits at most4096 bytes per read")
        value = self.values.pop(0) if self.values else None
        if isinstance(value, BaseException):
            raise value
        return value


class Models(unittest.TestCase):
    def setUp(self):
        self.clock, self.registry, self.instances, self.behavior = Clock(), [], [], {}
        outer = self

        class Writer:
            def __init__(self, root, candidate, appid):
                outer.assertEqual(root, ROOT)
                outer.assertEqual(candidate.value(), json.loads(fixture.intent())["candidate"])
                outer.assertEqual(appid, b"\x01\x23")
                self.closed = self.ready = False
                self.resources_retired = self.durable_closed = self.engine_close_confirmed = False
                self.never_started = False
                self.adds = self.closes = 0
                self.intent = fixture.intent()
                self.entry = self.row("calling", 0)
                outer.instances.append(self)
                if "constructor" in outer.behavior:
                    error = outer.behavior["constructor"]
                    error.wfp_udp_writer_owner = object()  # Must not replace original reference.
                    raise error

            def row(self, phase, revision):
                report = (
                    dict(status=0, filter_id=123, engine_key_le="d" * 32) if self.adds else None
                )
                closure = None
                if phase == "closed":
                    closure = (
                        dict(original_closed=True, engine_close_confirmed=True)
                        if self.adds
                        else dict(
                            original_closed=True,
                            engine_close_confirmed=False,
                            engine_open_attempted=False,
                        )
                    )
                return journal._entry(
                    journal.identity_for(self.intent),
                    revision,
                    dict(
                        v=1,
                        phase=phase,
                        revision=revision,
                        intent=json.loads(self.intent),
                        report=report,
                        closure=closure,
                    ),
                )

            def add(self):
                self.adds += 1
                if "add" in outer.behavior:
                    raise outer.behavior["add"]
                self.entry = self.row("active", 1)
                self.ready = True
                if outer.behavior.get("bad_ready"):
                    self.ready = 1
                if outer.behavior.get("bad_active"):
                    self.entry = replace(self.entry, payload=b"{}")
                return self.entry

            def close(self):
                self.closes += 1
                if "close" in outer.behavior:
                    raise outer.behavior["close"]
                self.closed = self.resources_retired = self.durable_closed = True
                self.ready = False
                self.engine_close_confirmed = bool(self.adds)
                self.never_started = not self.adds
                self.entry = self.row("closed", 3)
                for name, value in outer.behavior.get("bad_terminal", {}).items():
                    setattr(self, name, value)

        for name, value in (
            ("DurableUdpBlock", Writer),
            ("time", self.clock),
            ("_RETAINED", self.registry),
        ):
            context = patch.object(module, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.dll = patch(
            "ctypes.WinDLL", side_effect=AssertionError("No native DLL"), create=True
        ).start()
        self.process = patch("subprocess.Popen", side_effect=AssertionError("No child")).start()
        self.addCleanup(patch.stopall)
        self.addCleanup(self.effects)

    def effects(self):
        self.dll.assert_not_called()
        self.process.assert_not_called()

    def serve(self, values, sink=None):
        self.registry.clear()  # Independent explicit fixture operation.
        self.state = module._State()
        self.sink = sink if sink is not None else io.BytesIO()
        return module._serve(Reader(values), module._Emitter(self.sink), self.state)

    def records(self):
        return [json.loads(line) for line in self.sink.getvalue().splitlines()]

    def test_schema_accepts_fixed_profiles_without_writer_or_native_effects(self):
        for hold in (1000, 60000):
            self.assertEqual(module._request(header(hold_ms=hold))["hold_ms"], hold)
        self.assertEqual(self.instances, [])

    def test_schema_aliases_extra_bad_candidates_and_opaque_bounds_refuse(self):
        for changes in (
            dict(v=True),
            dict(v=1.0),
            dict(hold_ms=True),
            dict(hold_ms=1001),
            dict(run="A" * 32),
            dict(root=None),
            dict(extra=1),
            dict(candidate=[]),
            dict(application_id=""),
            dict(application_id="AB"),
            dict(application_id="0"),
            dict(application_id="01" * 2049),
            dict(application_id=12),
        ):
            with (
                self.subTest(changes=str(changes)[:60]),
                self.assertRaises((ValueError, ClientError)),
            ):
                module._request(header(**changes))
        altered = json.loads(header())
        altered["candidate"]["remote"]["port"] = True
        with self.assertRaises(ClientError):
            module._request((json.dumps(altered) + "\n").encode())
        self.assertEqual(self.instances, [])

    def test_duplicates_nonfinite_trailing_oversize_and_nonbytes_refuse(self):
        for raw in (
            b'{"v":1,"v":1}\n',
            b'{"v":NaN}\n',
            header() + b"a",
            header() + b"\n",
            b"x" * 8193,
            b"null\n",
            "x",
            b"{}\n",
        ):
            with self.subTest(raw=str(raw)[:40]), self.assertRaises((ValueError, ClientError)):
                module._request(raw)

    def test_unsupported_roots_never_resolve_or_construct(self):
        with patch(
            "pathlib.Path.resolve", side_effect=AssertionError("No target probe")
        ) as resolve:
            for root in (
                r"\\example.invalid\private",
                r"\\?\C:\private",
                "relative",
                "C:/Users/test/../other",
                "C:/Users/test/NUL",
            ):
                with self.assertRaises(ClientError):
                    module._request(header(root=root))
        resolve.assert_not_called()
        self.assertEqual(self.instances, [])

    def test_fragmented_startup_and_empty_eof_without_owner(self):
        self.assertEqual(self.serve([b""]), 0)
        self.assertEqual(self.registry, [])
        self.assertFalse(self.instances)
        raw = header()
        self.assertEqual(self.serve([raw[:20], None, raw[20:], b"a", b"q"]), 0)

    def test_partial_eof_startup_timeout_or_nonbytes_never_create_writer(self):
        for values in ([b"{", b""], [], [1], [b"x" * 8193]):
            with self.assertRaises(ClientError):
                self.serve(values)
        self.assertFalse(self.instances)

    def test_prepared_calling_precedes_ack_add_and_active_ready_precedes_release(self):
        outer = self

        class OrderedReader(Reader):
            def read(self, size):
                if self.values and self.values[0] == b"a":
                    owner = outer.instances[-1]
                    outer.assertEqual(owner.adds, 0)
                    outer.assertEqual(outer.records()[0]["stage"], "prepared")
                    outer.assertEqual(owner.entry.revision, 0)
                elif self.values and self.values[0] == b"q":
                    outer.assertTrue(outer.state.ready_possible)
                    outer.assertEqual(outer.instances[-1].entry.revision, 1)
                    outer.assertEqual(outer.records()[-1]["stage"], "ready")
                return super().read(size)

        self.state, self.sink = module._State(), io.BytesIO()
        self.assertEqual(
            module._serve(
                OrderedReader([header(), b"a", b"q"]), module._Emitter(self.sink), self.state
            ),
            0,
        )
        self.assertEqual([r["stage"] for r in self.records()], ["prepared", "ready", "closed"])
        self.assertEqual(self.instances[-1].adds, 1)
        self.assertEqual(self.instances[-1].closes, 1)
        self.assertFalse(self.registry)

    def test_ack_eof_invalid_extra_timeout_and_interrupt_never_add(self):
        for suffix in ([b""], [b"q"], [b"aa"], [], [KeyboardInterrupt()]):
            with self.assertRaises((ClientError, KeyboardInterrupt)):
                self.serve([header(), *suffix])
            owner = self.instances[-1]
            self.assertEqual(owner.adds, 0)
            self.assertEqual(owner.closes, 1)
            self.assertTrue(owner.never_started)
            self.assertFalse(self.state.ready_possible)

    def test_constructor_failure_retains_original_not_exception_owner(self):
        self.behavior["constructor"] = OSError("private constructor")
        with self.assertRaises(OSError):
            self.serve([header()])
        self.assertIs(self.state.owner, self.instances[-1])
        self.assertIs(self.state.first_error, self.behavior["constructor"])
        self.assertEqual(self.state.owner.closes, 1)

    def test_prepared_output_failure_closes_unstarted_original(self):
        sink = SimpleNamespace(write=Mock(side_effect=OSError("private output")), flush=Mock())
        with self.assertRaises(OSError):
            self.serve([header()], sink)
        self.assertEqual(self.state.owner.adds, 0)
        self.assertEqual(self.state.owner.closes, 1)
        self.assertTrue(self.state.owner.never_started)

    def test_add_failure_or_bad_active_never_emits_ready(self):
        for changes in (
            {"add": OSError("native uncertain")},
            {"bad_ready": True},
            {"bad_active": True},
        ):
            self.behavior.clear()
            self.behavior.update(changes)
            with self.assertRaises((OSError, ClientError, ValueError)):
                self.serve([header(), b"a"])
            self.assertFalse(self.state.ready_possible)
            self.assertEqual(self.state.owner.closes, 1)
            self.assertEqual([r["stage"] for r in self.records()], ["prepared"])

    def test_active_eof_invalid_extra_timeout_read_fault_and_interrupt_never_close(self):
        for suffix in (
            [b""],
            [b"x"],
            [b"qq"],
            [],
            [OSError("private read")],
            [KeyboardInterrupt()],
            [1],
        ):
            with self.assertRaises((ClientError, OSError, KeyboardInterrupt)):
                self.serve([header(), b"a", *suffix])
            self.assertTrue(self.state.quarantined and self.state.ready_possible)
            self.assertEqual(self.state.owner.closes, 0)
            self.assertIs(self.registry[0], self.state)
            self.assertEqual(self.state.owner.entry.revision, 1)

    def test_partial_ready_output_failure_quarantines_before_any_close(self):
        class Sink:
            calls = 0

            def write(self, raw):
                self.calls += 1
                return len(raw) if self.calls == 1 else 1

            def flush(self):
                pass

        with self.assertRaises(ClientError):
            self.serve([header(), b"a"], Sink())
        self.assertTrue(self.state.quarantined and self.state.ready_possible)
        self.assertEqual(self.state.owner.closes, 0)

    def test_unknown_close_consumed_once_no_terminal_or_reentry(self):
        self.behavior["close"] = OSError("private close")
        with self.assertRaises(OSError):
            self.serve([header(), b"a", b"q"])
        self.assertEqual(self.state.owner.closes, 1)
        self.assertTrue(self.state.close_attempted and self.state.quarantined)
        self.assertEqual([r["stage"] for r in self.records()], ["prepared", "ready"])
        with self.assertRaises(ClientError):
            module._close(self.state)
        with self.assertRaises(ClientError):
            module._serve(Reader([header()]), module._Emitter(io.BytesIO()), module._State())
        self.assertEqual(self.state.owner.closes, 1)

    def test_terminal_aliases_and_wrong_flags_never_become_success(self):
        for name, value in (
            ("closed", 1),
            ("resources_retired", False),
            ("durable_closed", 1),
            ("engine_close_confirmed", False),
            ("never_started", True),
        ):
            self.behavior["bad_terminal"] = {name: value}
            with self.assertRaises(ClientError):
                self.serve([header(), b"a", b"q"])
            self.assertTrue(self.state.quarantined)
            self.assertEqual(len(self.records()), 2)

    def test_original_and_false_valued_first_error_survive_gc_and_later_cleanup_error(self):
        class FalseError(OSError):
            def __bool__(self):
                return False

        first = FalseError("first")
        self.behavior.update(constructor=first, close=OSError("later"))
        with self.assertRaises(FalseError):
            self.serve([header()])
        reference = weakref.ref(self.state.owner)
        self.instances.clear()
        gc.collect()
        self.assertIs(self.state.first_error, first)
        self.assertIs(self.registry[0].owner, reference())
        self.assertIs(self.state.errors["cleanup"], self.behavior["close"])

    def test_emitter_consumes_partial_attempt_rejects_bool_count_and_fixed_bounds(self):
        emitter = module._Emitter(SimpleNamespace(write=lambda _: True, flush=lambda: None))
        with self.assertRaises(ClientError):
            emitter.send({"v": 1})
        self.assertEqual(emitter.records, 1)
        emitter = module._Emitter(io.BytesIO())
        for _ in range(3):
            emitter.send({"v": 1})
        with self.assertRaises(ClientError):
            emitter.send({"v": 1})
        with self.assertRaises(ClientError):
            module._Emitter(io.BytesIO()).send("x" * 8192)
        emitter = module._Emitter(io.BytesIO())
        emitter.send("x" * 8180)
        emitter.send("x" * 8180)
        with self.assertRaises(ClientError):
            emitter.send("x" * 20)

    def test_main_cold_eof_zero_without_claim_or_private_error_details(self):
        sink = io.BytesIO()
        with (
            patch.object(
                module,
                "sys",
                SimpleNamespace(
                    stdin=SimpleNamespace(buffer=object()), stdout=SimpleNamespace(buffer=sink)
                ),
            ),
            patch.object(module, "NativeReadPipe", return_value=Reader([b""])),
        ):
            self.assertEqual(module.main(), 0)
        self.assertEqual(sink.getvalue(), b"")

    def test_main_active_fault_parks_original_without_returning_or_closing(self):
        class StopPark(BaseException):
            pass

        sink = io.BytesIO()
        with (
            patch.object(
                module,
                "sys",
                SimpleNamespace(
                    stdin=SimpleNamespace(buffer=object()), stdout=SimpleNamespace(buffer=sink)
                ),
            ),
            patch.object(
                module,
                "NativeReadPipe",
                return_value=Reader([header(), b"a", OSError("private secret error")]),
            ),
            patch.object(module, "_park", side_effect=StopPark) as park,
        ):
            with self.assertRaises(StopPark):
                module.main()
        park.assert_called_once_with(self.registry[0])
        self.assertEqual(self.registry[0].owner.closes, 0)
        self.assertNotIn(b"private secret", sink.getvalue())
        self.assertEqual(
            json.loads(sink.getvalue().splitlines()[-1]),
            dict(v=1, stage="error", code="udp_worker_uncertain"),
        )

    def test_startup_large_request_uses_adapter_chunks_and_refuses_8193_bytes(self):
        raw = header(application_id="01" * 2048)
        self.assertGreater(len(raw), 4096)
        self.assertLessEqual(len(raw), module.MAX_REQUEST)
        limits = []

        class StrictChunks(Reader):
            def read(self, size):
                limits.append(size)
                return super().read(size)

        result = module._startup(StrictChunks([raw[:4096], raw[4096:]]))
        self.assertEqual(result["application_id"], "01" * 2048)
        self.assertEqual(limits, [4096, 4096])
        limits.clear()
        with self.assertRaises(ClientError):
            module._startup(StrictChunks([b"x" * 4096, b"x" * 4096, b"x"]))
        self.assertEqual(limits, [4096, 4096, 1])
        self.assertEqual(self.instances, [])

    def test_park_loop_has_no_native_or_output_and_retains_interruptions(self):
        import inspect

        tree = ast.parse(inspect.getsource(module._park))
        loop = next(n for n in ast.walk(tree) if isinstance(n, ast.While))
        self.assertIs(loop.test.value, True)
        self.assertFalse(any(isinstance(n, (ast.Return, ast.Break)) for n in ast.walk(loop)))
        block = compile(ast.Module(loop.body, []), "<one-quarantine-iteration>", "exec")
        state = module._State(owner=object(), quarantined=True)
        context = dict(
            state=state,
            time=SimpleNamespace(sleep=Mock(side_effect=KeyboardInterrupt())),
            _remember=module._remember,
        )
        exec(block, context)
        first = state.first_error
        exec(block, context)
        self.assertIs(state.first_error, first)
        self.assertEqual(set(state.errors), {"park"})
        self.assertEqual(context["time"].sleep.call_count, 2)


if __name__ == "__main__":
    unittest.main()
