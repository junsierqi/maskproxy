"""Original parent/Stage logic with explicit native process/runtime/pipe substitutes."""

import gc
import hashlib
import inspect
import json
import os
import threading
import types
import unittest
import weakref
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import Mock, patch

import test_windows_runtime_stage as stage_tests
from maskproxy_device import vpn_process_windows as native
from maskproxy_device import windows_wfp_app_id_worker as app_worker
from maskproxy_device import windows_wfp_udp_parent as module
from maskproxy_device import windows_wfp_udp_query_worker as query_worker
from maskproxy_device import windows_wfp_udp_worker as policy_worker
from maskproxy_device.errors import ClientError
from maskproxy_device.vpn_process_windows import ChildIdentity, ResumeReceipt

ACTUAL_RESUME = native.NativeWindowsProcess.resume

BOOT = "win-system-v1:134415768540599670"
SID = "S-1-5-21-123-456-789-1001"


def encode(value):
    return module.journal.canonical(value) + b"\n"


class Clock:
    now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, amount):
        self.now += max(amount, 0.01)


class Models(unittest.TestCase):
    def setUp(self):
        self.native = stage_tests.StageTests()
        self.native.setUp()
        self.addCleanup(self.native.doCleanups)
        self.stage, self.core, self.channel = self.native.phased_stage()
        self.pin_type = module.stages.PinnedPath
        self.runtime_type = module.stages.ApprovedRuntime
        self.child_type = type(self.core)
        self.channel_type = type(self.channel)
        self.registry = {}
        self.events = []
        self.instances = []
        self.fds = {}
        self.next_fd = 500
        self.rows = {}
        self.present = False
        self.query_present_left = 0
        self.query_calls = 0
        self.faults = {}
        self.clock = Clock()
        self.workers = []
        self.stage_root = self.stage.root
        self.journal_root = self.native.directory / "journal"
        self.journal_root.mkdir()
        self.worker_root = self.native.directory / "worker"
        self.worker_root.mkdir()
        self.actor = dict(
            pid=1234,
            boot=BOOT,
            start="100",
            owner=SID,
            executable=str(self.native.directory / "parent.exe"),
        )
        self.actor_bytes = json.dumps(self.actor, sort_keys=True).encode("ascii")
        self.core.suspended = True
        self.core.resume_attempted = False
        self.core.resume_result = None
        self.core.handle = 11
        self.core.job = 22
        self.core.primary_thread = 33
        for context in self.native.contexts:
            context.closing = False
            context.pins = [self.pin_type(context.path, directory=True)]
        original_runtime_close = self.runtime_type.close
        case = self

        def close_runtime(owner):
            original_runtime_close(owner)
            for pin in owner.pins:
                pin.close()
            owner.closing = True

        self.native.stack.enter_context(patch.object(self.runtime_type, "close", close_runtime))
        original_core_close = self.child_type.close

        def close_child(owner):
            if not hasattr(owner, "kind"):
                case.events.append("core-close")
                original_core_close(owner)
                return
            owner.close_calls += 1
            case.events.append(owner.kind + "-close")
            if case.faults.get("child_close") == owner.kind:
                raise OSError("unknown original child close")
            owner.closed = owner.closing = owner.exit_confirmed = owner.job_drained = True
            owner.job_empty_before_close = owner.status == 0
            owner.job_terminated = True
            owner.exit_code = owner.status
            if owner.kind == "policy":
                case.present = False

        def observe(owner, image):
            if case.faults.get("identity") == getattr(owner, "kind", "core"):
                raise OSError("original identity unavailable")
            pid = 2000 + getattr(owner, "index", 0)
            value = dict(
                pid=pid, boot=BOOT, start=str(1000 + pid), owner=SID, executable=str(image)
            )
            owner.identity = value
            owner.last_observation = ChildIdentity(**value)
            return owner.last_observation

        def resume(owner, expected):
            case.assertIs(expected, owner.last_observation)
            case.assertIs(type(expected), ChildIdentity)
            case.assertTrue(case.present)
            case.assertTrue(any(e.revision == 1 for e in case.rows.values()))
            case.events.append("core-resume")
            owner.resume_attempted = True
            owner.resume_result = 1
            owner.suspended = False
            owner.primary_thread = None
            if case.faults.get("resume"):
                raise OSError("uncertain resume")
            return case.faults.get("resume_receipt", ResumeReceipt(expected, 1))

        def child_init(owner, arguments, environment, *, capture_output):
            binding = next(iter(case.registry.values()))
            case.assertIs(binding.children[-1].owner, owner)
            case.assertTrue(capture_output)
            mapping = {
                module.app_capsule.BOOTSTRAP: "app",
                module.query_capsule.BOOTSTRAP: "query",
                module.policy_capsule.BOOTSTRAP: "policy",
            }
            owner.kind = mapping[arguments[-1]]
            owner.index = len(case.instances) + 1
            case.assertEqual(
                arguments[:-1], [str(case.worker_root / "python.exe"), "-I", "-B", "-S", "-c"]
            )
            owner.closed = owner.closing = owner.exit_confirmed = owner.job_drained = False
            owner.close_calls = 0
            owner.status = None
            owner.exit_code = None
            owner.job_empty_before_close = owner.job_terminated = False
            owner.incoming = bytearray()
            owner.outgoing = bytearray()
            owner.framed = False
            owner.request = None
            owner.stdin = case.pipe(owner, True)
            owner.stdout = case.pipe(owner, False)
            case.instances.append(owner)
            case.events.append(owner.kind + "-construct")
            if case.faults.get("child_init") == owner.kind:
                error = OSError("constructor unknown")
                error.cleanup_owner = object()
                raise error

        for name, value in [
            ("close", close_child),
            ("observe_identity", observe),
            ("resume", resume),
            ("__init__", child_init),
            ("poll", lambda child: child.status),
        ]:
            self.native.stack.enter_context(patch.object(self.child_type, name, value, create=True))

        class Runtime:
            def __init__(owner, path):
                binding = next(iter(case.registry.values()))
                case.assertIs(binding.runtime.owner, owner)
                case.assertEqual(path, str(case.worker_root))
                owner.closed = owner.closing = False
                owner.close_calls = 0
                owner.executable = case.worker_root / "python.exe"
                owner.pins = [case.pin_type(case.worker_root, directory=True)]
                case.workers.append(owner)
                case.events.append("runtime-open")
                if case.faults.get("runtime_init"):
                    raise OSError("runtime init unknown")

            def close(owner):
                owner.close_calls += 1
                case.events.append("runtime-close")
                case.assertTrue(case.core.closed and case.channel.closed)
                case.assertTrue(
                    all(c.closed and c.exit_confirmed and c.job_drained for c in case.instances)
                )
                if case.faults.get("runtime_close"):
                    raise OSError("runtime close unknown")
                for pin in owner.pins:
                    pin.close()
                owner.closed = owner.closing = True

        class Reader:
            def __init__(owner, stream):
                owner.stream = stream

            def read(owner, size):
                case.assertTrue(type(size) is int and 0 < size <= 4096)
                child = owner.stream.child
                if case.faults.get("read") == child.kind:
                    raise OSError("private read")
                if child.outgoing:
                    raw = bytes(child.outgoing[:size])
                    del child.outgoing[:size]
                    return raw
                return b"" if child.status is not None else None

        for name, value in [
            ("ApprovedRuntime", self.runtime_type),
            ("NativeWindowsProcess", self.child_type),
            ("MessagePipe", self.channel_type),
            ("PinnedPath", self.pin_type),
            ("ApprovedWorkerRuntime", Runtime),
            ("NativeReadPipe", Reader),
            ("private_directory", lambda value: self.private(value)),
            ("_OWNERS", self.registry),
            ("single_threaded", lambda: True),
            ("_identity", lambda: self.actor_bytes),
            ("_security_ready", lambda: None),
            ("time", self.clock),
            ("platform", types.SimpleNamespace(machine=lambda: "AMD64")),
            (
                "os",
                types.SimpleNamespace(
                    name="nt",
                    getpid=os.getpid,
                    set_blocking=lambda fd, value: None,
                    write=self.write,
                ),
            ),
        ]:
            self.native.stack.enter_context(patch.object(module, name, value))
        self.native.stack.enter_context(
            patch.object(
                module.journal.UdpFilterJournal, "inspect_readonly", side_effect=self.inspect
            )
        )
        self.frames = {}
        for name, capsule in [
            ("app", module.app_capsule),
            ("query", module.query_capsule),
            ("policy", module.policy_capsule),
        ]:
            body = ("fixture-" + name).encode()
            frame = f"{len(body):08x}\n".encode() + body
            self.frames[name] = frame
            self.native.stack.enter_context(
                patch.object(capsule, "source_capsule", return_value=frame)
            )

    def private(self, value):
        self.assertEqual(Path(value), self.journal_root)
        return self.journal_root

    def pipe(self, child, writing):
        self.next_fd += 1
        fd = self.next_fd
        self.fds[fd] = child
        case = self

        class Pipe:
            closed = False

            def fileno(self):
                return fd

            def close(owner):
                owner.closed = True
                if case.faults.get("stdin_close") == child.kind:
                    raise OSError("pipe close")

        result = Pipe()
        result.child = child
        result.writing = writing
        return result

    def inspect(self, root):
        self.assertEqual(root, self.journal_root)
        self.events.append("journal-inspect")
        if self.faults.get("journal"):
            raise OSError("readonly journal unavailable")
        return tuple(self.rows.values())

    def save(self, child, revision, phase, report, closure):
        intent = child.intent
        identity = module.journal.identity_for(module.journal.canonical(intent))
        entry = module.journal._entry(
            identity,
            revision,
            dict(
                v=1, revision=revision, phase=phase, intent=intent, report=report, closure=closure
            ),
        )
        self.rows[identity] = entry
        return entry

    def emit(self, child, value):
        if self.faults.get("empty_record") == child.kind:
            return
        if self.faults.get("bad_record") == child.kind:
            value = dict(value, v=True)
        if self.faults.get("change_record", {}).get("kind") == child.kind:
            value = dict(value, **self.faults["change_record"]["changes"])
        child.outgoing.extend(encode(value))

    def write(self, fd, raw):
        child = self.fds[fd]
        if self.faults.get("write_chunk"):
            raw = raw[: self.faults["write_chunk"]]
        self.events.append(child.kind + "-write")
        if self.faults.get("write") == child.kind:
            raise OSError("private write")
        if self.faults.get("partial_ack") and child.kind == "policy" and child.request is not None:
            raise BlockingIOError("no private control bytes")
        child.incoming.extend(raw)
        if not child.framed:
            frame = self.frames[child.kind]
            if len(child.incoming) < len(frame):
                return len(raw)
            self.assertEqual(bytes(child.incoming[: len(frame)]), frame)
            del child.incoming[: len(frame)]
            child.framed = True
        if child.request is None:
            if b"\n" not in child.incoming:
                return len(raw)
            end = child.incoming.index(10) + 1
            header = bytes(child.incoming[:end])
            del child.incoming[:end]
            parser = {
                "app": app_worker._request,
                "query": query_worker._request,
                "policy": policy_worker._request,
            }[child.kind]
            child.request = parser(header)
            request = child.request
            if child.kind == "app":
                self.emit(
                    child,
                    dict(
                        v=1,
                        stage="observed",
                        run=request["run"],
                        path=request["path"],
                        app_id_hex="0011",
                        allocation_freed=True,
                    ),
                )
                child.status = 0
            elif child.kind == "query":
                self.query_calls += 1
                present = self.present
                if not self.present and self.query_present_left:
                    self.query_present_left -= 1
                    present = True
                self.emit(
                    child,
                    dict(
                        v=1,
                        stage="observed",
                        run=request["run"],
                        filter_key_le=request["filter_key_le"],
                        sublayer_key_le=request["sublayer_key_le"],
                        filter_absent=not present,
                        sublayer_absent=not present,
                        query_engine_closed=True,
                    ),
                )
                child.status = 0
            else:
                child.intent = dict(
                    v=1,
                    operation="add_dynamic_udp_block",
                    candidate=request["candidate"],
                    application_id_sha256=hashlib.sha256(
                        bytes.fromhex(request["application_id"])
                    ).hexdigest(),
                    filter_key_le="b" * 32,
                    sublayer_key_le="c" * 32,
                    process=child.identity,
                )
                if self.faults.get("prepared_actor"):
                    child.intent["process"] = dict(child.identity, pid=99999)
                entry = self.save(child, 0, "calling", None, None)
                if self.faults.get("prepared"):
                    self.emit(child, dict(v=1, stage="error", code="udp_worker_uncertain"))
                    child.status = 2
                else:
                    self.emit(
                        child,
                        dict(
                            v=1,
                            stage="prepared",
                            run=request["run"],
                            operation_id=entry.identity,
                            revision=0,
                            intent=child.intent,
                            hold_ms=request["hold_ms"],
                        ),
                    )
        if child.kind == "policy" and child.incoming:
            control = bytes(child.incoming)
            child.incoming.clear()
            request = child.request
            if control == b"a":
                self.assertFalse(self.core.closed)
                self.assertTrue(self.core.suspended)
                self.events.append("authorize")
                self.present = True
                child.report = dict(status=0, filter_id=123, engine_key_le="d" * 32)
                entry = self.save(child, 1, "active", child.report, None)
                if self.faults.get("ready"):
                    self.emit(child, dict(v=1, stage="error", code="udp_worker_uncertain"))
                else:
                    self.emit(
                        child,
                        dict(
                            v=1,
                            stage="ready",
                            run=request["run"],
                            operation_id=entry.identity,
                            revision=1,
                            report=child.report,
                        ),
                    )
            elif control == b"q":
                self.assertTrue(self.core.closed and self.channel.closed)
                self.assertTrue(all(p.handle is not None for p in self.stage._pins))
                self.events.append("quit")
                self.present = False
                entry = self.save(
                    child,
                    3,
                    "closed",
                    child.report,
                    dict(original_closed=True, engine_close_confirmed=True),
                )
                self.emit(
                    child,
                    dict(
                        v=1,
                        stage="closed",
                        run=request["run"],
                        operation_id=entry.identity,
                        revision=3,
                        original_resources_retired=True,
                        engine_close_confirmed=True,
                        durable_closed=True,
                        never_started=False,
                    ),
                )
                child.status = 0
            else:
                raise AssertionError("Only original private a/q")
        return len(raw)

    def parent(self, **kwargs):
        return module.UdpPolicyParent(
            self.stage, str(self.worker_root), str(self.journal_root), "192.0.2.20", 1194, **kwargs
        )

    def failed(self):
        with self.assertRaises(BaseException) as caught:
            self.parent()
        owner = caught.exception.udp_parent_owner
        return owner, caught.exception

    def assert_held(self, owner):
        self.assertFalse(owner.closed)
        self.assertIn(owner, self.registry)
        self.assertFalse(self.stage.closed)
        self.assertTrue(all(pin.handle is not None for pin in self.stage._pins))

    def test_normal_prepare_never_resumes_then_explicit_resume_core_first_close_and_replay(self):
        owner = self.parent()
        self.assertTrue(owner.ready and self.present and self.core.suspended)
        self.assertFalse(self.core.resume_attempted)
        self.assertIs(self.stage._udp_policy_owner, owner)
        with self.assertRaises(ClientError):
            self.stage.close()
        self.assertFalse(self.stage._close_attempted)
        owner.resume_core()
        self.assertTrue(self.core.resume_attempted)
        result = owner.close()
        self.assertTrue(owner.closed and self.stage.closed)
        self.assertTrue(
            result.normal_release and result.durable_closed and result.engine_close_confirmed
        )
        self.assertTrue(result.core_resume_attempted and result.core_resumed)
        self.assertEqual(result.absence_kind, "queried")
        self.assertLess(self.events.index("core-close"), self.events.index("quit"))
        self.assertLess(self.events.index("policy-close"), self.events.index("runtime-close"))
        before = list(self.events)
        self.assertIs(owner.close(), result)
        self.assertIs(owner.outcome, result)
        self.assertEqual(self.events, before)
        self.assertFalse(self.registry)
        self.assertTrue(all(c.close_calls == 1 for c in self.instances))
        with self.assertRaises(FrozenInstanceError):
            result.normal_release = False

    def test_close_without_resume_is_known_normal_but_never_claims_core_started(self):
        owner = self.parent()
        result = owner.close()
        self.assertFalse(result.core_resume_attempted or result.core_resumed)
        self.assertTrue(result.normal_release)

    def test_preprepared_error_never_authorized_not_absence_or_durable_closure(self):
        self.faults["prepared"] = True
        owner, error = self.failed()
        self.assertTrue(owner.closed and self.stage.closed)
        self.assertEqual(owner.outcome.absence_kind, "never_authorized")
        self.assertIsNone(owner.outcome.operation_id)
        self.assertFalse(owner.outcome.durable_closed or owner.outcome.engine_close_confirmed)
        self.assertNotIn("authorize", self.events)
        self.assertNotIn("quit", self.events)
        self.assertEqual(self.query_calls, 0)
        self.assertEqual([e.revision for e in self.rows.values()], [0])

    def test_ready_error_after_ack_forces_after_core_preserves_active_history(self):
        self.faults["ready"] = True
        owner, error = self.failed()
        self.assertTrue(owner.closed)
        self.assertEqual(owner.outcome.absence_kind, "queried")
        self.assertFalse(owner.outcome.normal_release or owner.outcome.durable_closed)
        self.assertEqual([e.revision for e in self.rows.values()], [1])
        self.assertLess(self.events.index("core-close"), self.events.index("policy-close"))

    def test_ambiguous_ack_is_consumed_and_never_becomes_never_authorized(self):
        self.faults["partial_ack"] = True
        owner, error = self.failed()
        self.assertTrue(owner.closed)
        self.assertEqual(owner.outcome.absence_kind, "queried")
        self.assertEqual([e.revision for e in self.rows.values()], [0])
        self.assertNotIn("authorize", self.events)

    def test_unknown_core_close_keeps_policy_and_all_dependencies_no_retry(self):
        owner = self.parent()
        self.core.close_error = OSError("core unknown")
        with self.assertRaises(ClientError):
            owner.close()
        self.assert_held(owner)
        self.assertNotIn("quit", self.events)
        self.assertTrue(self.present)
        before = list(self.events)
        with self.assertRaises(ClientError):
            owner.close()
        self.assertEqual(self.events, before)

    def test_unknown_policy_job_close_does_not_release_vendor_or_stage_pins(self):
        owner = self.parent()
        self.faults["child_close"] = "policy"
        with self.assertRaises(OSError):
            owner.close()
        self.assert_held(owner)
        self.assertTrue(self.core.closed)
        self.assertEqual(self.workers[0].close_calls, 0)

    def test_known_presence_retries_are_new_closed_jobs_then_absence(self):
        owner = self.parent()
        self.query_present_left = 2
        result = owner.close()
        self.assertTrue(owner.closed and result.normal_release)
        self.assertEqual(self.query_calls, 4)
        self.assertTrue(all(c.closed for c in self.instances))

    def test_eight_known_present_queries_refuse_without_early_pin_release(self):
        owner = self.parent()
        self.query_present_left = 8
        with self.assertRaises(ClientError):
            owner.close()
        self.assert_held(owner)
        self.assertEqual(self.query_calls, 9)
        self.assertEqual(self.workers[0].close_calls, 0)

    def test_unknown_query_close_is_not_retried_or_absence(self):
        owner = self.parent()
        self.faults["child_close"] = "query"
        with self.assertRaises(OSError):
            owner.close()
        self.assert_held(owner)
        self.assertEqual(self.query_calls, 2)

    def test_unknown_context_close_keeps_journal_and_stage_pins(self):
        owner = self.parent()
        self.faults["runtime_close"] = True
        with self.assertRaises(OSError):
            owner.close()
        self.assert_held(owner)
        self.assertEqual(self.workers[0].close_calls, 1)

    def test_readonly_journal_error_cannot_become_durable_success_or_pin_release(self):
        owner = self.parent()
        self.faults["journal"] = True
        with self.assertRaises(OSError):
            owner.close()
        self.assert_held(owner)
        self.assertEqual(self.workers[0].close_calls, 0)

    def test_unknown_constructor_is_original_retained_not_exception_owner(self):
        self.faults["child_init"] = "app"
        owner, error = self.failed()
        self.assert_held(owner)
        self.assertIsNot(self.registry[owner].children[0].owner, error.cleanup_owner)
        self.assertEqual(self.instances[0].close_calls, 0)
        self.assertTrue(self.core.closed)

    def test_unknown_parent_retains_first_false_error_and_later_cleanup_through_gc(self):
        class FalseError(OSError):
            def __bool__(self):
                return False

        first = FalseError("initial")
        self.faults["child_close"] = "app"
        with patch.object(module, "NativeReadPipe", side_effect=first):
            owner, error = self.failed()
        self.assertIs(error, first)
        self.assertIs(owner._first_error, first)
        self.assertIsNotNone(error.cleanup_error)
        reference = weakref.ref(owner)
        del owner, error
        gc.collect()
        self.assertIn(reference(), self.registry)
        self.assertIs(self.registry[reference()].children[0].owner, self.instances[0])

    def test_singleton_reinit_foreign_thread_and_wrong_actor_refuse_without_mutation(self):
        owner = self.parent()
        before = list(self.events)
        with self.assertRaises(ClientError):
            self.parent()
        with self.assertRaises(ClientError):
            owner.__init__(self.stage, "x", "y", "192.0.2.1", 1194)
        errors = []

        def foreign():
            try:
                owner.close()
            except ClientError as error:
                errors.append(error)

        thread = threading.Thread(target=foreign)
        thread.start()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertEqual(self.events, before)
        self.actor_bytes = b"changed"
        with self.assertRaises(ClientError):
            owner.close()
        self.actor_bytes = json.dumps(self.actor, sort_keys=True).encode()
        with self.assertRaises(ClientError):
            owner.close()
        self.assert_held(owner)

    def test_fast_zero_exit_without_response_is_not_native_allocation_free_proof(self):
        self.faults["empty_record"] = "app"
        owner, error = self.failed()
        self.assertTrue(owner.closed)
        self.assertEqual(owner.outcome.absence_kind, "never_authorized")
        self.assertNotIn("authorize", self.events)

    def test_partial_frame_writes_keep_original_profile_and_single_authorization(self):
        self.faults["write_chunk"] = 7
        owner = self.parent()
        owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual(self.events.count("authorize"), 1)
        self.assertEqual(self.events.count("quit"), 1)

    def test_boolean_write_result_after_actual_ack_never_becomes_no_ack_proof(self):
        original = module.os.write

        def write(fd, raw):
            result = original(fd, raw)
            return True if raw == b"a" else result

        with patch.object(module.os, "write", side_effect=write):
            owner, error = self.failed()
        self.assertTrue(owner.closed)
        self.assertEqual(owner.outcome.absence_kind, "queried")
        self.assertFalse(owner.outcome.durable_closed)
        self.assertEqual(self.events.count("authorize"), 1)
        self.assertEqual([e.revision for e in self.rows.values()], [1])

    def test_parked_policy_before_resume_retires_core_first_and_keeps_active_row(self):
        owner = self.parent()
        binding = self.registry[owner]
        self.emit(binding.policy.owner, dict(v=1, stage="error", code="udp_worker_uncertain"))
        with self.assertRaises(ClientError):
            owner.resume_core()
        self.assertTrue(owner.closed)
        self.assertFalse(owner.outcome.core_resume_attempted or owner.outcome.durable_closed)
        self.assertNotIn("quit", self.events)
        self.assertEqual([e.revision for e in self.rows.values()], [1])

    def test_bad_terminal_cannot_infer_original_engine_close_from_saved_closed_row(self):
        owner = self.parent()
        self.faults["bad_record"] = "policy"
        outcome = owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual([e.revision for e in self.rows.values()], [3])
        self.assertFalse(
            outcome.normal_release or outcome.durable_closed or outcome.engine_close_confirmed
        )

    def test_prepared_actor_mismatch_refuses_without_private_ack_or_row_adoption(self):
        self.faults["prepared_actor"] = True
        owner, error = self.failed()
        self.assertTrue(owner.closed)
        self.assertNotIn("authorize", self.events)
        self.assertIsNone(owner.outcome.operation_id)
        self.assertEqual(owner.outcome.absence_kind, "never_authorized")

    def test_readonly_report_conflict_never_releases_pins_or_becomes_normal(self):
        owner = self.parent()
        original = self.inspect

        def inspect(root):
            entries = original(root)
            entry = entries[0]
            value = entry.value()
            value["report"] = dict(value["report"], filter_id=999)
            return (module.journal._entry(entry.identity, entry.revision, value),)

        with patch.object(module.journal.UdpFilterJournal, "inspect_readonly", side_effect=inspect):
            with self.assertRaises(ClientError):
                owner.close()
        self.assert_held(owner)

    def test_original_runtime_constructor_unknown_is_not_reclosed_or_adopted(self):
        self.faults["runtime_init"] = True
        owner, error = self.failed()
        self.assert_held(owner)
        self.assertTrue(self.core.closed)
        self.assertEqual(self.workers[0].close_calls, 0)
        self.assertFalse(self.instances)

    def test_original_journal_pin_close_unknown_is_consumed_and_stage_fence_stays(self):
        owner = self.parent()
        pin = self.registry[owner].pins[-1].owner
        with patch.object(pin, "close", side_effect=OSError("unknown pin close")) as close:
            with self.assertRaises(OSError):
                owner.close()
            self.assertEqual(close.call_count, 1)
            with self.assertRaises(ClientError):
                owner.close()
            self.assertEqual(close.call_count, 1)
        self.assert_held(owner)
        self.assertTrue(self.registry[owner].pins[-1].close_attempted)

    def test_aliased_resume_result_records_attempt_not_false_never_ran_claim(self):
        owner = self.parent()
        original = self.core.resume

        def resume(expected):
            original(expected)
            self.core.resume_result = True

        with patch.object(self.core, "resume", side_effect=resume):
            with self.assertRaises(ClientError):
                owner.resume_core()
        self.assertTrue(owner.closed)
        self.assertTrue(owner.outcome.core_resume_attempted)
        self.assertFalse(owner.outcome.core_resumed or owner.outcome.normal_release)

    def test_subclass_and_unregistered_stage_refuse_before_any_new_resources(self):
        before = list(self.events)

        class Other(module.UdpPolicyParent):
            pass

        with self.assertRaises(ClientError):
            Other(self.stage, "x", "y", "192.0.2.1", 1194)
        foreign = module.stages.RuntimeStage.__new__(module.stages.RuntimeStage)
        with self.assertRaises(ClientError):
            module.UdpPolicyParent(foreign, "x", "y", "192.0.2.1", 1194)
        self.assertEqual(before, self.events)
        self.assertFalse(self.registry)

    def test_outcome_aliases_and_never_authorized_are_distinct_from_absence_witness(self):
        good = dict(
            run="a" * 32,
            operation_id=None,
            absence_kind="never_authorized",
            core_resume_attempted=False,
            core_resumed=False,
            normal_release=False,
            durable_closed=False,
            engine_close_confirmed=False,
        )
        self.assertEqual(module.UdpPolicyOutcome(**good).absence_kind, "never_authorized")
        for change in (
            dict(run="A" * 32),
            dict(operation_id="b" * 64),
            dict(durable_closed=True),
            dict(core_resumed=True),
            dict(normal_release=0),
            dict(absence_kind="absent"),
        ):
            with self.assertRaises(ClientError):
                module.UdpPolicyOutcome(**dict(good, **change))

    def test_combined_policy_input_refuses_oversize_without_expanding_worker_caps(self):
        with self.assertRaises(ClientError):
            module.UdpPolicyParent._header(dict(path="x" * 4096, appid="a" * 4096), 8192)
        self.assertEqual(policy_worker.MAX_REQUEST, 8192)
        self.assertEqual(app_worker.MAX_OUTPUT, 12288)
        self.assertEqual(query_worker.MAX_OUTPUT, 1024)
        self.assertFalse(self.events)

    def test_unknown_query_engine_close_flag_is_not_absence_even_after_zero_exit(self):
        owner = self.parent()
        self.faults["change_record"] = dict(kind="query", changes=dict(query_engine_closed=False))
        with self.assertRaises(ClientError):
            owner.close()
        self.assert_held(owner)
        self.assertEqual(self.workers[0].close_calls, 0)

    def test_actual_resume_signature_requires_fresh_expected_identity(self):
        signature = inspect.signature(ACTUAL_RESUME)
        with self.assertRaises(TypeError):
            signature.bind(self.core)
        owner = self.parent()
        identity = owner._check_core(self.registry[owner])
        bound = signature.bind(self.core, identity)
        self.assertIs(bound.arguments["expected"], identity)
        owner.close()

    def test_actual_native_resume_body_transitions_original_thread_once_and_returns_receipt(self):
        owner = self.parent()
        self.core.auxiliary = []
        self.core._identity_allocations = []
        self.channel._for_child = self.channel._launch_attempted = True
        self.channel._client = self.channel._pending = None
        self.core.api = types.SimpleNamespace(
            ResumeThread=Mock(return_value=1), CloseHandle=Mock(return_value=1)
        )
        with patch.object(self.core, "resume", types.MethodType(ACTUAL_RESUME, self.core)):
            owner.resume_core()
        self.core.api.ResumeThread.assert_called_once_with(33)
        self.core.api.CloseHandle.assert_called_once_with(33)
        self.assertIsNone(self.core.primary_thread)
        self.assertFalse(self.core.suspended)
        result = owner.close()
        self.assertTrue(result.core_resume_attempted and result.core_resumed)

    def test_nonreceipt_after_resume_cannot_mark_confirmed_transition(self):
        owner = self.parent()
        self.faults["resume_receipt"] = object()
        with self.assertRaises(ClientError):
            owner.resume_core()
        self.assertTrue(owner.closed and owner.outcome.core_resume_attempted)
        self.assertFalse(owner.outcome.core_resumed or owner.outcome.normal_release)

    def test_aliased_receipt_count_refuses_even_when_result_is_integer_one(self):
        owner = self.parent()

        def resume(expected):
            self.core.resume_attempted = True
            self.core.resume_result = 1
            self.core.suspended = False
            self.core.primary_thread = None
            return ResumeReceipt(expected, True)

        with patch.object(self.core, "resume", side_effect=resume):
            with self.assertRaises(ClientError):
                owner.resume_core()
        self.assertTrue(owner.closed and owner.outcome.core_resume_attempted)
        self.assertFalse(owner.outcome.core_resumed)

    def test_foreign_identity_in_typed_receipt_never_authorizes_confirmed_resume(self):
        owner = self.parent()
        original = self.core.resume

        def resume(expected):
            original(expected)
            return ResumeReceipt(ChildIdentity(**dict(expected.as_record(), pid=99999)), 1)

        with patch.object(self.core, "resume", side_effect=resume):
            with self.assertRaises(ClientError):
                owner.resume_core()
        self.assertTrue(owner.closed and owner.outcome.core_resume_attempted)
        self.assertFalse(owner.outcome.core_resumed or owner.outcome.normal_release)


if __name__ == "__main__":
    unittest.main()
