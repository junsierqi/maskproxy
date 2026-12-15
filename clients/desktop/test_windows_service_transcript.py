"""Inactive request data and real private persistence; no native network effects."""

import copy
import gc
import hashlib
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_windows_network_messages as frames
from maskproxy_device import windows_service_session as sessions
from maskproxy_device import windows_service_transcript as module
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.process_identity import process_identity

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")
ID = "a1" * 32
OTHER = "b2" * 32


def context(*, actual=False):
    controller = (
        process_identity(os.getpid())
        if actual
        else dict(
            pid=100,
            start="123",
            owner="fixture-owner",
            boot="win-system-v1:123" if os.name == "nt" else "a" * 32,
            executable=str(Path(sys.executable).absolute()),
        )
    )
    return dict(
        token="12" * 16,
        network_token="34" * 16,
        channel_token="56" * 16,
        controller=controller,
        core=dict(controller, pid=controller["pid"] + 1),
        runtime=dict(abi=module.wire.ABI, version="2.7.10", core_sha256="78" * 32),
        adapter=dict(
            token="9a" * 16,
            instance="ROOT\\MASKPROXYTAP\\" + "9A" * 16,
            guid="{12345678-1234-1234-1234-123456789ABC}",
            luid="1688849877041152",
            index=123,
            driver=dict(
                inf="oem1.inf",
                version="9.27.0.0",
                provider="public fixture",
                inf_sha256="bc" * 32,
                image_sha256="de" * 32,
            ),
        ),
    )


def all_frames():
    return [
        frames.address_wire(kind=1),
        frames.address_wire(kind=2),
        frames.wire(kind=3),
        frames.wire(kind=4),
        frames.dns_wire(kind=5),
        frames.dns_wire(kind=6),
        frames.nrpt_wire(kind=7),
        frames.nrpt_wire(kind=8),
        frames.scope_wire(kind=11),
        frames.scope_wire(kind=12),
        frames.scope_wire(kind=13),
        frames.mtu_wire(),
    ]


def payload(raw=None, revision=0, *, identity=ID):
    raw = frames.wire() if raw is None else raw
    request = module.decode_request(raw)
    return dict(
        v=2,
        operation_id=identity,
        phase=module.PHASES[revision],
        revision=revision,
        context=context(),
        wire=raw.hex(),
        wire_sha256=hashlib.sha256(raw).hexdigest(),
        type=type(request).__name__,
        report=None
        if revision != 2
        else dict(status=0, candidate_ack=module.wire.encode_ack(request, 0).hex()),
    )


class ContractTests(unittest.TestCase):
    def setUp(self):
        fixture = patch.object(module, "process_identity", return_value=context()["controller"])
        fixture.start()
        self.addCleanup(fixture.stop)

    def test_seven_types_all_twelve_kinds_preserve_exact_frames(self):
        names = set()
        for raw in all_frames():
            with self.subTest(kind=struct.unpack_from("<I", raw)[0]):
                record = module._payload(ID, 0, payload(raw))
                self.assertEqual(bytes.fromhex(record.value()["wire"]), raw)
                names.add(record.value()["type"])
                with self.assertRaises(FrozenInstanceError):
                    record.revision = 2
                changed = record.value()
                changed["context"]["adapter"]["index"] = 9
                self.assertEqual(record.value()["context"]["adapter"]["index"], 123)
                self.assertNotIn("192.0.2", repr(record))
        self.assertEqual(len(names), 7)

    def test_wrong_size_kind_header_interface_and_mutable_bytes_refuse(self):
        for raw in all_frames():
            for bad in (None, bytearray(raw), memoryview(raw), raw[:-1], raw + b"x"):
                with self.subTest(size=len(raw)), self.assertRaises(ClientError):
                    module.decode_request(bad)
            for offset, fmt, value in ((0, "<I", 99), (8, "<Q", len(raw) - 1), (16, "<i", -1)):
                bad = bytearray(raw)
                struct.pack_into(fmt, bad, offset, value)
                with self.assertRaises(ClientError):
                    module.decode_request(bytes(bad))
            bad = payload(raw)
            bad["context"]["adapter"]["index"] = 1
            with self.assertRaises(ClientError):
                module._payload(ID, 0, bad)

    def test_payload_context_hash_type_phase_and_exact_hex_refuse(self):
        value = payload()
        for key, replacement in (
            ("operation_id", OTHER),
            ("v", True),
            ("v", 1),
            ("revision", True),
            ("revision", 1),
            ("phase", "calling"),
            ("wire_sha256", "00" * 32),
            ("type", "MtuRequest"),
            ("wire", value["wire"].upper()),
            ("wire", " " + value["wire"]),
            ("wire", "00" * 1697),
            ("report", {}),
            ("extra", "PRIVATE"),
        ):
            with self.subTest(key=key), self.assertRaises(ClientError) as error:
                module._payload(ID, 0, dict(value, **{key: replacement}))
            self.assertNotIn("PRIVATE", str(error.exception))
        for key, replacement in (
            ("channel_token", "x"),
            ("controller", {}),
            ("core", {}),
            ("adapter", {}),
            ("extra", 1),
        ):
            bad = copy.deepcopy(value)
            bad["context"][key] = replacement
            with self.assertRaises(ClientError):
                module._payload(ID, 0, bad)
        for identity, revision in ((True, 0), ("a" * 63, 0), (ID, True), (ID, 3), (ID, -1)):
            with self.assertRaises(ClientError):
                module._payload(identity, revision, value)

    def test_report_unknown_has_no_ack_known_requires_exact_ack(self):
        value = payload(revision=2)
        for status in (0, 5, 2**32 - 1, None):
            request = module.decode_request(bytes.fromhex(value["wire"]))
            report = dict(
                status=status,
                candidate_ack=None
                if status is None
                else module.wire.encode_ack(request, status).hex(),
            )
            module._payload(ID, 2, dict(value, report=report))
            report["candidate_ack"] = "00" * 32
            with self.assertRaises(ClientError):
                module._payload(ID, 2, dict(value, report=report))
        for status in (True, -1, 2**32, "0"):
            with self.assertRaises(ClientError):
                module._payload(ID, 2, dict(value, report=dict(status=status, candidate_ack=None)))

    def test_original_creator_and_canonical_payload_cannot_be_forged(self):
        record = module._payload(ID, 0, payload())
        self.assertEqual(module._creator(record), record.value())
        with patch.object(module, "process_identity", return_value={}):
            with self.assertRaises(ClientError) as error:
                module._creator(record)
        self.assertEqual(error.exception.code, "service_transcript_owner_changed")
        for bad in (
            None,
            module.ServiceRecord(ID, 0, b"x"),
            module.ServiceRecord(ID, 0, b" " + record.payload),
            module.ServiceRecord(ID, True, record.payload),
        ):
            with self.assertRaises(ClientError):
                module._creator(bad)
        for forbidden in ("execute", "send_ack", "recover", "retire", "delete"):
            self.assertFalse(hasattr(module.ServiceTranscript, forbidden))


class IntakeModels(unittest.TestCase):
    """Explicit native-owner/DPAPI stand-ins; actual SQLite prepared transactions."""

    def setUp(self):
        from maskproxy_device.vpn_process_windows import NativeWindowsProcess
        from maskproxy_device.vpn_runtime import ApprovedRuntime
        from maskproxy_device.windows_message_pipe import MessagePipe

        self.context = context()
        self.store = module.ServiceTranscript.__new__(module.ServiceTranscript)
        temporary = tempfile.TemporaryDirectory(prefix="intake-model-")
        self.addCleanup(temporary.cleanup)
        self.db = sqlite3.connect(Path(temporary.name) / "fixture.sqlite3")
        self.addCleanup(self.db.close)
        self.db.execute(
            "CREATE TABLE profiles(identity TEXT PRIMARY KEY,revision INTEGER,payload BLOB)"
        )

        @contextmanager
        def connection():
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                yield self.db

        self.store._connection = connection
        self.store._encode = lambda _identity, value: module.canonical(value)
        self.pipe = MessagePipe.__new__(MessagePipe)
        self.pipe._lock = threading.RLock()
        self.pipe.closed = self.pipe._failed = False
        self.pipe._for_child = self.pipe._launch_attempted = True
        self.pipe._server, self.pipe._client, self.pipe._pending = 12, None, None
        self.pipe.read_message = Mock(return_value=frames.wire())
        self.pipe.write_message = Mock(side_effect=AssertionError("No ACK allowed"))
        self.child = NativeWindowsProcess.__new__(NativeWindowsProcess)
        self.child.closed = self.child.closing = self.child.suspended = False
        self.child.handle, self.child.job = 13, 14
        self.child.primary_thread = None
        self.child.message_pipe = self.pipe
        self.child.resume_attempted, self.child.resume_result, self.child.resume_error = (
            True,
            1,
            None,
        )
        original_core = copy.deepcopy(self.context["core"])
        self.child.observe_identity = Mock(
            return_value=SimpleNamespace(as_record=lambda: copy.deepcopy(original_core))
        )
        self.runtime = ApprovedRuntime.__new__(ApprovedRuntime)
        self.runtime.closed = self.runtime.closing = False
        self.runtime.pins, self.runtime.descriptor = [object()], None
        self.runtime.version = self.context["runtime"]["version"]
        self.runtime.sha256 = self.context["runtime"]["core_sha256"]
        self.runtime._executable = self.context["core"]["executable"]
        self.runtime._pending_child, self.runtime._pending_channel = self.child, self.pipe
        self.child._approved_runtime_owner = self.runtime
        self.pipe._child_owner = self.child
        for target, name, value in (
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
            (module, "process_identity", Mock(return_value=self.context["controller"])),
            (module, "dpapi", lambda raw, *_args, **_kwargs: raw),
        ):
            patched = patch.object(target, name, value)
            patched.start()
            self.addCleanup(patched.stop)
        self.thread = patch("maskproxy_device.vpn_process.single_threaded", return_value=True)
        self.thread.start()
        self.addCleanup(self.thread.stop)

    def receive(self, identity=ID, value=None, **kwargs):
        return self.store.receive(
            self.pipe, identity, self.context if value is None else value, **kwargs
        )

    def test_all_twelve_frames_prepare_exact_bytes_without_ack(self):
        for number, raw in enumerate(all_frames(), 1):
            self.pipe.read_message.return_value = raw
            record = self.receive(f"{number:064x}")
            self.assertEqual(record.revision, 0)
            self.assertEqual(bytes.fromhex(record.value()["wire"]), raw)
            self.assertEqual(self.store.load(record.identity), record)
            self.assertEqual(self.child.observe_identity.call_count, number * 2)
            # Explicit inactive transcript progression, never a native effect.
            self.store.report(self.store.calling(record), 5)
        self.assertEqual(self.pipe.read_message.call_count, 12)
        self.pipe.write_message.assert_not_called()

    def test_duplicate_pending_unknown_refuse_before_read(self):
        first = self.receive()
        for identity in (ID, OTHER):
            with self.assertRaises(ClientError):
                self.receive(identity)
        self.store.report(self.store.calling(first), None)
        with self.assertRaises(ClientError):
            self.receive(OTHER)
        self.assertEqual(self.pipe.read_message.call_count, 1)

    def test_capacity_refuses_before_consuming(self):
        raw = frames.wire()
        for number in range(128):
            identity = f"{number:064x}"
            record = self.store.prepare(identity, raw, self.context)
            self.store.report(self.store.calling(record), 5)
        with self.assertRaises(ClientError) as error:
            self.receive("ff" * 32)
        self.assertEqual(error.exception.code, "service_transcript_capacity")
        self.pipe.read_message.assert_not_called()

    def test_bound_store_context_and_exact_original_graph_refuse_before_read(self):
        checks = (
            (self.runtime, "closed", True),
            (self.runtime, "closing", True),
            (self.runtime, "pins", []),
            (self.runtime, "descriptor", 22),
            (self.runtime, "_pending_child", object()),
            (self.runtime, "_pending_channel", object()),
            (self.runtime, "sha256", "00" * 32),
            (self.pipe, "closed", True),
            (self.pipe, "_failed", True),
            (self.pipe, "_for_child", False),
            (self.pipe, "_launch_attempted", False),
            (self.pipe, "_client", 11),
            (self.pipe, "_server", None),
            (self.pipe, "_pending", object()),
            (self.pipe, "_child_owner", object()),
            (self.child, "closed", True),
            (self.child, "closing", True),
            (self.child, "handle", None),
            (self.child, "job", None),
            (self.child, "message_pipe", object()),
            (self.child, "suspended", True),
            (self.child, "resume_attempted", False),
            (self.child, "resume_result", 2),
            (self.child, "resume_result", True),
            (self.child, "resume_error", 5),
            (self.child, "primary_thread", 15),
        )
        for owner, name, value in checks:
            with self.subTest(name=name), patch.object(owner, name, value):
                with self.assertRaises(ClientError):
                    self.receive()
        self.pipe.read_message.assert_not_called()
        first = self.receive()
        self.store.report(self.store.calling(first), 5)
        changed = copy.deepcopy(self.context)
        changed["channel_token"] = "ff" * 16
        with self.assertRaises(ClientError):
            self.receive(OTHER, changed)
        other = module.ServiceTranscript.__new__(module.ServiceTranscript)
        with self.assertRaises(ClientError):
            other.receive(self.pipe, OTHER, self.context)
        self.assertEqual(self.pipe.read_message.call_count, 1)

    def test_invalid_timeout_context_thread_and_claims_do_not_consume(self):
        for timeout in (None, True, 0, -1, 31, float("nan"), float("inf")):
            with self.assertRaises(ClientError):
                self.receive(timeout=timeout)
        for key in ("core", "controller", "runtime", "adapter"):
            bad = copy.deepcopy(self.context)
            bad[key] = {}
            with self.assertRaises(ClientError):
                self.receive(value=bad)
        with patch("maskproxy_device.vpn_process.single_threaded", return_value=False):
            with self.assertRaises(ClientError):
                self.receive()
        self.pipe.read_message.assert_not_called()

    def assert_terminal(self):
        self.assertTrue(self.pipe._failed)
        self.assertTrue(self.pipe._service_intake_uncertain)
        self.assertIs(self.pipe._service_intake[0], self.store)
        with self.assertRaises(ClientError):
            self.receive(OTHER)
        self.assertEqual(self.pipe.read_message.call_count, 1)
        self.pipe.write_message.assert_not_called()

    def test_read_error_and_interrupt_are_terminal(self):
        for failure in (OSError("fixture read ambiguity"), KeyboardInterrupt()):
            self.pipe._failed = False
            self.pipe._service_intake_uncertain = False
            self.pipe.read_message.reset_mock(side_effect=True)
            self.pipe.read_message.side_effect = failure
            with self.assertRaises(type(failure)) as caught:
                self.receive()
            self.assertIs(caught.exception.pipe_owner, self.pipe)
            self.assert_terminal()

    def test_malformed_consumed_frame_is_terminal_without_prepared_row(self):
        self.pipe.read_message.return_value = b"invalid"
        with self.assertRaises(ClientError):
            self.receive()
        self.assertIsNone(self.store.load(ID))
        self.assert_terminal()

    def test_postread_identity_change_is_terminal(self):
        self.child.observe_identity.side_effect = [
            SimpleNamespace(as_record=lambda: self.context["core"]),
            SimpleNamespace(as_record=lambda: {}),
        ]
        with self.assertRaises(ClientError):
            self.receive()
        self.assertIsNone(self.store.load(ID))
        self.assert_terminal()

    def test_actual_commit_then_injected_lost_return_is_not_replayed(self):
        original = self.store.prepare

        def lose(*args):
            original(*args)
            raise OSError("fixture return lost after actual SQLite commit")

        with patch.object(self.store, "prepare", side_effect=lose):
            with self.assertRaises(OSError):
                self.receive()
        self.assertEqual(self.store.load(ID).revision, 0)
        self.assert_terminal()

    def test_prepared_transaction_failure_preserves_no_row_and_poisoned_channel(self):
        with patch.object(self.store, "_save", side_effect=OSError("fixture before commit")):
            with self.assertRaises(OSError):
                self.receive()
        self.assertIsNone(self.store.load(ID))
        self.assert_terminal()

    def test_valid_but_changed_core_claim_refuses_before_read(self):
        changed = copy.deepcopy(self.context)
        changed["core"]["pid"] += 10
        with self.assertRaises(ClientError):
            self.receive(value=changed)
        self.pipe.read_message.assert_not_called()

    def test_runtime_closure_during_read_is_terminal(self):
        def close(*, timeout):
            self.runtime.closing = True
            return frames.wire()

        self.pipe.read_message.side_effect = close
        with self.assertRaises(ClientError):
            self.receive()
        self.assertIsNone(self.store.load(ID))
        self.assert_terminal()

    def test_context_mutation_during_read_is_terminal(self):
        def mutate(*, timeout):
            self.context["channel_token"] = "ff" * 16
            return frames.wire()

        self.pipe.read_message.side_effect = mutate
        with self.assertRaises(ClientError):
            self.receive()
        self.assertIsNone(self.store.load(ID))
        self.assert_terminal()

    def test_store_subclass_cannot_consume_original_channel(self):
        class Substitute(module.ServiceTranscript):
            pass

        other = Substitute.__new__(Substitute)
        with self.assertRaises(ClientError):
            other.receive(self.pipe, ID, self.context)
        self.pipe.read_message.assert_not_called()

    def assert_denial_terminal(self, error, *, completed=False):
        self.assertIs(error.pipe_owner, self.pipe)
        self.assertIs(error.runtime_owner, self.runtime)
        self.assertEqual(error.ack_write_completed, completed)
        self.assertTrue(self.pipe._failed)
        self.assertTrue(self.pipe._service_intake_uncertain)
        reads, writes = self.pipe.read_message.call_count, self.pipe.write_message.call_count
        for operation in (ID, OTHER):
            with self.assertRaises(ClientError):
                self.store.reject_next(self.pipe, operation, self.context)
        self.assertEqual(self.pipe.read_message.call_count, reads)
        self.assertEqual(self.pipe.write_message.call_count, writes)
        self.assertTrue(self.store.any_pending())

    def test_denial_commits_fixed_error_before_one_negative_ack_and_stops(self):
        def write(raw, *, timeout):
            saved = self.store.load(ID)
            self.assertEqual(saved.revision, 2)
            self.assertEqual(saved.value()["report"]["status"], 50)
            self.assertEqual(bytes.fromhex(saved.value()["report"]["candidate_ack"]), raw)
            self.assertEqual(struct.unpack_from("<I", raw, 24)[0], 50)
            self.assertEqual(len(raw), 32)
            self.assertTrue(self.pipe._service_intake_uncertain)

        self.pipe.write_message.side_effect = write
        with self.assertRaises(ClientError) as caught:
            self.store.reject_next(self.pipe, ID, self.context)
        error = caught.exception
        self.assertEqual(error.code, "windows_service_request_refused")
        self.assertEqual(error.service_record, self.store.load(ID))
        self.assertEqual(self.pipe.read_message.call_count, 1)
        self.assertEqual(self.pipe.write_message.call_count, 1)
        self.assert_denial_terminal(error, completed=True)

    def test_denial_calling_failure_never_writes_ack(self):
        with patch.object(self.store, "calling", side_effect=OSError("fixture calling failed")):
            with self.assertRaises(OSError) as caught:
                self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 0)
        self.pipe.write_message.assert_not_called()
        self.assert_denial_terminal(caught.exception)

    def test_denial_actual_calling_commit_lost_return_never_retries(self):
        original = self.store.calling

        def lose(record):
            original(record)
            raise OSError("fixture calling return lost")

        with patch.object(self.store, "calling", side_effect=lose):
            with self.assertRaises(OSError) as caught:
                self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 1)
        self.assertEqual(caught.exception.service_record.revision, 0)
        self.pipe.write_message.assert_not_called()
        self.assert_denial_terminal(caught.exception)

    def test_denial_actual_report_commit_lost_return_never_sends_ack(self):
        original = self.store.report

        def lose(record, status):
            original(record, status)
            raise OSError("fixture report return lost")

        with patch.object(self.store, "report", side_effect=lose):
            with self.assertRaises(OSError) as caught:
                self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 2)
        self.assertEqual(self.store.load(ID).value()["report"]["status"], 50)
        self.assertEqual(caught.exception.service_record.revision, 1)
        self.pipe.write_message.assert_not_called()
        self.assert_denial_terminal(caught.exception)

    def test_denial_report_failure_preserves_calling_without_ack(self):
        with patch.object(self.store, "report", side_effect=OSError("fixture report failed")):
            with self.assertRaises(OSError) as caught:
                self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 1)
        self.pipe.write_message.assert_not_called()
        self.assert_denial_terminal(caught.exception)

    def test_denial_changed_child_before_ack_never_writes(self):
        identity = self.child.observe_identity.return_value
        self.child.observe_identity.side_effect = [
            identity,
            identity,
            SimpleNamespace(as_record=lambda: {}),
        ]
        with self.assertRaises(ClientError) as caught:
            self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 2)
        self.pipe.write_message.assert_not_called()
        self.assert_denial_terminal(caught.exception)

    def test_denial_ack_failure_keeps_report_without_delivery_claim(self):
        self.pipe.write_message.side_effect = OSError("fixture ACK outcome unknown")
        with self.assertRaises(OSError) as caught:
            self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 2)
        self.assertEqual(self.pipe.write_message.call_count, 1)
        self.assert_denial_terminal(caught.exception)

    def test_denial_ack_interrupt_is_terminal(self):
        self.pipe.write_message.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.store.reject_next(self.pipe, ID, self.context)
        self.assertEqual(self.store.load(ID).revision, 2)
        self.assertEqual(self.pipe.write_message.call_count, 1)
        self.assert_denial_terminal(caught.exception)


class SessionModels(unittest.TestCase):
    setUp = IntakeModels.setUp

    def owned(self):
        self.assertFalse(sessions._OWNERS)

        def close():
            self.child.closed = self.pipe.closed = True
            self.pipe._child_owner = None
            self.runtime._pending_child = self.runtime._pending_channel = None
            self.runtime.pins = []
            self.runtime.closed = self.runtime.closing = True

        self.runtime.close = Mock(side_effect=close)
        patched = patch.object(sessions, "os", SimpleNamespace(name="nt"))
        patched.start()
        self.addCleanup(patched.stop)
        owner = sessions.ServiceSession(self.store, self.pipe, self.context)
        self.addCleanup(owner.close)
        return owner

    def test_verified_owner_freezes_context_and_closes_idempotently(self):
        owner = self.owned()
        frozen = owner._context
        self.context["channel_token"] = "ff" * 16
        self.assertEqual(owner._context, frozen)
        owner.close()
        owner.close()
        self.assertTrue(owner.closed)
        self.runtime.close.assert_called_once()
        self.assertFalse(sessions._OWNERS)

    def test_wrong_claim_or_type_never_acquires_or_closes_owner(self):
        self.runtime.close = Mock()
        with patch.object(sessions, "os", SimpleNamespace(name="nt")):
            for store, pipe, value in (
                (object(), self.pipe, self.context),
                (self.store, object(), self.context),
                (self.store, self.pipe, {}),
                (self.store, self.pipe, dict(self.context, core={})),
            ):
                with self.assertRaises(ClientError):
                    sessions.ServiceSession(store, pipe, value)
            with patch.object(self.pipe, "_service_intake", (self.store, b"prior"), create=True):
                with self.assertRaises(ClientError):
                    sessions.ServiceSession(self.store, self.pipe, self.context)
        self.assertFalse(sessions._OWNERS)
        self.runtime.close.assert_not_called()

    def test_one_strong_owner_survives_error_remap_and_gc(self):
        owner = self.owned()
        reference = weakref.ref(owner)
        # Remove the fixture cleanup's strong bound-method reference, proving registry retention.
        self._cleanups.pop()
        self.pipe._service_session_owner = None  # Remove the other modeled strong reference too.
        del owner
        gc.collect()
        self.assertIsNotNone(reference())
        self.assertIn(reference(), sessions._OWNERS)
        with self.assertRaises(ClientError):
            sessions.ServiceSession(self.store, self.pipe, self.context)
        self.addCleanup(reference().close)
        reference().close()

    def test_refusal_always_stops_original_and_never_consumes_twice(self):
        owner = self.owned()
        self.pipe.write_message.side_effect = None
        with self.assertRaises(ClientError) as caught:
            owner.refuse(ID)
        self.assertEqual(caught.exception.code, "windows_service_request_refused")
        self.assertTrue(caught.exception.service_retired)
        self.assertIs(caught.exception.service_session_owner, owner)
        self.assertTrue(owner.closed)
        with self.assertRaises(ClientError):
            owner.refuse(OTHER)
        self.assertEqual(self.pipe.read_message.call_count, 1)
        self.assertEqual(self.pipe.write_message.call_count, 1)

    def test_read_failure_retires_original_without_prepared_data(self):
        owner = self.owned()
        self.pipe.read_message.side_effect = OSError("fixture read unknown")
        with self.assertRaises(OSError) as caught:
            owner.refuse(ID)
        self.assertTrue(caught.exception.service_retired)
        self.assertIsNone(self.store.load(ID))
        self.assertTrue(owner.closed)

    def test_interrupt_retires_original_and_preserves_cancellation(self):
        owner = self.owned()
        self.pipe.read_message.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt) as caught:
            owner.refuse(ID)
        self.assertTrue(caught.exception.service_retired)
        self.assertTrue(owner.closed)

    def test_close_failure_retains_registry_and_pins_until_original_retry(self):
        owner = self.owned()
        self.pipe.write_message.side_effect = None
        original = self.runtime.close
        pins = self.runtime.pins
        self.runtime.close = Mock(side_effect=OSError("fixture known before-close failure"))
        try:
            with self.assertRaises(ClientError) as caught:
                owner.refuse(ID)
            self.assertFalse(caught.exception.service_retired)
            self.assertIs(caught.exception.runtime_owner, self.runtime)
            self.assertIs(self.runtime.pins, pins)
            self.assertIn(owner, sessions._OWNERS)
            with self.assertRaises(ClientError):
                sessions.ServiceSession(self.store, self.pipe, self.context)
            with self.assertRaises(ClientError):
                owner.refuse(OTHER)
            self.runtime.close = Mock(return_value=None)
            with self.assertRaises(ClientError):
                owner.close()  # A returned close without original flags is not retirement.
            self.assertFalse(owner.closed)
            self.assertIs(self.runtime.pins, pins)
        finally:
            self.runtime.close = original
        owner.close()
        self.assertTrue(owner.closed)
        self.assertFalse(sessions._OWNERS)

    def test_substituted_or_missing_live_pending_target_is_never_closed(self):
        owner = self.owned()
        for name in ("_pending_child", "_pending_channel"):
            for foreign in (object(), None):
                with patch.object(self.runtime, name, foreign):
                    with self.assertRaises(ClientError):
                        owner.close()
                    self.runtime.close.assert_not_called()
                    self.assertIn(owner, sessions._OWNERS)
        owner.close()
        self.assertTrue(owner.closed)

    def test_single_thread_and_reentry_guards_do_not_consume(self):
        owner = self.owned()
        with patch("maskproxy_device.vpn_process.single_threaded", return_value=False):
            with self.assertRaises(ClientError):
                owner.refuse(ID)
            with self.assertRaises(ClientError):
                owner.close()
        self.pipe.read_message.assert_not_called()
        owner.close()

    def test_unexpected_denial_return_still_stops_original(self):
        owner = self.owned()
        with patch.object(self.store, "reject_next", return_value=None):
            with self.assertRaises(ClientError) as caught:
                owner.refuse(ID)
        self.assertTrue(caught.exception.service_retired)
        self.assertEqual(caught.exception.code, "windows_service_session_unavailable")
        self.assertTrue(owner.closed)


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit approved native context required")
class NativeTransport(unittest.TestCase):
    """Real Python/pipe/DPAPI fixture; OpenVPN approval metadata is a stand-in."""

    def setUp(self):
        self.root = private_directory(
            Path(tempfile.gettempdir()) / ("service-transport-" + uuid.uuid4().hex), create=True
        )  # Retain native fixture records, including injected unknown outcomes.
        self.store = module.ServiceTranscript.open(self.root, create=True)

    def launch(self, *, raw=None):
        import test_windows_message_pipe as helper
        from maskproxy_device.vpn_runtime import ApprovedRuntime
        from maskproxy_device.vpn_runtime_windows import PinnedPath

        raw = frames.wire() if raw is None else raw
        expected = module.wire.encode_ack(module.decode_request(frames.wire()), 50)
        script = helper.SYNC_HELPER
        for old, new in (
            ("raw=b'fixture-request'", "raw=" + repr(raw)),
            ("b'fixture-ack'", repr(expected)),
        ):
            self.assertEqual(script.count(old), 1)
            script = script.replace(old, new)
        with patch.object(helper, "SYNC_HELPER", script):
            pipe, child = helper.NativeChildLaunch.launch(self, start_suspended=True)
        runtime = ApprovedRuntime.__new__(ApprovedRuntime)  # Explicit approval stand-in.
        runtime.closed = runtime.closing = False
        runtime.descriptor, runtime.pins = None, []
        runtime._pending_child = runtime._pending_channel = None
        runtime._executable = Path(sys.executable)
        runtime.sha256 = hashlib.sha256(runtime.executable.read_bytes()).hexdigest()
        runtime.version = "2.7.10"  # Synthetic OpenVPN metadata, NOT this Python's version.
        self.addCleanup(runtime.close)
        pin = PinnedPath.__new__(PinnedPath)
        runtime.pins.append(pin)  # Retain original acquisition even if initialization fails.
        PinnedPath.__init__(
            pin, runtime.executable, size=runtime.executable.stat().st_size, sha256=runtime.sha256
        )
        runtime.retain_windows_child(child, pipe)
        identity = child.observe_identity(runtime.executable)
        child.resume(identity)
        value = context(actual=True)
        value["core"] = identity.as_record()
        value["runtime"] = dict(
            abi=module.wire.ABI, version=runtime.version, core_sha256=runtime.sha256
        )
        child.stdin.write(b"go")
        child.stdin.close()
        return pipe, child, runtime, pin, value

    def close_before_pin(self, child, pipe, runtime, pin):
        original = pin.close

        def close():
            self.assertTrue(child.closed)
            self.assertTrue(pipe.closed)
            original()

        with patch.object(pin, "close", close):
            runtime.close()
        self.assertTrue(runtime.closed and child.closed and pipe.closed)
        self.assertIsNone(pin.handle)

    def receipt(self, kind, child, pipe, runtime, pin, *, ack):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        row = self.store.load(ID)
        value = dict(
            kind=kind,
            native_transport=True,
            openvpn_approval="modeled",
            normal_peer_exit=normal_job_closed(child),
            job_terminated=child.job_terminated,
            job_drained=child.job_drained,
            job_empty_before_close=child.job_empty_before_close,
            child_closed=child.closed,
            pipe_closed=pipe.closed,
            runtime_closed=runtime.closed,
            pin_closed=pin.handle is None,
            local_ack_write_completed=ack,
            record_revision=None if row is None else row.revision,
        )
        with (self.root / "fixture.json").open("xb") as output:
            output.write(module.canonical(value))
            output.flush()
            os.fsync(output.fileno())

    def test_actual_pipe_identity_dpapi_negative_ack_and_normal_original_exit(self):
        import test_windows_message_pipe as helper

        pipe, child, runtime, pin, value = self.launch()
        with self.assertRaises(ClientError) as caught:
            self.store.reject_next(pipe, ID, value)
        error = caught.exception
        self.assertEqual(error.code, "windows_service_request_refused")
        self.assertTrue(error.ack_write_completed)
        self.assertIs(error.runtime_owner, runtime)
        self.assertIs(error.pipe_owner, pipe)
        row = self.store.load(ID)
        self.assertEqual(row.revision, 2)
        self.assertEqual(row.value()["report"]["status"], 50)
        helper.NativeChildLaunch.finish(self, child)  # Exit0 proves fixture read exact ACK50.
        self.assertFalse(runtime.closed)
        self.assertIsNotNone(pin.handle)
        self.close_before_pin(child, pipe, runtime, pin)
        self.assertTrue(self.store.any_pending())
        self.receipt("negative-ack", child, pipe, runtime, pin, ack=True)

    def test_actual_report_commit_with_injected_lost_return_no_ack_and_owned_stop(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        pipe, child, runtime, pin, value = self.launch()
        original = self.store.report

        def lose(record, status):
            original(record, status)
            raise OSError("Injected return loss after actual DPAPI report commit")

        with (
            patch.object(self.store, "report", side_effect=lose),
            patch.object(
                pipe, "write_message", side_effect=AssertionError("No ACK permitted")
            ) as send,
        ):
            with self.assertRaises(OSError) as caught:
                self.store.reject_next(pipe, ID, value)
            send.assert_not_called()
        self.assertFalse(caught.exception.ack_write_completed)
        self.assertIs(caught.exception.runtime_owner, runtime)
        self.assertEqual(caught.exception.service_record.revision, 1)
        self.assertEqual(self.store.load(ID).revision, 2)
        with self.assertRaises(ClientError):
            self.store.reject_next(pipe, OTHER, value)
        self.close_before_pin(child, pipe, runtime, pin)
        self.assertFalse(normal_job_closed(child))  # Explicit forced own-helper fault cleanup.
        self.assertTrue(child.job_terminated and child.job_drained)
        self.assertFalse(child.job_empty_before_close)
        self.receipt("report-return-loss", child, pipe, runtime, pin, ack=False)

    def test_actual_malformed_message_no_record_or_ack_and_original_retirement(self):
        from maskproxy_device.vpn_process_windows import normal_job_closed

        pipe, child, runtime, pin, value = self.launch(raw=b"invalid")
        with patch.object(
            pipe, "write_message", side_effect=AssertionError("No ACK permitted")
        ) as send:
            with self.assertRaises(ClientError) as caught:
                self.store.reject_next(pipe, ID, value)
            send.assert_not_called()
        self.assertIs(caught.exception.pipe_owner, pipe)
        self.assertIsNone(self.store.load(ID))
        self.assertTrue(pipe._failed and pipe._service_intake_uncertain)
        self.close_before_pin(child, pipe, runtime, pin)
        self.assertFalse(normal_job_closed(child))
        self.assertTrue(child.job_terminated and child.job_drained)
        self.assertFalse(child.job_empty_before_close)
        self.receipt("malformed-frame", child, pipe, runtime, pin, ack=False)

    def test_actual_session_negative_ack_automatically_retires_originals(self):
        pipe, child, runtime, pin, value = self.launch()
        owner = sessions.ServiceSession(self.store, pipe, value)
        self.addCleanup(owner.close)
        original = pin.close

        def close():
            self.assertTrue(child.closed and pipe.closed)
            original()

        with patch.object(pin, "close", close):
            with self.assertRaises(ClientError) as caught:
                owner.refuse(ID)
        self.assertTrue(caught.exception.service_retired)
        self.assertTrue(caught.exception.ack_write_completed)
        self.assertTrue(owner.closed and runtime.closed)
        self.assertFalse(sessions._OWNERS)
        self.receipt("session-negative-ack", child, pipe, runtime, pin, ack=True)

    def test_actual_session_malformed_read_automatically_retires(self):
        pipe, child, runtime, pin, value = self.launch(raw=b"invalid")
        owner = sessions.ServiceSession(self.store, pipe, value)
        self.addCleanup(owner.close)
        with self.assertRaises(ClientError) as caught:
            owner.refuse(ID)
        self.assertTrue(caught.exception.service_retired)
        self.assertTrue(owner.closed and runtime.closed)
        self.assertIsNone(self.store.load(ID))
        self.assertFalse(sessions._OWNERS)
        self.receipt("session-malformed", child, pipe, runtime, pin, ack=False)

    def test_actual_session_known_close_failure_retains_pins_and_original_owner(self):
        pipe, child, runtime, pin, value = self.launch()
        owner = sessions.ServiceSession(self.store, pipe, value)
        self.addCleanup(owner.close)
        with patch.object(child, "close", side_effect=OSError("Injected before child close")):
            with self.assertRaises(ClientError) as caught:
                owner.refuse(ID)
        self.assertFalse(caught.exception.service_retired)
        self.assertIs(caught.exception.service_session_owner, owner)
        self.assertIn(owner, sessions._OWNERS)
        self.assertIsNotNone(pin.handle)
        self.assertFalse(runtime.closed or pipe.closed or child.closed)
        owner.close()  # Explicit original retry after known no-effect test seam is removed.
        self.assertTrue(owner.closed and runtime.closed and pipe.closed and child.closed)
        self.assertIsNone(pin.handle)
        self.assertFalse(sessions._OWNERS)
        self.receipt("session-close-fault", child, pipe, runtime, pin, ack=True)


@unittest.skipIf(os.name == "nt" and not NATIVE, "Explicit private Windows native context required")
class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="service-v2-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.store = module.ServiceTranscript.open(self.root, create=True)

    def prepared(self, operation_id=ID, raw=None):
        return self.store.prepare(
            operation_id, frames.wire() if raw is None else raw, context(actual=True)
        )

    def test_real_committed_order_all_types_reopen_and_old_store_untouched(self):
        old = self.root / "windows-network-operations.sqlite3"
        old.write_bytes(b"opaque historical bytes preserved")
        for number, raw in enumerate(all_frames(), 1):
            identity = f"{number:064x}"
            prepared = self.prepared(identity, raw)
            self.assertEqual(module.ServiceTranscript.open(self.root).load(identity), prepared)
            self.assertTrue(self.store.any_pending())
            with self.assertRaises(ClientError):
                self.store.report(prepared, 0)
            calling = self.store.calling(prepared)
            self.assertEqual(module.ServiceTranscript.open(self.root).load(identity), calling)
            reported = self.store.report(calling, 0)
            self.assertEqual(reported.revision, 2)
            self.assertTrue(self.store.any_pending())
            with patch.object(self.store, "_save", side_effect=AssertionError("Replay wrote")):
                self.assertEqual(self.store.report(calling, 0), reported)
                self.assertEqual(self.prepared(identity, raw), reported)
            self.assertEqual(old.read_bytes(), b"opaque historical bytes preserved")
        with self.store._connection() as connection:
            self.assertEqual(connection.execute("PRAGMA synchronous").fetchone(), (2,))
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone(), ("delete",))

    def test_unknown_or_incomplete_blocks_new_identity_no_second_call(self):
        prepared = self.prepared()
        with self.assertRaises(ClientError):
            self.prepared(OTHER)
        calling = self.store.calling(prepared)
        for expected in (prepared, calling):
            with self.assertRaises(ClientError):
                self.store.calling(expected)
        reported = self.store.report(calling, None)
        self.assertIsNone(reported.value()["report"]["candidate_ack"])
        self.assertEqual(self.store.report(calling, None), reported)
        with self.assertRaises(ClientError):
            self.store.report(calling, 0)
        reopened = module.ServiceTranscript.open(self.root)
        self.assertTrue(reopened.any_pending())
        with self.assertRaises(ClientError):
            reopened.prepare(OTHER, frames.wire(), context(actual=True))

    def test_changed_begin_or_result_replay_and_stale_owner_refuse(self):
        prepared = self.prepared()
        changed_bytes = bytearray(frames.wire())
        changed_bytes[4] = 1  # Ignored C padding; decoded semantics are equal.
        self.assertEqual(
            module.decode_request(bytes(changed_bytes)), module.decode_request(frames.wire())
        )
        with self.assertRaises(ClientError):
            self.prepared(ID, bytes(changed_bytes))
        with self.assertRaises(ClientError):
            self.prepared(ID, frames.wire(kind=4))
        changed = context(actual=True)
        changed["channel_token"] = "ff" * 16
        with self.assertRaises(ClientError):
            self.store.prepare(ID, frames.wire(), changed)
        calling = self.store.calling(prepared)
        reported = self.store.report(calling, 5)
        with self.assertRaises(ClientError):
            self.store.report(calling, 0)
        with patch.object(module, "process_identity", return_value={}):
            with self.assertRaises(ClientError):
                self.store.report(calling, 5)
        self.assertEqual(self.store.load(ID), reported)

    def test_two_callers_claim_once_and_identical_reports_replay(self):
        prepared = self.prepared()

        def claim(_):
            try:
                return self.store.calling(prepared)
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(claim, range(2)))
        self.assertEqual(sum(item is not None for item in claims), 1)
        calling = next(item for item in claims if item is not None)
        with ThreadPoolExecutor(max_workers=2) as pool:
            reports = list(pool.map(lambda _: self.store.report(calling, 0), range(2)))
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0].revision, 2)

    def test_changed_concurrent_report_has_one_winner(self):
        calling = self.store.calling(self.prepared())

        def report(status):
            try:
                return self.store.report(calling, status)
            except ClientError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            reports = list(pool.map(report, (0, 5)))
        self.assertEqual(sum(item is not None for item in reports), 1)

    def test_failure_before_commit_rolls_back_and_lost_commit_never_reissues_call(self):
        prepared = self.prepared()
        original = self.store._save

        def fail_after_sql(*args, **kwargs):
            original(*args, **kwargs)
            raise OSError("synthetic precommit storage failure")

        with patch.object(self.store, "_save", side_effect=fail_after_sql):
            with self.assertRaises(ClientError):
                self.store.calling(prepared)
        self.assertEqual(self.store.load(ID), prepared)
        original_connection = self.store._connection

        @contextmanager
        def lose_commit_return():
            with original_connection() as connection:
                yield connection
            raise OSError("synthetic lost return after actual commit")

        with patch.object(self.store, "_connection", lose_commit_return):
            with self.assertRaises(OSError):
                self.store.calling(prepared)
        self.assertEqual(self.store.load(ID).revision, 1)
        with self.assertRaises(ClientError):
            self.store.calling(prepared)
        with self.assertRaises(ClientError):
            self.prepared(OTHER)

    def test_result_commit_loss_exact_replay_and_corrupt_blob_refusal(self):
        calling = self.store.calling(self.prepared())
        original_connection = self.store._connection

        @contextmanager
        def lose_commit_return():
            with original_connection() as connection:
                yield connection
            raise OSError("synthetic lost reported commit return")

        with patch.object(self.store, "_connection", lose_commit_return):
            with self.assertRaises(OSError):
                self.store.report(calling, 0)
        saved = self.store.load(ID)
        with patch.object(self.store, "_save", side_effect=AssertionError("Replay wrote")):
            self.assertEqual(self.store.report(calling, 0), saved)
        with self.store._connection() as connection:
            connection.execute("UPDATE profiles SET payload=? WHERE identity=?", (b"bad", ID))
        for action in (
            lambda: self.store.load(ID),
            self.store.any_pending,
            lambda: self.prepared(OTHER),
            lambda: self.store.report(calling, 0),
        ):
            with self.assertRaises(ClientError):
                action()

    def test_original_private_blob_protected_and_capacity_refuses(self):
        prepared = self.prepared()
        with self.store._connection() as connection:
            raw = connection.execute("SELECT payload FROM profiles").fetchone()[0]
        if os.name == "nt":
            self.assertNotIn(prepared.value()["wire"].encode(), raw)
            self.assertNotIn(b"channel_token", raw)
        self.store.report(self.store.calling(prepared), 0)
        with self.store._connection() as connection:
            for index in range(1, 128):
                identity = f"{index:064x}"
                self.store._save(
                    connection,
                    module._payload(identity, 2, payload(revision=2, identity=identity)),
                    insert=True,
                )
        with self.assertRaises(ClientError) as error:
            self.prepared(OTHER)
        self.assertEqual(error.exception.code, "service_transcript_capacity")

    def test_actual_owned_crash_leaves_calling_other_creator_cannot_report(self):
        target = self.root / "crash"
        source = str(Path(__file__).resolve().parent)
        code = (
            "import sys,os;sys.path.insert(0," + repr(source) + ");"
            "import test_windows_service_transcript as t;"
            "r=t.private_directory(t.Path(" + repr(str(target)) + "),create=True);"
            "s=t.module.ServiceTranscript.open(r,create=True);"
            "e=s.prepare(t.ID,t.frames.wire(),t.context(actual=True));s.calling(e);os._exit(73)"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            cwd=self.root,
            check=False,
        )
        self.assertEqual(result.returncode, 73, result.stderr.decode(errors="replace"))
        store = module.ServiceTranscript.open(target)
        calling = store.load(ID)
        self.assertEqual(calling.revision, 1)
        self.assertTrue(store.any_pending())
        with self.assertRaises(ClientError) as error:
            store.report(calling, 0)
        self.assertEqual(error.exception.code, "service_transcript_owner_changed")
        with self.assertRaises(ClientError):
            store.prepare(OTHER, frames.wire(), context(actual=True))


if __name__ == "__main__":
    unittest.main()
