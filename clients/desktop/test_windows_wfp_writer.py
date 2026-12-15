"""Original writer/commit fault models; native BFE and SQLite are separate fixtures."""

import gc
import json
import os
import threading
import unittest
import weakref
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_windows_wfp_journal as fixture
from maskproxy_device import windows_wfp_journal as journal
from maskproxy_device import windows_wfp_writer as module
from maskproxy_device.errors import ClientError
from maskproxy_device.windows_interface_ids import Guid


class Engine:
    def __init__(self):
        self._phase = "ready"
        self._session = SimpleNamespace(sessionKey=Guid.from_buffer_copy(bytes.fromhex("b" * 32)))


class Models(unittest.TestCase):
    def setUp(self):
        self.process = fixture.actor()
        self.owners, self.native = {}, {}
        self.records, self.faults, self.connections = {}, {}, 0
        self.adds = self.closes = 0
        self.owner_error = self.add_error = None
        outer = self

        class Owner:
            def __init__(self):
                self.closed = self.engine_close_confirmed = self.close_uncertain = False
                self._phase = "prepared"
                self.intent = fixture.intent(outer.process, "a" * 32)
                if outer.owner_error is not None:
                    raise outer.owner_error

            def add(self):
                outer.adds += 1
                self._phase = "ready"
                outer.native[self] = (object(), Engine())
                if outer.add_error is not None:
                    raise outer.add_error

            def close(self):
                if self.closed:
                    return
                if self.close_uncertain:
                    raise ClientError("unknown_close", "Original native close remains unknown.")
                if self in outer.native:
                    outer.closes += 1
                    if getattr(self, "close_error", None) is not None:
                        self.close_uncertain = True
                        raise self.close_error
                    self.engine_close_confirmed = True
                    del outer.native[self]
                self.closed = True

        self.Owner = Owner
        self.store = journal.WfpJournal.__new__(journal.WfpJournal)

        @contextmanager
        def connection():
            self.connections += 1
            number = self.connections
            fault = self.faults.get(number)
            before = self.records.copy()
            if fault is not None and fault[0] == "before":
                raise fault[1]
            try:
                yield object()
            except BaseException:
                self.records.clear()
                self.records.update(before)
                raise
            if fault is not None:
                if fault[0] == "rollback":
                    self.records.clear()
                    self.records.update(before)
                raise fault[1]

        def save(_connection, value, identity, *, insert=False):
            if insert and identity in self.records:
                raise AssertionError("Unexpected duplicate model insert")
            result = journal._entry(identity, value["revision"], value)
            self.records[identity] = result
            return result

        self.store._connection = connection
        self.store._rows = lambda _connection: tuple(self.records.values())
        self.store._save = save
        for target, name, value in (
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
            (module, "_OWNERS", self.owners),
            (
                module,
                "_identity",
                Mock(return_value=json.dumps(self.process, sort_keys=True).encode()),
            ),
            (module, "WfpSession", Engine),
            (module.sublayer, "DynamicWfpSublayer", Owner),
            (module.sublayer, "_OWNERS", self.native),
            (journal, "process_identity", Mock(return_value=self.process)),
            (journal.WfpJournal, "open", Mock(return_value=self.store)),
        ):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def failed(self, action, kind=BaseException):
        with self.assertRaises(kind) as caught:
            action()
        owner = caught.exception.wfp_writer_owner
        self.assertIs(owner._failure, caught.exception)
        return owner

    def start(self):
        return module.DurableWfpSublayer("fixture-root")

    def test_retained_mode_refuses_legacy_before_preparing_native_owner(self):
        with (
            patch.object(module.WfpHistory, "open", side_effect=ClientError("legacy", "Retained")),
            patch.object(module.sublayer, "DynamicWfpSublayer", Mock()) as prepare,
        ):
            owner = self.failed(lambda: module.DurableWfpSublayer("fixture-root", retained=True))
        prepare.assert_not_called()
        self.assertEqual(self.adds, 0)
        self.assertFalse(owner.ready)

    def test_retained_mode_requires_exact_bool_before_any_new_owner(self):
        for value in (1, 0, None, "yes"):
            with self.subTest(value=value), self.assertRaises(ClientError):
                module.DurableWfpSublayer("fixture-root", retained=value)
        self.assertFalse(self.owners)
        self.assertEqual(self.adds, 0)

    def test_success_requires_committed_report_then_positive_close_and_data(self):
        owner = self.start()
        self.assertTrue(owner.ready)
        self.assertEqual(owner.entry.value()["phase"], "active")
        self.assertEqual(self.adds, 1)
        self.assertEqual(owner.key_le_hex, "a" * 32)
        owner.close()
        self.assertTrue(owner.closed and owner.resources_retired and owner.durable_closed)
        self.assertTrue(owner.engine_close_confirmed)
        self.assertEqual(owner.entry.value()["phase"], "closed")
        self.assertEqual(self.closes, 1)
        owner.close()
        self.assertEqual((self.adds, self.closes), (1, 1))
        self.assertFalse(self.owners)

    def test_begin_failures_before_or_after_commit_never_reach_add(self):
        for kind in ("before", "rollback", "lost_ack"):
            with self.subTest(kind=kind):
                self.connections = 0
                self.records.clear()
                self.faults = {1: (kind, OSError("Intent commit uncertain"))}
                owner = self.failed(self.start, OSError)
                self.assertEqual(self.adds, 0)
                self.assertTrue(owner.closed and owner.resources_retired and owner.durable_closed)
                self.assertFalse(owner.engine_close_confirmed)
                self.assertEqual(owner.entry.value()["phase"], "closed")
                self.assertIsNone(owner.entry.value()["report"])

    def test_report_commit_failure_replays_only_data_and_cleans_original(self):
        for kind in ("before", "rollback", "lost_ack"):
            with self.subTest(kind=kind):
                self.connections = self.adds = self.closes = 0
                self.records.clear()
                self.faults = {2: (kind, OSError("Report acknowledgement uncertain"))}
                owner = self.failed(self.start, OSError)
                self.assertEqual((self.adds, self.closes), (1, 1))
                self.assertTrue(owner.closed and owner.durable_closed)
                self.assertEqual(owner.entry.value()["report"]["status"], 0)

    def test_closing_commit_failure_still_retires_engine_and_retains_pending(self):
        owner = self.start()
        self.faults = {4: ("before", OSError("Closing intent unavailable"))}
        self.failed(owner.close, OSError)
        self.assertTrue(owner.resources_retired and owner.engine_close_confirmed)
        self.assertFalse(owner.closed or owner.durable_closed)
        self.assertEqual(owner.entry.value()["phase"], "active")
        self.assertIn(owner, self.owners)
        owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual((self.adds, self.closes), (1, 1))

    def test_closed_commit_lost_ack_replays_data_without_native_close(self):
        owner = self.start()
        self.faults = {5: ("lost_ack", OSError("Closed acknowledgement lost"))}
        self.failed(owner.close, OSError)
        self.assertFalse(owner.closed)
        self.assertTrue(owner.resources_retired)
        self.assertEqual(next(iter(self.records.values())).value()["phase"], "closed")
        owner.close()
        self.assertTrue(owner.closed and owner.durable_closed)
        self.assertEqual((self.adds, self.closes), (1, 1))

    def test_uncertain_add_never_reported_zero_and_original_cleanup_closes_history(self):
        self.add_error = OSError("Native Add outcome unknown")
        owner = self.failed(self.start, OSError)
        self.assertTrue(owner.closed and owner.engine_close_confirmed)
        self.assertIsNone(owner.entry.value()["report"])
        self.assertEqual((self.adds, self.closes), (1, 1))

    def test_uncertain_native_close_is_retained_without_native_retry(self):
        owner = self.start()
        binding = self.owners[owner]
        binding.owner.close_error = OSError("Native close outcome unknown")
        self.failed(owner.close)
        self.assertFalse(owner.resources_retired or owner.closed)
        self.failed(owner.close)
        self.assertEqual(self.closes, 1)
        self.assertIn(owner, self.owners)

    def test_first_nested_error_survives_later_diagnostics_and_gc(self):
        class NativeOwner:
            pass

        native = NativeOwner()
        ref = weakref.ref(native)
        error = OSError("Commit resource unknown")
        error.native_owner = native
        owner = self.start()
        self.faults = {4: ("before", error), 6: ("before", OSError("Later diagnostic"))}
        self.failed(owner.close)
        self.failed(owner.close)
        self.assertIs(owner._resource_failure, error)
        self.faults.clear()
        del error, native
        gc.collect()
        self.assertIsNotNone(ref())
        self.assertIn(owner, self.owners)
        owner.close()

    def test_reinit_subclass_saved_entry_and_replacement_refuse_before_add(self):
        owner = self.start()
        for action in (lambda: owner.__init__("other"), self.start):
            with self.assertRaises(ClientError):
                action()

        class Other(module.DurableWfpSublayer):
            pass

        with self.assertRaises(ClientError):
            Other("fixture-root")
        with self.assertRaises(TypeError):
            module.DurableWfpSublayer("fixture-root", owner.entry)
        self.assertEqual(self.adds, 1)
        owner.close()

    def test_foreign_thread_or_process_cannot_close_original(self):
        owner = self.start()
        errors = []

        def attempt():
            try:
                owner.close()
            except ClientError:
                errors.append(True)

        thread = threading.Thread(target=attempt)
        thread.start()
        thread.join()
        self.assertEqual(errors, [True])
        with patch.object(module.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaises(ClientError):
                owner.close()
        self.assertEqual(self.closes, 0)
        owner.close()

    def test_stale_attributes_cannot_replace_global_original_bindings(self):
        owner = self.start()
        original = self.owners[owner]
        owner._owner = owner._journal = owner._binding_value = object()
        owner.close()
        self.assertTrue(original.owner.closed)
        self.assertEqual(self.closes, 1)

    def test_interruption_after_report_keeps_original_and_can_finish_data(self):
        @contextmanager
        def interrupted():
            yield
            raise KeyboardInterrupt

        with patch.object(module, "defer_worker_interrupt", interrupted):
            owner = self.failed(self.start, KeyboardInterrupt)
        self.assertTrue(owner.resources_retired)
        self.assertFalse(owner.closed)
        owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual((self.adds, self.closes), (1, 1))


if __name__ == "__main__":
    unittest.main()
