"""Real SQLite and original native logic with explicit Win32/identity substitutes."""

import copy
import gc
import json
import os
import threading
import unittest
import weakref
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

import test_windows_udp_filter_journal as storage_tests
import test_windows_wfp_udp_filter as native_tests
from maskproxy_device import windows_udp_filter_journal as journal
from maskproxy_device import windows_wfp_udp_writer as module
from maskproxy_device.errors import ClientError


class PhaseConnection(storage_tests.Connection):
    """Inject once before/after actual commit of the selected durable revision."""

    def __init__(self, original, fault):
        super().__init__(original)
        self.fault, self.revision = fault, None

    def execute(self, sql, *args):
        if sql.startswith("INSERT INTO profiles"):
            self.revision = args[0][1]
        elif sql.startswith("UPDATE profiles SET revision"):
            self.revision = args[0][0]
        return self.original.execute(sql, *args)

    def commit(self):
        if self.revision == self.fault["revision"] and not self.fault["used"]:
            self.fault["used"] = True
            if self.fault["when"] == "before":
                raise OSError("Fixture before actual commit")
            self.original.commit()
            raise OSError("Fixture after actual commit")
        self.original.commit()


class Models(unittest.TestCase):
    def setUp(self):
        self.sql = storage_tests.StorageTests()
        self.sql.setUp()
        self.addCleanup(self.sql.doCleanups)
        self.addCleanup(self.sql.tearDown)
        self.native = native_tests.Models()
        self.native.setUp()
        self.addCleanup(self.native.doCleanups)
        self.owners = {}
        for target, name, value in (
            (module, "_OWNERS", self.owners),
            (module, "os", SimpleNamespace(name="nt", getpid=os.getpid)),
        ):
            context = patch.object(target, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.candidate = self.native.candidate()

    def prepare(self):
        return module.DurableUdpBlock(self.sql.root, self.candidate, b"opaque-app-id")

    def live(self):
        result = self.prepare()
        result.add()
        return result

    def fault(self, revision, when):
        state = dict(revision=revision, when=when, used=False)
        original = journal.sqlite3.connect
        context = patch.object(
            journal.sqlite3,
            "connect",
            side_effect=lambda *a, **kw: PhaseConnection(original(*a, **kw), state),
        )
        return context, state

    def test_prepare_commits_calling_without_wfp_or_ready(self):
        writer = self.prepare()
        self.assertFalse(writer.ready)
        self.assertEqual(writer.entry.revision, 0)
        self.assertEqual(self.sql.store.snapshot(), (writer.entry,))
        self.native.loader.assert_not_called()
        self.native.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        writer.close()
        self.assertTrue(writer.closed and writer.resources_retired and writer.durable_closed)
        self.assertTrue(writer.never_started)
        self.assertFalse(writer.engine_close_confirmed)
        self.assertEqual(
            writer.entry.value()["closure"],
            dict(original_closed=True, engine_close_confirmed=False, engine_open_attempted=False),
        )
        self.native.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_real_calling_row_exists_before_sub_and_filter_calls(self):
        original_sub = self.native.sub_add
        original_filter = self.native.filter_add

        def sub(*args):
            self.assertEqual(self.sql.store.snapshot()[0].revision, 0)
            return original_sub(*args)

        def filter_add(*args):
            self.assertEqual(self.sql.store.snapshot()[0].revision, 0)
            return original_filter(*args)

        self.native.api.FwpmSubLayerAdd0.side_effect = sub
        self.native.api.FwpmFilterAdd0.side_effect = filter_add
        writer = self.live()
        self.assertTrue(writer.ready)
        self.assertEqual(writer.entry.revision, 1)
        writer.close()

    def test_success_idempotent_add_and_close_never_repeat_native_effects(self):
        writer = self.live()
        active = writer.entry
        self.assertEqual(writer.add(), active)
        self.assertEqual(writer.entry, active)
        writer.close()
        closed = writer.entry
        writer.close()
        self.assertEqual(writer.entry, closed)
        self.assertTrue(writer.engine_close_confirmed)
        self.assertFalse(writer.never_started)
        self.assertEqual(
            closed.value()["closure"], dict(original_closed=True, engine_close_confirmed=True)
        )
        self.native.api.FwpmFilterAdd0.assert_called_once()
        self.native.api.FwpmSubLayerAdd0.assert_called_once()
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()
        self.assertFalse(self.owners)

    def test_before_after_calling_commit_fault_recovers_only_unstarted_data(self):
        for when in ("before", "after"):
            context, state = self.fault(0, when)
            with context, self.assertRaises(OSError) as raised:
                self.prepare()
            writer = raised.exception.wfp_udp_writer_owner
            self.assertTrue(state["used"])
            self.assertTrue(writer.closed and writer.never_started)
            self.assertFalse(writer.engine_close_confirmed)
            self.assertEqual(writer.entry.revision, 3)
            self.assertIsNone(writer.entry.value()["report"])
            self.native.api.FwpmFilterAdd0.assert_not_called()
            self.native.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.assertEqual(len(self.sql.store.snapshot()), 2)

    def test_before_after_applied_commit_fault_replays_cached_report_without_new_add(self):
        for when in ("before", "after"):
            writer = self.prepare()
            context, state = self.fault(1, when)
            with context, self.assertRaises(OSError) as raised:
                writer.add()
            self.assertIs(raised.exception.wfp_udp_writer_owner, writer)
            self.assertTrue(state["used"])
            self.assertTrue(writer.closed and writer.resources_retired and writer.durable_closed)
            self.assertFalse(writer.ready)
            self.assertEqual(writer.entry.revision, 3)
            self.assertEqual(writer.entry.value()["report"]["filter_id"], 987)
            writer.close()
        self.assertEqual(self.native.api.FwpmFilterAdd0.call_count, 2)
        self.assertEqual(self.native.base.api.fwp.FwpmEngineClose0.call_count, 2)

    def test_before_after_closing_and_closed_commit_faults_allow_data_replay_only(self):
        for revision in (2, 3):
            for when in ("before", "after"):
                writer = self.live()
                context, state = self.fault(revision, when)
                before = self.native.base.api.fwp.FwpmEngineClose0.call_count
                with context, self.assertRaises(OSError):
                    writer.close()
                self.assertTrue(state["used"])
                self.assertTrue(writer.resources_retired)
                self.assertFalse(writer.closed)
                self.assertEqual(self.native.base.api.fwp.FwpmEngineClose0.call_count, before + 1)
                writer.close()
                self.assertTrue(writer.closed and writer.durable_closed)
                self.assertEqual(writer.entry.revision, 3)
                self.assertEqual(self.native.base.api.fwp.FwpmEngineClose0.call_count, before + 1)
        self.assertEqual(self.native.api.FwpmFilterAdd0.call_count, 4)

    def test_sub_add_failure_closes_actual_original_engine_without_report(self):
        writer = self.prepare()
        self.native.api.FwpmSubLayerAdd0.side_effect = OSError("Sub operation unknown")
        with self.assertRaises(OSError):
            writer.add()
        self.assertTrue(writer.closed and writer.engine_close_confirmed)
        self.assertFalse(writer.never_started)
        self.assertIsNone(writer.entry.value()["report"])
        self.native.api.FwpmFilterAdd0.assert_not_called()
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_loader_failure_is_proven_unstarted_without_any_engine_rpc(self):
        writer = self.prepare()
        self.native.loader.side_effect = OSError("No engine was constructed")
        with self.assertRaises(OSError):
            writer.add()
        self.assertTrue(writer.closed and writer.never_started)
        self.assertFalse(writer.engine_close_confirmed)
        self.assertIsNone(writer.entry.value()["report"])
        self.native.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.native.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_empty_refused_session_completes_as_unstarted_without_fake_engine_close(self):
        writer = self.prepare()

        def token(*args):
            args[-1]._obj.value = 456
            return 1

        self.native.base.api.security.OpenThreadToken.side_effect = token
        with self.assertRaises(ClientError):
            writer.add()
        self.assertTrue(writer.closed and writer.never_started)
        self.assertFalse(writer.engine_close_confirmed)
        self.assertIs(writer.entry.value()["closure"]["engine_open_attempted"], False)
        self.native.base.api.fwp.FwpmEngineOpen0.assert_not_called()
        self.native.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_unknown_engine_open_cannot_complete_unstarted_or_retry_close(self):
        writer = self.prepare()
        self.native.base.api.fwp.FwpmEngineOpen0.side_effect = OSError("Open RPC unknown")
        with self.assertRaises(OSError):
            writer.add()
        self.assertFalse(writer.closed or writer.resources_retired or writer.never_started)
        self.assertEqual(self.sql.store.snapshot()[0].value()["phase"], "closing")
        for _ in range(2):
            with self.assertRaises(ClientError):
                writer.close()
        self.native.base.api.fwp.FwpmEngineOpen0.assert_called_once()
        self.native.base.api.fwp.FwpmEngineClose0.assert_not_called()
        self.assertIn(writer, self.owners)

    def test_unknown_native_close_retains_original_owner_and_refuses_new_writer(self):
        writer = self.live()
        binding = self.owners[writer]
        original = binding.owner
        self.native.base.api.fwp.FwpmEngineClose0.return_value = 5
        with self.assertRaises(ClientError):
            writer.close()
        for _ in range(2):
            with self.assertRaises(ClientError):
                writer.close()
        with self.assertRaises(ClientError):
            self.prepare()
        self.assertIs(self.owners[writer].owner, original)
        self.assertFalse(writer.resources_retired or writer.durable_closed or writer.never_started)
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_interrupted_native_close_retains_first_error_and_original_after_gc(self):
        writer = self.live()
        self.native.base.api.fwp.FwpmEngineClose0.side_effect = KeyboardInterrupt("Original close")
        ref = weakref.ref(writer)
        with self.assertRaises(KeyboardInterrupt) as raised:
            writer.close()
        original_error = raised.exception
        del raised, writer
        gc.collect()
        writer = ref()
        self.assertIsNotNone(writer)
        with self.assertRaises(ClientError):
            writer.close()
        self.assertIs(writer._first_error, original_error)
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_known_closed_then_interrupt_allows_only_data_completion(self):
        writer = self.live()
        original_close = module.primitive.DynamicUdpBlock.close
        count = []

        def interrupted(owner):
            count.append(owner)
            original_close(owner)
            raise KeyboardInterrupt("After known original retirement")

        with patch.object(module.primitive.DynamicUdpBlock, "close", interrupted):
            with self.assertRaises(KeyboardInterrupt):
                writer.close()
            writer.close()
        self.assertTrue(writer.closed and writer.durable_closed)
        self.assertEqual(len(count), 1)
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_closed_lookalike_binding_cannot_authorize_completion(self):
        writer = self.live()
        original_close = module.primitive.DynamicUdpBlock.close

        def substitute(owner):
            original_close(owner)
            owner._retired = replace(owner._retired)

        with patch.object(module.primitive.DynamicUdpBlock, "close", substitute):
            with self.assertRaises(ClientError):
                writer.close()
        self.assertFalse(writer.closed or writer.durable_closed or writer.never_started)
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_missing_engine_close_flag_is_not_unstarted_if_original_engine_existed(self):
        writer = self.live()
        original_close = module.primitive.DynamicUdpBlock.close

        def false_flag(owner):
            original_close(owner)
            owner.engine_close_confirmed = False

        with patch.object(module.primitive.DynamicUdpBlock, "close", false_flag):
            with self.assertRaises(ClientError):
                writer.close()
        self.assertFalse(writer.closed or writer.never_started)
        self.assertIsNone(self.sql.store.snapshot()[0].value()["closure"])

    def test_first_false_error_survives_later_native_cleanup_error(self):
        class FalseError(OSError):
            def __bool__(self):
                return False

        writer = self.prepare()
        error = FalseError("Original Add result")
        self.native.api.FwpmFilterAdd0.side_effect = error
        self.native.base.api.fwp.FwpmEngineClose0.return_value = 5
        with self.assertRaises(FalseError) as raised:
            writer.add()
        self.assertIs(raised.exception, error)
        with self.assertRaises(ClientError):
            writer.close()
        self.assertIs(writer._first_error, error)
        self.assertTrue(hasattr(error, "cleanup_error"))
        self.native.api.FwpmFilterAdd0.assert_called_once()
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_foreign_actor_pending_history_is_preserved_without_add(self):
        current_actor = copy.deepcopy(self.sql.actor)
        self.sql.actor["start"] = "999999"
        value = json.loads(storage_tests.intent())
        value["process"] = copy.deepcopy(self.sql.actor)
        pending = self.sql.store.begin(journal.canonical(value))
        self.sql.actor = current_actor
        before = self.sql.store.path.read_bytes()
        with self.assertRaises(ClientError) as raised:
            self.prepare()
        writer = raised.exception.wfp_udp_writer_owner
        self.assertTrue(writer.resources_retired)
        self.assertFalse(writer.closed or writer.durable_closed)
        self.assertEqual(self.sql.store.path.read_bytes(), before)
        self.assertEqual(self.sql.store.snapshot(), (pending,))
        self.native.base.api.fwp.FwpmEngineOpen0.assert_not_called()

    def test_pid_and_thread_mismatch_refuse_before_storage_or_native(self):
        writer = self.prepare()
        before = self.sql.store.path.read_bytes()
        with patch.object(module.os, "getpid", return_value=os.getpid() + 1):
            for action in (writer.add, writer.close):
                with self.assertRaises(ClientError):
                    action()
        errors = []

        def foreign():
            for action in (writer.add, writer.close, self.prepare):
                try:
                    action()
                except ClientError:
                    errors.append("refused")

        thread = threading.Thread(target=foreign)
        thread.start()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, ["refused"] * 3)
        self.assertEqual(self.sql.store.path.read_bytes(), before)
        self.native.loader.assert_not_called()
        writer.close()

    def test_identity_failure_blocks_requeries_and_retains_nested_reference(self):
        writer = self.live()
        error = OSError("Original identity reference uncertain")
        native = SimpleNamespace()
        error.reference_owner = native
        with patch.object(module, "_identity", side_effect=error) as query:
            with self.assertRaises(OSError):
                writer.close()
            for action in (writer.add, writer.close):
                with self.assertRaises(ClientError):
                    action()
            query.assert_called_once()
        self.assertIs(writer._resource_errors["identity-uncertain"], error)
        self.assertFalse(writer.closed or writer.resources_retired)
        self.native.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_invalid_input_and_subclass_cannot_allocate_native_owner(self):
        class Other(module.DurableUdpBlock):
            pass

        for value in (None, bytearray(b"x"), b"", b"x" * 65537):
            with self.assertRaises(ClientError):
                module.DurableUdpBlock(self.sql.root, self.candidate, value)
        with self.assertRaises(ClientError):
            Other(self.sql.root, self.candidate, b"x")
        self.assertFalse(self.owners)
        self.native.loader.assert_not_called()

    def test_no_saved_entry_owner_callback_or_extra_argument_can_be_adopted(self):
        writer = self.prepare()
        with self.assertRaises(TypeError):
            writer.add(writer.entry)
        with self.assertRaises(TypeError):
            writer.close(True)
        with self.assertRaises(TypeError):
            module.DurableUdpBlock(self.sql.root, self.candidate, b"x", owner=object())
        writer.close()
        with self.assertRaises(ClientError):
            writer.add()
        self.native.api.FwpmFilterAdd0.assert_not_called()

    def test_connection_close_uncertainty_blocks_storage_replay_but_closes_native_once(self):
        writer = self.live()
        original_connect = journal.sqlite3.connect
        wrappers = []

        def connect(*args, **kwargs):
            wrapper = storage_tests.Connection(
                original_connect(*args, **kwargs), close=OSError("Fixture original close uncertain")
            )
            wrappers.append(wrapper)
            return wrapper

        with patch.object(journal.sqlite3, "connect", side_effect=connect):
            with self.assertRaises(OSError):
                writer.close()
            with self.assertRaises(ClientError):
                writer.close()
        self.assertTrue(writer.resources_retired)
        self.assertFalse(writer.closed or writer.durable_closed)
        self.assertEqual(len(wrappers), 1)
        self.assertEqual(wrappers[0].close_calls, 1)
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()

    def test_later_ready_observation_failure_clears_ready_but_never_removes_policy(self):
        writer = self.live()
        original = OSError("Original primitive identity observation uncertain")
        with patch.object(module.primitive, "_identity", side_effect=original) as query:
            with self.assertRaises(OSError):
                writer.add()
            for action in (writer.add, writer.close):
                with self.assertRaises(ClientError):
                    action()
            query.assert_called_once()
        self.assertFalse(writer.ready or writer.resources_retired or writer.closed)
        self.assertIs(writer._first_error, original)
        self.native.api.FwpmFilterAdd0.assert_called_once()
        self.native.base.api.fwp.FwpmEngineClose0.assert_not_called()

    def test_same_closed_intent_cannot_authorize_new_native_add_or_rewrite_old_closure(self):
        keys = [SimpleNamespace(bytes_le=byte * 16) for byte in (b"a", b"b", b"c", b"a", b"b")]
        with patch.object(module.primitive.uuid, "uuid4", side_effect=keys):
            first = self.live()
            first.close()
            before = self.sql.store.path.read_bytes()
            old = first.entry
            with self.assertRaises(ClientError) as raised:
                self.prepare()
        second = raised.exception.wfp_udp_writer_owner
        self.assertTrue(second.resources_retired)
        self.assertFalse(second.closed or second.durable_closed or second.engine_close_confirmed)
        self.assertEqual(self.sql.store.path.read_bytes(), before)
        self.assertEqual(self.sql.store.snapshot(), (old,))
        self.native.api.FwpmFilterAdd0.assert_called_once()
        self.native.base.api.fwp.FwpmEngineClose0.assert_called_once()


if __name__ == "__main__":
    unittest.main()
