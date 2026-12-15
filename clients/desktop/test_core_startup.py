"""Strict transcript models/private storage and opt-in approved version-only core."""

import copy
import os
import signal
import sqlite3
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from maskproxy_device import core_startup_journal as journal
from maskproxy_device import windows_core_startup as startup
from maskproxy_device.errors import ClientError
from maskproxy_device.private_storage import private_directory
from maskproxy_device.vpn_process_windows import normal_job_closed
from maskproxy_device.vpn_runtime import approved_manifest

NATIVE = "--native" in sys.argv
if NATIVE:
    sys.argv.remove("--native")
CORE = None  # QA assigns an explicit approved context; no environment/PATH fallback.
CONTROLLER = dict(
    pid=42,
    boot="win-system-v1:100",
    start="200",
    owner="S-1-5-21-1",
    executable=r"C:\private\python.exe",
)
CHILD = dict(CONTROLLER, pid=43, start="201", executable=r"C:\private\core\openvpn.exe")
RUNTIME = dict(
    version="2.7.10",
    sha256=approved_manifest()["files"]["openvpn.exe"]["sha256"],
    executable=CHILD["executable"],
)
REPORT = dict(attempted=True, result=1, error=None, receipt=True)


def payload(revision=0):
    return dict(
        v=1,
        revision=revision,
        phase=journal.PHASES[revision],
        token="a" * 32,
        controller=copy.deepcopy(CONTROLLER),
        runtime=copy.deepcopy(RUNTIME),
        command_sha256="b" * 64,
        channel_nonce="c" * 32,
        child=copy.deepcopy(CHILD) if revision else None,
        report=copy.deepcopy(REPORT) if revision == 3 else None,
    )


def safe_temp():
    try:
        private_directory(Path(tempfile.gettempdir()).resolve())
        return True
    except ClientError:
        return False


class Schema(unittest.TestCase):
    def test_exact_phases_and_defensive_copy(self):
        for revision in range(4):
            entry = journal.entry(revision, payload(revision))
            changed = entry.value()
            changed["runtime"]["version"] = "changed"
            self.assertEqual(entry.value(), payload(revision))
            with self.assertRaises((AttributeError, TypeError)):
                entry.revision = 3

    def test_types_ranges_and_phase_mismatch_refuse(self):
        for key, value in (
            ("v", True),
            ("revision", True),
            ("phase", "retired"),
            ("extra", 1),
            ("child", CHILD),
            ("token", "A" * 32),
        ):
            bad = payload()
            bad[key] = value
            with self.subTest(key=key), self.assertRaises(ClientError):
                journal.entry(0, bad)
        for key, value in (
            ("pid", True),
            ("start", str(2**64)),
            ("boot", "a" * 32),
            ("owner", "user"),
            ("executable", r"\\server\share\python.exe"),
        ):
            bad = payload()
            bad["controller"][key] = value
            with self.subTest(key=key), self.assertRaises(ClientError):
                journal.entry(0, bad)

    def test_foreign_child_runtime_and_report_inconsistency_refuse(self):
        for key, value in (
            ("owner", "S-1-5-21-2"),
            ("boot", "win-system-v1:101"),
            ("pid", CONTROLLER["pid"]),
            ("executable", r"C:\other.exe"),
        ):
            bad = payload(1)
            bad["child"][key] = value
            with self.assertRaises(ClientError):
                journal.entry(1, bad)
        for change in (
            dict(attempted=False),
            dict(result=True),
            dict(error=0),
            dict(result=2),
            dict(result=None),
            dict(receipt=1),
        ):
            bad = payload(3)
            bad["report"].update(change)
            with self.assertRaises(ClientError):
                journal.entry(3, bad)
        for value in ("0" * 64, None):
            bad = payload()
            bad["runtime"]["sha256"] = value
            with self.assertRaises(ClientError):
                journal.entry(0, bad)

    def test_strict_json_and_unknown_report_do_not_claim_receipt(self):
        for raw in (b'{"v":1,"v":1}', b'{"n":NaN}', b"[" * 100 + b"]" * 100, b"x" * 16385):
            with self.assertRaises((ClientError, ValueError, RecursionError)):
                journal.decode_json(raw, limit=journal.LIMIT)
        value = payload(3)
        value["report"] = dict(attempted=True, result=None, error=None, receipt=False)
        self.assertFalse(journal.entry(3, value).value()["report"]["receipt"])
        value["report"] = dict(attempted=False, result=None, error=None, receipt=False)
        journal.entry(3, value)


class OwnerModels(unittest.TestCase):
    def modeled(self):
        owner = startup.CoreStartup.__new__(startup.CoreStartup)
        owner.closed = owner.closing = owner.attempted = False
        order = []
        for name in ("child", "channel", "runtime"):
            resource = SimpleNamespace(closed=False)

            def close(resource=resource, name=name):
                order.append(name)
                resource.closed = True

            resource.close = Mock(side_effect=close)
            setattr(owner, name, resource)
        startup._OWNERS.add(owner)
        self.addCleanup(lambda: startup._OWNERS.discard(owner))
        return owner, order

    def test_original_child_and_channel_close_before_runtime(self):
        owner, order = self.modeled()
        owner.close()
        owner.close()
        self.assertEqual(order, ["child", "channel", "runtime"])
        self.assertTrue(owner.closed)
        self.assertNotIn(owner, startup._OWNERS)

    def test_unconfirmed_close_retains_exact_owner_and_later_pins(self):
        for name in ("child", "channel", "runtime"):
            owner, order = self.modeled()
            resource = getattr(owner, name)
            original = resource.close
            resource.close = Mock(side_effect=OSError("Injected close failure"))
            with self.assertRaises(OSError) as caught:
                owner.close()
            self.assertIs(caught.exception.startup_owner, owner)
            self.assertIn(owner, startup._OWNERS)
            self.assertFalse(owner.closed)
            self.assertEqual(order, ["child", "channel", "runtime"][: order_index(name)])
            resource.close = original
            owner.close()
            self.assertTrue(owner.closed)

    def test_unconfirmed_resource_flag_cannot_release_pins(self):
        owner, order = self.modeled()
        original = owner.child.close
        owner.child.close = Mock()
        with self.assertRaises(ClientError):
            owner.close()
        self.assertFalse(owner.runtime.closed)
        self.assertEqual(order, [])
        owner.child.close = original
        owner.close()


def order_index(name):
    return ("child", "channel", "runtime").index(name)


class RuntimeBindingModels(unittest.TestCase):
    def graph(self):
        runtime = startup.ApprovedRuntime.__new__(startup.ApprovedRuntime)
        runtime.closed = runtime.closing = False
        runtime.descriptor = runtime._pending_child = runtime._pending_channel = None
        child = startup.NativeWindowsProcess.__new__(startup.NativeWindowsProcess)
        channel = startup.MessagePipe.__new__(startup.MessagePipe)
        child.closed = child.closing = child.resume_attempted = False
        child.suspended = True
        child.handle, child.job, child.primary_thread = 11, 12, 13
        child.auxiliary, child._identity_allocations = [], []
        child.message_pipe, channel._child_owner = channel, child
        channel.closed = channel._failed = False
        channel._for_child = channel._launch_attempted = True
        channel._server, channel._client, channel._pending = 14, None, None
        pin, order = SimpleNamespace(closed=False), []

        def closer(value, label):
            def close():
                order.append(label)
                value.closed = True

            return close

        child.close = Mock(side_effect=closer(child, "child"))
        channel.close = Mock(side_effect=closer(channel, "channel"))
        pin.close = Mock(side_effect=closer(pin, "pin"))
        runtime.pins = [pin]
        return runtime, child, channel, pin, order

    def test_strict_original_binding_refuses_wrong_or_uncertain_resources(self):
        for name, value in (
            ("closed", True),
            ("closing", True),
            ("suspended", False),
            ("resume_attempted", True),
            ("handle", None),
            ("primary_thread", None),
            ("auxiliary", [1]),
            ("_identity_allocations", [1]),
        ):
            runtime, child, channel, _, _ = self.graph()
            setattr(child, name, value)
            with self.assertRaises(ClientError):
                runtime.retain_windows_child(child, channel)
            self.assertIsNone(runtime._pending_child)
        for name, value in (
            ("_child_owner", None),
            ("_client", 15),
            ("_pending", object()),
            ("_for_child", False),
            ("_launch_attempted", False),
            ("_failed", True),
        ):
            runtime, child, channel, _, _ = self.graph()
            setattr(channel, name, value)
            with self.assertRaises(ClientError):
                runtime.retain_windows_child(child, channel)
            self.assertIsNone(runtime._pending_channel)
        runtime, child, channel, _, _ = self.graph()
        for left, right in ((object(), channel), (child, object())):
            with self.assertRaises(ClientError):
                runtime.retain_windows_child(left, right)

    def test_association_is_single_use_and_cannot_move_between_contexts(self):
        runtime, child, channel, pin, order = self.graph()
        runtime.retain_windows_child(child, channel)
        self.assertIs(runtime._pending_child, child)
        self.assertIs(runtime._pending_channel, channel)
        self.assertIs(child._approved_runtime_owner, runtime)
        other, replacement, replacement_channel, _, _ = self.graph()
        for target, left, right in (
            (runtime, child, channel),
            (runtime, replacement, replacement_channel),
            (other, child, channel),
        ):
            with self.assertRaises(ClientError):
                target.retain_windows_child(left, right)
        runtime.close()
        self.assertEqual(order, ["child", "channel", "pin"])
        self.assertTrue(pin.closed and runtime.closed)
        other.close()

    def test_direct_close_failure_stops_before_pins_and_retries_original(self):
        for failing in ("child", "channel"):
            runtime, child, channel, pin, order = self.graph()
            runtime.retain_windows_child(child, channel)
            resource = child if failing == "child" else channel
            original = resource.close
            resource.close = Mock(side_effect=OSError("Injected original close failure"))
            with self.assertRaises(OSError) as caught:
                runtime.close()
            self.assertIs(caught.exception.runtime_owner, runtime)
            self.assertFalse(pin.closed)
            self.assertIs(getattr(runtime, "_pending_" + failing), resource)
            resource.close = original
            runtime.close()
            self.assertEqual(order, ["child", "channel", "pin"])

    def test_supported_interrupt_replays_after_graph_update_before_pins(self):
        runtime, child, channel, pin, order = self.graph()
        runtime.retain_windows_child(child, channel)
        original = child.close

        def interrupt():
            original()
            signal.raise_signal(signal.SIGINT)

        child.close = Mock(side_effect=interrupt)
        with self.assertRaises(KeyboardInterrupt) as caught:
            runtime.close()
        self.assertIs(caught.exception.runtime_owner, runtime)
        self.assertTrue(child.closed and channel.closed)
        self.assertFalse(pin.closed)
        self.assertIsNone(runtime._pending_child)
        self.assertIsNone(runtime._pending_channel)
        runtime.close()
        self.assertEqual(order, ["child", "channel", "pin"])


@unittest.skipUnless(safe_temp(), "Existing temp ancestors unsafe; no ACL repair")
class Storage(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-intent-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.store = journal.CoreStartupJournal.open(self.root, create=True)
        self.actor = patch.object(journal, "process_identity", return_value=CONTROLLER)
        self.actor.start()
        self.addCleanup(self.actor.stop)

    def begin(self, store=None):
        return (store or self.store).begin(RUNTIME, "b" * 64, "c" * 32)

    def calling(self):
        prepared = self.begin()
        attached = self.store.advance(prepared, child=CHILD)
        return self.store.advance(attached)

    def test_full_sync_reopen_and_all_reported_still_pending(self):
        calling = self.calling()
        final = self.store.advance(calling, report=REPORT)
        self.assertEqual(journal.CoreStartupJournal.open(self.root).load(), final)
        with self.store._connection() as connection:
            self.assertEqual(connection.execute("PRAGMA synchronous").fetchone(), (2,))
        with self.assertRaises(ClientError) as caught:
            self.begin()
        self.assertEqual(caught.exception.code, "core_startup_pending")

    def test_exact_replay_and_stale_or_different_report_refuse(self):
        prepared = self.begin()
        attached = self.store.advance(prepared, child=CHILD)
        self.assertEqual(self.store.advance(prepared, child=CHILD), attached)
        calling = self.store.advance(attached)
        self.assertEqual(self.store.advance(attached), calling)
        final = self.store.advance(calling, report=REPORT)
        self.assertEqual(self.store.advance(calling, report=REPORT), final)
        with self.assertRaises(ClientError):
            self.store.advance(calling, report=dict(REPORT, receipt=False))
        with self.assertRaises(ClientError):
            self.store.advance(prepared, child=dict(CHILD, start="202"))
        self.assertEqual(self.store.load(), final)

    def test_concurrent_begin_has_one_durable_winner(self):
        def begin(_):
            try:
                return self.begin().revision
            except ClientError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(begin, range(2)))
        self.assertEqual(sorted(map(str, results)), ["0", "core_startup_pending"])
        self.assertEqual(self.store.load().revision, 0)

    def test_after_sql_update_fault_rolls_back(self):
        prepared = self.begin()
        original = self.store._save

        def failure(*args, **kwargs):
            original(*args, **kwargs)
            raise KeyboardInterrupt()

        with patch.object(self.store, "_save", side_effect=failure):
            with self.assertRaises(KeyboardInterrupt):
                self.store.advance(prepared, child=CHILD)
        self.assertEqual(self.store.load(), prepared)

    def test_corrupt_schema_never_resets_original_database(self):
        self.begin()
        with closing(sqlite3.connect(self.store.path)) as connection:
            connection.execute("CREATE TABLE foreign_data (value TEXT)")
            connection.commit()
        before = self.store.path.read_bytes()
        with self.assertRaises(ClientError):
            journal.CoreStartupJournal.open(self.root)
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_foreign_controller_cannot_advance(self):
        prepared = self.begin()
        with patch.object(journal, "process_identity", return_value=dict(CONTROLLER, start="202")):
            with self.assertRaises(ClientError) as caught:
                self.store.advance(prepared, child=CHILD)
        self.assertEqual(caught.exception.code, "core_startup_owner_changed")
        self.assertEqual(self.store.load(), prepared)

    def test_each_crash_phase_reopens_pending_without_replay(self):
        for revision in range(4):
            root = private_directory(self.root / ("case" + str(revision)), create=True)
            store = journal.CoreStartupJournal.open(root, create=True)
            row = self.begin(store)
            if revision >= 1:
                row = store.advance(row, child=CHILD)
            if revision >= 2:
                row = store.advance(row)
            if revision >= 3:
                row = store.advance(row, report=REPORT)
            reopened = journal.CoreStartupJournal.open(root)
            self.assertEqual(reopened.load(), row)
            with self.assertRaises(ClientError):
                self.begin(reopened)

    def test_unknown_row_identity_and_invalid_ciphertext_never_reset(self):
        self.begin()
        with self.store._connection() as connection:
            connection.execute("UPDATE profiles SET identity=?", ("d" * 64,))
        with self.assertRaises(ClientError):
            self.store.load()
        with self.store._connection() as connection:
            connection.execute(
                "UPDATE profiles SET identity=?,payload=?", (journal.IDENTITY, b"bad")
            )
        with self.assertRaises(ClientError):
            self.store.load()


@unittest.skipUnless(NATIVE and os.name == "nt", "Explicit approved --native context required")
class Native(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(CORE)
        self.assertFalse(startup._OWNERS)
        self.temp = tempfile.TemporaryDirectory(prefix="core-native-")
        self.addCleanup(self.temp.cleanup)
        self.root = private_directory(Path(self.temp.name) / "private", create=True)
        self.store = journal.CoreStartupJournal.open(self.root, create=True)

    def owned(self):
        owner = startup.CoreStartup(CORE, self.store)
        self.addCleanup(owner.close)
        return owner

    def wait(self, owner):
        deadline = time.monotonic() + 10
        while owner.poll() is None:
            if time.monotonic() > deadline:
                self.fail("Owned version-only core deadline")
            time.sleep(0.005)
        self.assertEqual(owner.child.exit_code, 0)

    def test_actual_calling_commit_before_original_resume_and_normal_close(self):
        owner = self.owned()
        self.assertTrue(owner.child.suspended)
        self.assertEqual(self.store.load().revision, 1)
        original = owner.child.resume

        def resume(expected):
            self.assertEqual(self.store.load().revision, 2)
            self.assertFalse(owner.runtime.closed)
            self.assertIs(owner.child.message_pipe, owner.channel)
            self.assertEqual(self.store.load().value()["child"], expected.as_record())
            return original(expected)

        with patch.object(owner.child, "resume", side_effect=resume):
            final = owner.resume()
        self.assertTrue(final.value()["report"]["receipt"])
        self.wait(owner)
        owner.close()
        self.assertTrue(normal_job_closed(owner.child))
        self.assertTrue(owner.channel.closed and owner.runtime.closed)
        self.assertEqual(self.store.load(), final)
        with self.assertRaises(ClientError):
            startup.CoreStartup(CORE, self.store)
        self.assertFalse(startup._OWNERS)

    def test_calling_commit_failure_never_resumes_original(self):
        owner = self.owned()
        with patch.object(self.store, "advance", side_effect=OSError("Injected commit failure")):
            with self.assertRaises(OSError) as caught:
                owner.resume()
        self.assertIs(caught.exception.startup_owner, owner)
        self.assertFalse(owner.child.resume_attempted)
        self.assertEqual(self.store.load().revision, 1)
        with self.assertRaises(ClientError):
            owner.resume()
        owner.close()
        self.assertFalse(normal_job_closed(owner.child))

    def test_lost_report_response_keeps_committed_record_and_never_reexecutes(self):
        owner = self.owned()
        advance = self.store.advance

        def lost(*args, **kwargs):
            row = advance(*args, **kwargs)
            if "report" in kwargs:
                raise OSError("Injected lost report commit response")
            return row

        with patch.object(self.store, "advance", side_effect=lost):
            with self.assertRaises(OSError):
                owner.resume()
        self.assertEqual(self.store.load().revision, 3)
        self.assertEqual(owner.entry.revision, 2)
        with self.assertRaises(ClientError):
            owner.resume()
        self.wait(owner)

    def test_native_resume_signal_records_raw_result_without_invented_receipt(self):
        owner = self.owned()
        original = owner.child.api.ResumeThread

        def interrupt(handle):
            value = original(handle)
            signal.raise_signal(signal.SIGINT)
            return value

        with patch.object(owner.child.api, "ResumeThread", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                owner.resume()
        report = self.store.load().value()["report"]
        self.assertEqual(report, dict(attempted=True, result=1, error=None, receipt=False))
        self.wait(owner)

    def test_report_commit_failure_keeps_calling_after_real_resume(self):
        owner = self.owned()
        advance = self.store.advance

        def failure(*args, **kwargs):
            if "report" in kwargs:
                raise OSError("Injected failure before report commit")
            return advance(*args, **kwargs)

        with patch.object(self.store, "advance", side_effect=failure):
            with self.assertRaises(OSError) as caught:
                owner.resume()
        self.assertIs(caught.exception.startup_owner, owner)
        self.assertEqual(self.store.load().revision, 2)
        self.assertEqual(owner.child.resume_result, 1)
        with self.assertRaises(ClientError):
            owner.resume()
        self.wait(owner)
        owner.close()
        self.assertEqual(self.store.load().revision, 2)

    def test_native_close_failure_retains_original_owner_and_pins(self):
        owner = self.owned()
        with patch.object(owner.child, "close", side_effect=OSError("Injected close failure")):
            with self.assertRaises(OSError) as caught:
                owner.close()
        self.assertIs(caught.exception.startup_owner, owner)
        self.assertIn(owner, startup._OWNERS)
        self.assertFalse(owner.runtime.closed or owner.channel.closed)
        owner.close()
        self.assertNotIn(owner, startup._OWNERS)
        self.assertEqual(self.store.load().revision, 1)

    def test_attach_commit_failure_closes_never_resumed_original(self):
        children = []

        def attach(expected, *, child=None, report=None):
            active = next(iter(startup._OWNERS))
            children.append(active.child)
            raise OSError("Injected attach commit failure")

        with patch.object(self.store, "advance", side_effect=attach):
            with self.assertRaises(OSError):
                startup.CoreStartup(CORE, self.store)
        self.assertEqual(len(children), 1)
        self.assertTrue(children[0].closed)
        self.assertFalse(children[0].resume_attempted)
        self.assertEqual(self.store.load().revision, 0)
        self.assertFalse(startup._OWNERS)

    def test_direct_runtime_close_retires_original_graph_before_actual_pins(self):
        owner = self.owned()
        child, channel, runtime = owner.child, owner.channel, owner.runtime
        pins = tuple(runtime.pins)
        original_child, original_channel = child.close, channel.close

        def close_child():
            self.assertTrue(all(pin.handle is not None for pin in pins))
            original_child()

        def close_channel():
            self.assertTrue(child.closed)
            self.assertTrue(all(pin.handle is not None for pin in pins))
            original_channel()

        with (
            patch.object(child, "close", side_effect=close_child),
            patch.object(channel, "close", side_effect=close_channel),
        ):
            runtime.close()
        self.assertTrue(child.closed and channel.closed and runtime.closed)
        self.assertTrue(all(pin.handle is None for pin in pins))
        self.assertFalse(child.resume_attempted)
        self.assertEqual(self.store.load().revision, 1)
        with self.assertRaises(ClientError):
            child.resume(owner.identity)
        owner.close()

    def test_direct_runtime_child_failure_holds_actual_pins_until_original_retry(self):
        owner = self.owned()
        pins = tuple(owner.runtime.pins)
        with patch.object(owner.child, "close", side_effect=OSError("Injected native child close")):
            with self.assertRaises(OSError) as caught:
                owner.runtime.close()
        self.assertIs(caught.exception.runtime_owner, owner.runtime)
        self.assertIs(owner.runtime._pending_child, owner.child)
        self.assertIs(owner.runtime._pending_channel, owner.channel)
        self.assertTrue(all(pin.handle is not None for pin in pins))
        owner.close()
        self.assertTrue(all(pin.handle is None for pin in pins))
        self.assertEqual(self.store.load().revision, 1)

    def test_direct_runtime_channel_failure_holds_actual_pins_after_child_exit(self):
        owner = self.owned()
        pins = tuple(owner.runtime.pins)
        with patch.object(
            owner.channel, "close", side_effect=OSError("Injected native channel close")
        ):
            with self.assertRaises(OSError) as caught:
                owner.runtime.close()
        self.assertIs(caught.exception.runtime_owner, owner.runtime)
        self.assertTrue(owner.child.closed)
        self.assertIsNone(owner.runtime._pending_child)
        self.assertIs(owner.runtime._pending_channel, owner.channel)
        self.assertTrue(all(pin.handle is not None for pin in pins))
        owner.runtime.close()
        owner.close()
        self.assertTrue(all(pin.handle is None for pin in pins))
        self.assertEqual(self.store.load().revision, 1)


if __name__ == "__main__":
    unittest.main()
