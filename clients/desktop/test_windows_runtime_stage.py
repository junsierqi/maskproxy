"""Explicit fake native approval/ACL/pins with real owned tiny file copies."""

import ctypes
import gc
import hashlib
import os
import subprocess
import tempfile
import types
import unittest
import weakref
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

from maskproxy_device import windows_runtime_stage as module
from maskproxy_device.errors import ClientError


class Fault(Exception):
    pass


class Wrapped:
    def __init__(self, original, *, short=False, close_error=False):
        self.original, self.short, self.close_error = original, short, close_error
        self.close_calls = 0

    @property
    def closed(self):
        return False if self.close_error else self.original.closed

    def write(self, data):
        return self.original.write(data[:-1] if self.short else data)

    def read(self, size):
        return self.original.read(size)

    def flush(self):
        return self.original.flush()

    def fileno(self):
        return self.original.fileno()

    def close(self):
        self.close_calls += 1
        self.original.close()
        if self.close_error:
            raise Fault("ambiguous model close")


class StageTests(unittest.TestCase):
    def setUp(self):
        self.assertFalse(module._OWNERS, "No real stage may be replaced by a model registry")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        build = Path(__file__).resolve().parents[2] / "build"
        build.mkdir(exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix="runtime-stage-model-", dir=build))
        self.directory = self.directory.resolve()
        self.assertEqual(self.directory.parent, build.resolve())
        self.source = self.directory / "source"
        self.parent = self.directory / "stages"
        self.source.mkdir()
        self.parent.mkdir()
        self.manifest = {"files": {}}
        for index, name in enumerate(sorted(module.WINDOWS_FILES)):
            raw = bytes([index]) * 7
            (self.source / name).write_bytes(raw)
            self.manifest["files"][name] = dict(size=7, sha256=hashlib.sha256(raw).hexdigest())
        self.events, self.contexts, self.pins, self.wrapped = [], [], [], []
        self.registry = set()
        self.lexical_paths = module._paths
        self.security_profile, self.security_init_error, self.profiles = self.directory, None, []
        self.runtime_init_error = self.runtime_close_error = None
        self.pin_init_error = self.pin_close_error = False
        case = self

        class Security:
            def __init__(self, *, with_profile=False):
                case.assertTrue(with_profile)
                case.assertTrue(any(owner._security is self for owner in case.registry))
                self.profile = case.security_profile
                case.profiles.append(self)
                if case.security_init_error is not None:
                    raise case.security_init_error

        class Pin:
            def __init__(self, path, *, directory):
                self.handle, self.path, self.close_calls = object(), path, 0
                case.pins.append(self)
                case.events.append(("pin", path))
                if case.pin_init_error:
                    raise Fault("pin init")

            def close(self):
                self.close_calls += 1
                case.events.append(("pin-close", self.path))
                if case.pin_close_error:
                    raise Fault("pin close")
                self.handle = None

        class Runtime:
            def __init__(self, path):
                self.closed, self.close_calls = False, 0
                self.path, self.child, self.channel = path, None, None
                self._pending_child = self._pending_channel = None
                self.kind = "source" if path == case.source else "target"
                self.executable, self.version, self.sha256 = (
                    path / "openvpn.exe",
                    "2.7.10",
                    "a" * 64,
                )
                case.contexts.append(self)
                case.events.append(("approval", self.kind))
                if case.runtime_init_error is not None:
                    raise case.runtime_init_error

            def retain_windows_child(self, child, channel):
                self.child, self.channel = child, channel
                self._pending_child, self._pending_channel = child, channel
                child._approved_runtime_owner, child.message_pipe = self, channel
                channel._child_owner = child
                case.events.append(("affiliate", self.kind))

            def close(self):
                self.close_calls += 1
                case.events.append(("approval-close", self.kind))
                if case.runtime_close_error == self.kind:
                    raise Fault("approval close")
                if self._pending_child is not None:
                    self._pending_child.close()
                    self._pending_channel.close()
                case.events.append(("runtime-pins-close", self.kind))
                self.closed = True

        self.private = Mock(side_effect=self.private_directory)
        for name, value in (
            ("_OWNERS", self.registry),
            ("WindowsSecurity", Security),
            ("ApprovedRuntime", Runtime),
            ("PinnedPath", Pin),
            ("private_directory", self.private),
            ("private_file", lambda path: None),
            ("approved_manifest", lambda: self.manifest),
            ("single_threaded", lambda: True),
            ("_paths", self.fixture_paths),
            ("os", types.SimpleNamespace(name="nt", scandir=os.scandir, fsync=os.fsync)),
        ):
            self.stack.enter_context(patch.object(module, name, value))
        self.stack.enter_context(
            patch.object(
                module.shutil, "disk_usage", return_value=types.SimpleNamespace(free=2**40)
            )
        )
        self.stack.enter_context(patch.object(module.secrets, "token_hex", return_value="1" * 32))
        native = self.stack.enter_context(
            patch.object(ctypes, "WinDLL", create=True, side_effect=AssertionError("native"))
        )
        process = self.stack.enter_context(
            patch.object(subprocess, "Popen", side_effect=AssertionError("process"))
        )
        self.addCleanup(self.release_fixture_streams)
        self.addCleanup(native.assert_not_called)
        self.addCleanup(process.assert_not_called)

    def release_fixture_streams(self):
        # Close only real tiny-fixture IO behind model unknowns; never retry stage.close().
        for owner in tuple(self.registry):
            for name in ("_reader", "_writer", "_scanner"):
                value = getattr(owner, name, None)
                original = getattr(value, "original", value)
                if original is not None:
                    original.close()

    def private_directory(self, path, *, create=False):
        if create:
            path.mkdir(exist_ok=False)
        self.assertTrue(path.is_dir())
        return path

    def fixture_paths(self, source, parent):
        # Only positive IO fixtures use host paths; other cases use the real
        # Windows lexical checks without touching the host filesystem.
        if (
            type(source) is str
            and type(parent) is str
            and source == str(self.source)
            and parent == str(self.parent)
        ):
            return self.source, self.parent
        return self.lexical_paths(source, parent)

    def test_portable_real_windows_lexical_contract(self):
        source, parent = self.lexical_paths(r"C:\approved\runtime", r"C:\private\stages")
        self.assertEqual(str(source), r"C:\approved\runtime")
        self.assertEqual(str(parent), r"C:\private\stages")
        for a, b in (
            (r"C:\approved", r"C:\approved\child"),
            (r"C:\approved\child", r"c:\APPROVED"),
            ("C:\\" + "a" * 256, r"C:\private\stages"),
            ("C:\\bad\ud800", r"C:\private\stages"),
        ):
            self.refuse(lambda a=a, b=b: self.lexical_paths(a, b))
        self.private.assert_not_called()

    def stage(self):
        return module.RuntimeStage(str(self.source), str(self.parent))

    def refuse(self, operation):
        with self.assertRaises(ClientError) as caught:
            operation()
        self.assertEqual(caught.exception.code, "windows_runtime_stage_unavailable")
        self.assertEqual(
            str(caught.exception), "The private approved runtime stage is unavailable."
        )
        return caught.exception

    def test_real_copy_and_live_observations_then_dependency_order(self):
        owner = self.stage()
        target = owner.root
        self.assertEqual(owner.executable, target / "openvpn.exe")
        self.assertEqual((owner.version, owner.sha256), ("2.7.10", "a" * 64))
        self.assertEqual(
            {p.name: p.read_bytes() for p in target.iterdir()},
            {p.name: p.read_bytes() for p in self.source.iterdir()},
        )
        self.assertEqual(owner._copied, 42)
        self.assertIn(owner, self.registry)
        self.assertNotIn(str(self.source), repr(owner))
        owner.close()
        self.assertFalse(self.registry)
        self.assertTrue(target.is_dir())  # Retired evidence is retained, never deleted.
        target_close = self.events.index(("approval-close", "target"))
        source_close = self.events.index(("approval-close", "source"))
        first_pin_close = next(i for i, e in enumerate(self.events) if e[0] == "pin-close")
        self.assertLess(target_close, source_close)
        self.assertLess(source_close, first_pin_close)
        self.assertTrue(all(p.handle is None for p in self.pins))

    def test_closed_refuses_observation_and_close_is_idempotent(self):
        owner = self.stage()
        owner.close()
        before = list(self.events)
        owner.close()
        self.assertEqual(before, self.events)
        for name in ("root", "executable", "version", "sha256"):
            self.refuse(lambda name=name: getattr(owner, name))
        self.assertFalse(
            any(hasattr(owner, name) for name in ("delete", "recover", "adopt", "launch"))
        )

    def test_bad_inputs_and_overlap_precede_any_target_probe(self):
        source, parent = str(self.source), str(self.parent)
        for a, b in (
            (None, parent),
            (Path(source), parent),
            (source, False),
            ("relative", parent),
            (source, source),
            (source, str(self.source / "child")),
            (str(self.parent / "child"), parent),
            (source + "\\", parent),
            ("C:\\bad:\0\\path", parent),
            ("C:\\x\ud800", parent),
            ("C:\\" + "a" * 256, parent),
            ("C:\\" + "x" * 513, parent),
            ("\\\\server\\share", parent),
        ):
            with self.subTest(a=repr(a), b=repr(b)):
                self.refuse(lambda a=a, b=b: module.RuntimeStage(a, b))
                self.assertFalse(self.registry)
        self.private.assert_not_called()
        self.assertFalse(self.pins)
        self.assertFalse(self.profiles)

    def test_token_profile_scope_rejection_precedes_all_target_probes(self):
        for profile in (self.source, self.parent, self.directory / "foreign"):
            self.security_profile = profile
            self.refuse(self.stage)
            self.assertFalse(self.registry)
        self.private.assert_not_called()
        self.assertFalse(self.pins)
        self.assertFalse(self.contexts)

    def test_original_profile_context_registered_before_its_initialization(self):
        self.security_init_error = Fault("profile initialization")
        self.refuse(self.stage)
        self.assertEqual(len(self.profiles), 1)
        self.assertFalse(self.registry)
        self.private.assert_not_called()
        self.assertFalse(self.pins)

    def test_nested_security_uncertainty_retains_stage_without_release_or_retry(self):
        first, nested = Fault("approval initialization"), Fault("nested security pending")
        self.runtime_init_error = first
        with patch.object(module, "_security_ready", side_effect=nested) as probe:
            error = self.refuse(self.stage)
            probe.assert_called_once()
        owner = error.stage_owner
        self.assertIs(error.original_error, first)
        self.assertIs(error.security_error, nested)
        self.assertIn(owner, self.registry)
        self.assertFalse(owner.closed)
        self.assertEqual(self.contexts[0].close_calls, 0)
        self.assertTrue(all(p.close_calls == 0 for p in self.pins))
        self.refuse(owner.close)
        self.assertEqual(self.contexts[0].close_calls, 0)
        self.assertTrue(all(p.close_calls == 0 for p in self.pins))
        before = len(self.profiles)
        self.refuse(self.stage)
        self.assertEqual(len(self.profiles), before)

    def test_platform_width_thread_and_subclass_refuse_before_effects(self):
        with patch.object(module, "os", types.SimpleNamespace(name="posix")):
            self.refuse(self.stage)
        with patch.object(module.ctypes, "sizeof", return_value=4):
            self.refuse(self.stage)
        with patch.object(module, "single_threaded", return_value=False):
            self.refuse(self.stage)

        class Other(module.RuntimeStage):
            pass

        self.refuse(lambda: Other(str(self.source), str(self.parent)))
        self.refuse(lambda: module.RuntimeStage.__new__(module.RuntimeStage).root)
        self.private.assert_not_called()

    def test_parent_capacity_counts_foreign_entries_without_adoption(self):
        for index in range(32):
            (self.parent / str(index)).write_bytes(b"foreign")
        self.refuse(self.stage)
        self.assertEqual(len(list(self.parent.iterdir())), 32)
        self.assertFalse(self.registry)
        self.assertFalse(self.contexts)

    def test_parent_31_entries_admits_one_fresh_stage(self):
        for index in range(31):
            (self.parent / str(index)).write_bytes(b"foreign")
        owner = self.stage()
        self.assertEqual(len(list(self.parent.iterdir())), 32)
        owner.close()

    def test_existing_internal_target_never_reused_or_removed(self):
        existing = self.parent / ("runtime-" + "1" * 32)
        existing.mkdir()
        (existing / "foreign").write_bytes(b"keep")
        self.refuse(self.stage)
        self.assertEqual((existing / "foreign").read_bytes(), b"keep")
        self.assertFalse(self.registry)

    def test_approval_and_pin_initialization_objects_registered_before_failure(self):
        error = Fault("source init")
        self.runtime_init_error = error
        self.refuse(self.stage)
        self.assertTrue(self.contexts[0].closed)
        self.assertEqual(self.contexts[0].close_calls, 1)
        self.assertFalse(self.registry)
        self.runtime_init_error = None
        self.pin_init_error = True
        self.refuse(self.stage)
        self.assertIsNone(self.pins[-1].handle)
        self.assertEqual(self.pins[-1].close_calls, 1)
        self.assertFalse(self.registry)

    def test_copy_refuses_short_long_or_wrong_hash_source(self):
        for raw in (b"", b"x" * 8, b"x" * 7):
            with self.subTest(raw=raw):
                # Every failed copy retains its own target, so use a new dedicated parent.
                self.parent = self.directory / (
                    "stages-" + str(len(list(self.directory.iterdir())))
                )
                self.parent.mkdir()
                first = sorted(self.manifest["files"])[0]
                (self.source / first).write_bytes(raw)
                self.refuse(self.stage)
                self.assertFalse(self.registry)
                self.assertTrue(any(self.parent.iterdir()))
                self.assertTrue(all(c.closed for c in self.contexts))

    def test_manifest_size_and_disk_admission_precede_target_creation(self):
        self.manifest["files"]["openvpn.exe"]["size"] = module.MAX_COPY + 1
        self.refuse(self.stage)
        self.assertFalse(list(self.parent.iterdir()))
        self.manifest["files"]["openvpn.exe"]["size"] = 7
        with patch.object(
            module.shutil,
            "disk_usage",
            return_value=types.SimpleNamespace(free=module.RESERVE + 41),
        ):
            self.refuse(self.stage)
        self.assertFalse(list(self.parent.iterdir()))

    def test_ongoing_disk_floor_failure_keeps_partial_target_and_closes_streams(self):
        with patch.object(
            module.shutil,
            "disk_usage",
            side_effect=[
                types.SimpleNamespace(free=module.RESERVE + 42),
                types.SimpleNamespace(free=module.RESERVE - 1),
            ],
        ):
            self.refuse(self.stage)
        self.assertTrue(list(self.parent.iterdir()))
        self.assertFalse(self.registry)
        self.assertTrue(all(c.closed for c in self.contexts))

    def wrap_writes(self, *, short=False, close_error=False):
        original_open = Path.open

        def opened(path, mode="r", *args, **kwargs):
            result = original_open(path, mode, *args, **kwargs)
            if mode == "xb":
                result = Wrapped(result, short=short, close_error=close_error)
                self.wrapped.append(result)
            return result

        return patch.object(Path, "open", opened)

    def test_short_write_and_fsync_failure_are_not_success(self):
        with self.wrap_writes(short=True):
            self.refuse(self.stage)
        self.assertFalse(self.registry)
        self.assertTrue(self.wrapped[0].closed)
        self.parent = self.directory / "fsync-stages"
        self.parent.mkdir()
        with patch.object(module.os, "fsync", side_effect=Fault("sync")):
            self.refuse(self.stage)
        self.assertFalse(self.registry)

    def test_unknown_writer_close_retains_owner_and_is_never_retried(self):
        with self.wrap_writes(close_error=True):
            error = self.refuse(self.stage)
        owner = error.stage_owner
        self.assertIn(owner, self.registry)
        self.assertIs(owner._writer, self.wrapped[0])
        self.assertEqual(self.wrapped[0].close_calls, 1)
        self.refuse(owner.close)
        self.assertEqual(self.wrapped[0].close_calls, 1)
        reference = weakref.ref(owner)
        del owner, error
        gc.collect()
        self.assertIsNotNone(reference())
        before = len(self.pins)
        self.refuse(self.stage)
        self.assertEqual(len(self.pins), before)

    def test_unknown_context_or_pin_close_retains_original_and_first_error(self):
        owner = self.stage()
        self.runtime_close_error = "target"
        error = self.refuse(owner.close)
        original = error.original_error
        self.assertIn(owner, self.registry)
        self.assertEqual(self.contexts[-1].close_calls, 1)
        self.assertFalse(self.contexts[0].closed)
        self.assertIs(self.refuse(owner.close).original_error, original)
        self.assertEqual(self.contexts[-1].close_calls, 1)
        self.assertTrue(all(p.handle is not None for p in self.pins))

    def test_active_owner_and_unconfirmed_return_do_not_release_dependencies(self):
        owner = self.stage()
        before = list(self.events)
        self.refuse(self.stage)
        self.assertEqual(before, self.events)
        self.assertEqual(owner.version, "2.7.10")
        context = self.contexts[-1]
        context.close = Mock()  # A returned call without a closed witness is insufficient.
        self.refuse(owner.close)
        context.close.assert_called_once()
        self.assertFalse(self.contexts[0].closed)
        self.refuse(owner.close)
        context.close.assert_called_once()
        self.assertTrue(all(p.handle is not None for p in self.pins))

    def test_pin_close_unknown_never_releases_ancestors_or_retries(self):
        owner = self.stage()
        self.pin_close_error = True
        self.refuse(owner.close)
        self.assertEqual(self.pins[-1].close_calls, 1)
        self.assertEqual(self.pins[0].close_calls, 0)
        self.refuse(owner.close)
        self.assertEqual(self.pins[-1].close_calls, 1)
        self.assertIn(owner, self.registry)

    def test_constructor_cancellation_closes_known_resources_and_propagates(self):
        self.runtime_init_error = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.stage()
        self.assertFalse(self.registry)
        self.assertTrue(self.contexts[0].closed)
        self.runtime_init_error = None
        original_space = module.RuntimeStage._space

        def cancelled(owner, path, *, extra=0):
            if owner._writer is not None:
                raise KeyboardInterrupt()
            return original_space(owner, path, extra=extra)

        with patch.object(module.RuntimeStage, "_space", cancelled):
            with self.assertRaises(KeyboardInterrupt):
                self.stage()
        self.assertFalse(self.registry)
        self.assertTrue(all(c.closed for c in self.contexts))
        self.assertTrue(list(self.parent.iterdir()))

    def test_constructor_preserves_first_error_when_cleanup_also_fails(self):
        first = Fault("initial failure")
        self.runtime_init_error, self.runtime_close_error = first, "source"
        error = self.refuse(self.stage)
        self.assertIs(error.original_error, first)
        self.assertIs(error.stage_owner._source, self.contexts[0])
        self.assertIsNotNone(first.cleanup_error)
        self.refuse(error.stage_owner.close)
        self.assertEqual(self.contexts[0].close_calls, 1)

    def test_original_child_identity_affiliation_then_child_first_close(self):
        owner = self.stage()
        case = self

        class Child:
            def observe_identity(self, path):
                case.assertEqual(path, owner.executable)
                case.events.append(("identity", path))

            def close(self):
                case.events.append(("child-close", None))

        class Channel:
            def close(self):
                case.events.append(("channel-close", None))

        owner.retain_windows_child(Child(), Channel())
        owner.close()
        self.assertLess(
            self.events.index(("child-close", None)),
            self.events.index(("runtime-pins-close", "target")),
        )

    def test_failed_identity_keeps_original_affiliation_for_cleanup(self):
        owner = self.stage()
        child = types.SimpleNamespace(
            observe_identity=Mock(side_effect=Fault("wrong image")), close=Mock()
        )
        channel = types.SimpleNamespace(close=Mock())
        error = self.refuse(lambda: owner.retain_windows_child(child, channel))
        self.assertIs(error.stage_owner, owner)
        self.assertIs(self.contexts[-1].child, child)
        self.refuse(lambda: owner.root)
        owner.close()
        child.close.assert_called_once()
        channel.close.assert_called_once()

    def test_invalid_entropy_and_partial_private_creation_never_adopt_or_delete(self):
        with patch.object(module.secrets, "token_hex", return_value="X" * 32):
            self.refuse(self.stage)
        self.assertFalse(list(self.parent.iterdir()))

        def failed_private(path, *, create=False):
            result = self.private_directory(path, create=create)
            if create:
                raise Fault("post-create ACL model")
            return result

        self.private.side_effect = failed_private
        self.refuse(self.stage)
        self.assertTrue(list(self.parent.iterdir()))
        self.assertFalse(self.registry)

    def test_scanner_close_unknown_is_retained_without_second_attempt(self):
        original_scandir = os.scandir
        scans = []

        class Scan:
            def __init__(self, path):
                self.original = original_scandir(path)
                self.calls = 0
                scans.append(self)

            def __iter__(self):
                return iter(self.original)

            def close(self):
                self.calls += 1
                self.original.close()
                raise Fault("scan close")

        with patch.object(module.os, "scandir", Scan):
            error = self.refuse(self.stage)
        self.refuse(error.stage_owner.close)
        self.assertEqual(scans[0].calls, 1)
        self.assertIn(error.stage_owner, self.registry)

    def phased_stage(self, *, subclass=False):
        from maskproxy_device import vpn_process_windows, windows_message_pipe

        case = self

        class Child:
            def __init__(self):
                self.closed = self.closing = self.exit_confirmed = self.job_drained = False
                self.close_calls = 0
                self.close_error = None
                self.bad_drained = None

            def observe_identity(self, path):
                case.events.append(("identity", path))

            def close(self):
                self.close_calls += 1
                case.events.append(("child-close", None))
                self.closing = self.closed = self.exit_confirmed = self.job_drained = True
                if self.bad_drained is not None:
                    self.job_drained = self.bad_drained
                if self.close_error is not None:
                    raise self.close_error

        class Channel:
            def __init__(self):
                self.closed = self._failed = False
                self._child_owner = None
                self.close_calls = 0
                self.close_error = None

            def close(self):
                self.close_calls += 1
                case.events.append(("channel-close", None))
                self.closed = self._failed = True
                self._child_owner = None
                if self.close_error is not None:
                    raise self.close_error

        self.stack.enter_context(patch.object(vpn_process_windows, "NativeWindowsProcess", Child))
        self.stack.enter_context(patch.object(windows_message_pipe, "MessagePipe", Channel))
        owner = self.stage()
        child_type = type("UnapprovedChildSubclass", (Child,), {}) if subclass else Child
        child, channel = child_type(), Channel()
        owner.retain_windows_child(child, channel)
        return owner, child, channel

    def assert_phased_pins_held(self, owner):
        self.assertFalse(owner.closed)
        self.assertFalse(owner.closing)
        self.assertTrue(all(pin.handle is not None for pin in self.pins))
        self.assertTrue(all(context.closed is False for context in self.contexts))
        self.assertTrue(all(context.close_calls == 0 for context in self.contexts))
        self.assertIn(owner, self.registry)

    def test_phased_child_then_policy_marker_then_pins_and_idempotent_observation(self):
        owner, child, channel = self.phased_stage()
        image, root = owner.executable, owner.root
        self.assertFalse(owner.windows_child_retired)
        self.assertIsNone(owner.retire_windows_child())
        self.assertTrue(owner.windows_child_retired)
        self.assertEqual((owner.executable, owner.root), (image, root))
        self.assert_phased_pins_held(owner)
        self.assertIs(owner._child_pair[0], child)
        self.assertIs(owner._child_pair[1], channel)
        self.assertIsNone(owner._runtime._pending_child)
        self.assertIsNone(owner._runtime._pending_channel)
        owner.retire_windows_child()
        self.assertEqual((child.close_calls, channel.close_calls), (1, 1))
        self.events.append(("synthetic-policy-close", None))  # No actual WFP policy in this model.
        owner.close()
        self.assertLess(
            self.events.index(("child-close", None)), self.events.index(("channel-close", None))
        )
        self.assertLess(
            self.events.index(("channel-close", None)),
            self.events.index(("synthetic-policy-close", None)),
        )
        self.assertLess(
            self.events.index(("synthetic-policy-close", None)),
            self.events.index(("runtime-pins-close", "target")),
        )
        self.assertEqual((child.close_calls, channel.close_calls), (1, 1))
        self.refuse(lambda: owner.windows_child_retired)
        self.assertFalse(self.registry)

    def test_phased_known_already_closed_originals_do_not_repeat_close(self):
        owner, child, channel = self.phased_stage()
        child.close()
        channel.close()
        owner.retire_windows_child()
        self.assertTrue(owner.windows_child_retired)
        self.assert_phased_pins_held(owner)
        owner.close()
        self.assertEqual((child.close_calls, channel.close_calls), (1, 1))

    def test_phased_child_close_uncertainty_keeps_first_error_pair_pins_and_no_retry(self):
        owner, child, channel = self.phased_stage()
        first = Fault("child close reported uncertainty")
        child.close_error = first
        error = self.refuse(owner.retire_windows_child)
        self.assertIs(error.original_error, first)
        self.assertIs(error.stage_owner, owner)
        self.assert_phased_pins_held(owner)
        for call in (owner.retire_windows_child, owner.close, lambda: owner.executable, self.stage):
            self.refuse(call)
        self.assertEqual((child.close_calls, channel.close_calls), (1, 0))
        self.assertIs(owner._runtime._pending_child, child)
        self.assertIs(owner._child_pair[1], channel)

    def test_phased_channel_close_uncertainty_never_retries_known_child_or_channel(self):
        owner, child, channel = self.phased_stage()
        first = Fault("channel close reported uncertainty")
        channel.close_error = first
        error = self.refuse(owner.retire_windows_child)
        self.assertIs(error.original_error, first)
        self.assertTrue(child.closed)
        self.assert_phased_pins_held(owner)
        self.refuse(owner.close)
        self.refuse(owner.retire_windows_child)
        self.assertEqual((child.close_calls, channel.close_calls), (1, 1))

    def test_phased_typed_drained_state_must_not_accept_integer_one(self):
        owner, child, channel = self.phased_stage()
        child.bad_drained = 1
        self.refuse(owner.retire_windows_child)
        self.assert_phased_pins_held(owner)
        self.refuse(owner.close)
        self.assertEqual((child.close_calls, channel.close_calls), (1, 0))

    def test_phased_wrong_affiliation_never_closes_foreign_or_original_pair(self):
        owner, child, channel = self.phased_stage()
        foreign = types.SimpleNamespace(close=Mock())
        owner._runtime._pending_child = foreign
        self.refuse(owner.retire_windows_child)
        self.assert_phased_pins_held(owner)
        self.refuse(owner.close)
        foreign.close.assert_not_called()
        self.assertEqual((child.close_calls, channel.close_calls), (0, 0))
        self.assertIs(owner._child_pair[0], child)

    def test_phased_missing_pair_refuses_without_poisoning_ordinary_stage_cleanup(self):
        owner = self.stage()
        self.assertFalse(owner.windows_child_retired)
        self.refuse(owner.retire_windows_child)
        self.assertFalse(owner._child_retirement_started)
        owner.close()
        self.assertFalse(self.registry)

    def test_phased_no_second_affiliation_before_or_after_retirement(self):
        owner, child, channel = self.phased_stage()
        self.refuse(lambda: owner.retain_windows_child(child, channel))
        self.assertEqual(sum(event[0] == "affiliate" for event in self.events), 1)
        owner.retire_windows_child()
        self.refuse(lambda: owner.retain_windows_child(child, channel))
        self.assertEqual(sum(event[0] == "affiliate" for event in self.events), 1)
        owner.close()

    def test_phased_known_state_drift_refuses_before_any_approval_or_pin_release(self):
        owner, child, channel = self.phased_stage()
        owner.retire_windows_child()
        child.exit_confirmed = False  # Explicit corruption model, not a reopened process.
        self.refuse(owner.close)
        self.assertTrue(all(context.close_calls == 0 for context in self.contexts))
        self.assertTrue(all(pin.handle is not None for pin in self.pins))
        self.assertEqual((child.close_calls, channel.close_calls), (1, 1))
        self.refuse(owner.close)

    def test_phased_interrupt_retains_originals_and_never_repeats_close(self):
        owner, child, channel = self.phased_stage()
        interrupt = KeyboardInterrupt()
        child.close_error = interrupt
        with self.assertRaises(KeyboardInterrupt) as caught:
            owner.retire_windows_child()
        self.assertIs(caught.exception, interrupt)
        self.assertIs(interrupt.stage_owner, owner)
        self.assertIs(owner._first_error, interrupt)
        self.assert_phased_pins_held(owner)
        self.refuse(owner.close)
        self.assertEqual((child.close_calls, channel.close_calls), (1, 0))

    def test_phased_unknown_stage_remains_strongly_retained_after_gc(self):
        owner, child, channel = self.phased_stage()
        child.close_error = Fault("unknown child close")
        error = self.refuse(owner.retire_windows_child)
        error.original_error.__traceback__ = None
        error.__traceback__ = None
        child.close_error = None
        reference = weakref.ref(owner)
        del error, owner
        gc.collect()
        self.assertIsNotNone(reference())
        self.assertIn(reference(), self.registry)
        self.assertEqual((child.close_calls, channel.close_calls), (1, 0))

    def test_phased_subclass_refuses_before_any_original_native_close(self):
        # The permissive fake Approval admits it; this Stage boundary must still refuse.
        owner, child, channel = self.phased_stage(subclass=True)
        self.refuse(owner.retire_windows_child)
        self.assert_phased_pins_held(owner)
        self.refuse(owner.close)
        self.assertEqual((child.close_calls, channel.close_calls), (0, 0))

    def test_phased_preexisting_uncertain_child_close_is_not_retried(self):
        owner, child, channel = self.phased_stage()
        child.closing = True
        self.refuse(owner.retire_windows_child)
        self.assert_phased_pins_held(owner)
        self.refuse(owner.close)
        self.assertEqual((child.close_calls, channel.close_calls), (0, 0))


class UdpFenceTests(unittest.TestCase):
    def setUp(self):
        self.model = StageTests()
        self.model.setUp()
        self.addCleanup(self.model.doCleanups)

    def test_unknown_policy_owner_refuses_before_child_or_close_attempt(self):
        owner, child, channel = self.model.phased_stage()
        owner._udp_policy_owner = object()
        with self.assertRaises(ClientError):
            owner.close()
        self.assertFalse(owner._close_attempted or owner.closing or owner.closed)
        self.assertEqual((child.close_calls, channel.close_calls), (0, 0))
        self.model.assert_phased_pins_held(owner)

    def test_typed_but_unregistered_policy_owner_and_saved_claim_do_not_authorize(self):
        from maskproxy_device.windows_wfp_udp_parent import UdpPolicyParent

        owner = self.model.stage()
        for policy in (
            UdpPolicyParent.__new__(UdpPolicyParent),
            types.SimpleNamespace(closed=True),
            {"closed": True, "resources_retired": True},
        ):
            owner._udp_policy_owner = policy
            with self.assertRaises(ClientError):
                owner.close()
            self.assertFalse(owner._close_attempted or owner.closed)
        self.model.assert_phased_pins_held(owner)


if __name__ == "__main__":
    unittest.main()
