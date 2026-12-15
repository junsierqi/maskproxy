"""Archive contract and original runtime-pin ownership models; no native launch."""

import hashlib
import io
import os
import stat
import threading
import types
import unittest
import warnings
import weakref
import zipfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from maskproxy_device import windows_wfp_runtime as runtime
from maskproxy_device.errors import ClientError

MODEL_OWNERS = []


def archive(entries=None):
    values = {
        "python.exe": b"fixture executable, never executed",
        "python314.dll": b"fixture dll",
        "python314.zip": b"fixture standard library",
        "python314._pth": b"python314.zip\r\n.\r\n#import site\r\n",
        "LICENSE.txt": b"fixture license",
    }
    if entries is not None:
        values = entries
    result = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED) as output:
        warnings.simplefilter("ignore", UserWarning)
        for name, value in values.items() if isinstance(values, dict) else values:
            item = zipfile.ZipInfo(name)
            item.external_attr = (stat.S_IFREG | 0o600) << 16
            output.writestr(item, value)
    return result.getvalue()


def fixture_manifest(raw):
    # Fixture-only replacement of bundled code trust; there is no public override.
    with patch.object(runtime, "ARCHIVE_SHA256", hashlib.sha256(raw).hexdigest()):
        return runtime._manifest(raw)


def bare():
    value = runtime.ApprovedWorkerRuntime.__new__(runtime.ApprovedWorkerRuntime)
    value.pid, value.thread = os.getpid(), threading.current_thread()
    value.closed = value.closing = False
    value.pins, value._nested = [], []
    value._resource_failure, value._executable = None, None
    runtime._OWNERS.add(value)
    MODEL_OWNERS.append(value)
    return value


class Pin:
    def __init__(self, mode="ok"):
        self.handle, self.mode, self.calls = object(), mode, 0

    def close(self):
        self.calls += 1
        if self.mode == "fail":
            raise OSError("fixture pending pin")
        if self.mode == "silent":
            return
        self.handle = None
        if self.mode == "after":
            raise KeyboardInterrupt()


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.before = set(runtime._OWNERS)
        MODEL_OWNERS.clear()

    def tearDown(self):
        # Only synthetic original owners created by these models are retired.
        for owner in MODEL_OWNERS:
            for pin in owner.pins:
                pin.mode = "ok"
            for nested in owner._nested:
                nested.pending = False
            owner.pid, owner.thread = os.getpid(), threading.current_thread()
            owner.close()
        self.assertEqual(runtime._OWNERS, self.before)

    def test_archive_hash_must_be_bundled_approval(self):
        for raw in (archive(), b"", b"wrong", "bytes", b"x" * (runtime.MAX_ARCHIVE + 1)):
            with self.assertRaises(ClientError):
                runtime._manifest(raw)

    def test_fixture_archive_inventory_and_pth(self):
        raw = archive()
        manifest = fixture_manifest(raw)
        self.assertEqual(len(manifest), 5)
        self.assertEqual(set(manifest["python.exe"]), {"size", "sha256"})

    def test_required_files_and_nonempty_distribution(self):
        values = {"python.exe": b"x"}
        for entries in ({}, values, dict(values, **{"python314._pth": b""})):
            with self.assertRaises(ClientError):
                fixture_manifest(archive(entries))

    def test_paths_reserved_devices_and_case_aliases(self):
        for name in (
            "../python.exe",
            "/python.exe",
            "sub/python.exe",
            "CON.py",
            "NUL",
            "file.",
            "a:b",
            "a\\b",
        ):
            with self.subTest(name=name), self.assertRaises(ClientError):
                fixture_manifest(archive({name: b"x"}))
        for entries in ([("a", b"x"), ("a", b"y")], [("a", b"x"), ("A", b"y")]):
            with self.assertRaises(ClientError):
                fixture_manifest(archive(entries))

    def test_zip_entry_count_and_expansion_bounds(self):
        with self.assertRaises(ClientError):
            fixture_manifest(archive({"a" + str(i): b"x" for i in range(129)}))
        raw = archive({"large": b"x" * 33})
        with patch.object(runtime, "MAX_ARCHIVE", len(raw)), patch.object(runtime, "MAX_TOTAL", 32):
            with self.assertRaises(ClientError):
                fixture_manifest(raw)

    def test_pth_cannot_enable_site_or_escape_runtime(self):
        base = {
            name: b"fixture"
            for name in ("python.exe", "python314.dll", "python314.zip", "LICENSE.txt")
        }
        for paths in (
            b"python314.zip\n.\nimport site",
            b"../sdk\n.",
            b"python314.zip\nC:/other",
            b".\npython314.zip",
            b"\xff",
        ):
            with self.assertRaises(ClientError):
                fixture_manifest(archive(dict(base, **{"python314._pth": paths})))

    def test_invalid_zip_and_symbolic_link_entries(self):
        with self.assertRaises(ClientError):
            fixture_manifest(b"not a zip")
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            item = zipfile.ZipInfo("python.exe")
            item.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(item, b"target")
        with self.assertRaises(ClientError):
            fixture_manifest(out.getvalue())

    def test_unsupported_platform_refuses_before_target_probe(self):
        with (
            patch.object(runtime.os, "name", "posix"),
            patch.object(runtime, "private_directory", side_effect=AssertionError("Target probe")),
        ):
            with self.assertRaises(ClientError):
                runtime.ApprovedWorkerRuntime("untrusted")

    def test_owner_registered_before_native_open(self):
        observed = []

        def open_original(owner, value):
            MODEL_OWNERS.append(owner)
            observed.append(owner in runtime._OWNERS)
            self.assertEqual(value, "explicit")
            owner.pins = [Pin()]
            owner._executable = "approved-python.exe"

        with (
            patch.object(runtime.os, "name", "nt"),
            patch.object(runtime.platform, "machine", return_value="AMD64"),
            patch.object(runtime.ApprovedWorkerRuntime, "_open", open_original),
        ):
            owner = runtime.ApprovedWorkerRuntime("explicit")
            self.assertEqual(owner.executable, "approved-python.exe")
            with self.assertRaises(ClientError):
                owner.__init__("replacement")
            owner.close()
        self.assertEqual(observed, [True])

    def test_partial_pin_registered_before_initialization(self):
        owner = bare()
        observed = []

        class Partial(Pin):
            def __init__(self, path, **arguments):
                super().__init__("fail")
                observed.append(owner.pins[-1] is self)
                raise OSError("fixture pin init")

        with patch.object(runtime, "PinnedPath", Partial), self.assertRaises(OSError):
            owner._pin("original")
        self.assertEqual(observed, [True])
        with self.assertRaises(OSError):
            owner.close()
        self.assertIn(owner, runtime._OWNERS)
        self.assertFalse(owner.closed)

    def test_pending_pin_kept_but_successful_pins_retire(self):
        owner = bare()
        good, bad = Pin(), Pin("fail")
        owner.pins = [good, bad]
        with self.assertRaises(OSError):
            owner.close()
        self.assertEqual(owner.pins, [bad])
        self.assertIsNone(good.handle)
        self.assertIsNotNone(bad.handle)
        with self.assertRaises(ClientError):
            _ = owner.executable

    def test_silent_pin_close_is_not_retirement(self):
        owner = bare()
        owner.pins = [Pin("silent")]
        with self.assertRaises(ClientError):
            owner.close()
        self.assertFalse(owner.closed)

    def test_interrupt_after_handle_retirement_not_kept_as_live_pin(self):
        owner = bare()
        owner.pins = [Pin("after")]
        with self.assertRaises(KeyboardInterrupt):
            owner.close()
        self.assertTrue(owner.closed)
        self.assertEqual(owner.pins, [])
        self.assertNotIn(owner, runtime._OWNERS)

    def test_nested_unknown_resource_retained_across_later_error(self):
        owner = bare()
        nested = types.SimpleNamespace(pending=True)

        class ResourceError(OSError):
            pass

        error = ResourceError("first resource uncertainty")
        error.security_owners = (nested,)
        reference = weakref.ref(error)
        owner._remember(error)
        del error
        owner._remember(ValueError("later diagnostic"))
        with self.assertRaises(ClientError):
            owner.close()
        self.assertIsNotNone(reference())
        self.assertIs(owner._nested[0], nested)
        self.assertIn(owner, runtime._OWNERS)
        nested.pending = False
        owner.close()
        self.assertTrue(owner.closed)

    def test_foreign_process_or_thread_cannot_release_original_pins(self):
        owner = bare()
        pin = Pin()
        owner.pins = [pin]
        owner.pid += 1
        with self.assertRaises(ClientError):
            owner.close()
        self.assertEqual(pin.calls, 0)
        owner.pid = os.getpid()
        owner.thread = object()
        with self.assertRaises(ClientError):
            owner.close()
        self.assertEqual(pin.calls, 0)

    def test_private_root_guard_precedes_archive_probes(self):
        owner = bare()
        with (
            patch.object(
                runtime, "private_directory", side_effect=ClientError("unsafe", "Refused")
            ),
            patch.object(runtime, "private_file", side_effect=AssertionError("Archive probe")),
            patch.object(runtime, "PinnedPath", side_effect=AssertionError("Pin acquisition")),
        ):
            with self.assertRaises(ClientError):
                owner._open("\\\\host\\share")

    def test_exact_inventory_rejects_extra_file_before_vendor_pins(self):
        owner = bare()
        root = Path("fixture-root").absolute()
        raw = archive()
        fake_distribution = types.SimpleNamespace(st_size=len(raw))
        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime, "private_directory", return_value=root))
            stack.enter_context(patch.object(runtime, "private_file"))
            stack.enter_context(patch.object(runtime.ApprovedWorkerRuntime, "_pin"))
            stack.enter_context(patch.object(Path, "stat", return_value=fake_distribution))
            stack.enter_context(patch.object(Path, "open", return_value=io.BytesIO(raw)))
            stack.enter_context(patch.object(runtime, "_manifest", return_value={"python.exe": {}}))
            stack.enter_context(
                patch.object(
                    Path,
                    "iterdir",
                    return_value=iter(
                        [root / runtime.ARCHIVE_NAME, root / "python.exe", root / "foreign"]
                    ),
                )
            )
            with self.assertRaises(ClientError):
                owner._open(root)


if __name__ == "__main__":
    unittest.main()
