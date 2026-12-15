"""Explicit API/canonical/EOF fixtures; only --allow-provision enables a real device."""

import argparse
import ctypes
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_tap_provision_journal as fixtures  # noqa: E402
from maskproxy_device import windows_tap_provision as parent  # noqa: E402
from maskproxy_device import windows_tap_provision_native as native  # noqa: E402
from maskproxy_device import windows_tap_provision_worker as worker  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.tap_provision_journal import (  # noqa: E402
    TapProvisionJournal,
    _entry,
)
from maskproxy_device.windows_driver_selection import CATALOG, DRIVER_VER, PROVIDER  # noqa: E402

HERE = Path(__file__).resolve().parent
PACKAGE = REPORT = None
ALLOW_PROVISION = False
SAFETY_PROOF = set()
NATIVE_RESULT = None


class FakeApproval:
    def __init__(self, source=None, _package=None):
        self.closed = False
        self.package = SimpleNamespace(inf=Path(source or HERE) / "OemVista.inf")
        self.identity = SimpleNamespace(
            published_inf=r"C:\Windows\INF\oem6.inf",
            repository_inf=r"C:\Windows\System32\DriverStore\FileRepository\fixture\OemVista.inf",
            provider=PROVIDER,
            driver_ver=DRIVER_VER,
            catalog=CATALOG,
        )

    def close(self):
        self.closed = True


class FakeJournal:
    def assert_worker(self, expected, phase):
        if expected.value()["phase"] != phase:
            raise ClientError("invalid_tap_provision", "Declared phase fixture")


class FakeNativeApi:
    """Declared SetupAPI/newdev models only; no real device or kernel handles."""

    def __init__(self):
        self.instance_value = fixtures.completed_value()["instance"]
        self.events = []
        self.closed = False
        self.candidate_count = 1
        self.provider = PROVIDER
        self.version = (9 << 48) | (27 << 32)
        self.inf = r"C:\Windows\INF\oem6.inf"
        self.detail_ok = self.build_ok = self.set_ok = self.close_ok = True
        self.selected_mismatch = False
        self.register_result = self.install_result = 1
        self.error, self.reboot = 259, 0
        self.net = native.Guid()
        self.api = SimpleNamespace()
        for name, function in (
            ("SetupDiCreateDeviceInfoList", lambda *_a: 71),
            ("SetupDiCreateDeviceInfoW", self.create),
            ("SetupDiSetSelectedDevice", lambda *_a: 1),
            ("SetupDiSetDeviceRegistryPropertyW", lambda *_a: 1),
            ("SetupDiGetDeviceInstallParamsW", lambda *_a: 1),
            ("SetupDiSetDeviceInstallParamsW", self.parameters),
            ("SetupDiBuildDriverInfoList", lambda *_a: int(self.build_ok)),
            ("SetupDiEnumDriverInfoW", self.enumerate),
            ("SetupDiGetDriverInfoDetailW", self.detail),
            ("SetupDiSetSelectedDriverW", lambda *_a: int(self.set_ok)),
            ("SetupDiGetSelectedDriverW", self.selected),
            ("SetupDiDestroyDriverInfoList", self.destroy_drivers),
            ("SetupDiDestroyDeviceInfoList", self.destroy_info),
            ("SetupDiCallClassInstaller", self.register),
        ):
            setattr(self.api, name, Mock(side_effect=function))
        self.newdev = SimpleNamespace(DiInstallDevice=Mock(side_effect=self.install))

    def create(self, _handle, instance, *_arguments):
        self.instance_value = instance
        self.events.append("allocate")
        return 1

    def parameters(self, _handle, _info, parameters):
        self.parameters_value = parameters._obj
        return 1

    def enumerate(self, _handle, _info, kind, index, item):
        if kind != 2:
            raise AssertionError("Compatible driver list only")
        if index >= self.candidate_count:
            return 0
        value = item._obj
        value.provider, value.version, value.reserved = self.provider, self.version, 77
        return 1

    def detail(self, _handle, _info, _driver, buffer, size, required):
        detail = ctypes.cast(buffer, ctypes.POINTER(native.DriverDetail)).contents
        detail.inf = self.inf
        required._obj.value = native.DriverDetail.hardware.offset + 18
        return int(self.detail_ok)

    def selected(self, _handle, _info, item):
        item._obj.provider = self.provider
        item._obj.version = self.version + int(self.selected_mismatch)
        item._obj.reserved = 77
        return 1

    def register(self, code, _handle, _info):
        if code != 0x19:
            raise AssertionError("Only new-device registration is permitted")
        self.events.append("register")
        return self.register_result

    def install(self, _window, _handle, _info, selected, flags, reboot):
        if selected is None or flags != 0:
            raise AssertionError("Explicit selected driver, no implicit best match or force flags")
        self.events.append("install")
        reboot._obj.value = self.reboot
        return self.install_result

    def destroy_drivers(self, *_arguments):
        self.events.append("destroy-drivers")
        return int(self.close_ok)

    def destroy_info(self, *_arguments):
        self.events.append("destroy-info")
        return int(self.close_ok)

    def instance(self, *_arguments):
        return self.instance_value

    def ensure_clean(self, *, current=None):
        self.events.append(("inventory", current))

    def close(self):
        self.closed = True


def expected(phase):
    value = fixtures.completed_value()
    value["phase"] = phase
    return SimpleNamespace(value=lambda: value)


@contextmanager
def native_model(api=None):
    api = api or FakeNativeApi()
    with (
        patch.object(native, "NativeTapApi", FakeNativeApi),
        patch.object(native, "ApprovedStagedDriver", FakeApproval),
        patch.object(native, "WindowsDriverStore") as store,
        patch.object(native.ctypes, "get_last_error", side_effect=lambda: api.error, create=True),
    ):
        store.return_value.verify.return_value = fixtures.package_report()
        context = native.NativeTapCandidate.__new__(native.NativeTapCandidate)
        try:
            native.NativeTapCandidate.__init__(
                context, api, FakeApproval(), FakeJournal(), expected("allocating")
            )
            yield context, api
        finally:
            api.close_ok = True
            context.close()


class ApiModels(unittest.TestCase):
    def test_inventory_exclusion_is_live_context_not_a_caller_supplied_name(self):
        import threading

        api = native.NativeTapApi.__new__(native.NativeTapApi)
        api._lock = threading.RLock()
        api.inventory = None
        api.api = Mock()
        for value in ("ROOT\\MASKPROXYTAP\\" + "A" * 32, SimpleNamespace(instance="name")):
            with self.subTest(kind=type(value).__name__), self.assertRaises(ClientError):
                api.ensure_clean(current=value)
        api.api.SetupDiGetClassDevsW.assert_not_called()
        SAFETY_PROOF.add("live-exclusion")

    def test_exact_single_inf_candidate_flags_and_explicit_driver_install(self):
        with native_model() as (context, api):
            context.select()
            self.assertEqual(api.parameters_value.driver_path, api.inf)
            self.assertEqual(api.parameters_value.flags & 0x810000, 0x810000)
            registered = context.register(FakeJournal(), expected("register_calling"))
            installed = context.install(FakeJournal(), expected("install_calling"))
            self.assertEqual(registered, {"return": 1, "error": 0})
            self.assertEqual(installed, {"return": 1, "error": 0, "reboot": 0})
        self.assertEqual(api.events[-2:], ["destroy-drivers", "destroy-info"])
        SAFETY_PROOF.add("exact-driver")

    def test_wrong_candidate_path_provider_version_ambiguity_or_list_bound_refuse(self):
        for key, value in (
            ("inf", r"C:\other\oem6.inf"),
            ("provider", "Other"),
            ("version", 9 << 48),
            ("candidate_count", 0),
            ("candidate_count", 2),
            ("candidate_count", 129),
            ("detail_ok", False),
            ("build_ok", False),
            ("set_ok", False),
            ("selected_mismatch", True),
        ):
            api = FakeNativeApi()
            setattr(api, key, value)
            with self.subTest(key=key, value=value), native_model(api) as (context, _api):
                with self.assertRaises(ClientError):
                    context.select()
                api.api.SetupDiCallClassInstaller.assert_not_called()
                api.newdev.DiInstallDevice.assert_not_called()
        SAFETY_PROOF.add("candidate-refusal")

    def test_wrong_phase_or_live_instance_never_registers(self):
        with native_model() as (context, api):
            context.select()
            for phase in ("allocated", "install_calling"):
                with self.assertRaises(ClientError):
                    context.register(FakeJournal(), expected(phase))
            api.instance_value = r"ROOT\OTHER\INSTANCE"
            with self.assertRaises(ClientError):
                context.register(FakeJournal(), expected("register_calling"))
            api.api.SetupDiCallClassInstaller.assert_not_called()
        SAFETY_PROOF.add("phase-instance")

    def test_false_zero_native_results_preserved_and_reboot_not_hidden(self):
        with native_model() as (context, api):
            context.select()
            api.error, api.register_result = 0, 0
            value = context.register(FakeJournal(), expected("register_calling"))
            self.assertEqual(value, {"return": 0, "error": 0})
            api.install_result, api.reboot = 0, 1
            value = context.install(FakeJournal(), expected("install_calling"))
            self.assertEqual(value, {"return": 0, "error": 0, "reboot": 1})
        SAFETY_PROOF.add("truthful-result")

    def test_close_failure_keeps_original_info_list_and_rejects_reuse(self):
        with native_model() as (context, api):
            context.select()
            api.close_ok = False
            with self.assertRaises(ClientError) as result:
                context.close()
            self.assertIs(result.exception.tap_native_owner, context)
            self.assertEqual(context.handle, 71)
            self.assertTrue(context.driver_list)
            self.assertFalse(context.closed)
            with self.assertRaises(ClientError):
                context.select()
            api.close_ok = True
            context.close()
            self.assertIsNone(context.handle)
        SAFETY_PROOF.add("native-owner")

    def test_collision_never_opens_or_registers_an_existing_instance(self):
        api = FakeNativeApi()
        api.api.SetupDiCreateDeviceInfoW.side_effect = lambda *_arguments: 0
        with self.assertRaises(ClientError), native_model(api):
            pass
        api.api.SetupDiCallClassInstaller.assert_not_called()
        api.newdev.DiInstallDevice.assert_not_called()
        self.assertEqual(api.events, ["destroy-info"])
        SAFETY_PROOF.add("collision")


class CanonicalModels(unittest.TestCase):
    @unittest.skipUnless(fixtures.safe_environment(), "Safe existing private temp required")
    def test_real_private_marker_creation_reopen_and_tampering_refusal(self):
        from maskproxy_device.private_storage import WindowsSecurity, private_directory

        with tempfile.TemporaryDirectory(prefix="tap-marker-") as directory:
            profile = private_directory(Path(directory) / "profile", create=True)
            security = WindowsSecurity() if os.name == "nt" else SimpleNamespace(sid="fixture")
            with patch.object(parent, "_trusted_profile", return_value=(profile, security)):
                root = parent.canonical_root(create=True)
                marker = root / "ownership.json"
                original = marker.read_bytes()
                self.assertEqual(parent.canonical_root(), root)
                self.assertEqual(parent.canonical_root(create=True), root)
                self.assertEqual(marker.read_bytes(), original)
                marker.write_bytes(b'{"v":1,"purpose":"foreign","owner_sha256":"invalid"}')
                with self.assertRaises(ClientError):
                    parent.canonical_root(create=True)
                self.assertEqual(
                    marker.read_bytes(),
                    b'{"v":1,"purpose":"foreign","owner_sha256":"invalid"}',
                )
        SAFETY_PROOF.add("private-marker")

    def test_unsupported_platform_before_any_profile_or_target_call(self):
        with (
            patch.object(parent, "_supported", return_value=False),
            patch.object(parent, "WindowsSecurity") as security,
            patch.object(parent, "present") as probe,
            self.assertRaises(ClientError),
        ):
            parent.canonical_root(create=True)
        security.assert_not_called()
        probe.assert_not_called()
        SAFETY_PROOF.add("platform")

    def test_roaming_profile_refuses_before_any_filesystem_probe(self):
        with (
            patch.object(parent, "_supported", return_value=True),
            patch.object(
                parent,
                "WindowsSecurity",
                return_value=SimpleNamespace(profile=r"\\server\profile\user"),
            ),
            patch.object(parent.Path, "lstat") as probe,
            self.assertRaises(ClientError),
        ):
            parent.canonical_root(create=True)
        probe.assert_not_called()
        SAFETY_PROOF.add("lexical")

    def test_legacy_client_root_blocks_before_installer_directory_write(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory)
            with (
                patch.object(
                    parent,
                    "_trusted_profile",
                    return_value=(profile, SimpleNamespace(sid="fixture-owner")),
                ),
                patch.object(
                    parent, "present", side_effect=lambda p: p.name == ".maskproxy-device"
                ),
                patch.object(parent, "private_directory") as create,
                self.assertRaises(ClientError),
            ):
                parent.canonical_root(create=True)
            create.assert_not_called()
        SAFETY_PROOF.add("legacy-root")

    def test_no_arbitrary_root_or_native_command_in_worker_frame(self):
        with self.assertRaises(TypeError):
            parent.TapProvisioner(root=Path("alternate"))
        for value in (
            {"v": True, "token": "a" * 32},
            {"v": 1, "token": "a" * 31},
            {"v": 1, "token": "a" * 32, "root": "alternate"},
            {"v": 1, "token": "a" * 32, "command": "install"},
        ):
            raw = json.dumps(value).encode()
            with patch.object(worker.sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))):
                with self.assertRaises(ClientError):
                    worker.read_request()
        SAFETY_PROOF.add("frame-root")


class WorkerFrames(unittest.TestCase):
    def test_actual_worker_entrypoint_distinguishes_empty_eof_from_invalid_frame(self):
        from maskproxy_device.vpn_process import GuardedProcess

        for data, expected in ((b"", 0), (b'{"v":', 1)):
            with self.subTest(data=data):
                with GuardedProcess(
                    [sys._base_executable, "-I", str(Path(worker.__file__).resolve())]
                ) as child:
                    if data:
                        child.write_input(data)
                    else:
                        child.process.stdin.close()  # Actual EOF on the original owned stream.
                    import time

                    deadline = time.monotonic() + 10
                    while child.poll() is None:
                        if time.monotonic() >= deadline:
                            self.fail("Actual EOF-only worker failed to retire")
                        time.sleep(0.01)
                    self.assertEqual(child.poll(), expected)
                self.assertTrue(child.closed)
                self.assertTrue(child.exit_confirmed)
                if os.name == "nt":
                    from maskproxy_device.vpn_process_windows import normal_job_closed

                    self.assertEqual(normal_job_closed(child.process), expected == 0)
        SAFETY_PROOF.add("actual-entrypoint")

    def test_empty_eof_does_not_open_canonical_state_or_native_api(self):
        with (
            patch.object(worker.sys, "stdin", io.TextIOWrapper(io.BytesIO(b""))),
            patch.object(worker, "canonical_root") as root,
            patch.object(worker, "NativeTapApi") as api,
        ):
            self.assertEqual(worker.main(), 0)
        root.assert_not_called()
        api.assert_not_called()
        SAFETY_PROOF.add("empty-eof")

    def test_duplicate_partial_or_oversized_request_refuses_before_run(self):
        for raw in (b'{"v":1,"v":1}', b'{"v":', b"x" * 8193):
            with (
                patch.object(worker.sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))),
                patch.object(worker, "run") as run,
                self.assertRaises(ClientError),
            ):
                worker.main()
            run.assert_not_called()
        SAFETY_PROOF.add("bad-eof")

    def test_sdk_drift_or_wrong_token_refuses_before_native_or_source(self):
        value = fixtures.completed_value()
        value.update(
            phase="attached",
            revision=1,
            registration_attempted=False,
            registration=None,
            installation=None,
            device=None,
            driver=None,
            native_status=None,
            context_closed=False,
            reason="",
            helper_retired=False,
        )
        entry = _entry(1, value)
        for token, fingerprint in (("c" * 32, "b" * 64), ("a" * 32, "c" * 64)):
            store = SimpleNamespace(load=lambda: entry)
            with (
                patch.object(worker, "canonical_root", return_value=HERE),
                patch.object(worker.TapProvisionJournal, "open", return_value=store),
                patch.object(worker, "sdk_fingerprint", return_value=fingerprint),
                patch.object(worker, "NativeTapApi") as api,
                self.assertRaises(ClientError),
            ):
                worker.run({"v": 1, "token": token})
            api.assert_not_called()
        SAFETY_PROOF.add("sdk-token")


def fixture_main(mode):
    """Declared journal/channel fixture only; no native object is instantiated."""
    request = worker.read_request()
    if request is None:
        return 0
    root = HERE / ("tap-provision-fixture-" + mode)
    store = TapProvisionJournal.open(root)
    entry = store.load()
    if (
        entry is None
        or entry.value()["token"] != request["token"]
        or entry.value()["sdk_sha256"] != parent.sdk_fingerprint()
    ):
        raise AssertionError("Exact fixture token/source required")
    store.actor(entry, worker=True)
    if mode == "before":
        return 0
    entry = store.advance(entry, "allocating")
    if mode == "no-register":
        store.advance(entry, "reported", reason="candidate_unavailable", context_closed=True)
        return 0
    entry = store.advance(entry, "allocated")
    entry = store.advance(entry, "register_calling")
    if mode == "cut":
        return 0
    entry = store.advance(entry, "register_returned", registration={"return": 1, "error": 0})
    entry = store.advance(entry, "install_calling")
    installation = {"return": 1, "error": 0, "reboot": int(mode == "reboot")}
    entry = store.advance(entry, "install_returned", installation=installation)
    device, driver, status = fixtures.native_data(entry.value()["instance"])
    store.advance(
        entry,
        "reported",
        device=device,
        driver=driver,
        native_status=status,
        reason="reboot_required" if mode == "reboot" else "",
        context_closed=True,
    )
    return 0


@unittest.skipUnless(
    fixtures.safe_environment() and os.name == "nt",
    "Explicit Windows private source fixtures required; no ACL repair",
)
class LifecycleFixtures(unittest.TestCase):
    def setUp(self):
        self.roots, self.parents = [], []
        self.stack = []
        self.start_patch(patch.object(parent, "_supported", return_value=True))
        self.start_patch(patch.object(parent, "reject_client_root"))
        self.start_patch(patch.object(parent, "NativeTapApi", FakeControllerApi))
        self.start_patch(patch.object(parent, "ApprovedStagedDriver", FakeApproval))

    def start_patch(self, item):
        item.start()
        self.stack.append(item)

    def tearDown(self):
        # These helpers never create a device. Retire their actual owned child
        # first, then release declared fake source/real lease and owned fixture data.
        for owner in self.parents:
            if owner.child is not None:
                owner.child.close()
            if owner.approval is not None:
                owner.approval.close()
            if owner.lock is not None:
                owner.lock.close()
        import shutil

        for root in self.roots:
            if root.parent != HERE or not root.name.startswith("tap-provision-fixture-"):
                raise AssertionError("Exact owned fixture required")
            shutil.rmtree(root)
        for item in reversed(self.stack):
            item.stop()

    def owner(self, mode):
        root = HERE / ("tap-provision-fixture-" + mode)
        if root.exists():
            raise AssertionError("Do not overwrite old fixture data")
        from maskproxy_device.private_storage import private_directory

        private_directory(root, create=True)
        self.roots.append(root)
        self.start_patch(patch.object(parent, "canonical_root", return_value=root))
        value = parent.TapProvisioner(
            HERE / "fake-input",
            fixtures.package_report(),
            _worker_command=lambda _request: [
                sys._base_executable,
                "-I",
                str(Path(__file__).resolve()),
                "--fixture-worker",
                mode,
            ],
        )
        self.parents.append(value)
        return value

    def test_bound_helper_report_retirement_and_data_only_repeat(self):
        owner = self.owner("report")
        with owner:
            value = owner.provision()
            self.assertTrue(value.ready)
            self.assertTrue(owner.child.closed)
            self.assertEqual(owner.provision(), value)
        self.assertTrue(owner.approval.closed)
        SAFETY_PROOF.add("owned-channel")

    def test_call_cut_preserves_unknown_and_original_source_owner(self):
        owner = self.owner("cut")
        with self.assertRaises(ClientError) as result:
            owner.provision()
        self.assertIs(result.exception.tap_provision_owner, owner)
        self.assertFalse(owner.approval.closed)
        self.assertTrue(owner.child.closed)
        self.assertEqual(owner.journal.load().value()["phase"], "register_calling")
        self.assertFalse(owner.journal.load().permits_new_operation)
        SAFETY_PROOF.add("unknown-retained")

    def test_before_work_exit_never_invents_result_or_clears_row(self):
        owner = self.owner("before")
        with self.assertRaises(ClientError):
            owner.provision()
        self.assertEqual(owner.journal.load().value()["phase"], "attached")
        self.assertFalse(owner.approval.closed)
        SAFETY_PROOF.add("before-cut")

    def test_reboot_flag_is_immutable_not_ready_and_not_retryable(self):
        owner = self.owner("reboot")
        with owner:
            value = owner.provision()
            self.assertFalse(value.ready)
            self.assertFalse(value.permits_new_operation)
            self.assertEqual(value.value()["installation"]["reboot"], 1)
        SAFETY_PROOF.add("reboot")

    def test_known_no_registration_requires_fresh_owned_context(self):
        owner = self.owner("no-register")
        with owner:
            value = owner.provision()
            self.assertTrue(value.permits_new_operation)
            with self.assertRaises(ClientError):
                owner.provision()
            self.assertEqual(owner.journal.load(), value)
        SAFETY_PROOF.add("no-registration")


class FakeControllerApi:
    def __init__(self):
        self.closed = False

    def ensure_clean(self):
        pass

    def close(self):
        self.closed = True


class ZZNativeFirstProvisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ALLOW_PROVISION or PACKAGE is None or REPORT is None or os.name != "nt":
            raise unittest.SkipTest(
                "Explicit once-only approved backup installation authorization required"
            )
        required = {
            "actual-entrypoint",
            "private-marker",
            "exact-driver",
            "live-exclusion",
            "candidate-refusal",
            "phase-instance",
            "truthful-result",
            "native-owner",
            "collision",
            "platform",
            "lexical",
            "legacy-root",
            "frame-root",
            "empty-eof",
            "bad-eof",
            "sdk-token",
            "owned-channel",
            "unknown-retained",
            "before-cut",
            "reboot",
            "no-registration",
        }
        if not required <= SAFETY_PROOF:
            raise AssertionError("All nonmutating model/channel preflights must pass first")

    def test_explicit_first_install_and_historical_receipt_without_repeating_native_call(self):
        global NATIVE_RESULT
        with parent.TapProvisioner(PACKAGE, REPORT) as operation:
            entry = operation.provision()
            NATIVE_RESULT = entry.value()
            self.assertTrue(entry.ready, "Native result retained; never automatically retry it")
            self.assertEqual(operation.root.name, parent.INSTALLER)
            self.assertTrue(operation.child.closed)
            self.assertEqual(operation.provision(), entry)
        with parent.TapProvisioner() as replay:
            self.assertEqual(replay.provision(), entry)
            self.assertIsNone(replay.child)
            self.assertIsNone(replay.approval)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fixture-worker":
        sys.exit(fixture_main(sys.argv[2]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path)
    parser.add_argument("--report-file", type=Path)
    parser.add_argument("--allow-provision", action="store_true")
    args, remaining = parser.parse_known_args()
    PACKAGE = args.package
    REPORT = json.loads(args.report_file.read_bytes()) if args.report_file else None
    ALLOW_PROVISION = args.allow_provision
    unittest.main(argv=[sys.argv[0], *remaining])
