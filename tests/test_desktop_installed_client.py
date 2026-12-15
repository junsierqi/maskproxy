"""Safe installed-entry provenance/negative models; no SDK or native effects."""

import hashlib
import json
import stat
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

import desktop_installed_client as module


class CodecTests(unittest.TestCase):
    def test_trusted_paths_reject_foreign_writable_linked_or_shared_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "public-fixture"
            target.write_bytes(b"fixture")

            def attributes(path):
                mode = (stat.S_IFREG | 0o600) if path == target else (stat.S_IFDIR | 0o755)
                return types.SimpleNamespace(st_uid=0, st_mode=mode, st_nlink=1)

            with patch.object(Path, "lstat", autospec=True, side_effect=attributes):
                self.assertEqual(module.trusted(target), target)
            variants = (
                dict(st_uid=1000, st_mode=stat.S_IFREG | 0o600, st_nlink=1),
                dict(st_uid=0, st_mode=stat.S_IFREG | 0o622, st_nlink=1),
                dict(st_uid=0, st_mode=stat.S_IFLNK | 0o700, st_nlink=1),
                dict(st_uid=0, st_mode=stat.S_IFREG | 0o600, st_nlink=2),
            )
            for fields in variants:

                def observed(path, fields=fields):
                    return types.SimpleNamespace(**fields) if path == target else attributes(path)

                with (
                    self.subTest(fields=fields),
                    patch.object(Path, "lstat", autospec=True, side_effect=observed),
                    self.assertRaises(ValueError),
                ):
                    module.trusted(target)

            def writable_parent(path):
                if path == target.parent:
                    return types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o777, st_nlink=1)
                return attributes(path)

            with (
                patch.object(Path, "lstat", autospec=True, side_effect=writable_parent),
                self.assertRaises(ValueError),
            ):
                module.trusted(target)

    def test_context_paths_and_duplicate_keys_refuse_before_any_io(self):
        with patch.object(module.os, "open", side_effect=AssertionError("Unexpected I/O")):
            self.assertEqual(module.absolute("/owned/install"), "/owned/install")
            for value in (None, False, "relative", "/", "/a/../b", "/a//b", "/a/", "/a\n", "/a\\b"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    module.absolute(value)
            with self.assertRaises(ValueError):
                module.decode(b'{"files":{},"files":{"foreign":"bytes"}}')

    def test_archive_traversal_links_special_files_and_bounds_refuse(self):
        valid = zipfile.ZipInfo("package/module.py")
        self.assertEqual(module.member_name(valid), valid.filename)
        for name in ("/absolute", "../escape", "a/../b", "a//b", "a\\b", "a.data/b", "a\nb"):
            item = zipfile.ZipInfo("raw-linux-member")
            item.filename = item.orig_filename = name
            with self.subTest(name=name), self.assertRaises(ValueError):
                module.member_name(item)
        for mode in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFSOCK):
            item = zipfile.ZipInfo("package/module.py")
            item.external_attr = (mode | 0o600) << 16
            with self.assertRaises(ValueError):
                module.member_name(item)
        valid.file_size = module.MAX_FILE + 1
        with self.assertRaises(ValueError):
            module.member_name(valid)

    def test_loaded_source_unknown_module_and_extended_package_path_refuse(self):
        package = Path(__file__).resolve().parent / "fixture-installed-package"
        sdk = types.SimpleNamespace(__file__=str(package / "__init__.py"), __path__=[str(package)])
        known = {
            "maskproxy_device/__init__.py": "fixture",
            "maskproxy_device/controller.py": "fixture",
        }
        module.loaded_origins(package, {"maskproxy_device": sdk}, known)
        for name, path in (
            ("maskproxy_device.controller", package.parent / "source/controller.py"),
            ("maskproxy_device.unknown", package / "unknown.py"),
            ("maskproxy_device.controller", package / ".." / "controller.py"),
        ):
            values = {"maskproxy_device": sdk, name: types.SimpleNamespace(__file__=str(path))}
            with self.subTest(name=name, path=path), self.assertRaises(ValueError):
                module.loaded_origins(package, values, known)
        with self.assertRaises(ValueError):
            module.loaded_origins(package, {"maskproxy_device": sdk, "django": object()}, known)
        sdk.__path__.append(str(package.parent / "source"))
        with self.assertRaises(ValueError):
            module.loaded_origins(package, {"maskproxy_device": sdk}, known)

    def test_nonlinux_or_nonroot_refuses_before_files_or_sdk_import(self):
        with (
            patch.object(module, "trusted") as trusted,
            patch.object(module.importlib, "import_module") as imported,
        ):
            with patch.object(module.sys, "platform", "win32"), self.assertRaises(ValueError):
                module.InstalledClient("/owned/install")
            with (
                patch.object(module.sys, "platform", "linux"),
                patch.object(module.os, "geteuid", return_value=1000, create=True),
                self.assertRaises(ValueError),
            ):
                module.InstalledClient("/owned/install")
            trusted.assert_not_called()
            imported.assert_not_called()

    def test_wrong_context_does_not_create_receipt_or_import_sdk(self):
        with (
            patch.object(module, "InstalledClient", side_effect=ValueError("wrong manifest")),
            patch.object(module, "write_json") as receipt,
            patch.object(module.importlib, "import_module") as imported,
        ):
            with self.assertRaises(ValueError):
                module.run_client({"installed_root": "/owned/install"})
            receipt.assert_not_called()
            imported.assert_not_called()

    def test_preload_rejects_wrong_interpreter_or_preexisting_sdk_before_import(self):
        context = object.__new__(module.InstalledClient)
        context.prefix = Path(sys.prefix).resolve()
        context.python = Path(sys.executable).absolute()
        with patch.object(module.importlib, "import_module") as imported:
            with patch.object(module.sys, "flags", types.SimpleNamespace(isolated=0)):
                with self.assertRaises(ValueError):
                    context.preload()
            with (
                patch.object(module.sys, "flags", types.SimpleNamespace(isolated=1)),
                patch.dict(module.sys.modules, {"maskproxy_device": object()}),
            ):
                with self.assertRaises(ValueError):
                    context.preload()
            imported.assert_not_called()


class MemberTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.site = self.root / "site"
        self.site.mkdir()
        (self.root / "wheelhouse").mkdir()
        self.distributions, self.rows = [], []
        self.archive_bytes, self.license = {}, None
        for name, version in {"maskproxy-device": "0.1.0.dev2", **module.PINS}.items():
            package = name.replace("-", "_")
            info = package + "-" + version + ".dist-info"
            files = {
                package + "/__init__.py": b"# public fixture only\n",
                info + "/METADATA": b"public metadata fixture\n",
                info + "/LICENSE": b"public dependency license fixture\n",
                info + "/RECORD": b"installation may rewrite this file\n",
            }
            wheel = self.root / "wheelhouse" / (package + "-" + version + "-py3-none-any.whl")
            with zipfile.ZipFile(wheel, "w") as archive:
                for key, value in files.items():
                    archive.writestr(key, value)
                    path = self.site / key
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(value)
            raw = wheel.read_bytes()
            self.archive_bytes[wheel] = raw
            self.rows.append(
                dict(
                    filename=wheel.name,
                    version=version,
                    sha256=hashlib.sha256(raw).hexdigest(),
                    bytes=len(raw),
                    provenance="locally-built-frozen-sdk"
                    if name == "maskproxy-device"
                    else "pypi-version-json-https",
                )
            )
            self.distributions.append(
                types.SimpleNamespace(
                    metadata={"Name": name},
                    version=version,
                    locate_file=lambda value: self.site / value,
                    requires=["cryptography==51.0.1"],
                    entry_points=[
                        types.SimpleNamespace(
                            name="maskproxy-device",
                            value="maskproxy_device.controller:main",
                            group="console_scripts",
                        )
                    ],
                )
            )
            if name == "pycparser":
                self.license = self.site / info / "LICENSE"
        context = self.context = object.__new__(module.InstalledClient)
        context.root, context.site, context.version = self.root, self.site, "0.1.0.dev2"
        context.sdk = {
            "maskproxy_device/__init__.py": hashlib.sha256(
                (self.site / "maskproxy_device/__init__.py").read_bytes()
            ).hexdigest()
        }
        context.manifest_path, context.catalog_path = (
            self.root / "manifest.json",
            self.root / "catalog.json",
        )
        context.manifest_raw, context.catalog_raw = b"{}", json.dumps(self.rows).encode()
        context.manifest_path.write_bytes(context.manifest_raw)
        context.catalog_path.write_bytes(context.catalog_raw)
        context.catalog = self.rows
        # Public model files deliberately have no native ownership assertion.
        trusted = patch.object(module, "trusted", side_effect=lambda path, **_: Path(path))
        trusted.start()
        self.addCleanup(trusted.stop)
        distributions = patch.object(
            module.importlib.metadata, "distributions", return_value=self.distributions
        )
        distributions.start()
        self.addCleanup(distributions.stop)

    def test_actual_installed_member_tamper_and_archive_tamper_refuse(self):
        self.assertEqual(self.context.verify(), 12)
        before = self.license.read_bytes()
        self.license.write_bytes(b"changed owned fixture")
        with self.assertRaises(ValueError):
            self.context.verify()
        self.license.write_bytes(before)
        self.assertEqual(self.context.verify(), 12)
        path = next(iter(self.archive_bytes))
        path.write_bytes(self.archive_bytes[path] + b"unexpected archive trailer")
        with self.assertRaises(ValueError):
            self.context.verify()

    def test_resealed_archive_escape_is_rejected_before_outside_access(self):
        row = self.rows[0]
        path = self.root / "wheelhouse" / row["filename"]
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("../escaped.py", b"public malicious fixture")
        raw = path.read_bytes()
        row.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        self.context.catalog_raw = json.dumps(self.rows).encode()
        self.context.catalog_path.write_bytes(self.context.catalog_raw)
        with self.assertRaises(ValueError):
            self.context.verify()
        self.assertFalse((self.root / "escaped.py").exists())

    def test_unexpected_distribution_and_changed_manifest_refuse(self):
        self.distributions.append(
            types.SimpleNamespace(metadata={"Name": "Django"}, version="fixture")
        )
        with self.assertRaises(ValueError):
            self.context.verify()
        self.distributions.pop()
        self.context.manifest_path.write_bytes(b'{"version":"foreign"}')
        with self.assertRaises(ValueError):
            self.context.verify()


class ErrorTests(unittest.TestCase):
    def context(self, root):
        return types.SimpleNamespace(
            root=root,
            prefix=root / "venv",
            python=root / "venv/bin/python",
            sdk_digest="fixture",
            sdk={"fixture": "hash"},
            member_count=207,
            version="fixture",
            preload=Mock(),
            postcheck=Mock(),
        )

    def test_recovery_schema_refuses_before_context_or_receipt_creation(self):
        good = dict(
            installed_root="/owned/install", recovery=dict(action="recover"), enter_namespace=True
        )
        module.validate_recovery_input(good)
        for value in (
            None,
            {},
            {**good, "extra": 1},
            {**good, "enter_namespace": 1},
            {**good, "enter_namespace": "false"},
            {**good, "recovery": None},
            {**good, "recovery": dict(action="restore-owned")},
            {**good, "installed_root": "/a/../b"},
        ):
            with (
                self.subTest(value=value),
                patch.object(module, "InstalledClient") as context,
                patch.object(module, "write_json") as receipt,
                self.assertRaises(ValueError),
            ):
                module.run_client(value, recovery=True)
            context.assert_not_called()
            receipt.assert_not_called()

    def test_recovery_receipt_records_outcome_without_claiming_restoration(self):
        outcome = dict(error="session_dns_retirement_uncertain", recovery_required=True)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = self.context(root)
            worker = Mock(return_value=outcome)
            value = dict(
                installed_root="/owned/install",
                recovery=dict(action="recover"),
                enter_namespace=False,
            )
            with (
                patch.object(module, "InstalledClient", return_value=context),
                patch.object(module, "trusted"),
                # Linux mode model; this safe receipt test also runs on Windows.
                patch.object(module.stat, "S_IMODE", return_value=0o700),
                patch.object(
                    module,
                    "fixture_module",
                    return_value=types.SimpleNamespace(recovery_worker=worker),
                ),
            ):
                self.assertEqual(module.run_client(value, recovery=True), outcome)
            worker.assert_called_once_with(value["recovery"], enter_namespace=False)
            proof = json.loads(next((root / "full-recovery-proofs").iterdir()).read_bytes())
            self.assertTrue(proof["accepted"])
            self.assertTrue(proof["postcheck"])
            self.assertEqual(proof["operation"], "recover")
            self.assertEqual(proof["result"], outcome)
            self.assertFalse(proof["enter_namespace"])
            self.assertFalse((root / "full-normal-proofs").exists())

    def test_injected_client_error_exit_is_never_accepted_as_normal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch.object(module, "InstalledClient", return_value=self.context(root)),
                patch.object(module, "trusted"),
                patch.object(module.stat, "S_IMODE", return_value=0o700),
                patch.object(
                    module,
                    "fixture_module",
                    return_value=types.SimpleNamespace(isolated_client=Mock(return_value=1)),
                ),
            ):
                self.assertEqual(module.run_client(dict(installed_root="/owned/install")), 1)
            proof = json.loads(next((root / "full-normal-proofs").iterdir()).read_bytes())
            self.assertFalse(proof["accepted"])
            self.assertTrue(proof["postcheck"])
            self.assertEqual(proof["result"], 1)
            self.assertIsNone(proof["primary_error"])

    def test_receipt_creation_is_exclusive_and_completion_uses_owned_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            module.write_json(path, dict(accepted=False), exclusive=True)
            with self.assertRaises(FileExistsError):
                module.write_json(path, dict(accepted=True), exclusive=True)
            self.assertFalse(json.loads(path.read_bytes())["accepted"])
            module.write_json(path, dict(accepted=True), exclusive=False)
            self.assertTrue(json.loads(path.read_bytes())["accepted"])
            self.assertFalse(path.with_suffix(".pending").exists())

    def test_primary_failure_survives_postcheck_failure_without_accepted_receipt(self):
        original = RuntimeError("original fixture failure")
        directory = Mock()
        directory.exists.return_value = True
        directory.stat.return_value = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700)
        directory.iterdir.return_value = iter(())
        directory.__truediv__ = Mock(return_value=Path("owned-receipt.json"))
        root = Mock()
        root.__truediv__ = Mock(return_value=directory)
        context = types.SimpleNamespace(
            root=root,
            prefix=Path("fixture-prefix"),
            python=Path("fixture-python"),
            sdk_digest="fixture",
            sdk={"public": "fixture"},
            member_count=1,
            version="fixture",
            preload=Mock(),
            postcheck=Mock(side_effect=[None, ValueError("postcheck failure")]),
        )
        routed = types.SimpleNamespace(isolated_client=Mock(side_effect=original))
        with (
            patch.object(module, "InstalledClient", return_value=context),
            patch.object(module, "trusted"),
            patch.object(module, "write_json") as receipt,
            patch.dict(module.sys.modules, {"desktop_routed_vpn_test": routed}),
            patch.object(module.sys, "path", list(sys.path)),
        ):
            with self.assertRaises(RuntimeError) as caught:
                module.run_client({"installed_root": "/owned/install"})
            self.assertIs(caught.exception, original)
            self.assertEqual(receipt.call_count, 1)
            self.assertFalse(receipt.call_args.args[1]["accepted"])
            self.assertTrue(original.__notes__)


if __name__ == "__main__":
    unittest.main()
