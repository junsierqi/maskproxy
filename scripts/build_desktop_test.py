"""Public artifact models and real ZIP/TAR/filesystem refusals; no VPN claim."""

import base64
import csv
import hashlib
import io
import stat
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import build_desktop as module


class PackageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="maskproxy-package-")
        self.directory = Path(temporary.name).resolve(strict=True)
        temporary._finalizer.detach()  # Only the checked exact test directory is retired.

        def retire():
            if Path(temporary.name).resolve(strict=True) != self.directory:
                raise RuntimeError("Owned package test directory changed; retained")
            module.directory(self.directory)
            temporary.cleanup()

        self.addCleanup(retire)
        self.snapshot = module.capture(module.ROOT / "clients/desktop")
        self.metadata = (
            "Metadata-Version: 2.4\nName: maskproxy-device\n"
            f"Version: {self.snapshot.project['version']}\n"
            "Requires-Python: >=3.12\nRequires-Dist: cryptography==51.0.1\n\n"
        ).encode()
        self.entries = b"[console_scripts]\nmaskproxy-device = maskproxy_device.controller:main\n"

    def wheel_content(self):
        prefix = self.snapshot.dist_info + "/"
        return {
            **self.snapshot.payload,
            prefix + "METADATA": self.metadata,
            prefix + "entry_points.txt": self.entries,
            prefix + "top_level.txt": b"maskproxy_device\n",
            prefix + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        }

    def wheel(self, content, *, duplicate=None, link=None, record_edit=None):
        content = dict(content)
        record_name = self.snapshot.dist_info + "/RECORD"
        rows = []
        for name, raw in content.items():
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=")
            rows.append([name, "sha256=" + digest.decode(), str(len(raw))])
        rows.append([record_name, "", ""])
        if record_edit is not None:
            record_edit(rows)
        stream = io.StringIO(newline="")
        csv.writer(stream).writerows(rows)
        content[record_name] = stream.getvalue().encode()
        path = self.directory / "model.whl"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, raw in content.items():
                if name == link:
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    archive.writestr(info, raw)
                else:
                    archive.writestr(name, raw)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    archive.writestr(duplicate, content[duplicate])
        return path

    def sdist_content(self):
        egg = module.PACKAGE + ".egg-info/"
        content = {
            **self.snapshot.inputs,
            "PKG-INFO": self.metadata,
            "setup.cfg": b"[egg_info]\ntag_build =\ntag_date = 0\n",
            egg + "PKG-INFO": self.metadata,
            egg + "entry_points.txt": self.entries,
            egg + "top_level.txt": b"maskproxy_device\n",
            egg + "requires.txt": b"cryptography==51.0.1\n",
            egg + "dependency_links.txt": b"\n",
        }
        content[egg + "SOURCES.txt"] = "\n".join(sorted([*content, egg + "SOURCES.txt"])).encode()
        return content

    def sdist(self, content, *, link=None, duplicate=None):
        path = self.directory / "model.tar.gz"
        prefix = self.snapshot.stem + "/"
        with tarfile.open(path, "w:gz") as archive:
            for name, raw in content.items():
                info = tarfile.TarInfo(prefix + name)
                info.mode = 0o644
                if name == link:
                    info.type, info.linkname = tarfile.SYMTYPE, "/unrelated/target"
                    archive.addfile(info)
                else:
                    info.size = len(raw)
                    archive.addfile(info, io.BytesIO(raw))
                if name == duplicate:
                    archive.addfile(info, io.BytesIO(raw))
        return path

    def test_public_snapshot_workers_resource_and_runtime_requirements_are_consistent(self):
        expected = {
            "__main__.py",
            "key_worker.py",
            "http_worker.py",
            "windows_adapter_worker.py",
            module.RESOURCE,
        }
        self.assertTrue(
            {module.PACKAGE + "/" + n for n in expected} <= self.snapshot.payload.keys()
        )
        self.assertEqual(
            set(self.snapshot.inputs) - self.snapshot.payload.keys(),
            {"pyproject.toml", "README.md"},
        )
        requirements = (module.ROOT / "clients/desktop/requirements.txt").read_text().splitlines()
        self.assertEqual(
            self.snapshot.project["dependencies"],
            [line for line in requirements if line and not line.startswith("#")],
        )

    def test_valid_standard_model_distributions_retain_every_frozen_byte(self):
        wheel = module.verify_wheel(self.wheel(self.wheel_content()), self.snapshot)
        source = module.verify_sdist(self.sdist(self.sdist_content()), self.snapshot)
        self.assertEqual(wheel["source_files"], len(self.snapshot.payload))
        self.assertEqual(source["source_files"], len(self.snapshot.payload))

    def test_missing_resource_or_worker_and_fixture_or_state_leaks_are_refused(self):
        for name in (module.RESOURCE, "key_worker.py"):
            content = self.wheel_content()
            del content[module.PACKAGE + "/" + name]
            with self.subTest(missing=name), self.assertRaises(module.PackageError):
                module.verify_wheel(self.wheel(content), self.snapshot)
        for name in (
            "tests/device_fixture.py",
            "maskproxy_device/state.sqlite3",
            "private-key.pem",
        ):
            content = {**self.wheel_content(), name: b"test-only placeholder"}
            with self.subTest(leak=name), self.assertRaises(module.PackageError):
                module.verify_wheel(self.wheel(content), self.snapshot)

    def test_resealed_same_length_tampering_still_fails_source_parity(self):
        content = self.wheel_content()
        name = module.PACKAGE + "/controller.py"
        raw = content[name]
        content[name] = bytes([raw[0] ^ 1]) + raw[1:]
        with self.assertRaises(module.PackageError):
            module.verify_wheel(self.wheel(content), self.snapshot)

    def test_duplicate_traversal_symlink_and_member_count_are_refused(self):
        content = self.wheel_content()
        known = module.PACKAGE + "/" + module.RESOURCE
        for options in (dict(duplicate=known), dict(link=known)):
            with self.subTest(options=options), self.assertRaises(module.PackageError):
                module.verify_wheel(self.wheel(content, **options), self.snapshot)
        for name in ("../outside.py", "/absolute.py", "maskproxy_device\\injected.py"):
            with self.subTest(name=name), self.assertRaises(module.PackageError):
                module.verify_wheel(self.wheel({**content, name: b"x"}), self.snapshot)
        many = {str(i): b"" for i in range(module.MAX_MEMBERS + 1)}
        with self.assertRaises(module.PackageError):
            module.verify_wheel(self.wheel(many), self.snapshot)

    def test_uncompressed_file_bound_is_checked_before_content_is_accepted(self):
        content = self.wheel_content()
        content[module.PACKAGE + "/controller.py"] = b"x" * (module.MAX_FILE + 1)
        with self.assertRaises(module.PackageError):
            module.verify_wheel(self.wheel(content), self.snapshot)

    def test_metadata_entrypoint_dependency_and_record_integrity_are_enforced(self):
        prefix = self.snapshot.dist_info + "/"
        replacements = [
            ("METADATA", self.metadata.replace(b"cryptography==51.0.1", b"Django==5.0")),
            ("METADATA", self.metadata.replace(b"Name: maskproxy-device", b"Name: different")),
            ("entry_points.txt", self.entries.replace(b"controller:main", b"unknown:run")),
            ("WHEEL", b"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: cp313-win_amd64\n"),
        ]
        for name, raw in replacements:
            with self.subTest(name=name), self.assertRaises(module.PackageError):
                module.verify_wheel(
                    self.wheel({**self.wheel_content(), prefix + name: raw}), self.snapshot
                )

        def wrong_digest(rows):
            rows[0][1] = "sha256=" + "A" * 43

        def duplicate(rows):
            rows.append(rows[0])

        for change in (wrong_digest, duplicate, lambda rows: rows.pop(0)):
            with self.subTest(change=change.__name__), self.assertRaises(module.PackageError):
                module.verify_wheel(
                    self.wheel(self.wheel_content(), record_edit=change), self.snapshot
                )

    def test_source_distribution_leak_link_duplicate_and_stale_bytes_are_refused(self):
        known = module.PACKAGE + "/" + module.RESOURCE
        for options in (dict(link=known), dict(duplicate=known)):
            with self.subTest(options=options), self.assertRaises(module.PackageError):
                module.verify_sdist(self.sdist(self.sdist_content(), **options), self.snapshot)
        for name in ("tests/fixture.py", "../outside.py"):
            with self.subTest(name=name), self.assertRaises(module.PackageError):
                module.verify_sdist(
                    self.sdist({**self.sdist_content(), name: b"placeholder"}), self.snapshot
                )
        content = self.sdist_content()
        content[known] = b"changed public manifest"
        with self.assertRaises(module.PackageError):
            module.verify_sdist(self.sdist(content), self.snapshot)

    def test_existing_output_is_not_overwritten_and_escape_has_no_effect(self):
        root = self.directory
        with self.assertRaises(module.PackageError):
            module.output_directory(root / "outside", root=root)
        self.assertEqual(list(root.iterdir()), [])
        path = module.output_directory(root / "build/owned", root=root)
        marker = path / "original.txt"
        marker.write_bytes(b"original owned evidence")
        with self.assertRaises(FileExistsError):
            module.output_directory(path, root=root)
        self.assertEqual(marker.read_bytes(), b"original owned evidence")

    def test_reparse_directory_refuses_before_canonical_resolution(self):
        path = Mock()
        path.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
        with self.assertRaises(module.PackageError):
            module.directory(path)
        path.resolve.assert_not_called()

    def test_tool_mismatch_cannot_create_output_and_failed_backend_retains_stage(self):
        with (
            patch.object(module, "version", return_value="unreviewed"),
            patch.object(module, "output_directory") as create,
        ):
            with self.assertRaises(module.PackageError):
                module.build("unused")
            create.assert_not_called()
        destination = self.directory / "owned-build"
        destination.mkdir()
        with (
            patch.object(module, "version", side_effect=lambda name: module.BUILD_TOOLS[name]),
            patch.object(module, "output_directory", return_value=destination),
            patch.object(module.subprocess, "run", return_value=SimpleNamespace(returncode=1)),
        ):
            with self.assertRaises(module.PackageError):
                module.build("unused")
        self.assertTrue((destination / "source" / module.PACKAGE / "key_worker.py").is_file())
        self.assertTrue((destination / "build.log").is_file())
        self.assertFalse((destination / "manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
