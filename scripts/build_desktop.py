"""Build a staged public SDK with PEP517; retain owned inputs and verify outputs."""

import argparse
import base64
import configparser
import csv
import hashlib
import io
import json
import re
import stat
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from importlib.metadata import version
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
BUILD_TOOLS = {"build": "1.6.1", "setuptools": "84.2.1"}
PACKAGE = "maskproxy_device"
RESOURCE = "openvpn-windows-amd64.json"
MAX_FILE = 1024 * 1024
MAX_TOTAL = 16 * MAX_FILE
MAX_MEMBERS = 256
ENTRY = {"maskproxy-device": "maskproxy_device.controller:main"}


class PackageError(ValueError):
    pass


def refuse(message):
    raise PackageError(message) from None


def regular(path, *, limit=MAX_FILE):
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & 0x400
        or not 0 <= info.st_size <= limit
    ):
        refuse("Expected a bounded regular public build input")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) != info.st_size or len(raw) > limit:
        refuse("Public build input changed during reading")
    return raw


def directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        refuse("Build directories must not be links or reparse points")
    if path.resolve(strict=True) != path:
        refuse("Build directory canonical path differs")
    return path


def archive_name(name):
    if (
        type(name) is not str
        or not 1 <= len(name) <= 256
        or not name.isascii()
        or "\\" in name
        or "\0" in name
        or name.startswith("/")
        or any(piece in {"", ".", ".."} for piece in name.split("/"))
        or str(PurePosixPath(name)) != name
    ):
        refuse("Unsafe distribution member path")
    return name


@dataclass
class Snapshot:
    inputs: dict[str, bytes]
    project: dict

    @property
    def payload(self):
        return {name: raw for name, raw in self.inputs.items() if name.startswith(PACKAGE + "/")}

    @property
    def stem(self):
        return PACKAGE + "-" + self.project["version"]

    @property
    def dist_info(self):
        return self.stem + ".dist-info"


def capture(source):
    source = directory(Path(source))
    sdk = directory(source / PACKAGE)
    inputs = {name: regular(source / name) for name in ("pyproject.toml", "README.md")}
    config = tomllib.loads(inputs["pyproject.toml"].decode("utf-8"))
    project = config["project"]
    if (
        config.get("build-system")
        != {"requires": ["setuptools==84.2.1"], "build-backend": "setuptools.build_meta"}
        or project.get("name") != "maskproxy-device"
        or type(project.get("version")) is not str
        or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.dev[0-9]+)?", project["version"]) is None
        or project.get("requires-python") != ">=3.12"
        or project.get("dependencies") != ["cryptography==51.0.1"]
        or project.get("scripts") != ENTRY
        or project.get("readme") != "README.md"
        or "dynamic" in project
        or config.get("tool", {}).get("setuptools")
        != {
            "packages": [PACKAGE],
            "include-package-data": False,
            "package-data": {PACKAGE: [RESOURCE]},
        }
    ):
        refuse("Desktop packaging metadata drift requires review")
    for path in sorted(sdk.iterdir()):
        if path.name == "__pycache__":
            continue  # Never traverse or copy a generated cache.
        if path.suffix != ".py" and path.name != RESOURCE:
            refuse("Unexpected SDK content must be reviewed before packaging")
        inputs[PACKAGE + "/" + path.name] = regular(path)
    required = {
        "__init__.py",
        "__main__.py",
        "controller.py",
        "key_worker.py",
        "http_worker.py",
        "windows_adapter_worker.py",
        "vpn_runtime.py",
        RESOURCE,
    }
    if not {PACKAGE + "/" + name for name in required} <= inputs.keys():
        refuse("Desktop package lacks a required worker or resource")
    if len(inputs) > MAX_MEMBERS - 16 or sum(map(len, inputs.values())) > MAX_TOTAL // 2:
        refuse("Public SDK snapshot exceeds the reviewed build bounds")
    return Snapshot(inputs, project)


def metadata(raw, snapshot):
    if len(raw) > MAX_FILE:
        refuse("Distribution metadata exceeds bounds")
    value = BytesParser(policy=policy.default).parsebytes(raw)
    expected = {
        "Name": "maskproxy-device",
        "Version": snapshot.project["version"],
        "Requires-Python": ">=3.12",
        "Requires-Dist": "cryptography==51.0.1",
    }
    if value.defects or any(value.get_all(key) != [item] for key, item in expected.items()):
        refuse("Distribution metadata does not match the frozen project")


def entrypoints(raw):
    value = configparser.ConfigParser(interpolation=None, strict=True)
    value.optionxform = str
    value.read_string(raw.decode("utf-8"))
    if (
        value.defaults()
        or value.sections() != ["console_scripts"]
        or dict(value["console_scripts"]) != ENTRY
    ):
        refuse("Unexpected distribution entry points")


def hash_record(raw):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def verify_wheel(path, snapshot):
    regular(path, limit=MAX_TOTAL)
    names = {
        *snapshot.payload,
        *(
            snapshot.dist_info + "/" + name
            for name in ("METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD")
        ),
    }
    content = {}
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not 1 <= len(entries) <= MAX_MEMBERS or len({i.filename for i in entries}) != len(
            entries
        ):
            refuse("Duplicate or excessive wheel members")
        total = 0
        for item in entries:
            name = archive_name(item.filename)
            mode = item.external_attr >> 16
            if (
                name not in names
                or item.orig_filename != name
                or item.is_dir()
                or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                or mode & 0o7000
                or item.flag_bits & 1
                or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or not 0 <= item.file_size <= MAX_FILE
            ):
                refuse("Unknown, special or oversized wheel member")
            total += item.file_size
            if total > MAX_TOTAL:
                refuse("Uncompressed wheel exceeds reviewed bounds")
            if name in snapshot.payload and item.file_size != len(snapshot.payload[name]):
                refuse("Wheel source length differs from the frozen SDK")
            content[name] = archive.read(item)
    if content.keys() != names or any(
        content[name] != raw for name, raw in snapshot.payload.items()
    ):
        refuse("Wheel membership or source differs from the frozen SDK")
    info = snapshot.dist_info + "/"
    metadata(content[info + "METADATA"], snapshot)
    entrypoints(content[info + "entry_points.txt"])
    if content[info + "top_level.txt"].decode("ascii").split() != [PACKAGE]:
        refuse("Unexpected top-level package")
    wheel = BytesParser(policy=policy.default).parsebytes(content[info + "WHEEL"])
    if (
        wheel.defects
        or wheel.get_all("Wheel-Version") != ["1.0"]
        or wheel.get_all("Root-Is-Purelib") != ["true"]
        or wheel.get_all("Tag") != ["py3-none-any"]
    ):
        refuse("Unexpected wheel layout or compatibility tag")
    rows = list(csv.reader(io.StringIO(content[info + "RECORD"].decode("utf-8"))))
    if any(len(row) != 3 for row in rows) or len({r[0] for r in rows}) != len(rows):
        refuse("Invalid or duplicate wheel RECORD")
    if {row[0] for row in rows} != names:
        refuse("Wheel RECORD does not cover every member exactly")
    for name, digest, size in rows:
        expected = (
            ("", "")
            if name == info + "RECORD"
            else (hash_record(content[name]), str(len(content[name])))
        )
        if (digest, size) != expected:
            refuse("Wheel RECORD integrity differs")
    return dict(members=len(content), source_files=len(snapshot.payload))


def verify_sdist(path, snapshot):
    regular(path, limit=MAX_TOTAL)
    generated = {
        "PKG-INFO",
        "setup.cfg",
        *(
            PACKAGE + ".egg-info/" + name
            for name in (
                "PKG-INFO",
                "SOURCES.txt",
                "dependency_links.txt",
                "entry_points.txt",
                "requires.txt",
                "top_level.txt",
            )
        ),
    }
    allowed = {*snapshot.inputs, *generated}
    prefix = snapshot.stem + "/"
    directories = {snapshot.stem}
    for name in allowed:
        directories.update(str(p) for p in PurePosixPath(prefix + name).parents if str(p) != ".")
    content, seen, total = {}, set(), 0
    with tarfile.open(path, "r:gz") as archive:
        for item in archive:
            name = archive_name(item.name.rstrip("/") if item.isdir() else item.name)
            if name in seen or len(seen) >= MAX_MEMBERS:
                refuse("Duplicate or excessive source distribution members")
            seen.add(name)
            if item.isdir():
                if name not in directories:
                    refuse("Unknown source distribution directory")
                continue
            if (
                not item.isfile()
                or not name.startswith(prefix)
                or item.mode & 0o7000
                or not 0 <= item.size <= MAX_FILE
            ):
                refuse("Special or oversized source distribution member")
            relative = name[len(prefix) :]
            if relative not in allowed:
                refuse("Unknown source distribution content")
            total += item.size
            if total > MAX_TOTAL:
                refuse("Source distribution exceeds reviewed bounds")
            with archive.extractfile(item) as stream:
                content[relative] = stream.read(item.size + 1)
            if len(content[relative]) != item.size:
                refuse("Truncated source distribution content")
    if content.keys() != allowed or any(
        content[name] != raw for name, raw in snapshot.inputs.items()
    ):
        refuse("Source distribution membership or frozen inputs differ")
    metadata(content["PKG-INFO"], snapshot)
    egg = PACKAGE + ".egg-info/"
    metadata(content[egg + "PKG-INFO"], snapshot)
    entrypoints(content[egg + "entry_points.txt"])
    if (
        content[egg + "requires.txt"].decode("ascii").split() != ["cryptography==51.0.1"]
        or content[egg + "top_level.txt"].decode("ascii").split() != [PACKAGE]
        or content[egg + "dependency_links.txt"].strip()
    ):
        refuse("Unexpected source dependency or top-level package")
    source_index = content[egg + "SOURCES.txt"].decode("utf-8").splitlines()
    if len(source_index) != len(set(source_index)) or any(
        archive_name(n) not in allowed for n in source_index
    ):
        refuse("Source distribution index escapes its reviewed inputs")
    return dict(members=len(content), source_files=len(snapshot.payload))


def output_directory(value, *, root=ROOT):
    root = directory(root)
    destination = Path(value)
    if not destination.is_absolute():
        destination = root / destination
    build = root / "build"
    if destination.parent != build or destination.name in {"", ".", ".."}:
        refuse("Choose a new direct child of the workspace build directory")
    if not build.exists():
        build.mkdir()
    for item in (build, root, *root.parents):
        directory(item)
    if destination.resolve(strict=False) != destination:
        refuse("Output canonical path differs")
    destination.mkdir(mode=0o700)  # Existing/partial output is never overwritten.
    return directory(destination)


def build(output):
    for name, expected in BUILD_TOOLS.items():
        if version(name) != expected:
            refuse("Install the documented pinned build tools in a dedicated environment")
    snapshot = capture(ROOT / "clients/desktop")
    destination = output_directory(output)
    source = destination / "source"
    source.mkdir(mode=0o700)
    for name, raw in snapshot.inputs.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    artifacts = destination / "artifacts"
    log = destination / "build.log"
    with log.open("x", encoding="utf-8") as stream:
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "build",
                "--no-isolation",
                "--outdir",
                str(artifacts),
                str(source),
            ],
            stdout=stream,
            stderr=subprocess.STDOUT,
            timeout=180,
        )
    if result.returncode:
        refuse("PEP517 build failed; owned stage and build log retained")
    expected = {snapshot.stem + "-py3-none-any.whl", snapshot.stem + ".tar.gz"}
    if {p.name for p in artifacts.iterdir()} != expected:
        refuse("Unexpected backend build outputs retained")
    reports = {}
    for name in sorted(expected):
        path = artifacts / name
        details = (
            verify_wheel(path, snapshot) if name.endswith(".whl") else verify_sdist(path, snapshot)
        )
        reports[name] = dict(
            sha256=hashlib.sha256(regular(path, limit=MAX_TOTAL)).hexdigest(), **details
        )
    current = capture(ROOT / "clients/desktop")
    if current.inputs != snapshot.inputs:
        refuse("Checkout changed while building; staged evidence retained")
    report = dict(
        version=snapshot.project["version"],
        build_tools=BUILD_TOOLS,
        artifacts=reports,
        inputs={name: hashlib.sha256(raw).hexdigest() for name, raw in snapshot.inputs.items()},
    )
    with (destination / "manifest.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
    return dict(output=str(destination), **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="New direct child of workspace build/")
    args = parser.parse_args()
    print(json.dumps(build(args.output), sort_keys=True))


if __name__ == "__main__":
    main()
