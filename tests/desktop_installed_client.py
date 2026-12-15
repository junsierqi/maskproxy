"""Explicit Linux installed-client test entry; no source SDK or native fallback."""

import argparse
import hashlib
import importlib
import importlib.metadata
import io
import json
import os
import re
import stat
import sys
import tomllib
import uuid
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
PINS = {"cryptography": "51.0.1", "cffi": "2.1.1", "pycparser": "3.12"}


def reject():
    raise ValueError("Explicit installed client context refused")


def absolute(value):
    if (
        type(value) is not str
        or not 2 <= len(value) <= 1024
        or not value.isascii()
        or not value.startswith("/")
        or "\\" in value
        or any(ord(c) < 33 for c in value)
        or any(p in {"", ".", ".."} for p in value.split("/")[1:])
        or str(PurePosixPath(value)) != value
    ):
        reject()
    return value


def trusted(path, *, directory=False):
    path = Path(path)
    if not path.is_absolute():
        reject()
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if info.st_uid != 0 or info.st_mode & (0o022 | 0o6000):
            reject()
        if item != path or directory:
            if not stat.S_ISDIR(info.st_mode):
                reject()
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            reject()
    if path.resolve(strict=True) != path:
        reject()
    return path


def read(path, limit=MAX_FILE):
    path = trusted(path)
    size = path.stat().st_size
    if not 0 <= size <= limit:
        reject()
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) != size or len(value) > limit:
        reject()
    return value


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            reject()
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs)


def member_name(item):
    name = item.filename
    value = name[:-1] if item.is_dir() else name
    if (
        not 0 < len(name) <= 512
        or item.orig_filename != name
        or not name.isascii()
        or "\\" in name
        or any(ord(c) < 33 for c in name)
        or any(part in {"", ".", ".."} or part.endswith(".data") for part in value.split("/"))
        or PurePosixPath(value).is_absolute()
        or str(PurePosixPath(value)) != value
        or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR)
        or not 0 <= item.file_size <= MAX_FILE
    ):
        reject()
    return name


def loaded_origins(package, modules, sdk_files):
    package = Path(package)
    for name, module in tuple(modules.items()):
        if name == "django" or name.startswith("django."):
            reject()
        if name == "maskproxy_device" or name.startswith("maskproxy_device."):
            path = getattr(module, "__file__", None)
            if path is None:
                reject()
            path = Path(path)
            if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(package):
                reject()
            if "maskproxy_device/" + path.relative_to(package).as_posix() not in sdk_files:
                reject()
    sdk = modules.get("maskproxy_device")
    if sdk is None or list(getattr(sdk, "__path__", ())) != [str(package)]:
        reject()


class InstalledClient:
    """Root-approved immutable reference data; source parent need not import SDK."""

    def __init__(self, root):
        if sys.platform != "linux" or os.geteuid() != 0:
            reject()
        self.root = trusted(absolute(root), directory=True)
        if stat.S_IMODE(self.root.stat().st_mode) != 0o700:
            reject()
        self.prefix = trusted(self.root / "venv", directory=True)
        self.python = trusted(self.prefix / "bin/python")
        if not self.python.stat().st_mode & 0o111:
            reject()
        self.site = trusted(
            self.prefix
            / f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages",
            directory=True,
        )
        self.package = trusted(self.site / "maskproxy_device", directory=True)
        self.manifest_path = self.root / "inputs/package-manifest.json"
        self.catalog_path = self.root / "dependency-wheels.json"
        self.manifest_raw, self.catalog_raw = (
            read(self.manifest_path, 65536),
            read(self.catalog_path, 16384),
        )
        manifest, self.catalog = decode(self.manifest_raw), decode(self.catalog_raw)
        source = trusted(ROOT / "clients/desktop/maskproxy_device", directory=True)
        paths = [*source.glob("*.py"), source / "openvpn-windows-amd64.json"]
        if not 1 <= len(paths) <= 128:
            reject()
        self.sdk = {
            "maskproxy_device/" + p.name: hashlib.sha256(read(p)).hexdigest() for p in paths
        }
        project = tomllib.loads(read(ROOT / "clients/desktop/pyproject.toml", 32768).decode())
        self.version = project["project"]["version"]
        if manifest != {"version": self.version, "files": self.sdk}:
            reject()
        if type(self.catalog) is not list or len(self.catalog) != 4:
            reject()
        self.sdk_digest = hashlib.sha256(json.dumps(self.sdk, sort_keys=True).encode()).hexdigest()
        self.member_count = self.verify()

    def verify(self):
        if (
            read(self.manifest_path, 65536) != self.manifest_raw
            or read(self.catalog_path, 16384) != self.catalog_raw
        ):
            reject()
        distributions = {}
        for distribution in importlib.metadata.distributions(path=[str(self.site)]):
            name = re.sub(r"[-_.]+", "-", distribution.metadata["Name"]).lower()
            if name in distributions or len(distributions) >= 16:
                reject()
            distributions[name] = distribution
        if set(distributions) - {"pip", "maskproxy-device", *PINS}:
            reject()
        names, count, total = set(), 0, 0
        for row in self.catalog:
            if type(row) is not dict or set(row) != {
                "filename",
                "version",
                "sha256",
                "bytes",
                "provenance",
            }:
                reject()
            filename = row["filename"]
            if (
                type(filename) is not str
                or re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", filename) is None
                or type(row["bytes"]) is not int
                or not 0 < row["bytes"] <= MAX_FILE
                or type(row["sha256"]) is not str
                or re.fullmatch(r"[a-f0-9]{64}", row["sha256"]) is None
            ):
                reject()
            name = filename.split("-")[0].replace("_", "-")
            version = self.version if name == "maskproxy-device" else PINS.get(name)
            provenance = (
                "locally-built-frozen-sdk"
                if name == "maskproxy-device"
                else "pypi-version-json-https"
            )
            if (
                name in names
                or version is None
                or row["version"] != version
                or row["provenance"] != provenance
                or name not in distributions
                or distributions[name].version != version
            ):
                reject()
            names.add(name)
            wheel = self.root / "wheelhouse" / filename
            raw = read(wheel)
            if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
                reject()
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                entries = archive.infolist()
                if not 1 <= len(entries) <= 1024 or len({i.filename for i in entries}) != len(
                    entries
                ):
                    reject()
                for item in entries:
                    member_name(item)
                    total += item.file_size
                    if total > MAX_TOTAL:
                        reject()
                    if item.is_dir() or (
                        item.filename.endswith("/RECORD") and ".dist-info/" in item.filename
                    ):
                        continue
                    installed = Path(distributions[name].locate_file(item.filename))
                    if not installed.absolute().is_relative_to(self.site):
                        reject()
                    if read(installed) != archive.read(item):
                        reject()
                    count += 1
        if names != {"maskproxy-device", *PINS}:
            reject()
        for name, digest in self.sdk.items():
            if hashlib.sha256(read(self.site / name)).hexdigest() != digest:
                reject()
        sdk = distributions["maskproxy-device"]
        entries = [(e.name, e.value, e.group) for e in sdk.entry_points]
        if sdk.requires != ["cryptography==51.0.1"] or entries != [
            ("maskproxy-device", "maskproxy_device.controller:main", "console_scripts")
        ]:
            reject()
        return count

    def preload(self):
        if (
            sys.flags.isolated != 1
            or Path(sys.prefix).resolve(strict=True) != self.prefix
            or Path(sys.executable).absolute() != self.python
            or any(
                n == "maskproxy_device" or n.startswith("maskproxy_device.") for n in sys.modules
            )
        ):
            reject()
        importlib.import_module("maskproxy_device")
        loaded_origins(self.package, sys.modules, self.sdk)

    def postcheck(self):
        loaded_origins(self.package, sys.modules, self.sdk)
        if self.verify() != self.member_count:
            reject()


def client_arguments(root, *, recovery=False):
    if type(recovery) is not bool:
        reject()
    context = InstalledClient(root)
    entry = trusted(Path(__file__))
    return [
        str(context.python),
        "-I",
        str(entry),
        "--recovery-worker" if recovery else "--isolated-client",
    ]


def write_json(path, value, *, exclusive):
    target = path if exclusive else path.with_suffix(".pending")
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf8") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    if not exclusive:
        os.replace(target, path)


def validate_recovery_input(value):
    if (
        type(value) is not dict
        or set(value) != {"installed_root", "recovery", "enter_namespace"}
        or type(value["enter_namespace"]) is not bool
        or type(value["recovery"]) is not dict
        or value["recovery"].get("action") != "recover"
    ):
        reject()
    absolute(value["installed_root"])


def fixture_module(name, context):
    sys.path.insert(0, str(ROOT / "tests"))
    module = importlib.import_module(name)
    # Fixtures insert source paths; the SDK is already preloaded and sealed.
    sys.path[:] = [p for p in sys.path if p != str(ROOT / "clients/desktop")]
    context.postcheck()
    return module


def run_client(value, *, recovery=False):
    if type(recovery) is not bool:
        reject()
    if recovery:
        validate_recovery_input(value)
    if type(value) is not dict or "installed_root" not in value:
        reject()
    context = InstalledClient(value["installed_root"])
    context.preload()
    directory = context.root / ("full-recovery-proofs" if recovery else "full-normal-proofs")
    if not directory.exists():
        directory.mkdir(mode=0o700)
    trusted(directory, directory=True)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700 or len(list(directory.iterdir())) >= 128:
        reject()
    receipt = directory / (uuid.uuid4().hex + ".json")
    proof = dict(
        v=1,
        accepted=False,
        sdk_sha256=context.sdk_digest,
        sdk_files=len(context.sdk),
        installed_members=context.member_count,
        prefix=str(context.prefix),
        python=str(context.python),
        version=context.version,
        result=None,
        primary_error=None,
        postcheck=False,
    )
    if recovery:
        proof.update(operation="recover", enter_namespace=value["enter_namespace"])
    write_json(receipt, proof, exclusive=True)
    try:
        if recovery:
            crash = fixture_module("desktop_crash_test", context)
            result = crash.recovery_worker(
                value["recovery"], enter_namespace=value["enter_namespace"]
            )
        else:
            routed = fixture_module("desktop_routed_vpn_test", context)
            native = {k: v for k, v in value.items() if k != "installed_root"}
            result = routed.isolated_client(native, installed=context)
        proof["result"] = result
        return result
    finally:
        primary = sys.exception()
        proof["primary_error"] = type(primary).__name__ if primary is not None else None
        try:
            context.postcheck()
            proof["postcheck"] = True
            completed = (
                type(proof["result"]) is dict
                if recovery
                else type(proof["result"]) is int and proof["result"] in (0, 130)
            )
            proof["accepted"] = primary is None and completed
            write_json(receipt, proof, exclusive=False)
        except BaseException:
            if primary is not None:
                primary.add_note("Installed client postcheck/receipt also failed; retain evidence.")
                raise primary from None
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--isolated-client", action="store_true")
    modes.add_argument("--recovery-worker", action="store_true")
    options = parser.parse_args()
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        reject()
    result = run_client(decode(raw), recovery=options.recovery_worker)
    if options.recovery_worker:
        print(json.dumps(result, sort_keys=True))
        return 0
    return result


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("Installed client fixture refused; private evidence retained.", file=sys.stderr)
        sys.exit(1)
