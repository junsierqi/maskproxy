"""One bounded EOF request; no native work before the durable worker binding."""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maskproxy_device.driver_stage_journal import DriverStageJournal, decode, fail  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.private_storage import private_directory  # noqa: E402
from maskproxy_device.vpn_runtime_windows import defer_interrupt  # noqa: E402
from maskproxy_device.windows_driver_package import ApprovedTapPackage  # noqa: E402
from maskproxy_device.windows_driver_store import WindowsDriverStore  # noqa: E402


def read_request():
    raw = sys.stdin.buffer.read(8193)
    if not raw:
        return None
    if len(raw) > 8192:
        fail()
    value = decode(raw)
    if (
        type(value) is not dict
        or set(value) != {"v", "directory", "token"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["directory"]) is not str
        or type(value["token"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["token"]) is None
    ):
        fail()
    return value


def main():
    request = read_request()
    if request is None:
        return 0
    if os.name != "nt":
        fail()
    root = private_directory(request["directory"])
    journal = DriverStageJournal.open(root)
    expected = journal.load()
    if expected is None or expected.revision != 1 or expected.value()["token"] != request["token"]:
        fail()
    journal._actor(expected, worker=True)
    with ApprovedTapPackage(expected.value()["source"]) as package:
        native = WindowsDriverStore()
        native.preflight(package)
        calling = journal.start(expected)  # FULL-sync before the native effect.
        with defer_interrupt():
            result = native.copy(package, journal, calling)
            journal.report(calling, result)  # FULL-sync before process acknowledgement.
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ClientError, OSError, ValueError, TypeError, UnicodeError):
        sys.exit(1)  # Never print request, native exception or private source paths.
