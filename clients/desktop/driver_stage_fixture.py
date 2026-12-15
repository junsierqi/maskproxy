"""Explicit fixture worker; never invokes a driver or other native mutation."""

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from maskproxy_device.driver_stage_journal import DriverStageJournal, decode, fail  # noqa: E402
from maskproxy_device.windows_driver_package import FILES  # noqa: E402


def public_report():
    files = {name: {"size": size, "sha256": digest} for name, (size, digest) in FILES.items()}
    files["published"] = files["OemVista.inf"].copy()
    return {
        "return": 1,
        "error": 0,
        "destination": r"C:\Windows\INF\oem999.inf",
        "repository": (
            r"C:\Windows\System32\DriverStore\FileRepository"
            r"\oemvista.inf_amd64_fixture\OemVista.inf"
        ),
        "files": files,
    }


def main():
    mode = sys.argv[1]
    raw = sys.stdin.buffer.read(8193)
    if not raw:
        return 0
    request = decode(raw)
    journal = DriverStageJournal.open(request["directory"])
    expected = journal.load()
    if expected is None or expected.value()["token"] != request["token"]:
        fail()
    journal._actor(expected, worker=True)
    if mode == "before":
        return 0
    expected = journal.start(expected)
    marker = Path(request["directory"]) / "calling.json"
    with marker.open("x") as stream:
        json.dump({"fixture": True, "native_API_called": False}, stream)
    if mode == "hang":
        time.sleep(120)
    if mode == "noreport":
        return 0
    report = public_report()
    if mode == "false-zero":
        report.update({"return": 0, "error": 0})
    current = journal.report(expected, report)
    if mode == "replay":
        if journal.report(expected, report) != current:
            raise AssertionError("Exact fixture report replay differs")
    if mode == "conflict":
        report["error"] = 80
        report["return"] = 0
        journal.report(expected, report)  # Must reject changed historical native outcome.
    return 0


if __name__ == "__main__":
    sys.exit(main())
