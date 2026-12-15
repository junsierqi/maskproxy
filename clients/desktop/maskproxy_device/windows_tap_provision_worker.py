"""One bounded token/EOF request, canonical state and current bound worker only."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maskproxy_device.driver_stage_journal import decode  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.tap_provision_journal import TapProvisionJournal, fail  # noqa: E402
from maskproxy_device.vpn_runtime_windows import defer_interrupt  # noqa: E402
from maskproxy_device.windows_driver_selection import ApprovedStagedDriver  # noqa: E402
from maskproxy_device.windows_tap_provision import (  # noqa: E402
    canonical_root,
    reject_client_root,
    sdk_fingerprint,
)
from maskproxy_device.windows_tap_provision_native import (  # noqa: E402
    NativeTapApi,
    NativeTapCandidate,
)


def read_request():
    import re

    raw = sys.stdin.buffer.read(8193)
    if not raw:
        return None
    if len(raw) > 8192:
        fail()
    value = decode(raw)
    if (
        type(value) is not dict
        or set(value) != {"v", "token"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["token"]) is not str
        or re.fullmatch("[a-f0-9]{32}", value["token"]) is None
    ):
        fail()
    return value


def run(request):
    root = canonical_root()
    journal = TapProvisionJournal.open(root)
    entry = journal.load()
    if (
        entry is None
        or entry.value()["phase"] != "attached"
        or entry.value()["token"] != request["token"]
        or entry.value()["sdk_sha256"] != sdk_fingerprint()
    ):
        fail()
    journal.actor(entry, worker=True)
    reject_client_root()
    api = approval = context = None
    try:
        with defer_interrupt():
            api = NativeTapApi.__new__(NativeTapApi)
            NativeTapApi.__init__(api)
        api.ensure_clean()
        with defer_interrupt():
            approval = ApprovedStagedDriver.__new__(ApprovedStagedDriver)
            ApprovedStagedDriver.__init__(
                approval, entry.value()["source"], entry.value()["package"]
            )
        entry = journal.advance(entry, "allocating")
        try:
            with defer_interrupt():
                context = NativeTapCandidate.__new__(NativeTapCandidate)
                NativeTapCandidate.__init__(context, api, approval, journal, entry)
        except (ClientError, OSError, ValueError, TypeError, UnicodeError):
            if context is not None:
                context.close()
            journal.advance(entry, "reported", context_closed=True, reason="allocation_failed")
            return 0
        entry = journal.advance(entry, "allocated")
        try:
            context.select()
        except (ClientError, OSError, ValueError, TypeError, UnicodeError):
            context.close()
            journal.advance(entry, "reported", context_closed=True, reason="candidate_unavailable")
            return 0
        reject_client_root()
        if sdk_fingerprint() != entry.value()["sdk_sha256"]:
            fail()
        entry = journal.advance(entry, "register_calling")
        with defer_interrupt():
            registration = context.register(journal, entry)
            entry = journal.advance(entry, "register_returned", registration=registration)
        if registration["return"] == 0:
            context.close()
            journal.advance(entry, "reported", context_closed=True, reason="registration_failed")
            return 0
        reject_client_root()
        if sdk_fingerprint() != entry.value()["sdk_sha256"]:
            fail()
        entry = journal.advance(entry, "install_calling")
        with defer_interrupt():
            installation = context.install(journal, entry)
            entry = journal.advance(entry, "install_returned", installation=installation)
        device = driver = status = None
        if installation["return"] == 0:
            reason = "installation_failed"
        elif installation["reboot"] != 0:
            reason = "reboot_required"
        else:
            device, driver, status = context.observe()
            reason = "" if device is not None and driver is not None else "verification_failed"
        context.close()
        journal.advance(
            entry,
            "reported",
            context_closed=True,
            device=device,
            driver=driver,
            native_status=status,
            reason=reason,
        )
        return 0
    finally:
        # Do not continue closing source while any original native context is uncertain.
        original = sys.exc_info()[1]
        try:
            if context is not None:
                context.close()
            if api is not None:
                api.close()
            if approval is not None:
                approval.close()
        except BaseException:
            if original is None:
                raise
            original.add_note("Original TAP worker resources remain uncertain.")


def main():
    request = read_request()
    return 0 if request is None else run(request)


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:
        code = 1  # No request/path/native exception text on stdout or stderr.
    sys.exit(code)
