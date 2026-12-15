"""Minimal historical first-TAP status; no native action or current-use authority."""

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maskproxy_device import windows_tap_provision as provision  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.private_storage import present  # noqa: E402
from maskproxy_device.tap_provision_journal import DATABASE_LOCK, TapProvisionJournal  # noqa: E402


def public_snapshot(entries):
    latest = entries[-1] if entries else None
    value = latest.value() if latest is not None else None
    records = [
        dict(
            sequence=item.value()["sequence"],
            revision=item.revision,
            phase=item.value()["phase"],
            reason=item.value()["reason"],
        )
        for item in entries
    ]
    state = "pending"
    if latest is not None and value["phase"] == "retired":
        state = "historical_complete" if latest.ready else "historical_failed"
    return dict(
        state=state,
        operation_count=len(entries),
        history=records,
        phase=value["phase"] if value else None,
        instance=value["instance"] if value else None,
        registration_attempted=value["registration_attempted"] if value else False,
        helper_retired=value["helper_retired"] if value else False,
        historical_receipt_ready=latest is not None and latest.ready,
        current_device_verified=False,
        may_use_device=False,
        may_retry_installation=False,
        may_cleanup=False,
    )


def inspect_status():
    profile, _security = provision._trusted_profile()
    root = profile / provision.INSTALLER
    if not present(root):
        result = public_snapshot(())
        result["state"] = "absent"
        return result
    root = provision.canonical_root()
    database = root / TapProvisionJournal.filename
    allowed = {
        "ownership.json",
        database.name,
        *(database.name + suffix for suffix in ("-journal", "-wal", "-shm")),
        provision.LEASE + ".session.lock",
        DATABASE_LOCK + ".session.lock",
    }
    names = set()
    for index, path in enumerate(root.iterdir()):
        if index >= len(allowed) or path.name not in allowed:
            raise ClientError(
                "invalid_tap_provision", "TAP installation data could not be verified."
            )
        names.add(path.name)
    if not present(database):
        # A marker-only preparation is distinct from a missing or successful operation.
        if names != {"ownership.json"}:
            raise ClientError(
                "invalid_tap_provision", "TAP installation data could not be verified."
            )
        result = public_snapshot(())
        result["state"] = "marker_only"
        return result
    entries = TapProvisionJournal.inspect_readonly(root)
    result = public_snapshot(entries)
    if not entries:
        result["state"] = "empty"
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Inspect historical TAP installation without changes"
    )
    parser.parse_args(argv)
    try:
        print(json.dumps(inspect_status(), allow_nan=False), flush=True)
        return 0
    except KeyboardInterrupt:
        print(
            json.dumps(dict(error="client_cancelled", message="TAP status inspection stopped.")),
            file=sys.stderr,
        )
        return 130
    except ClientError as error:
        print(json.dumps(dict(error=error.code, message=str(error))), file=sys.stderr)
        return 1
    except Exception:
        print(
            json.dumps(
                dict(
                    error="tap_status_unavailable",
                    message="TAP installation status is unavailable.",
                )
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
