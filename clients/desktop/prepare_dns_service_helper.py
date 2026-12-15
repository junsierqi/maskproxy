"""Prepare an inactive checked service companion in an absent trusted Linux path.

This does not update active runtime approval or enable service-backend support.
"""

import argparse
import json
import sys

from maskproxy_device.dns_service_helper import (
    SERVICE_CHECKED_SHA256,
    SERVICE_CHECKED_SIZE,
    checked_service_helper,
)
from prepare_dns_helper import _prepare


def prepare(source, output):
    return _prepare(
        source,
        output,
        transform=checked_service_helper,
        checked_size=SERVICE_CHECKED_SIZE,
        checked_sha256=SERVICE_CHECKED_SHA256,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Absolute pinned original upstream helper")
    parser.add_argument("--output", required=True, help="Absent path in a new trusted Linux prefix")
    options = parser.parse_args()
    try:
        result = prepare(options.source, options.output)
    except ValueError:
        print("Checked service companion preparation refused", file=sys.stderr)
        return 1
    print(json.dumps(dict(result, active_runtime_approval_changed=False)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
