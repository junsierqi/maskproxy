"""Inactive checked companion derivative; active runtime approval is unchanged.

Preserve the authenticated upstream header/license and the checked file guards.
Every selected resolved operation must succeed; failure never selects a second
backend. This component does not enable any product service backend.
"""

import hashlib

from . import dns_helper

SERVICE_CHECKED_SIZE = 7198
SERVICE_CHECKED_SHA256 = "2bf8c9fe32e61d804ba10dfae6862546b2097bf83f63e6b9adb9a52971f75036"
SERVICE_OPERATIONS = (
    b'    resolvectl dns "$dev" $addrs\n',
    b'        resolvectl default-route "$dev" true\n',
    b'        resolvectl default-route "$dev" false\n',
    b'    resolvectl domain "$dev" $list\n',
    b'        resolvectl dnssec "$dev" allow-downgrade\n',
    b'        resolvectl dnssec "$dev" true\n',
    b'        resolvectl dnssec "$dev" false\n',
    b'        resolvectl dnsovertls "$dev" true\n',
    b'        resolvectl dnsovertls "$dev" false\n',
    b"        do_resolved_servers\n",
    b"        do_resolved_domains\n",
    b"        do_resolved_dnssec\n",
    b"        do_resolved_dnsovertls\n",
    b'        resolvectl revert "$dev"\n',
)
ORIGINAL_DISPATCH = (
    b"do_resolved || do_resolvconf || do_resolv_conf_file || {\n"
    b'    echo "setting DNS failed, no method succeeded"\n'
    b"    exit 1\n}\n"
)
CHECKED_DISPATCH = (
    b"function checked_dns_failure {\n"
    b'    echo "setting DNS failed for selected backend"\n'
    b"    exit 1\n}\n\n"
    b'if [[ "$(readlink /etc/resolv.conf)" =~ systemd ]]; then\n'
    b"    do_resolved || checked_dns_failure\n"
    b"elif [ -e /sbin/resolvconf ] || [ -L /sbin/resolvconf ]; then\n"
    b'    echo "resolvconf backend is not approved"\n'
    b"    exit 1\nelse\n"
    b"    do_resolv_conf_file || checked_dns_failure\nfi\n"
)


def checked_service_helper(data):
    """Derive only from the same exact authenticated original source."""
    data = dns_helper.checked_helper(data)
    for operation in SERVICE_OPERATIONS:
        if data.count(operation) != 1:
            dns_helper.invalid()
        data = data.replace(operation, operation[:-1] + b" || return 1\n")
    if data.count(ORIGINAL_DISPATCH) != 1 or not data.endswith(ORIGINAL_DISPATCH):
        dns_helper.invalid()
    data = data[: -len(ORIGINAL_DISPATCH)] + CHECKED_DISPATCH
    if (
        len(data) != SERVICE_CHECKED_SIZE
        or hashlib.sha256(data).hexdigest() != SERVICE_CHECKED_SHA256
    ):
        dns_helper.invalid()
    return data
