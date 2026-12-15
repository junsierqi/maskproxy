"""Exact approved upstream DNS companion plus two checked file-error guards.

The generated companion retains its upstream GPL-2.0 header and all other
bytes. This module contains the transformation, not a copied helper program.
"""

import hashlib

UPSTREAM_URL = (
    "https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/"
    "distro/dns-scripts/systemd-dns-updown.sh"
)
UPSTREAM_SIZE = 6761
UPSTREAM_SHA256 = "f0771401108d0bff08841c65a99bad4ac5499096fcae6a710e34524031dbe335"
CHECKED_SIZE = 6785
CHECKED_SHA256 = "d51e18a2c06f27a7247a0aa976f1660308672433a356040d36677296c2ff9e12"
FILE_OPERATIONS = (
    b'        sed -i "1i${text}" "$conf"\n',
    b'        sed -i "/### openvpn ${dev} begin ###/,/### openvpn ${dev} end ###/d" "$conf"\n',
)


def invalid():
    raise ValueError("Checked DNS companion preparation refused") from None


def checked_helper(data):
    """Only the pinned source can produce the pinned checked companion."""
    if (
        not isinstance(data, bytes)
        or len(data) != UPSTREAM_SIZE
        or hashlib.sha256(data).hexdigest() != UPSTREAM_SHA256
    ):
        invalid()
    for operation in FILE_OPERATIONS:
        if data.count(operation) != 1:
            invalid()
        data = data.replace(operation, operation[:-1] + b" || return 1\n")
    if len(data) != CHECKED_SIZE or hashlib.sha256(data).hexdigest() != CHECKED_SHA256:
        invalid()
    return data
