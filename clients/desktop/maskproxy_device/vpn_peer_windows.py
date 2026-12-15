"""Bounded Windows IPv4 TCP ownership lookup; loopback alone is not identity."""

import ctypes
import socket
import struct
from ctypes import wintypes

MAX_TABLE = 4 * 1024 * 1024


def table_owns_peer(raw, peer, listener, expected_pid):
    if not isinstance(raw, bytes) or not 4 <= len(raw) <= MAX_TABLE:
        raise ValueError
    count = struct.unpack_from("<I", raw)[0]
    if count > (len(raw) - 4) // 24:
        raise ValueError
    if (
        type(expected_pid) is not int
        or not 1 < expected_pid < 2**32
        or peer[0] != "127.0.0.1"
        or listener[0] != "127.0.0.1"
        or any(
            type(value) is not int or not 1 <= value <= 65535 for value in (peer[1], listener[1])
        )
    ):
        raise ValueError
    for offset in range(4, 4 + count * 24, 24):
        state, local_ip, local_port, remote_ip, remote_port, pid = struct.unpack_from(
            "<6I", raw, offset
        )
        local = (socket.inet_ntoa(struct.pack("<I", local_ip)), socket.ntohs(local_port & 65535))
        remote = (socket.inet_ntoa(struct.pack("<I", remote_ip)), socket.ntohs(remote_port & 65535))
        if state == 5 and pid == expected_pid and local == peer and remote == listener:
            return True
    return False


def owns_peer(connection, expected_pid):
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    api.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    api.GetExtendedTcpTable.restype = wintypes.DWORD
    size = wintypes.DWORD()
    result = api.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)
    if result != 122:
        raise OSError("TCP ownership lookup failed")
    for _ in range(3):
        if not 4 <= size.value <= MAX_TABLE:
            raise OSError("TCP ownership table exceeded bound")
        data = ctypes.create_string_buffer(size.value)
        capacity = len(data)
        result = api.GetExtendedTcpTable(data, ctypes.byref(size), False, 2, 5, 0)
        if result == 122:
            continue
        if result != 0 or not 4 <= size.value <= capacity:
            raise OSError("TCP ownership lookup failed")
        return table_owns_peer(
            data.raw[: size.value], connection.getpeername(), connection.getsockname(), expected_pid
        )
    raise OSError("TCP ownership table changed repeatedly")
