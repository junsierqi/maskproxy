"""Explicit test-only Windows route/DNS observations; no setters or recovery authority."""

import ctypes
import ipaddress
import json
import os
import re
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients/desktop"))
from maskproxy_device.key_process import run_bounded  # noqa: E402
from maskproxy_device.transport import decode_json  # noqa: E402
from maskproxy_device.windows_adapter_native import canonical_guid  # noqa: E402

MAX_VIEW = 16384
SCRIPT = r"""[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSHOME 'Modules/NetTCPIP/NetTCPIP.psd1') -ErrorAction Stop
Import-Module (Join-Path $PSHOME 'Modules/NetAdapter/NetAdapter.psd1') -ErrorAction Stop
Import-Module (Join-Path $PSHOME 'Modules/DnsClient/DnsClient.psd1') -ErrorAction Stop
$adapters=@(NetAdapter\Get-NetAdapter -IncludeHidden | ForEach-Object {
 [ordered]@{index=[int]$_.ifIndex;guid=[string]$_.InterfaceGuid;
 name=[string]$_.Name;description=[string]$_.InterfaceDescription;status=[string]$_.Status}
})
$routes=@(NetTCPIP\Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {
 [ordered]@{index=[int]$_.InterfaceIndex;prefix=[string]$_.DestinationPrefix;
 next_hop=[string]$_.NextHop;metric=[long]$_.RouteMetric;protocol=[int]$_.Protocol}
})
$dns=@(DnsClient\Get-DnsClientServerAddress | ForEach-Object {
 [ordered]@{index=[int]$_.InterfaceIndex;family=[int]$_.AddressFamily;
 servers=@($_.ServerAddresses | ForEach-Object {[string]$_})}
})
[ordered]@{v=1;compartments=@(NetTCPIP\Get-NetCompartment | ForEach-Object {
 [int]$_.CompartmentId});adapters=$adapters;routes=$routes;dns=$dns} |
 ConvertTo-Json -Depth 6 -Compress
"""


def reject():
    raise ValueError("Explicit Windows network observation refused")


def integer(value, low=0, high=2**32 - 1):
    if type(value) is not int or not low <= value <= high:
        reject()
    return value


def text(value, limit=1024, *, allow_empty=False):
    if (
        type(value) is not str
        or not (0 if allow_empty else 1) <= len(value) <= limit
        or any(ord(c) < 32 for c in value)
    ):
        reject()
    return value


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def validate(value):
    if (
        type(value) is not dict
        or set(value) != {"v", "compartments", "adapters", "routes", "dns"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["compartments"] != [1]
        or any(type(n) is not int for n in value["compartments"])
    ):
        reject()
    schemas = {
        "adapters": {"index", "guid", "name", "description", "status"},
        "routes": {"index", "prefix", "next_hop", "metric", "protocol"},
        "dns": {"index", "family", "servers"},
    }
    for kind, fields in schemas.items():
        rows = value[kind]
        if type(rows) is not list or not 1 <= len(rows) <= 256:
            reject()
        seen, indices = set(), set()
        for row in rows:
            if type(row) is not dict or set(row) != fields:
                reject()
            integer(row["index"], 1)
            if kind == "adapters":
                canonical_guid(row["guid"])
                for key in ("name", "description", "status"):
                    # Hidden historical interfaces can lack a description.
                    # Retain the empty selected value; identity never uses it.
                    text(row[key], allow_empty=key == "description")
                key = row["guid"]
                if row["index"] in indices:
                    reject()
                indices.add(row["index"])
            elif kind == "routes":
                text(row["prefix"], 64)
                text(row["next_hop"], 64)
                network = ipaddress.ip_network(row["prefix"], strict=True)
                hop = ipaddress.ip_address(row["next_hop"])
                if network.version != hop.version:
                    reject()
                integer(row["metric"])
                integer(row["protocol"], 1)
                key = canonical(row)
            else:
                if type(row["family"]) is not int or row["family"] not in (2, 23):
                    reject()
                if type(row["servers"]) is not list or len(row["servers"]) > 16:
                    reject()
                for server in row["servers"]:
                    text(server, 64)
                    if ipaddress.ip_address(server).version != (4 if row["family"] == 2 else 6):
                        reject()
                key = row["index"], row["family"]
            if key in seen:
                reject()
            seen.add(key)
    result = {**value, **{kind: sorted(value[kind], key=canonical) for kind in schemas}}
    if len(canonical(result).encode("ascii")) > MAX_VIEW:
        reject()
    return json.loads(canonical(result))


def powershell():
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        reject()
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    kernel.GetWindowsDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel.GetWindowsDirectoryW.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel.GetWindowsDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        reject()
    # OS installation/modules are trusted, as in the approved adapter/runtime code.
    path = Path(buffer.value) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not path.is_absolute() or not path.is_file():
        reject()
    api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
    api.GetCurrentThreadCompartmentId.argtypes = []
    api.GetCurrentThreadCompartmentId.restype = ctypes.c_uint32
    if api.GetCurrentThreadCompartmentId() != 1:
        reject()
    return str(path)


def capture():
    raw = run_bounded(
        [powershell(), "-NoProfile", "-NonInteractive", "-Command", SCRIPT], b"", timeout=30
    )
    return validate(decode_json(raw, limit=MAX_VIEW))


def connected(value, guid):
    view = validate(value)
    canonical_guid(guid)
    matches = [row for row in view["adapters"] if row["guid"] == guid]
    if len(matches) != 1 or matches[0]["status"] != "Up":
        reject()
    index = matches[0]["index"]
    for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
        matches = [row for row in view["routes"] if row["prefix"] == prefix]
        if len(matches) != 1 or matches[0]["index"] != index:
            reject()
    dns = [row for row in view["dns"] if row["index"] == index and row["family"] == 2]
    if len(dns) != 1 or dns[0]["servers"] != ["198.18.0.2"]:
        reject()
    return dict(index=index, full_ipv4_routes=True, pushed_dns=True)


def resolve(name):
    if type(name) is not str or not re.fullmatch(r"routed-[a-f0-9]{16}\.maskproxy\.test", name):
        reject()
    answers = socket.getaddrinfo(name + ".", None, socket.AF_INET, socket.SOCK_DGRAM)
    addresses = sorted({item[4][0] for item in answers})
    if addresses != ["203.0.113.77"]:
        reject()
    return dict(name=name, addresses=addresses, os_resolver=True)


def resolve_bounded(name):
    if type(name) is not str or not re.fullmatch(r"routed-[a-f0-9]{16}\.maskproxy\.test", name):
        reject()
    raw = run_bounded(
        [sys.executable, "-I", str(Path(__file__).resolve()), "--resolve"],
        json.dumps(dict(name=name)).encode(),
        timeout=15,
    )
    result = decode_json(raw, limit=1024)
    if result != dict(name=name, addresses=["203.0.113.77"], os_resolver=True):
        reject()
    return result


if __name__ == "__main__":
    if sys.argv[1:] != ["--resolve"]:
        reject()
    request = decode_json(sys.stdin.buffer.read(1025), limit=1024)
    if set(request) != {"name"}:
        reject()
    print(json.dumps(resolve(request["name"])))
