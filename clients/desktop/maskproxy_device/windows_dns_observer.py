"""Inactive read-only Windows DNS prerequisite; never authorizes journal cleanup.

Fixed OS installation/modules are trusted. Two equal samples are finite
consistency evidence, not an atomic snapshot or proof that writers retired.
Only the default compartment with no local/effective NRPT rules is supported.
"""

import ctypes
import ipaddress
import json
import os
import re
import uuid
from pathlib import Path

from .errors import ClientError
from .json_contract import decode_json
from .key_process import MAX_OUTPUT, run_bounded
from .process_identity import boot_identity, valid_boot
from .vpn_process import single_threaded
from .windows_adapter_native import canonical_guid

MAX_VIEW = MAX_OUTPUT
SCHEMAS = {
    "clients": {
        "Hostname": "String",
        "ConnectionSpecificSuffix": "String",
        "ConnectionSpecificSuffixSearchList": "StringArray",
        "InterfaceAlias": "String",
        "InterfaceIndex": "UInt32",
        "RegisterThisConnectionsAddress": "Boolean",
        "UseSuffixWhenRegistering": "Boolean",
    },
    "servers": {
        "InterfaceIndex": "UInt32",
        "InterfaceAlias": "String",
        "AddressFamily": "UInt16",
        "ServerAddresses": "StringArray",
    },
    "global": {
        "AppendParentSuffixes": "Boolean",
        "AppendPrimarySuffixes": "Boolean",
        "DNSSuffixesToAppend": "StringArray",
        "DevolutionLevel": "UInt32",
        "SuffixSearchList": "StringArray",
        "UseDevolution": "Boolean",
        "UseSuffixSearchList": "Boolean",
    },
    "nrpt_global": {
        "EnableDAForAllNetworks": "String",
        "QueryPolicy": "String",
        "SecureNameQueryFallback": "String",
    },
    "doh": {
        "AllowFallbackToUdp": "Boolean",
        "AutoUpgrade": "Boolean",
        "DohTemplate": "String",
        "ServerAddress": "String",
    },
}

# The schema is a fixed public constant. No imported configuration is inserted
# into code, command arguments, environment or diagnostics.
SCRIPT = r"""$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
if ([Console]::In.ReadToEnd() -cne '') {throw 'request'}
Import-Module (Join-Path $PSHOME 'Modules/NetTCPIP/NetTCPIP.psd1') -ErrorAction Stop
Import-Module (Join-Path $PSHOME 'Modules/NetAdapter/NetAdapter.psd1') -ErrorAction Stop
Import-Module (Join-Path $PSHOME 'Modules/DnsClient/DnsClient.psd1') -ErrorAction Stop
$schemas=ConvertFrom-Json '__SCHEMAS__'
function Project($x,$kind) {
 if ($null -eq $x) {throw 'missing row'}
 $result=[ordered]@{}
 foreach($field in $schemas.$kind.PSObject.Properties) {
  $p=$x.CimInstanceProperties[$field.Name]
  if ($null -eq $p -or [string]$p.CimType -cne $field.Value -or $null -eq $p.Value) {
   throw 'unsupported schema'
  }
  if ($field.Value -ceq 'StringArray') {$result[$field.Name]=@($p.Value)}
  else {$result[$field.Name]=$p.Value}
 }
 return $result
}
function Compartment {
 $ids=@(NetTCPIP\Get-NetCompartment | ForEach-Object {$_.CompartmentId})
 if ($ids.Count -ne 1 -or $ids[0] -ne 1) {throw 'compartments'}
}
Compartment
$rules=@(DnsClient\Get-DnsClientNrptRule)
$policy=@(DnsClient\Get-DnsClientNrptPolicy -Effective)
if ($rules.Count -ne 0 -or $policy.Count -ne 0) {throw 'unsupported nrpt'}
$interfaces=@(NetAdapter\Get-NetAdapter -IncludeHidden | ForEach-Object {
 if ($null -eq $_.InterfaceGuid -or $null -eq $_.ifIndex -or
     $null -eq $_.Name -or $null -eq $_.InterfaceDescription) {throw 'adapter'}
 [ordered]@{index=$_.ifIndex;guid=$_.InterfaceGuid.ToString();
 name=$_.Name;description=$_.InterfaceDescription}
})
$clients=@(DnsClient\Get-DnsClient | ForEach-Object {Project $_ 'clients'})
$servers=@(DnsClient\Get-DnsClientServerAddress | ForEach-Object {Project $_ 'servers'})
$global=@(DnsClient\Get-DnsClientGlobalSetting | ForEach-Object {Project $_ 'global'})
$ng=@(DnsClient\Get-DnsClientNrptGlobal | ForEach-Object {Project $_ 'nrpt_global'})
$doh=@(DnsClient\Get-DnsClientDohServerAddress | ForEach-Object {Project $_ 'doh'})
if ($global.Count -ne 1 -or $ng.Count -ne 1) {throw 'global rows'}
Compartment
[ordered]@{interfaces=$interfaces;clients=$clients;servers=$servers;
 global=$global[0];nrpt_global=$ng[0];doh=$doh;nrpt_rules=$rules.Count;
 nrpt_policy=$policy.Count} | ConvertTo-Json -Depth 8 -Compress
""".replace("__SCHEMAS__", json.dumps(SCHEMAS, separators=(",", ":")))


def fail(code="windows_dns_unavailable"):
    messages = {
        "windows_dns_unavailable": "Windows DNS configuration could not be verified.",
        "invalid_windows_dns_observation": "The saved Windows DNS observation is invalid.",
        "windows_dns_changed": "Windows DNS configuration changed; cleanup is not confirmed.",
    }
    raise ClientError(code, messages[code]) from None


def canonical(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, allow_nan=False, separators=(",", ":")
    )


def _integer(value, bits=32, *, minimum=0):
    if type(value) is not int or not minimum <= value < 2**bits:
        raise ValueError


def _text(value, *, empty=True):
    if (
        type(value) is not str
        or not (0 if empty else 1) <= len(value) <= 1024
        or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value)
    ):
        raise ValueError


def _record(value, schema):
    if type(value) is not dict or set(value) != set(schema):
        raise ValueError
    for field, kind in schema.items():
        item = value[field]
        if kind == "Boolean":
            if type(item) is not bool:
                raise ValueError
        elif kind.startswith("UInt"):
            _integer(item, int(kind[4:]))
        elif kind == "StringArray":
            if type(item) is not list or len(item) > 16:
                raise ValueError
            for part in item:
                _text(part, empty=False)
        else:
            _text(item)


def validate(value):
    """Validate a bounded selected configuration, without OS access or coercion."""
    try:
        if (
            type(value) is not dict
            or set(value)
            != {
                "v",
                "backend",
                "boot",
                "compartment",
                "interfaces",
                "loopbacks",
                "clients",
                "servers",
                "global",
                "nrpt_global",
                "doh",
                "nrpt_rules",
                "nrpt_policy",
            }
            or type(value["v"]) is not int
            or value["v"] != 1
            or value["backend"] != "windows-dnsclient-empty-nrpt"
            or not valid_boot(value["boot"])
        ):
            raise ValueError
        for name, number in (("compartment", 1), ("nrpt_rules", 0), ("nrpt_policy", 0)):
            if type(value[name]) is not int or value[name] != number:
                raise ValueError
        result = dict(value)
        inventory, guids = {}, set()
        loops = value["loopbacks"]
        if type(loops) is not list or len(loops) > 4:
            raise ValueError
        for row in loops:
            _record(row, {"index": "UInt32", "guid": "String", "luid": "String", "name": "String"})
            _integer(row["index"], minimum=1)
            canonical_guid(row["guid"])
            _text(row["name"], empty=False)
            if (
                re.fullmatch(r"[1-9][0-9]{0,19}", row["luid"]) is None
                or int(row["luid"]) >= 2**64
                or int(row["luid"]) >> 48 != 24
                or int(row["luid"]) & 0xFFFFFF
                or row["index"] in inventory
                or row["guid"] in guids
            ):
                raise ValueError
            inventory[row["index"]] = row["name"]
            guids.add(row["guid"])
        result["loopbacks"] = sorted(loops, key=canonical)
        for kind in ("interfaces", "clients", "servers", "doh"):
            rows = value[kind]
            if type(rows) is not list or not (1 if kind != "doh" else 0) <= len(rows) <= 64:
                raise ValueError
            seen = set()
            for row in rows:
                if kind == "interfaces":
                    _record(
                        row,
                        {
                            "index": "UInt32",
                            "guid": "String",
                            "name": "String",
                            "description": "String",
                        },
                    )
                    _integer(row["index"], minimum=1)
                    canonical_guid(row["guid"])
                    _text(row["name"], empty=False)
                    if row["guid"] in guids:
                        raise ValueError
                    if row["index"] in inventory:
                        raise ValueError
                    guids.add(row["guid"])
                    inventory[row["index"]] = row["name"]
                    key = row["index"]
                else:
                    _record(row, SCHEMAS[kind])
                    if kind in ("clients", "servers"):
                        index = row["InterfaceIndex"]
                        if index not in inventory or row["InterfaceAlias"] != inventory[index]:
                            raise ValueError
                        key = index
                        if kind == "servers":
                            family = row["AddressFamily"]
                            if family not in (2, 23):
                                raise ValueError
                            key = index, family
                            for address in row["ServerAddresses"]:
                                if ipaddress.ip_address(address).version != (
                                    4 if family == 2 else 6
                                ):
                                    raise ValueError
                    else:
                        ipaddress.ip_address(row["ServerAddress"])
                        _text(row["DohTemplate"], empty=False)
                        key = row["ServerAddress"]
                if key in seen:
                    raise ValueError
                seen.add(key)
            result[kind] = sorted(rows, key=canonical)
        # Both families are required for every observed DNS client. Extra
        # inventory-only historical adapters remain included in the baseline.
        if {r["InterfaceIndex"] for r in value["clients"]} != {
            r["InterfaceIndex"] for r in value["servers"]
        }:
            raise ValueError
        for row in value["clients"]:
            if {
                r["AddressFamily"]
                for r in value["servers"]
                if r["InterfaceIndex"] == row["InterfaceIndex"]
            } != {2, 23}:
                raise ValueError
        if not {r["index"] for r in loops} <= {r["InterfaceIndex"] for r in value["clients"]}:
            raise ValueError
        for kind in ("global", "nrpt_global"):
            _record(value[kind], SCHEMAS[kind])
        return decode_json(canonical(result).encode("ascii"), limit=MAX_VIEW)
    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError,
        OverflowError,
        RecursionError,
        ClientError,
    ):
        fail("invalid_windows_dns_observation")


def _powershell():
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        fail()
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    kernel.GetWindowsDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel.GetWindowsDirectoryW.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel.GetWindowsDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        fail()
    api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
    api.GetCurrentThreadCompartmentId.argtypes = []
    api.GetCurrentThreadCompartmentId.restype = ctypes.c_uint32
    if api.GetCurrentThreadCompartmentId() != 1:
        fail()
    path = Path(buffer.value) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not path.is_absolute() or not path.is_file():
        fail()
    return str(path)


def _observe():
    raw = run_bounded(
        [_powershell(), "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        b"",
        timeout=30,
    )
    try:
        value = decode_json(raw, limit=MAX_VIEW)
    except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
        fail()
    if type(value) is not dict or set(value) != {
        "interfaces",
        "clients",
        "servers",
        "global",
        "nrpt_global",
        "doh",
        "nrpt_rules",
        "nrpt_policy",
    }:
        fail()
    # NetAdapter omits the native software loopback even though DnsClient
    # includes it. Resolve missing DNS interfaces through kernel APIs; never
    # assume index 1, drop the row or accept an arbitrary foreign adapter.
    try:
        for kind in ("interfaces", "clients", "servers"):
            if type(value[kind]) is not list or len(value[kind]) > 64:
                raise ValueError
        indices = set()
        for row in value["interfaces"]:
            _record(
                row,
                {"index": "UInt32", "guid": "String", "name": "String", "description": "String"},
            )
            indices.add(row["index"])
        missing = set()
        for kind in ("clients", "servers"):
            for row in value[kind]:
                _record(row, SCHEMAS[kind])
                _integer(row["InterfaceIndex"], minimum=1)
                if row["InterfaceIndex"] not in indices:
                    missing.add(row["InterfaceIndex"])
        if len(missing) > 4:
            raise ValueError
        value["loopbacks"] = [_loopback(index) for index in sorted(missing)]
        return value
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
        fail()


def _loopback(index):
    _integer(index, minimum=1)
    if os.name != "nt":
        fail()
    api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
    to_luid = api.ConvertInterfaceIndexToLuid
    to_luid.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64)]
    to_luid.restype = ctypes.c_uint32
    to_guid = api.ConvertInterfaceLuidToGuid
    to_guid.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p]
    to_guid.restype = ctypes.c_uint32
    to_alias = api.ConvertInterfaceLuidToAlias
    to_alias.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_wchar_p, ctypes.c_size_t]
    to_alias.restype = ctypes.c_uint32
    luid, guid, alias = (
        ctypes.c_uint64(),
        (ctypes.c_ubyte * 16)(),
        ctypes.create_unicode_buffer(257),
    )
    if (
        to_luid(index, ctypes.byref(luid)) != 0
        or luid.value >> 48 != 24
        or to_guid(ctypes.byref(luid), ctypes.byref(guid)) != 0
        or to_alias(ctypes.byref(luid), alias, len(alias)) != 0
    ):
        fail()
    return dict(
        index=index,
        luid=str(luid.value),
        guid="{" + str(uuid.UUID(bytes_le=bytes(guid))).upper() + "}",
        name=alias.value,
    )


def capture():
    """Two equal selected DNS views; no state write, VPN mutation or restore."""
    if not single_threaded():
        fail()
    # Check the OS boundary before querying boot or starting any command.
    _powershell()
    boot = boot_identity()
    common = dict(v=1, backend="windows-dnsclient-empty-nrpt", boot=boot, compartment=1)
    first = validate({**_observe(), **common})
    second = validate({**_observe(), **common})
    _powershell()
    if boot_identity() != boot or first != second:
        fail("windows_dns_changed")
    return first


def verify(expected):
    """Compare only; callers still need durable intent and writer retirement."""
    saved = validate(expected)
    if capture() != saved:
        fail("windows_dns_changed")
