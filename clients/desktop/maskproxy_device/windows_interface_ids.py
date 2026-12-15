"""Readonly interface observations, never a resource pin or execution authority.

Native identifier round trips alone cannot exclude ABA or prove ownership,
driver/process/compartment identity. Supported CIM scope adds per-family resource
observations, never current-thread context, a resource pin or OS write authority.
"""

import base64
import ctypes
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .errors import ClientError
from .key_process import MAX_OUTPUT, run_bounded
from .private_storage import local_windows_path
from .windows_adapter_native import HARDWARE, NET_CLASS, canonical_guid, valid_instance


def fail(code="invalid_windows_interface_ids"):
    raise ClientError(
        code,
        {
            "invalid_windows_interface_ids": "Windows interface identifiers are invalid.",
            "windows_interface_ids_unavailable": "Windows interface identifiers are unavailable.",
            "windows_interface_ids_changed": "Windows interface identifiers changed.",
        }[code],
    ) from None


def _guid(value):
    if type(value) is not str:
        fail()
    try:
        return canonical_guid(value)
    except ClientError:
        fail()


@dataclass(frozen=True, slots=True, repr=False)
class InterfaceIds:
    guid: str
    luid: str
    index: int


def _validate(value):
    if (
        type(value) is not InterfaceIds
        or type(value.luid) is not str
        or re.fullmatch(r"[1-9][0-9]{0,19}", value.luid) is None
        or int(value.luid) >= 2**64
        or type(value.index) is not int
        or not 0 < value.index < 2**31
    ):
        fail()
    _guid(value.guid)
    return value


class Guid(ctypes.Structure):
    _fields_ = [
        ("data1", ctypes.c_uint32),
        ("data2", ctypes.c_uint16),
        ("data3", ctypes.c_uint16),
        ("data4", ctypes.c_ubyte * 8),
    ]


def _load_api():
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        fail("windows_interface_ids_unavailable")
    try:
        api = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
        pointer, luid, index = ctypes.POINTER, ctypes.c_uint64, ctypes.c_uint32
        signatures = {
            "ConvertInterfaceGuidToLuid": [pointer(Guid), pointer(luid)],
            "ConvertInterfaceLuidToGuid": [pointer(luid), pointer(Guid)],
            "ConvertInterfaceLuidToIndex": [pointer(luid), pointer(index)],
            "ConvertInterfaceIndexToLuid": [index, pointer(luid)],
        }
        for name, arguments in signatures.items():
            function = getattr(api, name)
            function.argtypes, function.restype = arguments, ctypes.c_uint32
        return api
    except (OSError, AttributeError, TypeError, ValueError):
        fail("windows_interface_ids_unavailable")


@lru_cache(maxsize=1)
def _api():
    return _load_api()


def _ok(status):
    if type(status) is not int or status != 0:
        fail("windows_interface_ids_unavailable")


def _sample(api, guid):
    raw = uuid.UUID(guid).bytes_le
    native = Guid.from_buffer_copy(raw)
    luid, index, reverse_luid, reverse_guid = (
        ctypes.c_uint64(),
        ctypes.c_uint32(),
        ctypes.c_uint64(),
        Guid(),
    )
    _ok(api.ConvertInterfaceGuidToLuid(ctypes.byref(native), ctypes.byref(luid)))
    if not luid.value:
        fail("windows_interface_ids_unavailable")
    _ok(api.ConvertInterfaceLuidToGuid(ctypes.byref(luid), ctypes.byref(reverse_guid)))
    _ok(api.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index)))
    if not 0 < index.value < 2**31:
        fail("windows_interface_ids_unavailable")
    _ok(api.ConvertInterfaceIndexToLuid(index.value, ctypes.byref(reverse_luid)))
    if bytes(reverse_guid) != raw or reverse_luid.value != luid.value:
        fail("windows_interface_ids_changed")
    return InterfaceIds(guid, str(luid.value), index.value)


def observe_interface(guid, *, expected=None):
    """Read two matching mappings; an expected observation is only a comparison."""
    guid = _guid(guid)
    if expected is not None and _validate(expected).guid != guid:
        fail("windows_interface_ids_changed")
    try:
        api = _api()
        first, second = _sample(api, guid), _sample(api, guid)
    except (OSError, AttributeError, TypeError, ValueError, ctypes.ArgumentError):
        fail("windows_interface_ids_unavailable")
    if first != second or (expected is not None and first != expected):
        fail("windows_interface_ids_changed")
    return _validate(first)


@dataclass(frozen=True, slots=True, repr=False)
class InterfaceScope:
    """Finite resource observations, never thread context or execution authority."""

    interface: InterfaceIds
    families: tuple[tuple[int, int], ...]

    def compartment(self, family):
        _validate_scope(self)
        if type(family) is not int or family not in (2, 23):
            fail()
        for observed, compartment in self.families:
            if observed == family:
                return compartment
        fail("windows_interface_ids_unavailable")


def _validate_scope(value):
    if (
        type(value) is not InterfaceScope
        or type(value.families) is not tuple
        or not 1 <= len(value.families) <= 2
    ):
        fail()
    _validate(value.interface)
    families = [_scope_family(row)[0] for row in value.families]
    if families != sorted(set(families)):
        fail()
    return value


def _scope_family(row):
    if (
        type(row) is not tuple
        or len(row) != 2
        or type(row[0]) is not int
        or row[0] not in (2, 23)
        or type(row[1]) is not int
        or not 0 < row[1] < 2**32
    ):
        fail()
    return row


def _scope_supported():
    return os.name == "nt" and ctypes.sizeof(ctypes.c_void_p) == 8


def _scope_powershell():
    if not _scope_supported():
        fail("windows_interface_ids_unavailable")
    try:
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        kernel.GetSystemDirectoryW.restype = ctypes.c_uint32
        buffer = ctypes.create_unicode_buffer(32768)
        length = kernel.GetSystemDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            fail("windows_interface_ids_unavailable")
        system = Path(local_windows_path(buffer.value))
        path = system / "WindowsPowerShell/v1.0/powershell.exe"
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            fail("windows_interface_ids_unavailable")
        return str(path)
    except (OSError, AttributeError, ValueError, TypeError, ctypes.ArgumentError):
        fail("windows_interface_ids_unavailable")


_PROVIDER_PREFIX = r"""
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$ProgressPreference='SilentlyContinue';$WarningPreference='Stop'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$chars=New-Object char[] 4097
$count=[Console]::In.ReadBlock($chars,0,$chars.Length)
if($count-le 0-or $count-gt 4096-or [Console]::In.Read()-ne -1){throw 'Bounded EOF required'}
$modules=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
Import-Module (Join-Path $modules 'Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1')
$PSModuleAutoLoadingPreference='None'
foreach($name in @('CimCmdlets','NetAdapter','NetTCPIP')){
 Import-Module (Join-Path $modules "$name\$name.psd1")
}
$d=(-join $chars[0..($count-1)])|ConvertFrom-Json
if(@($d.PSObject.Properties).Count-ne $selectorCount-or
   (@($d.PSObject.Properties.Name|Sort-Object)-join ',')-cne $selectorFields -or
   $d.v-is [bool]-or $d.v-ne 1){throw 'Exact selector required'}
$guid=([Guid]$d.guid).ToString('B').ToUpperInvariant()
if($guid-cne $d.guid -or $d.luid-cnotmatch '^[1-9][0-9]{0,19}$' -or
   ([uint64]$d.luid).ToString('D',[Globalization.CultureInfo]::InvariantCulture)-cne $d.luid -or
   $d.index-is [bool]-or $d.index-lt 1-or $d.index-ge 2147483648){throw 'Typed selector required'}
function Get-MpCimValue($item,$name,$kind){
 $property=$item.CimInstanceProperties[$name]
 if($null-eq $property-or $property.CimType.ToString()-cne $kind-or
    $null-eq $property.Value){throw 'Exact CIM property required'}
 return $property.Value
}
"""

_SCOPE_SCRIPT = (
    "$selectorCount=4;$selectorFields='guid,index,luid,v'\n"
    + _PROVIDER_PREFIX
    + r"""
function Get-MpScopeSample {
 $all=@(Get-NetAdapter -IncludeHidden)
 if($all.Count-gt 4096){throw 'Bounded adapter inventory required'}
 $items=@($all|Where-Object {
  ([Guid]$_.InterfaceGuid).ToString('B').ToUpperInvariant()-ceq $guid
 })
 if($items.Count-ne 1){throw 'Exact adapter required'}
 $adapter=$items[0]
 if($adapter.CimClass.CimClassName-cne 'MSFT_NetAdapter'){throw 'Exact adapter class'}
 $adapterGuid=([Guid](Get-MpCimValue $adapter 'InterfaceGuid' 'String')).ToString('B')
 $luid=([uint64](Get-MpCimValue $adapter 'NetLuid' 'UInt64')).ToString(
  'D',[Globalization.CultureInfo]::InvariantCulture)
 $index=[uint32](Get-MpCimValue $adapter 'InterfaceIndex' 'UInt32')
 if($luid-cne $d.luid-or $index-ne $d.index){throw 'Adapter changed'}
 $rows=@(Get-NetIPInterface -InterfaceIndex $index -IncludeAllCompartments)
 if($rows.Count-lt 1-or $rows.Count-gt 2){throw 'Exact family cardinality required'}
 $interfaces=@()
 foreach($row in $rows){
  if($row.CimClass.CimClassName-cne 'MSFT_NetIPInterface'){throw 'Exact IP interface class'}
  $interfaces+=@{
   family=[int](Get-MpCimValue $row 'AddressFamily' 'UInt16')
   compartment=[uint32](Get-MpCimValue $row 'CompartmentId' 'UInt32')
   index=[uint32](Get-MpCimValue $row 'InterfaceIndex' 'UInt32')
   lowest_luid=([uint64](Get-MpCimValue $row 'LowestIfNetLuid' 'UInt64')).ToString(
    'D',[Globalization.CultureInfo]::InvariantCulture)
  }
 }
 return @{guid=$adapterGuid.ToUpperInvariant();luid=$luid;index=$index;interfaces=$interfaces}
}
$samples=@((Get-MpScopeSample),(Get-MpScopeSample))
[Console]::WriteLine((@{v=1;samples=$samples}|ConvertTo-Json -Depth 8 -Compress))
"""
)


def _unique_scope_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate scope field")
        result[key] = value
    return result


def _invalid_scope_constant(_value):
    raise ValueError("Nonfinite scope value")


def _decode_scope(raw, expected):
    _validate(expected)
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_OUTPUT:
            fail("windows_interface_ids_unavailable")
        frame = json.loads(
            raw.decode("utf8"),
            object_pairs_hook=_unique_scope_pairs,
            parse_constant=_invalid_scope_constant,
        )
        if (
            type(frame) is not dict
            or set(frame) != {"v", "samples"}
            or type(frame["v"]) is not int
            or frame["v"] != 1
            or type(frame["samples"]) is not list
            or len(frame["samples"]) != 2
        ):
            fail("windows_interface_ids_unavailable")
        observations = []
        for sample in frame["samples"]:
            if type(sample) is not dict or set(sample) != {"guid", "luid", "index", "interfaces"}:
                fail("windows_interface_ids_unavailable")
            identity = _validate(InterfaceIds(sample["guid"], sample["luid"], sample["index"]))
            if identity != expected:
                fail("windows_interface_ids_changed")
            rows = sample["interfaces"]
            if type(rows) is not list or not 1 <= len(rows) <= 2:
                fail("windows_interface_ids_unavailable")
            families = []
            for row in rows:
                if type(row) is not dict or set(row) != {
                    "family",
                    "compartment",
                    "index",
                    "lowest_luid",
                }:
                    fail("windows_interface_ids_unavailable")
                if type(row["index"]) is not int or row["index"] != expected.index:
                    fail("windows_interface_ids_changed")
                if type(row["lowest_luid"]) is not str or row["lowest_luid"] != expected.luid:
                    fail("windows_interface_ids_changed")
                families.append(_scope_family((row["family"], row["compartment"])))
            observations.append(_validate_scope(InterfaceScope(identity, tuple(sorted(families)))))
        if observations[0] != observations[1]:
            fail("windows_interface_ids_changed")
        return observations[0]
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        fail("windows_interface_ids_unavailable")


def _query_scope(identity):
    _validate(identity)
    payload = (
        json.dumps(
            dict(v=1, guid=identity.guid, luid=identity.luid, index=identity.index),
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("ascii")
        + b"\n"
    )
    try:
        raw = run_bounded(
            [
                _scope_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                base64.b64encode(_SCOPE_SCRIPT.encode("utf-16le")).decode("ascii"),
            ],
            payload,
            timeout=30,
        )
    except ClientError as error:
        if getattr(error, "cleanup_owner", None) is not None:
            raise
        fail("windows_interface_ids_unavailable")
    except (OSError, ValueError, TypeError):
        fail("windows_interface_ids_unavailable")
    return _decode_scope(raw, identity)


def observe_interface_scope(guid, *, expected=None):
    """Observe resource families; this does not replace any thread-context guard."""
    guid = _guid(guid)
    if expected is not None and _validate_scope(expected).interface.guid != guid:
        fail("windows_interface_ids_changed")
    if not _scope_supported():
        fail("windows_interface_ids_unavailable")
    before = observe_interface(guid, expected=expected.interface if expected else None)
    scope = _query_scope(before)
    after = observe_interface(guid, expected=before)
    if scope.interface != before or after != before or (expected is not None and scope != expected):
        fail("windows_interface_ids_changed")
    return scope


@dataclass(frozen=True, slots=True, repr=False)
class TapMetadata:
    """Current provider metadata only; no integrity, ownership or use authority."""

    interface: InterfaceIds
    instance: str
    inf: str
    hardware: tuple[str, ...]


def _validate_tap(value):
    if (
        type(value) is not TapMetadata
        or type(value.instance) is not str
        or not valid_instance(value.instance)
        or type(value.inf) is not str
        or re.fullmatch(r"oem[0-9]{1,5}\.inf", value.inf) is None
        or type(value.hardware) is not tuple
        or not 1 <= len(value.hardware) <= 2
        or any(type(item) is not str or item not in HARDWARE for item in value.hardware)
        or tuple(sorted(set(value.hardware))) != value.hardware
    ):
        fail()
    _validate(value.interface)
    return value


# Fixed scripts share OS-module, EOF selector and exact typed CIM access only.
_TAP_SCRIPT = (
    "$selectorCount=5;$selectorFields='guid,index,instance,luid,v'\n"
    + _PROVIDER_PREFIX
    + r"""
if($d.instance-isnot [string]-or
   $d.instance-cnotmatch '^ROOT\\MASKPROXYTAP\\[A-F0-9]{32}$'){throw 'Exact instance required'}
function Get-MpTapSample {
 $all=@(Get-NetAdapter -IncludeHidden)
 if($all.Count-gt 4096){throw 'Bounded inventory required'}
 $items=@($all|Where-Object {
  ([Guid]$_.InterfaceGuid).ToString('B').ToUpperInvariant()-ceq $guid
 })
 if($items.Count-ne 1){throw 'Exact adapter required'}
 $adapter=$items[0]
 if($adapter.CimClass.CimClassName-cne 'MSFT_NetAdapter'){throw 'Exact class required'}
 $instance=Get-MpCimValue $adapter 'PnPDeviceID' 'String'
 if($instance-cne $d.instance){throw 'Instance changed'}
 $pnpRows=@(Get-CimInstance -Namespace root/cimv2 -ClassName Win32_PnPEntity)
 $driverRows=@(Get-CimInstance -Namespace root/cimv2 -ClassName Win32_PnPSignedDriver)
 if($pnpRows.Count-gt 4096-or $driverRows.Count-gt 4096){throw 'Bounded inventories required'}
 $pnp=@($pnpRows|Where-Object {$_.DeviceID-ceq $instance})
 $drivers=@($driverRows|Where-Object {$_.DeviceID-ceq $instance})
 if($pnp.Count-ne 1-or $drivers.Count-ne 1){throw 'Exact join required'}
 $p=$pnp[0];$driver=$drivers[0]
 if($p.CimClass.CimClassName-cne 'Win32_PnPEntity'-or
    $driver.CimClass.CimClassName-cne 'Win32_PnPSignedDriver'){throw 'Exact classes required'}
 return @{
  guid=([Guid](Get-MpCimValue $adapter 'InterfaceGuid' 'String')).ToString('B').ToUpperInvariant()
  luid=([uint64](Get-MpCimValue $adapter 'NetLuid' 'UInt64')).ToString(
   'D',[Globalization.CultureInfo]::InvariantCulture)
  index=[uint32](Get-MpCimValue $adapter 'InterfaceIndex' 'UInt32')
  instance=$instance
  pnp_instance=(Get-MpCimValue $p 'DeviceID' 'String')
  driver_instance=(Get-MpCimValue $driver 'DeviceID' 'String')
  class_guid=(Get-MpCimValue $p 'ClassGuid' 'String').ToUpperInvariant()
  hardware=@(Get-MpCimValue $p 'HardwareID' 'StringArray')
  service=(Get-MpCimValue $p 'Service' 'String')
  cm_error=[uint32](Get-MpCimValue $p 'ConfigManagerErrorCode' 'UInt32')
  version=(Get-MpCimValue $adapter 'DriverVersionString' 'String')
  provider=(Get-MpCimValue $adapter 'DriverProvider' 'String')
  component=(Get-MpCimValue $adapter 'ComponentID' 'String')
  driver_version=(Get-MpCimValue $driver 'DriverVersion' 'String')
  driver_provider=(Get-MpCimValue $driver 'DriverProviderName' 'String')
  driver_class=(Get-MpCimValue $driver 'DeviceClass' 'String')
  inf=(Get-MpCimValue $driver 'InfName' 'String')
  signed=(Get-MpCimValue $driver 'IsSigned' 'Boolean')
 }
}
$samples=@((Get-MpTapSample),(Get-MpTapSample))
[Console]::WriteLine((@{v=1;samples=$samples}|ConvertTo-Json -Depth 8 -Compress))
"""
)


def _decode_tap(raw, identity, instance):
    _validate(identity)
    if type(instance) is not str or not valid_instance(instance):
        fail()
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_OUTPUT:
            fail("windows_interface_ids_unavailable")
        frame = json.loads(
            raw.decode("utf8"),
            object_pairs_hook=_unique_scope_pairs,
            parse_constant=_invalid_scope_constant,
        )
        if (
            type(frame) is not dict
            or set(frame) != {"v", "samples"}
            or type(frame["v"]) is not int
            or frame["v"] != 1
            or type(frame["samples"]) is not list
            or len(frame["samples"]) != 2
        ):
            fail("windows_interface_ids_unavailable")
        constants = dict(
            instance=instance,
            pnp_instance=instance,
            driver_instance=instance,
            class_guid="{" + NET_CLASS.upper() + "}",
            service="tap0901",
            cm_error=0,
            version="9.27.0.0",
            driver_version="9.27.0.0",
            provider="TAP-Windows Provider V9",
            driver_provider="TAP-Windows Provider V9",
            component="tap0901",
            driver_class="NET",
            signed=True,
        )
        values = []
        for row in frame["samples"]:
            if type(row) is not dict or set(row) != set(constants) | {
                "guid",
                "luid",
                "index",
                "inf",
                "hardware",
            }:
                fail("windows_interface_ids_unavailable")
            for key, wanted in constants.items():
                if type(row[key]) is not type(wanted) or row[key] != wanted:
                    fail("windows_interface_ids_changed")
            ids = _validate(InterfaceIds(row["guid"], row["luid"], row["index"]))
            if ids != identity:
                fail("windows_interface_ids_changed")
            hardware = row["hardware"]
            if (
                type(hardware) is not list
                or not 1 <= len(hardware) <= 2
                or any(type(item) is not str or item not in HARDWARE for item in hardware)
                or len(set(hardware)) != len(hardware)
            ):
                fail("windows_interface_ids_unavailable")
            values.append(
                _validate_tap(TapMetadata(ids, instance, row["inf"], tuple(sorted(hardware))))
            )
        if values[0] != values[1]:
            fail("windows_interface_ids_changed")
        return values[0]
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        fail("windows_interface_ids_unavailable")


def _query_tap(identity, instance):
    payload = (
        json.dumps(
            dict(
                v=1, guid=identity.guid, luid=identity.luid, index=identity.index, instance=instance
            ),
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("ascii")
        + b"\n"
    )
    try:
        raw = run_bounded(
            [
                _scope_powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                base64.b64encode(_TAP_SCRIPT.encode("utf-16le")).decode("ascii"),
            ],
            payload,
            timeout=30,
        )
    except ClientError as error:
        if getattr(error, "cleanup_owner", None) is not None:
            raise
        fail("windows_interface_ids_unavailable")
    except (OSError, ValueError, TypeError):
        fail("windows_interface_ids_unavailable")
    return _decode_tap(raw, identity, instance)


def observe_tap_metadata(guid, instance, *, expected=None):
    """Observe exact current TAP metadata; never adopt an installation or grant use."""
    guid = _guid(guid)
    if type(instance) is not str or not valid_instance(instance):
        fail()
    if expected is not None:
        _validate_tap(expected)
        if expected.instance != instance or expected.interface.guid != guid:
            fail("windows_interface_ids_changed")
    if not _scope_supported():
        fail("windows_interface_ids_unavailable")
    before = observe_interface(guid, expected=expected.interface if expected else None)
    value = _query_tap(before, instance)
    after = observe_interface(guid, expected=before)
    if value.interface != before or after != before or (expected is not None and value != expected):
        fail("windows_interface_ids_changed")
    return value
