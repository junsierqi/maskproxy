"""Windows exposed CIM/DNS observations, never writer-retirement proof.

All known CIM properties, including lifetimes and operational fields, remain in
this finite same-boot view. Drift or unsupported schemas refuse. The controller
and its separate durable journal own activation/recovery; this observer supplies
no OS setters, writer retirement or whole-OS atomicity guarantee.
"""

import ipaddress
import json
import re

from . import windows_dns_observer as dns
from .errors import ClientError
from .json_contract import decode_json
from .key_process import MAX_OUTPUT, run_bounded
from .process_identity import boot_identity, valid_boot
from .vpn_process import single_threaded

MAX_BASELINE = 65536
# Fixed source contract from actual StandardCimv2 metadata. Tuple/list entries
# are [CIM type, inherited nullable]; runtime schema additions are not ignored.
SCHEMAS = {
    "interfaces": {
        "AddressFamily": ["UInt16", False],
        "AdvertiseDefaultRoute": ["UInt8", False],
        "AdvertisedRouterLifetime": ["DateTime", False],
        "Advertising": ["UInt8", False],
        "AliasAddresses": ["StringArray", True],
        "AutomaticMetric": ["UInt8", False],
        "AvailableRequestedStates": ["UInt16Array", True],
        "BaseReachableTime": ["UInt32", False],
        "Caption": ["String", True],
        "ClampMss": ["UInt8", False],
        "CommunicationStatus": ["UInt16", True],
        "CompartmentId": ["UInt32", False],
        "ConnectionState": ["UInt8", False],
        "CreationClassName": ["String", False],
        "CurrentHopLimit": ["UInt32", False],
        "DadRetransmitTime": ["UInt32", False],
        "DadTransmits": ["UInt32", False],
        "Description": ["String", True],
        "DetailedStatus": ["UInt16", True],
        "Dhcp": ["UInt8", False],
        "DirectedMacWolPattern": ["UInt8", False],
        "EcnMarking": ["UInt8", False],
        "ElementName": ["String", True],
        "EnabledDefault": ["UInt16", False],
        "EnabledState": ["UInt16", True],
        "ForceArpNdWolPattern": ["UInt8", False],
        "Forwarding": ["UInt8", False],
        "GroupAddresses": ["StringArray", True],
        "HealthState": ["UInt16", True],
        "IgnoreDefaultRoutes": ["UInt8", False],
        "InstallDate": ["DateTime", True],
        "InstanceID": ["String", True],
        "InterfaceAlias": ["String", False],
        "InterfaceIndex": ["UInt32", False],
        "InterfaceMetric": ["UInt32", False],
        "IsolationId": ["UInt32", False],
        "LANID": ["String", True],
        "LANType": ["UInt16", True],
        "LowestIfNetLuid": ["UInt64", False],
        "MACAddress": ["String", True],
        "ManagedAddressConfiguration": ["UInt8", False],
        "MaxDataSize": ["UInt32", True],
        "Name": ["String", False],
        "NameFormat": ["String", True],
        "NeighborDiscoverySupported": ["UInt8", False],
        "NeighborUnreachabilityDetection": ["UInt8", False],
        "NlMtu": ["UInt32", False],
        "OperatingStatus": ["UInt16", True],
        "OperationalStatus": ["UInt16Array", True],
        "OtherEnabledState": ["String", True],
        "OtherLANType": ["String", True],
        "OtherStatefulConfiguration": ["UInt8", False],
        "OtherTypeDescription": ["String", True],
        "PrimaryStatus": ["UInt16", True],
        "ProtocolIFType": ["UInt16", True],
        "ProtocolType": ["UInt16", True],
        "ReachableTime": ["UInt32", False],
        "RequestedState": ["UInt16", False],
        "RetransmitTime": ["UInt32", False],
        "RouterDiscovery": ["UInt8", False],
        "Status": ["String", True],
        "StatusDescriptions": ["StringArray", True],
        "Store": ["UInt8", False],
        "SystemCreationClassName": ["String", False],
        "SystemName": ["String", False],
        "TimeOfLastStateChange": ["DateTime", True],
        "TransitioningToState": ["UInt16", False],
        "WeakHostReceive": ["UInt8", False],
        "WeakHostSend": ["UInt8", False],
    },
    "routes": {
        "AddressFamily": ["UInt16", False],
        "AdminDistance": ["UInt16", True],
        "Caption": ["String", True],
        "CompartmentId": ["UInt32", False],
        "Description": ["String", True],
        "DestinationAddress": ["String", True],
        "DestinationPrefix": ["String", False],
        "ElementName": ["String", True],
        "InstanceID": ["String", False],
        "InterfaceAlias": ["String", False],
        "InterfaceIndex": ["UInt32", False],
        "InterfaceMetric": ["UInt32", False],
        "IsStatic": ["Boolean", True],
        "NextHop": ["String", False],
        "PreferredLifetime": ["DateTime", False],
        "Protocol": ["UInt16", False],
        "Publish": ["UInt8", False],
        "RouteMetric": ["UInt16", False],
        "State": ["UInt8", False],
        "Store": ["UInt8", False],
        "TypeOfRoute": ["UInt16", False],
        "ValidLifetime": ["DateTime", False],
    },
}

SCRIPT = r"""$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
if ([Console]::In.ReadToEnd() -cne '') {throw 'request'}
Import-Module (Join-Path $PSHOME 'Modules/NetTCPIP/NetTCPIP.psd1') -ErrorAction Stop
function Compartment {
 $ids=@(NetTCPIP\Get-NetCompartment | ForEach-Object {$_.CompartmentId})
 if ($ids.Count -ne 1 -or $ids[0] -ne 1) {throw 'compartments'}
}
Compartment
$schema=ConvertFrom-Json '__SCHEMA__'
$names=@($schema.PSObject.Properties | ForEach-Object {$_.Name})
[Array]::Sort($names,[StringComparer]::Ordinal)
$columns=@(foreach($n in $names){,@($n,[string]$schema.$n[0])})
$items=@(__QUERY__ | Select-Object -First 257)
if ($items.Count -gt 256) {throw 'row limit'}
$rows=New-Object 'System.Collections.Generic.List[object]'
foreach($r in $items) {
 if ($r.CimInstanceProperties.Count -ne $names.Count) {throw 'schema'}
 $values=New-Object 'System.Collections.Generic.List[object]'
 foreach($n in $names) {
  $p=$r.CimInstanceProperties[$n]
  if ($null -eq $p -or [string]$p.CimType -cne $schema.$n[0]) {throw 'schema'}
  $v=$p.Value
  if ($null -eq $v -and -not $schema.$n[1]) {throw 'missing value'}
  if ($null -ne $v -and $p.CimType -eq 'UInt64') {
   $v=$v.ToString([Globalization.CultureInfo]::InvariantCulture)
  } elseif ($null -ne $v -and $p.CimType -eq 'DateTime') {
   if ($v -is [TimeSpan]) {
    $v=[ordered]@{kind='TimeSpan';ticks=$v.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)}
   } elseif ($v -is [DateTime]) {
    $v=[ordered]@{kind='DateTime';ticks=$v.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture);
     datetime_kind=[int]$v.Kind}
   } else {throw 'time type'}
  }
  $values.Add($v)
 }
 $rows.Add($values.ToArray())
}
Compartment
[ordered]@{columns=$columns;rows=$rows.ToArray()} | ConvertTo-Json -Depth 8 -Compress
"""
QUERIES = {
    "routes": "NetTCPIP\\Get-NetRoute -PolicyStore ActiveStore",
    "interfaces": "NetTCPIP\\Get-NetIPInterface -PolicyStore ActiveStore",
}


def canonical(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, allow_nan=False, separators=(",", ":")
    )


def fail(code="windows_network_unavailable"):
    raise ClientError(
        code,
        {
            "windows_network_unavailable": "Windows network configuration could not be verified.",
            "invalid_windows_network_baseline": "The saved Windows network baseline is invalid.",
            "windows_network_changed": (
                "Windows network configuration changed; cleanup is not confirmed."
            ),
        }[code],
    ) from None


def _decimal(value, bits):
    if (
        type(value) is not str
        or re.fullmatch(r"0|[1-9][0-9]{0,19}", value) is None
        or int(value) >= 2**bits
    ):
        raise ValueError


def _scalar(value, kind, field):
    if kind == "String":
        dns._text(value)
    elif kind == "Boolean":
        if type(value) is not bool:
            raise ValueError
    elif kind == "UInt64":
        _decimal(value, 64)
    elif kind.startswith("UInt") and kind.endswith("Array"):
        if type(value) is not list or len(value) > 16:
            raise ValueError
        for item in value:
            dns._integer(item, int(kind[4:-5]))
    elif kind.startswith("UInt"):
        dns._integer(value, int(kind[4:]))
    elif kind == "StringArray":
        if type(value) is not list or len(value) > 16:
            raise ValueError
        for item in value:
            dns._text(item)
    elif kind == "DateTime":
        interval = field in {"ValidLifetime", "PreferredLifetime", "AdvertisedRouterLifetime"}
        expected = {"kind", "ticks"} if interval else {"kind", "ticks", "datetime_kind"}
        if (
            type(value) is not dict
            or set(value) != expected
            or value["kind"] != ("TimeSpan" if interval else "DateTime")
        ):
            raise ValueError
        _decimal(value["ticks"], 63)
        if not interval:
            if type(value["datetime_kind"]) is not int or value["datetime_kind"] not in (0, 1, 2):
                raise ValueError
            if int(value["ticks"]) > 3155378975999999999:
                raise ValueError
    else:
        raise ValueError


def _table(value, kind):
    schema = SCHEMAS[kind]
    columns = [[name, schema[name][0]] for name in sorted(schema)]
    if (
        type(value) is not dict
        or set(value) != {"columns", "rows"}
        or value["columns"] != columns
        or type(value["rows"]) is not list
        or len(value["rows"]) > 256
    ):
        raise ValueError
    budget = len(canonical(columns))
    records, seen = [], set()
    for row in value["rows"]:
        if type(row) is not list or len(row) != len(columns):
            raise ValueError
        for (field, data_type), item in zip(columns, row, strict=True):
            if item is None:
                if not schema[field][1]:
                    raise ValueError
            else:
                _scalar(item, data_type, field)
            budget += len(canonical(item)) + 1
            if budget > MAX_OUTPUT:
                raise ValueError
        record = dict(zip((column[0] for column in columns), row, strict=True))
        family = record["AddressFamily"]
        if family not in (2, 23) or record["CompartmentId"] != 1 or record["Store"] != 1:
            raise ValueError
        dns._integer(record["InterfaceIndex"], minimum=1)
        dns._text(record["InterfaceAlias"], empty=False)
        key = (family, record["InterfaceIndex"])
        if kind == "routes":
            prefix = ipaddress.ip_network(record["DestinationPrefix"], strict=True)
            hop = ipaddress.ip_address(record["NextHop"])
            if prefix.version != (4 if family == 2 else 6) or prefix.version != hop.version:
                raise ValueError
            if getattr(hop, "scope_id", None) is not None and hop.scope_id != str(
                record["InterfaceIndex"]
            ):
                raise ValueError
            key += (record["DestinationPrefix"], record["NextHop"])
        if key in seen:
            raise ValueError
        seen.add(key)
        records.append(record)
    result = dict(columns=columns, rows=sorted(value["rows"], key=canonical))
    if len(canonical(result).encode("ascii")) > MAX_OUTPUT:
        raise ValueError
    return result, records


def validate(value):
    """Strict saved-data validation; never touches the OS or infers restoration."""
    try:
        if (
            type(value) is not dict
            or set(value) != {"v", "backend", "boot", "compartment", "dns", "routes", "interfaces"}
            or type(value["v"]) is not int
            or value["v"] != 1
            or value["backend"] != "windows-standardcimv2"
            or not valid_boot(value["boot"])
            or type(value["compartment"]) is not int
            or value["compartment"] != 1
        ):
            raise ValueError
        observed_dns = dns.validate(value["dns"])
        if observed_dns["boot"] != value["boot"]:
            raise ValueError
        inventory = {
            r["index"]: r["name"] for r in observed_dns["interfaces"] + observed_dns["loopbacks"]
        }
        routes, route_records = _table(value["routes"], "routes")
        interfaces, interface_records = _table(value["interfaces"], "interfaces")
        if not interface_records:
            raise ValueError
        for row in route_records + interface_records:
            if inventory.get(row["InterfaceIndex"]) != row["InterfaceAlias"]:
                raise ValueError
        pairs = {(row["AddressFamily"], row["InterfaceIndex"]) for row in interface_records}
        if any((row["AddressFamily"], row["InterfaceIndex"]) not in pairs for row in route_records):
            raise ValueError
        result = dict(value, dns=observed_dns, routes=routes, interfaces=interfaces)
        return decode_json(canonical(result).encode("ascii"), limit=MAX_BASELINE)
    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError,
        OverflowError,
        RecursionError,
        ClientError,
    ):
        fail("invalid_windows_network_baseline")


def _observe_table(kind):
    if kind not in QUERIES:
        fail()
    script = SCRIPT.replace("__SCHEMA__", json.dumps(SCHEMAS[kind], separators=(",", ":"))).replace(
        "__QUERY__", QUERIES[kind]
    )
    raw = run_bounded(
        [dns._powershell(), "-NoProfile", "-NonInteractive", "-Command", script], b"", timeout=30
    )
    try:
        return _table(decode_json(raw, limit=MAX_OUTPUT), kind)[0]
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        fail()


def _once(boot):
    observed_dns = dns.validate(
        dict(dns._observe(), v=1, backend="windows-dnsclient-empty-nrpt", boot=boot, compartment=1)
    )
    return validate(
        dict(
            v=1,
            backend="windows-standardcimv2",
            boot=boot,
            compartment=1,
            dns=observed_dns,
            routes=_observe_table("routes"),
            interfaces=_observe_table("interfaces"),
        )
    )


def capture():
    if not single_threaded():
        fail()
    dns._powershell()
    boot = boot_identity()
    first, second = _once(boot), _once(boot)
    dns._powershell()
    if boot_identity() != boot or first != second:
        fail("windows_network_changed")
    return first


def verify(expected, *, allow_new_boot=False):
    if type(allow_new_boot) is not bool:
        fail("invalid_windows_network_baseline")
    saved = validate(expected)
    actual = capture()
    if allow_new_boot:
        # Only a caller that separately proved a changed native OS boot may
        # use this. Every exposed configuration/identity value still matches.
        saved["boot"] = actual["boot"]
        saved["dns"]["boot"] = actual["dns"]["boot"]
    if actual != saved:
        fail("windows_network_changed")
