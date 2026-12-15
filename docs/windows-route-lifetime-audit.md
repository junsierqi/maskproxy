# Windows route lifetime audit — TASK154 / REQ155

Finite route lifetime remains a candidate, not an implemented route lease or
accepted recovery mechanism. This audit changes no SDK, controller, network
table, remote host, old guard or frozen dev17 package.

## Supported contracts and remaining questions

The [MIB_IPFORWARD_ROW2 contract](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2)
defines ValidLifetime and PreferredLifetime in seconds, with `0xffffffff` for
infinity, plus Immortal. Age measures elapsed time since addition/modification;
it is not an ownership token or generation. Finite fields alone establish no
tested expiration, continuity or preservation of a foreign replacement.

[CreateIpForwardEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2)
requires initialized input with a destination, next hop and interface identity;
nonzero LUID takes precedence over index. An existing route returns an error;
Age and Origin are ignored inputs and preferred lifetime cannot exceed valid
lifetime. These rules provide no conditional compare-and-swap for renewal or
deletion of a shared route. No Create, Set, Delete or routing-table query runs
in this task.

[InitializeIpForwardEntry](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-initializeipforwardentry)
returns VOID and initializes caller memory. Defaults include infinite lifetimes
and nonzero boolean fields. A finite candidate must explicitly set lifetimes,
flags and required selectors; initialization does not create a route. Actual
local boolean bytes were 255, not literal 1. This is an observation of native
defaults, not a confirmed SDK defect.

[GetCurrentThreadCompartmentId](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getcurrentthreadcompartmentid)
is reserved and documented not to be used. A machine default compartment ID,
interface alias/index or successful interface query does not establish the
calling thread's supported mutation context. This audit supplies no replacement
scope proof and calls no compartment or interface API.

## Executed memory-only evidence

Run the repeatable models from the repository root:

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task154_route_lifetime_audit.py --self-test
```

Five models pass. The default command additionally compiled, linked and executed
the exclusive C oracle once; it refuses to overwrite its retained artifacts.
The native C and current SDK ctypes row agree on size104, alignment8, all15
field offsets/sizes, all initialized bytes, and a synthetic finite104-byte row.
Both callers zero memory before invoking only InitializeIpForwardEntry.
Lifetime integers/types/ranges and each layout field have negative checks;
changed boolean/lifetime bytes are rejected. The supplementary review reverses
the complete four-byte lifetime and verifies rejection, rather than describing
the single-byte mutation model as an endian test.

The synthetic row uses fake LUID `0x1122334455667788`, index0,
TEST-NET `192.0.2.128/28`, next hop `0.0.0.0`, metric256, NetMgmt3,
lifetimes60/50 and four explicit false flags. It is deliberately not a valid
selected interface and is never submitted to the network stack. The60-second
bound is a fixture constraint, not approved product policy.

Evidence is [the retained record](../.idea-to-code/continuous-hardening/artifacts/task154-route-lifetime-audit.json)
and [C source](../.idea-to-code/continuous-hardening/artifacts/task154-route-lifetime-oracle.c).
The local stage is `build/task154-route-init-fc1uep9p`, with compile/link/import
and actual output logs. Pinned SDK10.0.22621.0 headers, exact78456-byte import
library, compiler/linker, source, executable and output hashes are retained.
The executable imports iphlpapi for the initializer and CRT support; its selected
direct network imports contain only InitializeIpForwardEntry. This does not
assert that no network DLL is loaded. Current93 inputs, frozen79 dev17 files
and historical archives match before and after execution.

## Outstanding development and acceptance

Actual finite expiration for static NetMgmt routes, collision/foreign replacement
behavior, continuity across rotations, original-writer durability and a supported
mutation context still need separate design and native acceptance. Renewal by
shared key remains unsafe without adequate identity/concurrency proof. Adapter,
address, DNS, controller integration and retained journal capacity are separate
unfinished work. No native route expiry, packet forwarding, full VPN, forced
recovery, reboot or power-loss acceptance is claimed.
### TASK157 isolated native expiry experiment pending

[Fresh WinPE guest experiment](windows-route-expiry-guest.md) prepares actual
finite5second NetMgmt expiry against an infinite control in a fully owned
noNIC/noDataDisk kernel. Local exact C build/refusal77 and8models pass. Native
guest evidence remains pending; TASK154 initializer proof is unchanged. No host
route, old guard, backing, SDK or frozen package changes or scope inference.


### TASK157 final isolated finite route expiry

Final task157-ff4d304f12 accepts actual WinPE guest Create finite/control0,
duplicate5010, initial valid5/preferred4/Immortal0, decreasing to0 and exact1168
absence after4953ms/25samples while infinite control remains. Actual protected
screen04/source/run/calling-return/frame and same-agent manual observation pass;
serial0 is not automated proof. Original guest/cgroup/exporter/pins retire before
Guardian normal release, original coordinator0. Current93/frozen79/old backing/
claims/host-media protections and accepted134 source closure match.8models/local
build/refusal77/source checks pass. [Evidence and limits](windows-route-expiry-guest.md).
Initial pending notes are historical; no host mutation context, same-key foreign
preservation, route continuity, installed client or fullVPN completion follows.
