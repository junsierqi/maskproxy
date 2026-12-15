# Isolated WinPE route expiry — TASK157 / REQ158

The [TASK154 memory-only audit](windows-route-lifetime-audit.md) establishes
initialization and ABI, not actual static-route expiration. TASK157 prepares a
fresh owned WinPE kernel experiment. It changes no host routing table, old guard,
data image, SDK77 or frozen dev17 package. Final native guest acceptance passed in task157-ff4d304f12; its scope remains guest-only.

## Isolation and authority

The accepted TASK134 chain provides a fresh original KVM guest with2GiB/2CPU,
no NIC and no data disk, booting the exact approved read-only ISO via the original
signed SSH/NBD source and native media Guardian. A new read-only FAT carries
`QAPROBE.CMD`, public nonce and exact155136-byte `QALEASE.EXE`. Original checks
retain complete namespace/hash/identity/read-only media and original cgroup/
exporter/pin-before-Guardian retirement ordering. No old guest is restarted, no
claimed backing is attached/written and no installation/license step runs.

Authority comes from owning the entire disposable guest kernel and its original
virtualization/control resources. It does not infer a host thread's compartment
from interface metadata or default1. Reserved scope APIs remain prohibited.
New-NetRoute and MSFT_NetRoute.Create did not expose the proposed explicit
CompartmentId input; getter/interface provider parameters cannot be invented on
the create path. Supported host mutation context remains unresolved.

Original bounds remain1200seconds total/300idle,24screens/128commands,
Guardian1500seconds, root192MiB reserve, and existing memory/swap admission and
continuing checks. Fresh read-only admission observed MemAvailable2480390144,
SwapFree2698338304 and root218841088bytes with KVM present; actual execution must
recheck. No unrelated service is stopped and no disk reserve is reduced.

## Oracle and required observation

[The exact C source](../.idea-to-code/continuous-hardening/artifacts/task157-route-expiry.c)
uses the pinned SDK/MSVC/import library and static CRT. The first compile failed
because network types were not included; adding ws2ipdef before iphlpapi corrected
that, without weakening warnings or assertions. Local build now passes/W4/WX.
The actual normal-host run exits77 before any IP Helper call. It requires native
Windows directory `X:\Windows` and a matching12hex read-only FAT nonce to enter
the body. This prevents accidental host invocation; it is not guest attestation.

The guest selects exactly one observed software loopback and verifies its IPv4
interface. It creates two distinct TEST-NET /32 NetMgmt routes after exact absence:
finite valid5/preferred4/ImmortalFalse and an infinite ImmortalTrue control. It
requires exact duplicate-create5010, a decreasing finite lifetime, then exact
not-found1168 at3–15seconds while the infinite same-key control remains. At most
80 samples are permitted. No Set, Delete, Flush or reserved scope API is compiled.
The infinite control exists only inside the fully owned volatile kernel until
original guest retirement, including on experiment failure.

The source behavior follows the documented [route fields](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2)
and [create contract](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2).
Finite field descriptions are not substituted for an actual expiration result.
The independent infinite control helps reject whole-table reset as success.

Host fsynced pre-CPU intent binds the original run, engine source, executable and
fixed route policy. Protected original screen request/return, source/run/boot,
frame hash and final VM/cgroup/exporter/pin receipts remain required. A new strict
route-specific manual schema replaces DISM-specific interpretation; old verifier
assertions remain unchanged. Matching protected images must actually be inspected.
Absent serial is not automated text evidence, and lifecycle0 alone is insufficient.

## Reproduction and current limits

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task157_route_guest.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task157_route_guest.py --build-only
```

Eight local models and actual build/host-refusal77 pass; Ruff/format and generated
Python parsing pass. [Build record](../.idea-to-code/continuous-hardening/artifacts/task157-route-oracle-build.json)
retains source/executable/tool/import-library hashes and exact commands.
Executable SHA256 `c7cf15e2887b535d599558fcf92e9d99d8606c6d5ce68d5176aaa740f87da839`.
Default run receives private Linux/backup Windows/media Windows contexts on stdin.
The approved retained media-pinning auxiliary tool is explicit; it is not a
fallback product client or a current runtime vulnerability clearance.

Current93/frozen79/historical archives, old backing identity/samples/claims and
host/media protections must match before/after. Guest expiry failure remains a
failure with its evidence retained. Even success would not prove host scope,
foreign replacement preservation, lease rotation/packet continuity, addresses,
DNS, product controller, installed client or full VPN acceptance.

## Accepted actual native evidence

Fresh guest7f40f5c3cfd6 runs WinPE10.0.26100.32230. Protected screen04 shows
loopback LUID6755399441055744/index1 obtained by native enumeration, CREATE
finite0/control0/duplicate5010, initial valid5/preferred4/Immortal0. Finite lifetime
counts down to0 and Get returns1168 after4953ms/25samples. The infinite control
still returns0/valid4294967295/Immortal raw1. Native exit0 and matching BEGIN/END
nonce are visible. [Actual inspected frame](../.idea-to-code/continuous-hardening/artifacts/task157-ff4d304f12/screen-04.png)
SHA256 `562771b1bdd2676a852c510fd11aeeb605683ddbbaebba1a67336639c72187d1`.
This is explicit same-agent manual inspection, not automated serial attestation;
serial contains0bytes. The original protected request/return/source/run/boot/frame
checks validate the observation before and after guest retirement.

[Final result](../.idea-to-code/continuous-hardening/artifacts/task157-ff4d304f12/result.json)
is accepted, installedFalse and host_mutation_context_acceptedFalse. Original
guest normal/returncode0/CPUstarted, elapsed422.544seconds, cgroup/exporter/pin
terminal precedes Guardianfb6e74a9e721 normal released/originalJob retired/source
pins released. Original coordinator exit0. Supplemental root-only fsynced preCPU
intent/threefile media/QMP noNIC/noDataDisk records match. Current93/frozen79,
old backing FileID/mtime/samples/claims, Windows85 media/protections and backup
facts match. Accepted134 coordinator/engine/control/guest/launcher/bridge also
match their retained accepted bytes exactly.

Executed QA SHA256 `57ed66421101ba208e44f030e35dd41c32312ce9914d4a879b60a5f0323ccc71`;
engine `9d39e2b9616eb5aa101d7aa931b65f2e2a6124a2dfec7d8adc022380584876dc`.
The exclusive build record remains its original build-only/native-pending record;
this separate cohort establishes actual native evidence. Eight local models,
Ruff/format/AST/generated dependencies and scoped documentation links pass.
Foreign same-key change/replacement, host context, renewal-free route continuity,
addresses/DNS/controller/fullVPN still need development and acceptance.
### TASK158 same-key later writer pending

[Separate foreign actor fixture](windows-route-foreign-guest.md) keeps the original
owner Create/Get-only while another original process sets or deletes/recreates
the same key with an explicit later12second lifetime. Native survival past the
original5 and eventual new expiry/control proof are pending. Eight models,
separate import boundaries and all local context-refusal paths pass. TASK157
accepted simple expiry/source artifacts remain unchanged.



### TASK158 final separate-writer guest acceptance

Final task158-a6be45fc65 accepts actual same-key Set and delete/recreate by
separate original children: changed metric/lifetime survives6032/6031ms, then
exact1168 at12016/13078ms (58samples each); both infinite controls survive,
child/native exits0. Actual protected screen05/source/run/boot/calling-return/
frame and same-agent manual observation pass; serial0 is not automated proof.
Original guest/cgroup/exporter/pins retire before Guardian normal release;
original coordinator0 and all protected before/after facts/current93/frozen79/
accepted157/historical inputs match. Eight models, pinned builds/import surfaces,
local refusal77 and source checks pass. First task158-309388bc2f coordinator1
(hashlib binding omitted in generated checker) remains failed; the repair adds
explicit binding and checks generated globals in both functions. Fresh complete
acceptance is separate. [Evidence, hashes and limits](windows-route-foreign-guest.md).
Earlier pending notes are historical. Host scope, arbitrary persistent foreign
changes, traffic continuity/rotation/address/DNS/controller/fullVPN remain open.
