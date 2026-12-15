# Isolated IPv4 address lifetime experiment — TASK165 / REQ165

Isolated native candidate acceptance passed in `task165-0e2822f94b`.
Working and installed dev18 SDK78/package80
remain the TASK163/TASK164 components; this task changes no product module,
package input, controller or host network. Its C executable and Python QA are
task-evidence-only. No address setter is activated in the SDK.

## Candidate and source evidence

The existing `windows_ip_address.py` is a complete readonly observer. Finite
route/group evidence does not establish address lifetime or derived-route
cleanup. Microsoft documents the address lifetime fields and duplicate status,
and distinguishes a successful Create from a usable DAD state:
[CreateUnicastIpAddressEntry](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry),
[MIB_UNICASTIPADDRESS_ROW](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_unicastipaddress_row).
Those contracts are references, not native acceptance or complete ownership.

Only a newly owned noNIC/noDataDisk volatile WinPE kernel is allowed. Original
guest/nonce/loopback selectors are copied byte-exact from the protected158
header; an ordinary Windows host returns77 before every IP Helper API. The
original runtime/media/Job/source/cgroup/exporter/Guardian and resource bounds
remain. No Set/Delete/Flush, saved PID action, alternate profile, host fallback
or existing guard reset is provided, including after failure.

The fixed candidate is127.0.0.2/32, manual origins, valid5/preferred4,
SkipAsSourceTRUE and an optimistic preferred-DAD input. Control127.0.0.3/32
is infinite. The exact address and selected onlink host-route keys must be1168
before either creation. Record all typed initial address rows, system-assigned
scope/timestamp and selected derived fields. Observe usable preferred state and
decreasing lifetime. One duplicateCreate after2000ms must5010 and cannot refresh
the lease; observed finite address absence must be between3000and6500ms.
Selected derived host-route absence must then remain1168 for at least5000ms
while the control address remains infinite. Original160samples/30s/200ms caps
hold and maximum actual sample gap is recorded. These are fixture observations,
not continuous-time, packet, real-interface or universal OS timing guarantees.

If an API refuses, a derived row persists, a counter never decreases, a selector
changes or retirement is unknown, the attempt fails and retains diagnostics.
Disposing of the entire owned guest is containment, not host network recovery.
TAP/physical interfaces, IPv6, foreign address Set/recreate, DNS/controller,
traffic and full VPN remain separate unfinished work.

## Explicit new tooling and source context

Readonly preflight after TASK164 refused the old162 utility context. Exact
comparison locates a changed `/var/lib/dpkg/status`, not a network observation.
The retained original status and current status differ in18package versions:
binutils, Pango, Samba and libarchive families. `/etc/passwd`, `/etc/group` and
six protected OpenVPN/node/source hashes remain unchanged. Update actor/cause
and live vulnerability clearance are unverified. No package is rolled back and
no old marker is edited. Diagnostic logs and the version map are retained in
`.idea-to-code/continuous-hardening/artifacts/task165-exploration/`.

New original utility generation `f92a50c47db1` recognizes only the exact
old/current status SHA256 pair:

- old: `eade8e07bf79758759c64f65c2c6d3b563b5976788a8bfb95206b4664a2125b7`
- current: `deb074890a967c34a9843721962afd27f4188b2c30b28909b059ada1044574ed`

The exact18 Package/Version/Architecture/Status transition must match; extra,
missing, replayed, wrong-version/state/architecture or duplicate records refuse.
All four old marker/input/runtime generations remain byte-exact. Original113
authenticated preparation/extraction uses the same reviewed three package and
runtime bytes. New complete global equality is required at preparation,
extraction, verification, preCPU, final and postflight; later package or APT
metadata changes are not ignored. Root reserve remains192MiB. The old context
continues to refuse its changed baseline; this is a distinct new scope.

Preparation/extraction/standalone verification passed. Canonical utility runtime
manifest SHA256 remains
`cb34e1309282961fcf21cd788f56aed0ecc86e09aaae4448f9d2c08dc859f44b`;
new schema2 proof SHA256 is
`49b8054abcb7511d675cff28963c90a447e5aa9ce17e58064dab2cf97695c6e1`.
The preparation source SHA256 is
`af3eea809e9317bd74b0f9b26996c4bd7b35fdfd49388866419f67021368a5ca`.
Hashes and recorded package versions do not clear runtime vulnerabilities.

Old local source helpers correctly expect frozen dev17. The new coordinator
uses an isolated namespace bound explicitly to accepted TASK163 current95 and
TASK164 frozen80/SDK78 plus historical151/143/136/127 archives. Original module
globals, old source guards and every frozen package/README remain unchanged.

## Validation results

Five transition/tool models and nine address/context/receipt/retirement models
pass without skips. They are explicit fixtures, not native kernel proof.
Ruff/format/generated AST pass. Actual staticCRT/W4/WX build and ordinary-host77
refusal pass; exact80byte address/104byte route ABI, original helper parity,
compiler/SDK/import-library and address-only imports are checked. Native C SHA256
`f11887277ceec8b0198eaa9b521fdd448164b5723ff13ee163d3b6e9dce8c4bf`;
159232byte QAADDR.EXE SHA256
`f283f1ddd6c463ce8a62ede56573ba437fafa12f145575e3a16c1be09e160865`.
The preliminary413a/5289 build/source/executable remain byte-exact in
`task165-preliminary-build/`. Before any guest run, a diagnostics-only change
added fresh address/control/derived statuses and counters on the unchanged30s
deadline failure; no candidate, assertion or time/resource bound was relaxed.
The immutable build record deliberately keeps native acceptance false until a
separate actual cohort supplies proof; do not rewrite that historical build fact.

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task165_tools_prepare.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task165_address_guest.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task165_address_guest.py --build-only
```

Actual cohort `task165-0e2822f94b`, guest `80e8733827e3`, Guardian
`ee288a504299`, passes with original coordinator0. The genuinely inspected
protected screen05 binds source/run/boot/calling-return/hash/nonce; request
`f8ff61faae4e`, PNG SHA256
`994cfee3aade5e1e52ef1b56e1172917fa3ef55937894be39674b9dc5789189d`.
Independent receipt verification passed before quit and again in the original
coordinator; serial_bytes0 was not substituted for the actual image.

Observed WinPE10.0.26100.32230, sole loopback LUID6755399441055744/index1:

| Observation | Actual result |
| --- | --- |
| Finite/control Create | 0 / 0 |
| Finite initial | 127.0.0.2/32, origins1/1, valid5/preferred4, skip1/DAD4/scope0 |
| Infinite initial | 127.0.0.3/32, origins1/1, both lifetimes4294967295, skip1/DAD4/scope0 |
| Creation timestamps | Both134417976753946608; recorded from actual rows |
| Initial selected derived rows | Both LOCAL2/infinite/metric256; loopback1/auto1/publish0/immortal0/site0/origin0 |
| Duplicate finite Create | 5010 at2093ms, advanced0 |
| Finite address absence | 1168 at4984ms; minimum lifetime0, preferred usable witness1 |
| Selected finite host-route absence | 1168 from4984ms through10156ms, observed5172ms post-window |
| Sampling/control | 50samples, maximum gap219ms, infinite address control0 |
| Native result | Exit0 with matching complete begin/end/nonce |

The initial selected derived rows being infinite did not prevent the finite
address's selected row disappearing in this case. This does not reinterpret
TASK160's separate manually created onlink-route residue as cleanup, or prove
all derived entries, other interfaces, foreign replacements or packet routing.

Original quit0 yields guest normal0/528.1326250210404s/CPUstartedTrue.
Original guest/cgroup/exporters and their source pins retire before Guardian's
normal released acknowledgement/original Job/source-pin retirement. All current
source95/frozen80/historical package, old backing/media and selected Windows
protections match. Complete tools preCPU/final/postflight records are identical,
SHA256 `3340b25174c36a4872b9e2f05574af9e622d4a35a29d64c7265d3db634bdf512`.
Executed coordinator SHA256
`ffcff334a5d653f856a372c5ee410ae28d296776833f0061f2175a99c15ab77f`;
executed engine SHA256
`3f052dd5a4b2d02e56ce33bd830cde33d558dc1d25bcaff39ff29fffa729d5c5`.

Validation types: fixture-only actual entire owned kernel/native API and
explicit schema/transition/retirement models; manual-inspection protected actual
frame; source-only build/ABI/helpers/imports/provenance/format/docs. Test
ownership is task-evidence-only. Same-agent review is not independent. Only
this isolated loopback candidate is accepted; host/TAP/IPv6/foreign address,
controller/DNS/traffic/full VPN and later backlog remain unfinished.
