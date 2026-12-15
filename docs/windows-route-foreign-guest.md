# Same-key foreign route fixture — TASK158 / REQ159

TASK157 accepted simple finite NetMgmt expiry in an owned WinPE kernel. This
fixture tests two later-writer cases in a fresh noNIC/noDataDisk guest. Native
acceptance passed in the fresh final cohort below. Hosts, old guards/backing, SDK77 and frozen dev17 remain
unchanged; this does not activate a route executor.

## Separate actors and required observations

`QAOWN.EXE` creates finite5/preferred4/metric256 plus an infinite control, then
launches fixed `A:\QAFOR.EXE` with the public nonce and exactly `set` or `replace`.
The command buffer is writable and bounded; application path is explicit,
handle inheritance is false, and original child/thread handles are retained for
five-second wait, observed exit0 and closure. No saved PID is reopened. These
choices follow [CreateProcess](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-processes).

Both programs share reviewed typed initialization/guard/query helpers and select
the actual loopback/IPv4 interface independently. Only the foreign binary imports
[SetIpForwardEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setipforwardentry2)
and [DeleteIpForwardEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-deleteipforwardentry2).
The owner imports neither API. The actor is foreign relative to the original
owner; it remains an explicitly authorized test process inside our entire-owned
volatile kernel, not an unrelated host service.

| Case | Later writer operation | Required changed row |
| --- | --- | --- |
| set | Query exact existing row then Set valid12/preferred10 | Same key, metric512, Immortal0 |
| replace | Query, Delete, Create same key valid12/preferred10 | Same key, metric768, Immortal0 |

Distinct TEST-NET pairs201/202 and203/204 keep cases separate. Owner requires
actual later properties after original child exit0, continued presence at or
after6000ms from original creation (past the original five-second lifetime),
then exact1168 absence at10–22seconds with the infinite control still present.
At most128samples per case. New12seconds is foreign fixture input, not a product
lease/security limit or a relaxation of TASK157. This measures no traffic
continuity during the delete/recreate gap.

## Build and isolation boundaries

Pinned MSVC/SDK/import-library static CRT builds produce separate exact binaries.
Actual local owner and both foreign modes refuse77 before IP APIs on a normal
host. Import dumps verify the owner/foreign authority boundary. The shared header
derives guard/row/query helpers from accepted157 without modifying its files;
metric matching is explicitly parameterized for later properties.

Original157/134 whole-kernel isolation, root/memory/swap/CPU/screens/commands/
timeouts and original VM/cgroup/exporter/pins-before-Guardian chain remain.
Four read-only FAT files contain batch, nonce and both approved executables;
each executable stays under262144bytes and the existing floppy capacity holds.
Host fsynced preCPU intent binds source, original run, both hashes and profiles.
Failure causes rejection and retirement of the entire owned kernel; there is no
host key-based cleanup or old history adoption.

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task158_route_foreign.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task158_route_foreign.py --build-only
```

Eight local models, both builds and three actual local refusal paths pass.
The [build record](../.idea-to-code/continuous-hardening/artifacts/task158-route-oracles.json)
records common/owner/foreign source and binary hashes. Default authorized run
receives private contexts only on stdin. Protected actual two-case console
images, original source/run/boot/calling-return/frame checks and complete lifetime
retirement are still required; manual inspection is not automated serial proof.

Arbitrary persistent foreign changes, host mutation context, route group rotation,
address/DNS/controller, installed client and full VPN remain unverified.

## Retained first-cohort validation failure

`task158-309388bc2f` produced a genuinely inspected protected screen04 showing
both native cases passing, but the original coordinator exited1: its dynamically
compiled console verifier lacked the `hashlib` global. Native guest retirement
was normal0; the original component terminal confirms guest/exporter/cgroup-pin
retirement before Guardian0d10abdaae0e normal release/Job retirement/source-pin
release. The failed cohort and original logs are retained and are not accepted
as end-to-end success. Explicit binding to the accepted prior hash module and
checking generated globals in both coordinator and console verifier repair the
coverage gap. Eight local models and Ruff/format pass. Supplemental verification
of the retired original source/run/boot/calling-return/frame and actual manual
observation succeeds, but does not change the original coordinator exit1.
A fresh isolated cohort must establish complete acceptance.

## Final accepted isolated cohort

Final `task158-a6be45fc65`, guest8ae334ad0128, accepts both actual native cases
in WinPE10.0.26100.32230. The independently observed loopback LUID is
6755399441055744/index1. Set child1920/exit0 changes metric512/valid12/preferred10;
the row survives6032ms (valid6), then returns exact1168 at12016ms/58samples.
Replace child484/exit0 changes metric768/valid12/preferred10; it survives6031ms
(valid7), then returns exact1168 at13078ms/58samples. Both countdowns reach0,
Immortal0, infinite controls remain status0/valid4294967295/Immortal1.
Native result PASS/exit0 and matching BEGIN/END nonce are genuinely inspected.
PIDs are observed metadata, never reopened or used for cleanup.

Actual screen05 SHA256 `9a20629848d291b8c868a3b1af01116143746ac1594b8b7a7b45ba59d1dbb3a9`,
requestee5e2cbe22e0, is bound to the original protected source/run/boot and
calling-return records. Corrected verifier succeeds before quit and again in
the original coordinator after retirement. This remains same-agent manual
inspection, not automated serial proof; serial_bytes0. Four readonly FAT hashes
and original root-private preCPU intent independently match both exact binaries,
batch, nonce and the two fixed profiles. All original bounds remain unchanged.

Original guest normal0 after330.6788362900261seconds, cgroup pins/exporters retire
before Guardian0f3650d74197 normal worker/released/original Job/source-pin release.
Original coordinator exits0 and [final result](../.idea-to-code/continuous-hardening/artifacts/task158-a6be45fc65/result.json)
records accepted/protected_unchanged/source_guard_retired. Before/after image,
backup and Windows85 protected facts match; current93/frozen79/historical
archives and accepted157 QA/C/build remain unchanged.

Executed coordinator SHA256 `572776f3a6512d8d5ec2dfe905d1cd4fd00016611790624113da503a37ad2bf8`;
engine `643f166693cc86fcde00e1cc2050506ecba99f13355784c772a93f4f4b8e2146`.
Retained executed bytes match current source/engine; exact C/header/binary hashes
remain in the original exclusive build record. Its native-pending flag describes
build-only scope and is not overwritten. Eight local models, generated globals
(including console verifier), Ruff/format/AST and scoped documentation links pass.
First failed cohort stays failed despite supplemental valid observations.
No host mutation scope, arbitrary persistent foreign preservation, delete/recreate
traffic continuity, route rotation, address/DNS/controller or fullVPN claim.
