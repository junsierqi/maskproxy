# Parent-owned endpoint retirement — TASK156 / REQ157

This is a native test fixture for committed dynamic WFP lifetime across original
child retirement. Product SDK77, controller, frozen dev17 package, routes,
addresses, DNS, drivers and old guard/history remain unchanged.

## Why endpoint ownership matters

[WFP Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
ties dynamic objects to their original session, which ends on explicit close or
client process termination. This does not establish atomic ordering with socket
teardown. [FwpmEngineClose0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineclose0)
has an explicit success result; process death supplies no application close
receipt. [TerminateJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-terminatejobobject)
cannot be postponed or handled by the terminated processes. Child finally blocks
therefore cannot be assumed to execute during force.

The [TASK155 packet fixture](windows-wfp-packet-audit.md) proves a normal known
engine-close path. TASK156 moves test receiver and sender ownership into the
original parent. It holds exclusive loopback target/control endpoints across
child termination and independent BFE queries, then delivers recovery traffic
before releasing endpoints. No saved PID, rule key or boolean supplied by a
caller grants cleanup authority. `endpoint_owner` in intent describes the design;
actual retained original socket handles establish the fixture's endpoint control.

## Required native paths

| Fact | Normal | Force |
| --- | --- | --- |
| Original child after committed live record | Reads exactly q outside transaction | Sleeps fixed60seconds outside transaction |
| Retirement | Exact final receipt, observed0, normal original Job | Close original live Job; observed exit remains unknown |
| Engine/durable close witness | Required positive final receipt/readback | No invented witness; no final receipt file |
| Intent | Exact canonical fsynced preintent retained | Same preintent remains pending |
| Endpoint release | After retired original child and exact independent BFE absence | Same requirement, while parent endpoints remain held |

Each child uses the approved original3.14.11 runtime, exact77SDK source context,
private pipes and original Job. Parent binds `SO_EXCLUSIVEADDRUSE` before IPv4
`127.0.0.1:0`; OS chooses distinct receiver ports. A second explicit bind with
reuse enabled must fail with exact10013 or10048. Original sender sockets remain
held to prevent source-port reuse between sampled ALE flows.

Before any native Add/Begin/Commit, child writes and fsyncs exact immutable intent
with original child identity, selected parent ports and fixed UDP/loopback/host
mask/target port/BLOCK/explicit original sublayer. No file, packet or parent wait
occurs inside the short write transaction. A strict committed live record binds
the original child HANDLE identity, filter/subkeys/id and selected ports. Parent
independently observes every active condition, then checks matching target
absence during250ms and exact nonmatching control delivery.

Normal sends one known q attempt. Force first observes the original child alive;
its fixed sleep ensures stdin closure cannot initiate voluntary cleanup before
the Job termination test. Original child handles and Job must retire before
runtime/source pins. Parent sockets stay held through those checks. Independent
queries allow typed present/allocated or exact not-found/null states; bounded
observation may wait for rundown, but never mutates or retries deletion. Only
exact filter0x80320003/null and sublayer0x80320007/null, retired child/Job and
closed observer permit endpoint release. Recovery must first deliver the exact
17-byte payload and peer. Unknown facts retain strong endpoint references.

## Verification and limits

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task156_wfp_endpoints.py --self-test
```

Eight local models pass, covering missing/unknown retirement, boolean aliases,
wrong statuses/non-null pointers, bad selected ports/modes, changed intents,
false normal close after force, finite timing and generated dependencies. Ruff,
format and generated Python parsing pass. The default command receives private
authorized context only on stdin and runs all292 prior regressions/native groups,
four uncommitted transactions, TASK155 packet case and two new endpoint cases.
Final task156-d504f4c675 passes native normal/force plus all previous292
regressions/0skips, native groups/four transactions/TASK155 packet. Original
coordinator exit0; current93/frozen79/vendor/historical protections match.

The fixture files are not the product SQLite WFP journal. Independent absence
does not close a pending product journal or prove an original writer receipt.
Fifteen-second parent phases, two1024-byte records/2048total and300second full
coordinator remain; synchronous RPC/file calls do not acquire cancellation from
those timers. Full parent-process crash/power-loss and an external endpoint
guardian remain unverified. This is not a general filter executor, accounting
fence, route recovery, controller integration or full VPN acceptance.

## Accepted actual evidence

Both native paths independently see the committed exact filter, block the target
(0received during250ms despite send acceptance), pass17-byte control traffic,
and recover17bytes after original child retirement and exact independent absent
BFE state. Parent endpoints remain open across those boundaries and close last.
Both duplicate bind probes fail10013; both absence observations succeed on their
first sample. Normal has observed0, normal Job, original engine/final fixture
receipt and transaction3.093ms. Force has exit_code null, normal Job false,
engine/durable close false, no child final receipt and retained pending intent.
Absence does not convert any forced unknown witness to normal completion.

[Result and hashes](../.idea-to-code/continuous-hardening/artifacts/task156-d504f4c675/result.json)
retain exact original identities/protocol/source/vendor/protected facts.
Executed QA SHA256 `14b1828f9b8f588d47c8c40fb7e2559d895317091fe834d4d8a09021dc1166b7`;
executed LF checker `c12008aa1f16697dd6fe05fffbdd3b94f0afe2f55a25d5f6f76a2691c20a016c`.
Postverified coordinator/checker copies match those recorded hashes. Eight local
models, Ruff/format/AST and scoped documentation links pass. No SDK, installed
package, old guard, route, address, DNS, controller or product journal changes.
Full parent crash/powerfault and general product integration remain unverified.
