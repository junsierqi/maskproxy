# Owned loopback WFP packet fixture — TASK155 / REQ156

The fixture tests committed dynamic filtering on an exclusively owned loopback
UDP receiver. It introduces no product SDK filter API or controller behavior.
The previous [uncommitted transaction audit](windows-wfp-filter-audit.md) and
[route lifetime candidate](windows-route-lifetime-audit.md) retain their scope.

## Source-backed design

[ALE AUTH_CONNECT](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers)
classifies the first UDP packet to a unique remote tuple. The fixture therefore
keeps each original sender socket open and uses a fresh bound sender for each
phase. It does not infer existing-flow revocation from a new-flow observation;
[ALE stateful filtering](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-stateful-filtering)
has its own flow lifetime behavior.

[SO_EXCLUSIVEADDRUSE](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse)
is set before binding each original IPv4 UDP socket to `127.0.0.1:0`. The OS
selects distinct target/control receiver ports. The filter matches only UDP17,
loopback host address/mask and the selected target port; the control port does
not match. No fixed service port, wildcard destination, permit override, route,
address, DNS, interface or driver mutation is used.

[FwpmTransactionCommit0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactioncommit0)
is called with its typed DWORD result on the original dynamic engine. Canonical
intent containing the actual selected ports, original process, explicit sublayer,
filter key and exact condition/action fields is exclusively written and fsynced
before any Add/Begin/Commit. No file IO, parent control or packet wait occurs
inside the write transaction. There is no native-operation retry or deletion by
a saved key. The two-second transaction observation bound does not cancel RPC.

## Acceptance procedure and current boundary

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task155_wfp_packets.py --self-test
```

Eight local strict receipt/intent/handshake models pass, including integer/boolean aliases,
missing/extra fields, unknown native status/retirement, wrong selected ports,
changed process/scope, packet counter changes, nonfinite timing and generated
coordinator dependency checks. The default command receives a private authorized
test context on stdin; it uses the approved pinned3.14.11 worker, original Job,
private pipes and exact77SDK sources. Credentials are not command arguments or
retained evidence.

The native procedure requires exact17-byte payload/peer matches at baseline and
control baseline, independent engine visibility of every committed condition,
no matching target datagram within250ms, successful nonmatching control delivery,
known original dynamic engine close, then delivery from a fresh sender to the
target. A blocked send records either successful submission or exact10013;
neither substitutes for the required receiver absence. Original sockets remain
held until known engine close; on uncertainty the original process/Job remains
the retirement boundary. Final durable receipt follows known native cleanup.
Parent verifies exact preintent/receipt and original live HANDLE identity, then
independent filter/sublayer absence after original child/Job retirement, before
releasing runtime/source pins.

Final task155-60c1468d9b passed292 regressions/0skips, prior supervisor/
prepared/writer/framed/durable groups, malformed trailing-output case and four
uncommitted transaction paths plus the committed packet case. Current93 inputs, frozen79dev17,
vendor37, old QA runtime, protected host facts and historical archives match. Original coordinator exit0.

This bounded sample is not a generic kill switch, accounting fence, existing-flow
revocation, forced-close/crash-after-commit, power-loss, arbitrary competing-policy
or full VPN acceptance. Route/address/DNS restoration, supported native mutation
context, history capacity and product integration remain unfinished.

## First failed fixture and corrected observation design

Cohort task155-a8428c0552 ran292regressions/0skips before the packet child failed
its complete terminal/observed-zero requirement. Its owned intent exists; no
successful packet receipt exists. The exact first native failure phase was not
captured, so no Commit or packet success is inferred. Source review found that
attempting a second WfpSession in the same child necessarily violates the SDK's
correct singleton constraint if reached. The SDK remains unchanged.

The corrected fixture sends one strict committed live record after known Commit.
The original parent observes exact active filter/sublayer in its own process,
positively closes that observer, then attempts one exact byte-g acknowledgement.
Child holds the original selected sockets/session while waiting outside the
transaction. Final receipt binds every live key/id/port/PID. The existing two
1024-byte records/2048total/15second boundary is preserved; malformed/unknown
control cannot be replayed. A bounded fixed phase/class/winerror diagnostic
replaces missing failure telemetry, without arbitrary traceback messages.

## Final accepted native evidence

Final task155-60c1468d9b on Windows30 observes Begin/Add/Commit all0, transaction
sample2.836ms. Baseline and control baseline each deliver17bytes. After independent
parent verification of the committed exact filter and sublayer, the blocked send
returns17bytes accepted by Winsock, but the target receives0 during250ms; this
sample is a silent drop, not a10013 error. The nonmatching control receives17,
and target receives17 from a fresh sender after known original engine close.
All payload/peer comparisons are exact. Parent live/final fields match, receipt
and preintent read back exactly, original child0/Job retires before pins and
independent exact filter/sublayer absence passes. Eight local models, Ruff,
format/AST/docs links and11builder tests pass. Current93/frozen79 and historical
archive checks pass before/after; source/package/runtime boundaries are unchanged.

Evidence: [result](../.idea-to-code/continuous-hardening/artifacts/task155-60c1468d9b/result.json).
Current executed coordinator SHA256 is
`6b32c8d12dc7fd597461bd27d6ab58e3c7437ae938030007518601a3bb9c8a1c`;
executed LF checker
`e265961b8ccd2975c634cd77d2cfb7ce88f4abe4a96eea1c8c2e9e8ab4e152dc`.
Postverified copies were retained after comparing those recorded hashes; they
are not claimed as pre-execution archives. The first failed cohort's two filter
keys return exact0x80320003/null and sublayer0x80320007/null in an independent
readonly follow-up whose observer closes positively. No old PID was acted on.

Before future force/crash-after-commit tests, endpoint ownership must be designed
across child teardown: child socket release and BFE rundown must not be presumed
atomic. IDEA-WFP-PACKET-ENDPOINT-RETIREMENT proposes parent-held original endpoints
until independently proven absence. This is a documented design risk, not an
observed foreign effect; no forced committed-filter scenario was executed here.
### TASK156 parent endpoint force fixture in progress

[Parent endpoint retirement](windows-wfp-endpoint-retirement.md) retains actual
exclusive receiver/sender sockets in the original parent through normal/forced
child retirement and independently proven exact BFE absence. Eight local models
pass; two native paths and previous full regression are in progress. Force cannot
claim exit0 or engine/durable close, and pending intent stays. TASK155 accepted
normal evidence remains immutable; parent crash/fullVPN remain unverified.


### TASK156 final normal/forced endpoint fixture

Final task156-d504f4c675 passes292regressions/0skips, previous native groups/four
transactions/TASK155 packet and two new normal/force paths; original coordinator0.
Parent endpoints stay held through child retirement and exact BFE absence before
recovered17byte delivery/release. Duplicate binds both refuse10013; each absence
succeeds first sample. Force keeps exit_codeNone/no normal-engine-durable witness,
no final receipt and pending intent. Normal observed0/known final receipt.
[Actual scope and evidence](windows-wfp-endpoint-retirement.md),8local models and
unchanged current93/frozen79/vendor/old protections verified. Initial pending
notes are historical; parent crash/product executor/controller/route/DNS/fullVPN
remain incomplete.
