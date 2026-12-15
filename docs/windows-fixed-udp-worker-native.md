# Native fixed UDP worker and active quarantine

TASK199 / REQ199 executes the exact product
[fixed worker and22-source capsule](windows-fixed-udp-worker.md), with actual
Windows WFP/ACL/DPAPI/actor/SQLite and the approved original Python3.14.11 Job.
Final cohort task199-stage-3bb28f001d; original coordinator observed exit0 in the retained
task199-native-fixed log. Four fresh normal/EOF/timeout/invalid cases pass.
The first failed cohort is preserved with its defect and unknown cleanup facts.

## Confirmed defect, repair and immutable provenance

The first actual worker could not prepare. _startup requested8193 bytes from
NativeReadPipe.read, whose real contract only permits1..4096. Its fake Reader
did not enforce that adapter limit. Actual startup therefore rejected before
writer construction and before any acknowledgement/Add. The deterministic
before probe calls the real adapter method with an uninitialized stream and
shows the limit guard refuses before stream/native access:
build/task199-plan/probe_read_contract.py and read-contract-before.json.

The repair changes one worker expression to min(4096, remaining8193 capacity).
The total8192-byte request bound and8193-byte overrun rejection are unchanged;
the native adapter is unchanged. Strict Reader fixtures now enforce4096.
All20 original worker test method bodies remain intact; one new test exercises
a valid >4096 request in two chunks and an8193 request in4096/4096/1 chunks.
Worker21 and capsule16 pass, with the same old capsule tests.

Only current worker/capsule/test hashes advance from accepted TASK198 Git
8c22ebf. Capsule changes only its approved worker hash/length; inventory22 and
bootstrap/decoder behavior remain exact. Source128/SDK89 counts and other125
selected input hashes, all87 earlier SDK modules, metadata, roots, frozen86
inputs/archives and history stay unchanged. Completed198 code/audit/executed
copies remain historical and unmodified; its old current guard is not reused
to accept changed source.

## Actual product entry and private protocol

The child uses the approved37-file Python3.14.11 runtime with44 read pins.
It receives actual source_capsule() bytes followed by the one fixed request,
and executes actual product BOOTSTRAP/main under -I -B -S. No inline worker
replacement, site-packages SDK injection or caller entrypoint is used.
All22 source lengths/hashes validate before imports; unknown package modules
cannot fall back to filesystem. The parent retains its approved188 interpreter,
installed84 dependencies plus exact current data journal/phased Stage.
This is actual fixed source execution, not installed89 or an approved product
parent supervisor.

Executed capsule frame is70486 bytes, SHA256 d9715f5a4236d7b98044c2f649c2f6a1c97576c72276f57c6f170cc05906ff17.
The196608 payload/8192 request/8192 line/16384 output bounds remain unchanged.
Exact run/hold/version/actor/AppID/candidate/operation/prepared/ready/terminal
keys and types are checked. Calling0 precedes prepared output and private a;
product Add returns committed active1 before ready. No data report substitutes
for actual native creation or storage. Public case input is saved before RPC,
so a failed case retains its requested fresh root/mode/fault without credentials.

## Four observed cases and retirement order

Normal core resumes once, produces strict357-byte version output and exit0/EOF.
After original core/channel retirement with21 pins held, private q closes the
original writer: actual resource/durable/engine closure, never_started=false
and SQLclosed3. Parent checks every terminal field separately from Job status.

Each fault case keeps original core suspended and unresumed with21 live target
pins. Parent either closes the original private writer pipe, sends exactly one
invalid byte, or selects1000ms hold and sends no further control. The product
worker emits only its fixed redacted error, remains live without EOF and leaves
actual SQLactive1/report intact. Parent checks original worker poll, original
core suspended/closed/resume_attempted flags, Stage not retired, all21 pins,
and read-only database bytes. This is a real parked worker observation; no
post-fault native close or fake terminal is introduced. It does not independently
enumerate a live filter during quarantine or prove packet delivery.

Only afterward does Stage retire the original core/channel. The parent forces
only the original policy Job, requires known child exit/Job-drained and keeps
SQLactive1/no closure. Database bytes remain identical from quarantine through
forced retirement. A new immutable179 read-only C Job confirms exact filter
and sub-layer not-found with reader engine-close status0. Only explicit not-yet-
absent diagnostics permit up to8 new read queries within15s; no mutation or
uncertain original close is retried.

Before every44 runtime Pin.close, direct observations require original worker
closed/exit-confirmed/Job-drained, original core retired and independent absence.
Before every21 Stage Pin.close, direct observations require policy/worker
retirement and absence. Finally98 outer pins close. Exception cleanup cannot
release Stage on unknown policy/absence. Directory probes still show sharing
conflict32 while held and successful original open/close with equal cohort
metadata after release; no deletion or durable generation authority is inferred.

| Case | Actual filter ID | SQL revision | Quarantine elapsed ms | Absence queries | Receipt bytes | Minimum free bytes |
| --- | --- | --- | --- | --- | --- | --- |
| normal | 72275 | 3 | n/a | 1 | 12278 | 1757368320 |
| eof | 72276 | 1 | 32 | 1 | 12297 | 1753604096 |
| timeout | 72277 | 1 | 1023 | 1 | 12302 | 1745207296 |
| invalid | 72278 | 1 | 30 | 1 | 12300 | 1736888320 |

Every case copies7448407 bytes with123 actual space samples and retains the
original256MiB floor. All12 Windows/Linux before/case/finally guard maps equal
the original protected92/41 baseline. Owned force-active histories/test files
remain evidence; no old records, foreign objects or baselines are cleared.

## First failed native cohort and bounded diagnosis

Preserved task199-stage-039c7a8d0d and
build/task199-native-1797353606357.log; original coordinator47020 exit1 was
observed and local log closed afterward. Its actual worker returned a fixed
error before parent a; prepared validation correctly refused it. The harness
cleanup also refused because no prepared/ready policy was available. Original
remote core/worker/Job/pin retirement has no positive receipt and remains
unknown, not accepted cleanup. All six available old guard maps equal baseline.

Source/order diagnosis proves deterministic startup refusal before writer/Add
and that the original core was created suspended before any resume. It does
not retroactively provide missing original resource retirement observations.
No saved PID, guessed root or exception owner was adopted, no unknown close
retried and no failed logs rewritten. Only fresh owned cohorts followed the
repair. Product supervisor development must handle pre-prepared failure with
original core/worker ownership and explicit no-ack/no-Add proof, rather than
assuming prepared keys are always available or inventing independent absence.

## Validation and remaining scope

23 strict QA models pass without skips, including original lifecycle/probe/
force/pin/namespace/output limits, product protocol/quarantine/run/hold
counterexamples and exact worker one-expression/20 old method/capsule hash
repair boundaries. Combined291 related product regressions, builder11/entry5,
Ruff/format, source/archive/native artifact/four executed script/capsule checks,
scoped diff and documentation links pass. Native reports are real; local
source/protocol fixture evidence is kept separate.

QA/coordinator SHA256: 12ac9d523dcff5f7aecad7db3205db9e0ba44a41b937d03cdd64a684516591e1

Audit SHA256: 658398082055389c7a6ffea1c4f1dbbf9ba8c006f71736cdc4abb46f4e25b3c8

Exact source128, four executed script hashes and all raw receipts remain in
the audit/cohort. Same-agent review is not independent reviewer evidence.
Normal and three fault samples do not establish arbitrary crash/power-loss,
global killswitch, forwarding/accounting or fullVPN safety. Abrupt parent death
can remove a dynamic policy before an independently running core; this remains
unresolved. Approved product parent/independent absence, startup failure
retirement, installation89, retention/recovery/controller/default-route/DNS/
device-switch/fullVPN and MB5 remain incomplete. Public Windows connect/recover
stays refused. No local169 native execution, reboot, old cleanup or publication.
