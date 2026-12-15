# Durable fixed UDP writer

TASK196 / REQ196 adds the unactivated product DurableUdpBlock component.
It composes the [fixed primitive](windows-fixed-udp-filter.md) and
[private journal](windows-udp-filter-journal.md), using original resource
references rather than reconstructing authority from saved rows or exceptions.
Current unpackaged source has SDK87/source124. Latest accepted installed
snapshot remains dev22 SDK84; its metadata and frozen86 inputs are unchanged.

## Contract and order

Construction validates the fixed candidate and opaque AppID bytes, registers
the writer and original primitive before initialization, opens the private
journal and commits calling0. It does not open a WFP engine or call Add.
Identity/token APIs are used; this is not a promise of zero native queries.
The integrating fixed worker must send prepared keys and actor to its original
parent and receive private acknowledgement before explicit no-argument add().
AppID/path/hash supplied as data does not approve the target or runtime.

add() consumes its single native attempt before invoking the original primitive.
The exact detached report is cached before applied1 commit. Ready becomes true
only after that commit and exact report comparison. A later known-success add()
is observation/data-only. If that observation becomes uncertain it clears
ready and retains policy; it must not automatically remove protection while a
core might already be running. The future parent must keep the core suspended
until ready and retire it before policy close.

close() attempts original native cleanup even if data preparation fails.
Storage errors before/after a real SQLite commit permit exact same-actor data
replay; replay never calls Add again. Native close is attempted once. An unknown
open/close retains the original owner/binding/engine and nested errors, refuses
new writers and does not become a success through GC, missing report, saved
entry, copied binding, PID equality or a second native close. Identity uncertainty
blocks further identity queries and resource calls. Per-phase errors retain the
first error even if it is false-valued and preserve later nested references.

Resources-retired and durable-closed are separate observations. Only both known
facts allow final closed3 and releasing this writer's singleton. No method here
authorizes parent target-pin release: original core/channel retirement,
original worker/Job retirement and independent exact-key absence are separate
required barriers. Native RPC/SQL timeouts belong to a bounded supervisor.

## Confirmed empty-session defect and truthful completion

Before this repair, token-present refusal could close only its query token and
mark WfpSession closed before ever calling EngineOpen. Primitive/sub-layer
consumers inferred engine_close_confirmed from an existing closed object.
The real-class/fake-Win32 probe in
build/task196-plan/empty-session-before.json records EngineOpen0=0 and
EngineClose0=0 with the old incorrect true close observation. Its original
source, probe_empty_session.py, is preserved rather than rewritten as a pass.

WfpSession now exposes read-only typed engine_open_attempted and
engine_open_confirmed. Attempt is consumed immediately before EngineOpen;
confirmation requires exact integer0 and a non-null handle. The data-only
closed-state observer also requires the original exact class, closed phase,
null original engine/token and matching attempted/confirmed booleans.
True/true proves an opened context is known closed. False/false proves a known
empty session with no attempted engine open. Mixed/unknown refuses.
Both original consumers use this observer. This is an internal ownership
contract, not protection against malicious code mutating same-process internals.

Only the original retired primitive binding, original engine reference and
empty original/cached reports permit a never-started completion. The engine is
either absent or an original known-empty closed session. A failed/unknown
EngineOpen, missing report alone or copied retired binding does not qualify.
Journal unstarted() is exact same-actor data CAS from unreported closing2 to
closed3, with a distinct three-field closure:

~~~json
{"original_closed":true,"engine_close_confirmed":false,"engine_open_attempted":false}
~~~

Existing true native closure remains the original two-field form. Direct
closed(..., engine_close_confirmed=False), cross-kind replay and reported
unstarted rows refuse. New readers accept old rows; old readers reject this new
variant. There is no schema migration, pruning or rewrite of old databases.
The journal stores claims as data and cannot independently prove native facts.
Old actor pending rows stay protected; no crash recovery/adoption is added.
The fixed32 lifetime rows and all existing byte/sidecar limits remain unchanged.

## Observed validation and preserved failures

Original executed coordinator and selected source/baseline copies:
D:\code\maskproxy\build\task196-udp-writer-y46r9q27. Original135 tests ran to exit0 with no skips: journal32,
Session models23, sub-layer27, UDP primitive29 and writer24. SQLite is real;
ACL/DPAPI/current actor/initialization locks/Win32 are explicit substitutes.
Selected unexpected native effects are zero. The two opt-in Session native
methods are preserved but not executed. All100 prior method AST bodies match
Git ee08eba exactly; 13 added methods in those existing files preserve the old
assertions. Four QA models verify provenance, original methods, exact capsule
dependency changes and root registration/native surface.

Writer cases include actual commit before/after faults at revisions0/1/2/3,
one Add and original close order, cached report replay, token refusal without
engine calls, unknown open/close, KeyboardInterrupt, GC retention, copied binding
refusal, false-valued first error/later cleanup error, old actor history,
identity/PID/thread refusal, uncertain SQLite close, observation failure after
ready, and exact old closed intent collision without history rewrite.
Journal cases include concurrent same and conflicting completion facts.

An early writer fixture passed close=True to a helper expecting an exception
object and failed with TypeError. The corrected fixture supplies OSError and
keeps the product assertion. Original failure and source remain in
build/task196-plan/close-fault-fixture-failure.log and
writer-test-before-close-fault-fix.py. Initial22 then final24 writer tests pass.
An initial QA source check omitted .py from capsule keys and failed; the
preserved qa-before-key-fix.py and qa-key-failure.log document it. Exact
filename expectations were corrected, without broadening the allowed key set.
Neither fixture error is a failed native cohort.

Additional198 related component regressions, builder11 and entry5 pass.
The6 existing SDK hashes and4 existing test hashes advance explicitly; other80
old SDK modules and unchanged dev22 metadata remain exact. The existing13/20
capsules change only Session and Session/sub-layer approved hashes/lengths;
their inventories, limits and bootstrap AST are unchanged. Root scripts each
register the writer test once, preserving PowerShell CRLF and shell LF.
Ruff/format, PowerShell/Bash syntax, scoped diff and document links are checked.

QA SHA256: f450cc7e1c3c6e03d4e2cd3870a87a8397b195950d1ede8ecd0add1358cec274

Audit SHA256: 510160aaeba7439d6b025f83c3be5a00fd064b5b6d93dcd0232752e9f27c9e2d

Writer SHA256: cb9654529f85f96d7f429fe99f291fda0eefe4262862df021341144b1f0da09b

## Acceptance boundary and next work

This accepts source and explicit fixture composition only. TASK193 and TASK195
retain their actual native results for their original source; they do not
accept these changed Session/primitive/capsules or this new writer. Current
native writer, bounded fixed worker/capsule/parent supervision, exact target
approval and independent absence integration remain next work. Installed87,
retention, cross-process recovery, controller/default-route/DNS, full VPN,
device switch and MB5 protocols are incomplete. Public Windows connect/recover
remain refused. No package publication, old database edit, reboot or local169
native execution occurred.
