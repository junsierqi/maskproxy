# Fixed durable UDP worker and source capsule

TASK198 / REQ198 adds an inactive fixed protocol worker and exact22-source
capsule for the [native-accepted original writer](windows-durable-udp-writer-native.md).
Current unpackaged SDK89/source128 adds two SDK modules and two tests; all87
previous SDK modules stay byte-identical, as do metadata/frozen dev22 inputs86
and historical archives. This accepts source and explicit fixtures, not actual
new worker/native capsule, approved product parent, installation89 or full VPN.

## Protocol and original ownership

The fixed worker consumes exactly one JSON line, at most8192 bytes, with only
v=1, run32 lowercase hex, lexical local root up to512 characters, hold_ms1000
or60000, canonical fixed UDP candidate (existing4096-byte contract) and opaque
AppID as lowercase hex encoding1..2048 bytes. Larger AppID is refused without
truncation; the original primitive's separate65536-byte contract is unchanged.
Input is data, not target/runtime approval or proof of core retirement.

Startup has a5s observation deadline. Empty startup EOF produces0 only in the
explicit borrowed-pipe fixture; it creates no writer/engine and is not a native
close witness. Partial/invalid/extra input refuses before writer construction.
Original State is retained before initialization; original writer is allocated
before its constructor. Exception-attached owner fields are never adopted.

Construction commits actual calling0 through the product writer. Prepared
includes run, intent/keys/actor, operation, revision and hold. Exact private a
within15s permits one Add. Missing/wrong/extra acknowledgement never calls Add.
The parent must keep original core suspended before receiving ready. Ready
requires exact product active1 entry returned from Add and ready typed true.
The ready-possible flag is set before any ready bytes can reach parent.

Only exact private q permits active writer.close. The future approved parent
must own and confirm original core/channel retirement before sending it.
Success requires same operation/report, closed3, resource/durable/engine-close
typed true and never_started typed false, then emits one terminal record.
Output is at most3 attempts,8192 bytes per line and16384 bytes total; output
attempt is consumed before write and boolean/partial write counts refuse.

## Active uncertainty is retained, not cleanup permission

An EOF, invalid/extra control byte, hold deadline, read exception, interruption
or partial/failed ready output cannot prove core retirement. After ready may
have been observed, those branches do not call owner.close or return success.
Original State, owner and first error remain in the singleton registry. Main
emits only a fixed redacted error if possible and parks while retaining policy.
Its sleep loop catches interruptions, keeps a finite per-phase error set and
does no further pipe/native operations or mutation retries.

The hold is a monitoring deadline, not a policy lease or automatic cleanup
deadline. A future approved original supervisor must bound the whole operation:
retire its original core, terminate the original quarantined worker Job, confirm
Job retirement and independently query exact-key absence before releasing target
pins. This task provides no approved supervisor and cannot enforce that ordering.
Calling the internal worker without it is not an authorized activation path.

Before any ready output is possible, failure may attempt original writer.close
once: the trusted parent must still hold the core suspended. Known no-engine
cleanup is truthful unstarted3, not engine-close success. Uncertain cleanup parks
with original references. The product writer may already have cleaned up an Add
failure; its known-close replay is data-only and never a second native close.
After private q, unknown native/data closure never emits a successful terminal
and main retains quarantine. A forced process exit never invents durable closure.

This process protocol does not solve abrupt parent/policy/core death ordering.
Dynamic WFP lifetime can disappear before an independently running core retires
on a parent crash. Public Windows connect/recover stays refused; source tests,
quarantine and historical197 normal/force samples cannot establish a global
killswitch, fullVPN, accounting or crash/reboot safety.

## Fixed source boundary

The new capsule contains exactly22 named modules totaling195501 raw bytes,
with fixed per-source lengths and SHA256. It replaces the obsolete empty
worker/history/journal/writer entries with UDP journal/intent/projection/
primitive/writer/worker while retaining exact shared dependencies. Original
13/20-source capsules are unchanged. Current source capsule is a separate
module; old approved hashes are not retrofitted.

The established compressed framing/decoder/importer logic is reused. Only
approved inventory/constants, entrypoint, virtual origin and error code change.
The196608-byte frame limit and exact decompression length/hash, EOF/no appended
streams, canonical base64, duplicate/type/schema/name checks remain. All sources
verify before any compile/loader, and exact frame reads leave the following
startup/control bytes unread. Unknown package modules cannot fall back to disk.

Two optional shared-module imports are intentionally unavailable:
private_storage's POSIX tpm2 branch returns before that import on Windows;
key_process.BoundedWorker.start imports vpn_process_windows, and the fixed
worker never invokes BoundedWorker/run_bounded/parent_death. Tests require these
exact two optional edges, inspect their location/Windows return branch and
perform a real isolated -I -B -S cold import of the fixed worker from memory.
Every loaded package origin must match the approved source map and virtual
origin, with native DLL and child-launch traps untouched. This is cold import
evidence, not actual NativeReadPipe or WFP execution.

## Observed verification and failures

Original36 product tests (worker20/capsule16), four QA models and combined290
related tests pass with no skips. Worker writer/clock/pipe/native dependencies
are explicit substitutes; entry/canonical validation and compression/importer
operate on real product code. Real isolated import runs in a bounded original
local Python QA child with no native DLL/policy/socket work.

Cases cover protocol aliases/duplicate/nonfinite/extra/oversize/root refusals,
fragment/EOF/timeouts, prepare/ack/Add/ready order, constructor original reference,
pre-ready cleanup, all active faults/partial output without close, exact q,
unknown close/no retry, terminal flag aliases, false-valued first error/GC/later
cleanup reference, redacted main error/park, emitter bounds and interruption
retention in bounded extracted park-loop iterations. Capsule tests preserve
malformed/tampered/truncated/extra/source bomb/stream/size/loader counterexamples.

The initial worker root-negative test failed because its own header helper
called fixture actor Path.resolve while the no-probe trap was active. Preserved
build/task198-plan/pre-header-fixture-fix.py and header-fixture-failure.log;
header now builds the pure candidate directly, without weakening the trap.
Initial capsule closure model incorrectly required every optional import in
every shared function. Preserved pre-optional-import-model-fix.py and
optional-import-model-failure.log; exact optional-edge checks and actual cold
import replace that invalid oracle. No source inventory or fallback was widened.

Executed QA and source copies/log: D:\code\maskproxy\build\task198-udp-worker-gz2wt4rg.
QA SHA256: 6745ab5e34b3f489de12456a840eafd8f28c9f1b0e54ec8545b7b83424e029ea

Audit SHA256: b299799be2f7f376065db29bd5e00f31adf132643716269d562e79cae614ce69

Builder11/entry5, Ruff/format, PowerShell/Bash syntax, exact source128/SDK89/
old87/frozen86/history, root single registrations/line endings and document links
pass. Same-agent review and focused localcommit preserve this component node.
Next: approved product parent integration and actual worker/capsule native
acceptance, then installer/recovery/controller/device/fullVPN work. No old data
cleanup, native169 execution, reboot, publication or strategy change.


## TASK199 native repair and actual follow-up

TASK198 above is historical source acceptance. TASK199 confirmed its missing
native-reader contract: startup asked8193 while NativeReadPipe permits4096.
Only the worker read argument now uses min4096, strict Reader/new fragmented
and oversize regression covers it, and current capsule updates only the worker
hash/length. Old20 worker method bodies and22-source inventory/bootstrap remain.
Worker21/capsule16 plus actual normal/EOF/timeout/invalid cases now pass with
the product capsule/main; see [native evidence and retained failed cohort](windows-fixed-udp-worker-native.md).
The first failed original retirement remains unknown. Product parent/startup
cleanup and abrupt parent-death ordering are still incomplete; no public
activation, installed89 or fullVPN acceptance follows from these components.
