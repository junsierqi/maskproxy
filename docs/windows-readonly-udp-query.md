# Product read-only exact UDP key query

TASK200 / REQ200 adds ReadOnlyUdpKeys, its fixed one-shot worker and exact14-
source capsule as inactive product components. Current unpackaged SDK92/
source134 adds three SDK modules and three tests; all89 old SDK bytes,
metadata/frozen dev22 inputs86 and historical packages remain exact. Root
scripts each register the three tests once, preserving PowerShell CRLF/shell LF.
This is source/explicit fixture acceptance; native presence/absence/free,
approved product parent and installation92 remain separate next work.

## API contract and ownership

Primary references inspected2026-12-15:

- [Filter GetByKey0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbykey0)
  returns a filter object on success and requires read access.
- [Sub-layer GetByKey0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmsublayergetbykey0)
  retrieves the corresponding object under its read permission.
- [FreeMemory0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfreememory0)
  releases returned WFP allocations, accepts an address of an owned pointer,
  and returns no status. Invalid pointers have undefined behavior; this
  implementation never guesses ownership from an unsuccessful Get.
- [WFP errors](https://learn.microsoft.com/en-us/windows/win32/fwp/wfp-error-codes)
  distinguish filter-not-found0x80320003 from sub-layer-not-found0x80320007.

Input is two exact lowercase nonzero32-hex little-endian GUID strings. There
are no caller engine handles, native pointers, manifests, callbacks or cleanup
receipts. Main-thread/process checks, singleton registration and original
output slots precede native work. The query internally allocates an original
WfpSession before invoking its constructor; it never retrieves an owner from
an exception. Existing original Session identity and closed-state semantics
are reused unchanged, including truthful empty-session refusal.

The only new WFP functions are the two Gets and FreeMemory. Known integer0
plus non-null output means found. The exact original opaque output is then
freed once without dereferencing its contents. Free attempt is consumed before
the void call. After a normal None return, the query retires its own Python
slot; it does not require the API to zero that slot. A raised/ambiguous free
never retries, even if a fixture records that the effect already happened.

Only the corresponding exact not-found code with a null output means absent.
Generic/wrong-object not-found, RPC/access failures, bool/float aliases,
success-with-null or error-with-nonnull refuse. A pointer accompanying an
unknown status is retained without guessed free, native dereference or
absence fallback. Unknown Get/free/identity/engine close retains the exact
original Session/output/errors and blocks a new same-process query.

Original Session identity is checked before each Get/free. Identity uncertainty
blocks further queries, identity rechecks, frees and native close. When actor
identity permits, cleanup attempts only its original query engine once even
after a Get/free error; unknown close is not retried. First false-valued error
and later nested errors retain separate phase references through GC. There is
no destructor-based resource cleanup or saved-handle adoption.

Success requires both known observations, all successful output allocations
freed and original opened query engine known closed. UdpKeyObservation is
frozen typed data: two keys, filter_absent, sublayer_absent and
query_engine_closed=true. Access after a failed query cannot produce it.
It exposes no pointer/handle or close method and cannot retire a policy owner.
Synthetic copies of this data do not establish native authority.

## Observation and parent boundary

The two Gets are successive observations, not an atomic kernel snapshot or
durable generation check. A found or mixed observation is a valid completed
query with its own memory/engine retired, not policy cleanup success.
For releasing target pins, the future parent must first retire its original
core and original policy Job, bind expected run/keys to its original prepared
operation, then require both absent and a known query-engine close. Query-
engine close is never original policy-engine close; process exit alone is
never exact-key absence.

The existing Session singleton prevents borrowing a policy engine in the same
process. The intended query runs in a separate approved original Job. No
policy mutation, deletion, enumeration, socket or child launch is performed by
the query entry. Native RPC/free/close have no universal synchronous deadline;
the approved parent must bound and observe its original query Job. Request
bounds do not impose an OS memory quota on WFP-returned native allocations.
Two opaque allocations are tracked; their byte sizes are WFP-controlled.
These contracts do not protect against malicious same-process Python changes.

## Fixed worker and capsule

The one-shot worker accepts at most1024 bytes, one exact JSON line with only
v=1, run32hex and the two keys. Startup reads obey the real4096 adapter ceiling
and a5s observation deadline. Empty EOF in the explicit pipe fixture creates
no query and provides no close witness. Invalid/partial/extra/oversize input
refuses before query construction.

The original query object is stored before its constructor. Successful output
is one at-most1024-byte record: v/stage=observed/run plus exact observation
fields. Closed flags, observation exact class and original keys are rechecked.
Partial/bool-count/failed output consumes its one attempt. Exceptions emit
only the fixed udp_query_uncertain error if no output was attempted; no private
details or original close/free retry. Unlike a policy worker, this separate
read-only worker owns no active filters and can exit error; its parent must
still observe original Job retirement and reject unknown query as absence.

The capsule contains exactly14 fixed modules totaling
121959 raw bytes. It replaces the old
13-source empty-worker entry with query/query-worker, retaining exact shared
dependencies. The existing compressed decoder/importer is reused with fixed
lengths/hashes,196608-byte frame limit, canonical encoding, strict schema,
bounded decompression and no appended streams. All sources verify before any
loader/compile. Frame reads leave request bytes unread. Unknown package
modules cannot fall back to filesystem. Actual isolated -I -B -S cold import
checks every loaded package origin and records0 native DLL/child effects;
it does not execute native query APIs.

## Observed tests, failure and provenance

Original56 tests (query24, worker16, capsule16) and five QA models pass with
no skips. Combined347 related regressions, builder11/entry5, Ruff/format,
PowerShell/Bash syntax, source134/SDK92/old89/copied86/history/executed-copy
and document-link checks pass.

Query fixtures execute original Session code with explicit Win32/current-actor
substitutes. Cases cover absent/found/mixed,exact GUIDs/signatures and opaque
free order,wrong/generic/status aliases and pointer mismatch,Get/free interrupts
including after-effect uncertainty,void-return aliases,late get/second free/
engine close errors,actor/PID/thread drift,empty/unknown-open Session,GC/first
false error/nested refs,singleton/no retry and detached immutable data.
Worker/capsule tests cover strict schema/bounds/run/keys,fragment/EOF/timeout,
original constructor reference,no success on bad flags/keys,redacted/partial
output,source tamper/bomb/stream/frame/importer and cold import.

One initial fixture injected identity failure at the third identity query,
which occurs before Get because original Session also checks after EngineOpen.
The expected after-Get ownership assertion correctly failed. Preserved
build/task200-plan/pre-identity-fixture-fix.py and identity-fixture-failure.log.
The fixture now triggers on the actual filter-get event, keeping the ownership
assertion and no-free/no-close expectations unchanged; all56 then pass.
No native failure or product permission relaxation is implied.

Executed coordinator/source copies/log: D:\code\maskproxy\build\task200-udp-query-5_px43ic.
QA SHA256: 27082e84e58b2aecfad3b515b999f00411ec5c8cd7d6eef649196d6c1e333fa5

Audit SHA256: b37374c02d3a90f26dd48a8ff32133aa2bd4a51d1275a1fd2adb8e9d6845c81f

All original100 journal/Session/sub-layer/UDP method bodies and old13/20
capsules remain intact. Two opt-in native Session methods remain unexecuted,
not accepted by source preservation. Same-agent review supplies no independent
reviewer evidence. This accepts explicit source/fixture components, not actual
native Get/free, installer92, live vulnerability clearance, abrupt-parent crash
ordering, fullVPN, forwarding or accounting. Continue actual read-only native
presence/absence and approved parent/startup failure retirement. Failed199
unknown original retirement and local169 remain protected; no PID adoption,
old cleanup, reboot, public activation or publication.
