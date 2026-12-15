# Fixed original dynamic UDP filter primitive

TASK194 / REQ194 adds windows_wfp_udp_filter.DynamicUdpBlock. It can prepare a
single fixed filter, explicitly attempt its native creation once, and close only
its original dynamic WfpSession. It is not called by the public Windows client:
connect/recover continue to refuse before networking. This milestone has source
and explicit fake-native evidence only, with no real filter activation.

Working SDK86 / selected source122 is unpackaged. The current version metadata
remains dev22; the accepted installed snapshot is still
[SDK84](desktop-package-dev22.md). Existing85 SDK source files, immutable dev22
copies86 and earlier archives are unchanged. Each root check entry point adds
exactly one new product-test invocation; PowerShell remains CRLF and Bash LF.

## Fixed data and original resources

DynamicUdpBlock(candidate, application_id) accepts only the exact existing
[UdpBlockCandidate](windows-wfp-udp-intent.md) type and opaque immutable
AppID bytes1..65536. The candidate is revalidated and copied; the AppID is copied
into the existing [sealed projection](windows-wfp-udp-projection.md).
Internally generated distinct nonzero GUID keys and the current actor bind a
canonical intent accepted by the existing
[UDP journal contract](windows-udp-filter-journal.md).

Preparation loads no WFP DLL, opens no engine and adds no rule. It does reuse
existing native process-identity APIs. This boundary is not a global no-native-
call guarantee. The strong original owner is registered before that first
identity query, so nested errors/references survive a failed constructor.
The initial pure data/type/GUID checks precede the query.

The no-argument add method consumes its one attempt before WFP uncertainty.
It loads fwpuclnt.dll from System32, declares exact FwpmSubLayerAdd0 and
FwpmFilterAdd0 signatures, and retains its exact original WfpSession before
initialization. The session opens dynamically using existing non-impersonated
owner/thread checks. It adds a fixed empty provider-free sublayer with flags0
and weight0, then the sealed four-condition ALE_AUTH_CONNECT_V4 filter:
AppID, UDP17, remote IPv4 and remote port, action BLOCK. It never installs ALLOW.

Each call requires status0 with exact int type; bool/float aliases are refused.
Filter success additionally requires a positive uint64 output ID. Every owned
projection byte is checked before calls and after return; the sublayer and label
are also sealed. Native pointers refer only to these original retained buffers.
Ready becomes true only after the checks and original engine identity succeed.
The detached report contains status, filter ID and the original session key.
Immutable intent and detached reports are observations, not cleanup capabilities.

The native signature/output ID behavior follows
[Microsoft FwpmFilterAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0).
Dynamic object lifetime follows
[Microsoft Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management).
Original engine closure follows
[Microsoft FwpmEngineClose0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineclose0).
Native calls remain synchronous and can block; transaction wait timeout is not
a worker deadline.

## Failure and close boundaries

The singleton owner, actual engine and owned buffers remain strongly retained on
uncertainty. Any failure clears readiness. The first exception is preserved with
an explicit is-None check, including false-valued exceptions. A bounded dictionary
keeps the original exception for each of six finite uncertain phases, so a later
identity error cannot disappear when a new diagnostic replaces the latest error.

Identity-query failure/mismatch marks identity-uncertain. No subsequent call can
requery identity, add or close; nested original native references remain held.
Cross-thread/PID calls, subclasses, reinitialization and another live instance
are refused. Repeated add cannot replay either native Add.

Close consumes its attempt before the original engine close. Unknown native
closure or interruption cannot retry or create a new owner. Successful original
closure is idempotent. A never-opened prepared/loader-failed object may close
without an engine, but engine_close_confirmed remains false. Closed intent/report
getters refuse. There is no delete-by-key, caller HANDLE/engine adoption, PID
reopen, source override, arbitrary callback, saved-receipt cleanup or destructor.

## Executed tests and preserved review revision

The original coordinator and original product-test process both returned0.
Final executed copies and log: D:\code\maskproxy\build\task194-udp-models-m26aa6wv.

28 product models and3 QA models pass, zero skips. Product tests execute the new
class, real candidate/projection and existing WfpSession implementation while
explicitly replacing Windows identity and native API calls. Selected WinDLL and
Popen traps observe0 unexpected effects; signature verification substitutes the
DLL loader deliberately. No native filtering, target approval or system-wide
no-I/O claim follows from these fixtures.

Coverage includes fixed order and original pointers, registration before engine
initialization and identity query, detached reports/canonical intent, exact
status types, zero/max ID, subclass/reinit/singleton, thread/PID/actor conflicts,
projection/subrow/label tampering before/between/after native calls, loader/open/
sub/filter/close failures, interruption, no retries, false-valued first error,
nested reference GC retention, live identity uncertainty/no requery and GUID
collision before identity/WFP calls.

The initial24-model successful revision is preserved in
build/task194-udp-models-ltl309ak with its executed sources, test log and
accepted24-before-identity-retention.json. Same-agent review found that preparation
must register before its native identity query and later nested exceptions must
survive diagnostics. The final28-model revision implements those stronger
boundaries; it does not weaken an assertion to promote the earlier result.
The preimplementation no-API wording was also corrected to no WFP mutation
(D-194-identity-boundary); native identity remains explicit.

An additional140 related engine/sublayer/candidate/projection/journal/Stage models
pass without skips. Builder11 and entry5, Ruff check/format, PowerShell parser
and bash -n pass. QA checks current source122/SDK86, unchanged old85, exact
root additions/line endings, copied86 manifests/archive members/metadata,
historical copies and executed-source provenance.

Run from the repository root:

    build/manager-venv/Scripts/python.exe clients/desktop/test_windows_wfp_udp_filter.py
    build/manager-venv/Scripts/python.exe .idea-to-code/continuous-hardening/artifacts/qa_task194_udp_filter.py --self-test

Module SHA256: fa25f7f9f33250d2776acfa386393f8ffee290460dfd6eb4f27a58218f39e644.
Test SHA256: 9dc468629a01818cf966fbb9ecc9b46e8de736b2dbd20dffb22cfc405f410a32.
QA SHA256: e1f5c0260c298faf0ec02d459e16497060b402bf686c696303e9894a11583bba.
Audit SHA256: a11a70b0add765c6ca330b9191ff2910dba7b4a05f58c360a1688a930d6fa593.

## Integration still required

Caller-supplied candidate/path/hash/AppID bytes are data, not proof that this
program owns or has pinned that executable. This primitive does not derive a
real AppID, persist the intent/report, own a Stage/core or establish a control
channel. The integrating fixed writer must derive AppID from its privately held
approved target, commit intent before add, and preserve exact durable replay.
No cached report may authorize another native mutation or cleanup.

Native activation requires the approved bounded original worker/Job context.
The parent must keep its original target pins while retiring the core, closing
the original policy worker and independently observing filter/sublayer absence.
Engine close status or forced Job exit alone is not that independent barrier.
Forced worker termination must not prematurely release target protection.
[TASK193](windows-native-stage-retirement.md) established the phased Stage/pin
component, not this composition.

Actual Windows primitive/filter acceptance, durable bounded writer and capsule,
parent ownership/absence barrier, installation SDK86, retention/capacity,
controller/default-route/DNS/recovery/device-switch/full VPN and MB5 remain open.
All legacy records, unrelated services, foreign changes and local TASK169 unknown
context are preserved. No push/publication or live vulnerability clearance.
