# Fixed UDP mutation journal

TASK190 / REQ190 adds an inactive durable data prerequisite for a future bounded
Windows UDP filter executor. Working SDK85/source120 is unpackaged; the latest
accepted installed snapshot remains [dev22 SDK84](desktop-package-dev22.md),
including [installed Stage lifecycle](windows-installed-runtime-stage.md).
No native WFP mutation or Windows controller activation is introduced.

The old empty-object WFP journal/history, writers, workers and records remain
unchanged. They require no_filters=true and cannot describe an actual UDP filter.
The new module uses its own filename udp-filter-mutations.sqlite3, application
ID0x4D505544, identity/encryption domain and exact UdpEntry type.

## Fixed data and replay

The canonical intent binds add_dynamic_udp_block to the existing strict
UdpBlockCandidate, opaque AppID SHA256, two distinct nonzero little-endian GUID
keys, and full current Windows process identity. Path/hash/AppID/key/actor data
never grants native adoption, deletion or forwarding authority. A future writer
must independently own its original engine, Stage/target, child and control path.

| Phase | Revision | Recorded facts supplied by actor |
| --- | --- | --- |
| calling | 0 | Complete intent before mutation; report/closure absent |
| active | 1 | Exact status0, positive uint64 filter ID and nonzero engine key |
| closing | 2 | Exact intent and optional successful report retained |
| closed | 3 | original_closed and engine_close_confirmed both typed true |

An unreported/failed call may move directly0->2->3 only with confirmed original
engine closure; it cannot manufacture a successful report. Unknown closure is
refused. A new operation is refused while any prior record is pending. Exact
same-intent/report/closure replay returns existing immutable data without another
native effect. Stale conflicting reports, actor changes, wrong types (including
bool/float integer lookalikes), altered entries and changed closures are refused.
Records can be read after an actor change; old native resources cannot be adopted.

The current component retains32 lifetime entries, including closed entries.
Capacity refuses further operations and never prunes or clears history. An
archive/retention extension is required before unrestricted production sessions;
no implicit schema migration or recovery-by-deletion exists here.

## Storage and uncertain cleanup

The private storage policy and initialization SessionLock are required in real
use. SQLite transactions use synchronous FULL, BEGIN IMMEDIATE, exact schema1,
4096-byte pages, maximum4096pages/16MiB database,32 rows and16384-byte plaintext
payloads. DPAPI uses the distinct domain plus operation identity as entropy on
Windows. Sidecar files require the same private-file checks and a32MiB size cap.
Initialization uses exclusive create and refuses orphan sidecars before creating
a database. Existing invalid schemas/headers, oversized/corrupt data are retained
and refused rather than replaced.

snapshot is an ordinary read/write SQLite transaction and may perform SQLite's
own hot-journal recovery. inspect_readonly uses mode=ro, query_only and a read
transaction, rejects all sidecars and never creates or recovers a missing file.
Neither API returns a native ownership capability.

Original connection close uncertainty retains the exact connection and first
error strongly and blocks subsequent operations on that path in the process.
No retry-close is attempted. Create-descriptor uncertainty is also retained and
blocks the path. A primary exception whose truth value is false still remains
the first error. Commit errors before and after the actual commit are handled by
closing the original connection and later replaying exact durable data; this
cannot justify retrying a native mutation. Cross-process recovery authorization
is not supplied by this data component.

## Executed evidence

Run from the repository root:

    build/manager-venv/Scripts/python.exe clients/desktop/test_windows_udp_filter_journal.py
    build/manager-venv/Scripts/python.exe .idea-to-code/continuous-hardening/artifacts/qa_task190_udp_journal.py --self-test

24 product tests plus3 provenance models pass, zero skips. The actual coordinator
and original product test process both return0; copied executed sources/logs are
in build/task190-journal-audit-7ihcj4be. Tests use real owned SQLite files and
transactions with explicit private ACL, DPAPI, process identity and initialization
lock substitutes. Selected WinDLL/Popen effects are trapped and observed0. This
is fixture evidence, not actual Windows ACL/DPAPI, power-loss durability or a
system-wide no-I/O audit.

Cases cover equal/different concurrent writers, exact report replay, CAS/actor
and type conflicts, before/after commit failure and reopen, pending/capacity,
readonly byte retention and no creation/recovery, orphan/oversized sidecars,
header/schema/payload/row/database bounds, altered closure and unknown cleanup.
Fault wrappers really close their owned SQLite connection/descriptor before
reporting uncertainty, allowing fixture cleanup; product behavior still treats
the reported state as unknown and retains it without retry.

First18-test run returned1 due two test-cleanup errors: plain with connection
commits/rolls back but does not close SQLite connections. The test now uses
contextlib.closing for three injected raw connections. The failed test source
and two owned failed databases remain preserved (F-190-fixture); no forced old
cleanup or assertion relaxation occurred. Subsequent18,21 and final24-test runs
pass. Review added false-valued primary-error preservation, uncertain create
descriptor retention and bounded sidecars with explicit regressions.

Both root check scripts register the new test once. PowerShell retains CRLF and
the shell script LF. Builder11/entry5, Ruff check/format and PS/Bash syntax pass.
All old84 SDK bytes and metadata, copied dev22 package86 and eight earlier archive
pairs remain exact. Selected118 expands to120 with the new module/test; only the
two root script hashes deliberately change for registration. Working package87
is unbuilt under unchanged source-freeze metadata. Old current-root capture
guards may now refuse this explicit source advance; old QA/receipts are not
rewritten. The old real SDK84 wheel is independently rejected against working85.

All roles use same-agent evidence. Actual native DPAPI/ACL, installed85, retained
archive, bounded native transaction/filter worker and original Stage affiliation,
target cleanup/recovery, controller/routes/DNS/device switching and full VPN
remain pending. No local169 native execution, reboot, service/data cleanup or
publication occurred. Runtime hashes/signatures/versions are not live vulnerability
clearance. Raw QA evidence stays ignored locally; Git checkpoint does not publish it.

Immutable provenance:

- qa_task190_udp_journal.py: SHA256 30bc6d3fc3870cdb694b7661c6b59c6ceeaa48dceac47e999ebc1bb4538903b5
- task190-udp-journal-audit.json: SHA256 962bbb63a785585dfede692d9ff4d6c8ab375b7750c3b7e6fb1f350457437693
- Product module: SHA256 10ae662dff1b56b912c1136cd70e981e89315796b0c6d23b491ace7892e431f9
- Product tests: SHA256 48af32562a00dcc80ce9ee5aa2304de6843075ded498083f6db7e5b83819f912


## TASK196 truthful never-started extension

Current unpackaged SDK87/source124 adds exact same-actor unstarted(closing)
for an unreported closing2 row, yielding closed3 with original_closed=true,
engine_close_confirmed=false and engine_open_attempted=false. Typed booleans,
exact keys and report=None are mandatory. The existing true-engine two-field
closure remains unchanged; direct false closed(), cross-kind replay, reported
unstarted and foreign actor completion refuse. Concurrent opposite facts
cannot overwrite one another. No schema migration, old database rewrite,
pruning, authority adoption or capacity relaxation is introduced.

The journal records data; only the original live writer can establish its
original resource proof. Missing report alone is insufficient. New readers
accept original rows; older readers reject this new three-field variant.
The original24 test method bodies remain intact, with8 added cases (32 total).
See [durable writer proof and complete evidence](windows-durable-udp-writer.md).
