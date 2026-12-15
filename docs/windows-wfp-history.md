# Retained WFP history v2 — TASK163 / REQ163

Working dev18 source/native component validation passed. Latest installed evidence is dev18 /
SDK78 from TASK164; TASK151 dev17 remains historical. This component creates only an empty dynamic sublayer;
it does not activate VPN routing, filters, accounting, DNS or controller recovery.

## Data and compatibility

`WfpHistory` uses the same `wfp-mutations.sqlite3` filename/application ID as
legacy `WfpJournal`, explicit user_version2 and exactly `profiles`/`archived`
tables. An existing v1 or unknown database is refused before SQLite recovery/
writes or native owner preparation. No automatic migration, replacement,
alternate-root fallback, deletion of old history or old guard reset is provided.
Legacy `WfpJournal` and its32record capacity assertion remain unchanged.

| Bound | Value |
| --- | --- |
| Hot records | 32 |
| Closed archived records | 4096 |
| Physical database | 4096pages ×4096bytes =16MiB |
| Canonical entry payload | 16KiB |
| Fixed source capsule | 20internally pinned sources,192KiB frame |
| Original worker deadlines | 15s startup,10s terminal; unchanged hold choices |

These are finite bounds. A full archive/database continues to refuse new
operations; export/retention beyond the bound is unfinished. No unlimited
production availability or physical-disk fault guarantee is claimed.

## Atomicity and replay

New intent first checks both tiers and the original actor/identity/CAS contract.
Any pending/unknown/malformed/duplicate state refuses. When hot32are all closed
and cold has room, one FULL `BEGIN IMMEDIATE` transaction copies the exact
identity/revision/ciphertext into archived, removes the hot copies, and inserts
the next calling intent. Native Add occurs only after that commit. Rollback
preserves original history; lost commit acknowledgement replays the same
intent/data rather than native Add. Archived payloads are not re-encrypted or
rewritten. Original actor report/closure replay across tiers returns the exact
closed entry, without authorizing native adoption, deletion or close retry.

The cold cache binds the complete ordered identity/revision/length/ciphertext
digest to immutable validated closed entries. Any change invalidates it and
requires full validation; hot data is always reread. It cannot hide a new
pending operation. Both normal and forensic readers validate bounded rows and
the exact schema. Forensic mode refuses sidecars and never initializes or
recovers a database. Unknown connection closure retains the original reference
and first error rather than retrying or reporting complete cleanup.

## Fixed worker integration

The direct `DurableWfpSublayer` default remains legacy. Its strict boolean
`retained=True` selects only the internally fixed v2 class and preflights it
before native owner preparation. The fixed durable worker selects that mode;
request/ready/terminal/control schemas are unchanged. Runtime approval,
original Job, ancestor/root pins, single native Add, original close, unknown
retirement and pending-intent semantics remain. A record is data, not original
resource ownership. No user source, handle, command, manifest or callback is
introduced. The source capsule pins the new module and changed writer/worker
bytes; no vendor/interpreter trust or payload/deadline limit is expanded.

## Validation results

The local user-profile ACL preflight refused before tests; no permissions were
repaired and no local SQLite pass is claimed. Fresh Linux99 private source
cohort `task163-3e1d2ba555` passes129tests/0skips. Boundary-expanded
`task163-32a0dd476a` passes133tests/0skips, including actual4096cold plus32hot
synthetic closed data, finite capacity refusal, physical SQL-full rollback,
atomic rollover/cipher preservation, concurrent winner, lost ACK, original
actor replay, changed-cache/pending-cold/duplicate refusal, legacy-before-SQL,
orphan-sidecar preservation and unchanged v1 capacity. These are actual SQLite
and explicit mocked actor/fault fixtures, not Windows DPAPI/BFE proof.

First Windows cohort `task163-556412b67d` completed281tests in16groups, including
18new history/DPAPI models, then refused a generated QA assertion. A numeric
prefix replacement had changed the expected frame196608 to206608; the product
limit remained196608. Its checker, source95, ABI oracle and failure log remain
preserved. The generator now matches whole length expressions with exact counts
and independently checks the original frame value in its AST. This partial
attempt is not complete native acceptance; a fresh cohort is required.

Second cohort `task163-b0deab4177` passed312tests/0skips and all native cases,
coordinator0; its result retained a stale writer_models12 field although the
actual suite ran14. That result and executed coordinator remain preserved.
After an exact result-field correction, final `task163-98a84720ea` again passes
312tests/0skips, including14writer and18history cases, coordinator0.

Actual33original SDK workers normally exit0/close durably; independent BFE
queries confirm absence. The32archived ciphertexts equal the original raw SQL
reference, not a decoded projection. Maximum normal startup1645.65ms,
terminal202.36ms and peak working set30703616bytes were observed. The next
original Job is forced: SQL stays active, exit code remains unknown, no durable
completion is invented; a fresh original worker refuses that root and preserves
all bytes. Original child/Job/root/runtime pins retire before release.

An explicitly synthetic4096closed-row DPAPI fixture plus one genuine native
worker measures5633.29ms startup,414.99ms terminal,36745216byte peak working
set and4562944byte database. Original15s/10s and observed128MiB fixture
budget hold. This is neither4096native retirements nor an OS memory reservation.
Prior native groups, source95/SDK78, protected TAP/installer records, approved
runtime and historical packages match. Coordinator SHA256
`42a14faaeeb24ec1683eaa1800ba7ff1f9611af432fbe75f1758c880083ee026`;
executed checker SHA256
`bebd5a7cd734c0871652f674f3d05f58aa65fed9f03d6990e6487a394869ed43`.
Actual executed coordinator/checker, manifest, results and logs are in the cohort.

Validation types are fixture-only (real private SQL/DPAPI/native API/Job and
explicit actor/fault/synthetic load fixtures) and source-only (pins/schema/AST/
Ruff/format/docs). Persistent tests are desktop test_windows_wfp_history.py;
QA scripts/cohorts are task-evidence-only. Review is same-agent, not independent.
TASK164 subsequently accepts immutable dev18 SDK78/package80 in build
`desktop-package-t164-dev18-d38ef6fb94`, actual installed cohort
`task164-71767cf119`: Windows13/Linux10 component modes and6empty+7durable
Windows native cases, coordinator0. Installed20source capsule and exact origins
match the frozen source, both owned TPM test keys retire, original Job/root/
runtime pins and protected old records remain verified. Wheel83/sdist88 and
all80inputs stay immutable; package README captures pre-install source-freeze
history, with the later acceptance in external documentation. Linux acceptance
uses a temporary executable private tmpfs, not persistent deployment.
Full VPN,
physical fault/reboot, migration and retention beyond the finite bounds remain
unverified; no legacy guard or pending record was reset.
