# Final Report

## Target

- Real Linux server deployment and stability acceptance

## Trace Matrix

| ID | Type | State | Description | Covered By | Aggregate Gate |
|----|------|-------|-------------|-----------|----------------|
| REQ-1 | functional | open | MB-1: Fix reproduced OpenVPN archived-peer address exhaustion with safe deferred address reuse preserving active mappings certificate audit history and old-client denial. | TASK-1 verified safe retired address reuse | pass |
| REQ-2 | functional | open | MB-2: Atomic persistent startup-secret publication with concurrent creation and storage-failure recovery; preserve valid keys and reject corrupt existing files without rotation. | TASK-2 verified atomic persistent secret | pass |
| REQ-3 | functional | open | MB-2: Strict bounded UTF8 JSON object validation across public and trusted-node endpoints, preventing surrogate500 and nonfinite acceptance without domain writes. | TASK-3 verified strict API JSON boundaries | pass |
| REQ-4 | constraint | open | MB-2: Separate nonroot Proxy service UID and private config ownership from management CA/database identity, with real cross-UID permission tests. | TASK-4 verified service identity separation | pass |
| REQ-5 | constraint | open | MB-2: Correct confirmed localhost control-URL mismatch and prefix/userinfo bypass, prevent cross-origin redirect bearer forwarding, and bound private node response handling without changing valid protocol semantics. | TASK-5 verified bounded private transport | pass |
| REQ-6 | nonfunctional | open | MB-3 predeployment: Strict persistent real-HTTP concurrency acceptance for traffic/device/settlement invariants, order idempotency and cancellation, budget conservation, lease retries/new epochs and identity caps; independently reconcile event ledger and active reservations without touching real data. | TASK-6 strict concurrent accounting acceptance | pass |
| REQ-7 | functional | open | MB-3 predeployment: Fix reproduced public device deletion and certificate issuance transaction gap causing ProtectedError500; preserve certificate/audit history and ensure either deletion wins or issued identity is atomically revoked. | TASK-7 verified atomic device lifecycle | pass |
| REQ-8 | nonfunctional | open | MB-3 actual deployment acceptance: install isolated named Linux systemd manager Proxy OpenVPN units with distinct UIDs and private state, validate real packets and existing Docker coexistence without disrupting other workloads, record remote Windows reachability honestly. | TASK-8 actual isolated systemd deployment accepted | pass |
| REQ-9 | nonfunctional | open | MB-4 finite actual service stability acceptance:300s mixed CONNECT SOCKS5 VPN with per-protocol ledger and resource measurements, hard quota and kernel permit/host isolation under scoped Docker rules, control/Agent/Proxy faults and recovery, quiesced private SQLite online backup and fenced restore, exact owned cleanup preserving containers/routes/firewall. Remote Windows remains unverified without command access. | TASK-9 measured finite stability and fenced recovery | pass |
| REQ-10 | nonfunctional | open | MB-5 actual recovered Windows host acceptance using dedicated private user-space tooling/source: actual Django business and HTTP/concurrent accounting, transport/config/contract/static frontend and Edge browser tests plus locally built static native core/API runtime. Preserve other data/services/global PATH, record installer identity and remote execution/build boundaries. | TASK-10 actual remote Windows acceptance | pass |

## Role Evidence

| Role | Latest Evidence | Covers |
|------|-----------------|--------|
| Planner | Requirements REQ-10 and acceptance matrix TASK-10 now include fixture pacing in web/tests/vpn.spec.ts after actual429 at ninth Edge case. Fresh61s real authentication window and100s budget preserve application limits and every assertion. Private user tooling and source/native hashes, actual full runtime suite and cleanup remain required. Separate assurance scope includes listener identities and local native compilation location. | REQ-10 |
| Implementer | TASK-10 REQ-10 READY_TASK_OUTPUT_ID server-stability-r42-20261210132020 PRE_EDIT_OK_ID server-stability-preedit-r42-20261210132052. Implemented only bounded61s auth-window isolation and100s timeout in web/tests/vpn.spec.ts preserving every assertion and production20/minute limit. docs/stability.md section10 and docs/acceptance.md record actual remote versions/hash parity all23 step exits counts/skips and process/listener/PATH cleanup; private evidence drivers only, no application or global runtime changes. Smaller scoped alternative to changing security limits. | REQ-10 |
| Validator | REQ-10 TASK-10 ran actual Windows11 acceptance-final.ps1 with private Python3.13.17 Node25 and Edge; all23 steps exit0 controller0 result pass. Real-product-path core pass API7/7 HTTP10/10 accounting18/18 Django107pass1Linuxskip Edge full9/9; config2pass4Linuxskip. Source-only139 source hashes and both native binary SHA256 matched, Ruff migration OpenAPI34 frontend type/lint/format/build pass. Manual-inspection cleanup.json zero own/QA processes same scoped listener identities and userPATH. Initial429 retained. Local vue-tsc and Prettier pass; raw tsc is unsuitable for Vue and replaced with documented typecheck. No remote compilation claim. | REQ-10 |
| Reviewer | REQ-10 TASK-10 acceptance matrix and Implementation Quality Contract checked through hybrid-team review: independent review by read-only subagent and same-agent review of final execution evidence. Considered obvious better alternative: smaller simpler fixture pacing rather than modifying production limits or security state. Real61s isolation preserves20/minute and all auth/CSR/private-key assertions. Independent source review confirmed listener identity and QA process proof gaps closed; main agent actual23 exits0 Edge9/9 cleanup pass, initial429 historical. Native hashes support local build remote runtime only. No high/medium actionable issue found in tested scope; platform skips and public/production/UDP limitations explicit. | REQ-10 |
| Closer | Pre-close verify passed with10 requirements covered and no problems; prior role evidence is current. REQ-1 through REQ-10 covered by passing TASK-1 through TASK-10 milestones. Closeout decision accepted-with-followup gate pass for scoped stability work and actual two-server evidence, not production certification. Final report preserves61 unsequenced UDP nonresponses within150ms as causal-attribution limitation, finite300.837s load and fenced restore boundary, deferred public ingress payments long-run scale external security review. No commits push or public deployment; owned runtime resources cleaned. | REQ-1, REQ-2, REQ-3, REQ-4, REQ-5, REQ-6, REQ-7, REQ-8, REQ-9, REQ-10 |

## Milestones

1. **TASK-1 verified safe retired address reuse** (gate: pass) - 2026-12-09T11:31:33+00:00
   - Delivered: REQ-1 MB-1 fixed reproduced archived address exhaustion with35s guarded pressure-only reuse preserving active mappings certificate and audit history
   - Verified: real-product-path actual server CTest2 Django93 OpenVPN14 nft1 all pass Windows93 one platform skip; source-only Ruff migration no drift; actual old certificate denied after reassignment
   - Next: Explore MB-2 recorded startup-secret failure JSON validation and process credential isolation, then actual unit deployment and finite soak
2. **TASK-2 verified atomic persistent secret** (gate: pass) - 2026-12-09T11:39:53+00:00
   - Delivered: REQ-2 MB-2 complete no-overwrite persistent secret publication prevents first-write partial file and preserves valid existing identity
   - Verified: real-product-path actual server100/100 Windows100 with2 platform skips and8 concurrent processes; fixture-only storage/publish failures recover without partial final; source-only Ruff format drift pass
   - Next: Enter TASK-3 strict JSON validation then TASK-4 process UID isolation before actual service deployment
3. **TASK-3 verified strict API JSON boundaries** (gate: pass) - 2026-12-09T11:52:21+00:00
   - Delivered: REQ-3 MB-2 shared bounded UTF8 finite JSON decoder prevents malformed Unicode500 and nonstandard number writes across public and trusted-node APIs
   - Verified: real-product-path actual Linux107/107 andOpenVPN14/14, Windows107 two platform skips, real Waitress both platforms no invalid writes; source-only Ruff format OpenAPI34 pass
   - Next: TASK-4 separate service identities then explicit control transport repair before actual unit deployment
4. **TASK-4 verified service identity separation** (gate: pass) - 2026-12-09T12:01:50+00:00
   - Delivered: REQ-4 MB-2 separate nonroot management and Proxy configuration identities with manager-only CA/data and explicit existing-owner migration
   - Verified: real-product-path server6/6 including actual cross-UID file reads and rejection combinations; Windows2 pass4 platform skips; source-only Ruff format and template/docs mapping pass
   - Next: TASK-5 private control origin redirect and bounded response repair then real unit deployment
5. **TASK-5 verified bounded private transport** (gate: pass) - 2026-12-10T11:47:55+00:00
   - Delivered: REQ-5 localhost fallback framing redirect and native streaming/time/shutdown repair with persistent regressions
   - Verified: real-product-path local Windows full gate CTest2 HTTP10 manager107 two skips browser9; actual Linux strict build CTest2 HTTP10 Proxy14 OpenVPN14 legacyWireGuard7 all pass; source-only lint format migrations OpenAPI34 pass. Independent transport_review source and HTTP10 evidence usable.
   - Next: Strict independent traffic settlement and device audit, then actual isolated services and finite recovery/load acceptance
6. **TASK-6 strict concurrent accounting acceptance** (gate: pass) - 2026-12-10T12:03:14+00:00
   - Delivered: REQ-6 persistent realHTTP concurrency15 covering traffic device identity and settlement, independent ledger/lease reconciliation and unified checks
   - Verified: real-product-path actual Waitress fileSQLite PKI Windows15/15 Linux15/15. Independent business64/concurrent14 plus oracle review; parent final mixed race15. source-only Ruff/format scripts/docs integration pass.
   - Next: Repair separately reproduced device-delete/certificate transaction race TASK-7, then actual isolated service deployment TASK-8
7. **TASK-7 verified atomic device lifecycle** (gate: pass) - 2026-12-10T12:09:31+00:00
   - Delivered: REQ-7 no-cert physical delete shares transaction with certificate inspection and issuance, preserved archive/revoke history and credential deletion
   - Verified: real-product-path pre-repair deterministic failure, repaired Windows/Linux accounting18 each and business108 (Windows2 skips), actual OpenVPN deletion/reuse/retired cert denial1; independent focused1+4. source-only Ruff format drift pass.
   - Next: Actual isolated Linux systemd installation privilege and Docker packet acceptance TASK-8, then finite mixed fault/backup recovery MB-4
8. **TASK-8 actual isolated systemd deployment accepted** (gate: pass) - 2026-12-10T12:18:15+00:00
   - Delivered: REQ-8 real restricted management Proxy OpenVPN units private UID/config boundaries and real host packet coexistence plus documented Docker prerequisite
   - Verified: real-product-path actual services readiness crossUID standard VPN and Proxy packets, Docker allow/remove A/B, manager restart identity/ledger retention;16 containers/default route unchanged. source-only unit syntax pass. Test units inactive disabled; remote Windows unavailable explicitly.
   - Next: Begin MB-4 measured finite mixed load, hard quota and isolation under host allowance, process/control faults and fenced backup/restore, then exact owned cleanup
9. **TASK-9 measured finite stability and fenced recovery** (gate: pass) - 2026-12-10T12:51:00+00:00
   - Delivered: REQ-9 actual fault/permit/quota/renewal and300.837s mixed resource acceptance, quiesced online backup offline exact29-table restore and owned cleanup with honest UDP window limits
   - Verified: real-product-path root units fault recovery exact8MiB quota both protocols, held stream closes,281 mixed waves TCP payload9207808 bytes and782/843 UDP receive attempts within150ms; all resource samples bounded no whole-batch outage or matching journal error. Per-protocol ledger conserved.29-table restore identity/client integrity pass, same16 containers/rules/routes after exact cleanup. source-only final local Windows full pass. UDP loss attribution remains unverified.
   - Next: Recovered Windows SSH: dedicated actual-host private runtime/API/accounting/browser and prebuilt native runtime acceptance; retain UDP measurement boundary for future sequenced diagnostics
10. **TASK-10 actual remote Windows acceptance** (gate: pass) - 2026-12-10T13:27:37+00:00
   - Delivered: REQ-10 private verified Windows runtime source/native parity and full real native API business accounting Edge acceptance, isolated auth fixture and truthful current docs
   - Verified: real-product-path all23 steps exit0 controller0 core pass API7 HTTP10 accounting18 Django107pass1skip Edge9/9; config2pass4skip. source-only139 hashes native SHA256 parity Ruff migration OpenAPI34 frontend checks. manual-inspection zero owned QA processes same listener identities userPATH. Initial429 failure preserved and test-only61s window repair verified.
   - Next: Pre-close verify Closer and final acceptance with finite UDP and production/public boundaries

## Implementation

- Completed scoped code/document stability audit and fixes: safe retired VPN address reuse, atomic persistent secret, strict JSON boundaries, separate service identities, bounded private control transport, concurrent ledger acceptance and atomic device deletion/signing. Actual isolated Linux units faults hard quota load restore and recovered Windows runtime/API/Edge acceptance recorded.

## Verification

- Gate status: pass
- real-product-path: Local Windows full check passed; actual Linux strict build CTest2 HTTP10 Proxy14 OpenVPN14 legacy7, updated business108 accounting18 and real device lifecycle1. Actual Linux units mixed300.837s281 waves1124 TCP connections, protocol ledger conservation, exact8MiB quota denial/renewal, control pause/stop/crash recovery and quiesced29-table restore. Actual Windows23steps exit0, core pass API7 HTTP10 ledger18 business107pass1skip config2pass4skip Edge9. source-only: Ruff/migration/OpenAPI34/frontend gates139 source plus native transfer hashes. manual-inspection: noQAprocess/listener changes and same userPATH; Linux owned cleanup preserves16containers/rules/routes. fixture-only: private identities/PKI/networks and test fault scheduling. Independent scope reviews distinguish primary remote execution.

## Visual Evidence

- Attach screenshots or saved artifacts here when the task has UI or runtime output.

## Risks And Follow-Up

- Finite tests do not prove production capacity long-term stability or absence of defects. UDP843 attempts782 received within150ms,61 unsequenced nonresponses cannot be equated to packet loss or wholly attributed to Agent freeze; needs unique-ID/timestamp target/freeze instrumentation before architectural changes. Quiesced known backup point is not RPO0 for arbitrary old live snapshots. Windows native build local, remote runtime actual; Linux packet checks not Windows tunnel certification.
