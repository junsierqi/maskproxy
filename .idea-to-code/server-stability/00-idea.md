# Idea

- Title: Real Linux server deployment and stability acceptance
- Slug: server-stability
- Created At (UTC): 2026-12-09T11:02:13+00:00

## Original Idea

User authorizes root deployment and dependency installation on private test host10.20.11.99; inspect existing system safely, deploy existing OpenVPN Proxy and manager, review code and verify lifecycle hard quota recovery resource bounds and sustained operation; fix evidenced defects one item at a time. Domain and public acceptance deferred; no new commercial feature or claim of zero bugs.

## Requirements







- Target outcome: Real test-host deployment, code reliability review and measured stability with evidenced defects fixed and individually accepted.
- Primary user: Maintainer operating the existing OpenVPN/Proxy product.
- Main flow: Inspect and safely prepare host, reproduce code defects, fix and regress, install actual services, exercise sustained mixed traffic and failure/restore scenarios.
- Success criteria: Verified item dispositions, actual service readiness and packet/quota correctness, bounded recovery and observed resources under a stated finite run; no zero-bug or production-scale assertion.
- Non-goals: Domain/public endpoint acceptance, payments, new product features, host credential changes, unrelated container or user-data removal.
- Constraints: User authorizes applications on root@10.20.11.99 and later unnecessary-file cleanup. Preserve existing Docker containers/volumes/business data and SSH access. AGENTS unchanged; no commit/push. Secrets only in memory or private excluded runtime files.
- Unknowns: Host resource capacity and Docker firewall coexistence need actual verification. Prior accepted work is openvpn-redesign, not proof of real systemd or long-run stability.

REQ-6 MB-3 predeployment strict acceptance: use separate real subprocess SQLite and private PKI, drive concurrent order create/activate/cancel, device cap and Proxy IP cap, receipt/sync retries mixed shared allowance, malformed reports and epoch turnover. Compare counters with independent event aggregates and active leases; tests are persistent-product-test, no mutable production data or speculative domain change.

REQ-7 MB-3 confirmed independent baseline: no-cert DELETE exits transaction before physical deletion; real concurrent profile200 creates protected FK and DELETE500. Require same atomic delete/certificate-check with both orderings and history. REQ-8 MB-3 actual mapped systemd services and packets under distinct UIDs and private isolated state, preserve host Docker and routes. Registered before TASK-6 checkpoint so tested local subset cannot prematurely complete deployment item.

REQ-9 MB-4 explicit finite300s actual-service mixed protocol, per-protocol ledger/resource observations, host-rule hard quota/permit/isolation, control/process faults and quiesced online snapshot/offline restore. Exact owned cleanup and preserve16 containers routes unrelated chains; no live-RPO0 or production claim. Remote Windows unavailable explicitly.

REQ-10 MB-5 explicit actual Windows acceptance after recovered SSH. Dedicated current-user path only, checksum/signature verified Python private target, portable matching Node/locked dependencies, locally compiled static Release and remote native/API runtime plus actual Django/HTTP/accounting/Edge and static gates. No global PATH or existing instance change; all remote test data isolated and processes stopped.
## Intake Gate
- Understanding: User requests proactive real-server stability work and all evidenced code defects handled before acceptance, with domain work later.
- Assumptions: Existing single-instance architecture and business semantics retained. Finite review/tests establish supported evidence rather than prove absence of all bugs.
- Acceptance Criteria: Each confirmed defect has a regression and real affected-path test; deployed services survive tested faults and restore with quota integrity; resource observations and exact duration recorded.
- Need Confirmation: no
- Confirmation Reason: User explicitly authorizes test-server installation/deployment, existing-code fixes and unnecessary-cache cleanup; no permission to remove unrelated service data. Disk expansion question was superseded by cleanup authorization.

## Controlled Exploration
- Exploration Needed: no
- Exploration Mode: no-fork
- Trigger: Linux TASK-9 accepted and cleaned; user retry restored SSH to actual Windows test host, which lacks usable Python Node and compiler but has Edge.
- Constraints: Preserve valid control API paths journal idempotency and default HTTPS verification. Never use real tokens in transport fixtures or disable TLS checks.
- Planned Scope:
  - Required Now: MB-5 TASK-10 REQ-10 actual remote Windows runtime API/accounting and Edge acceptance using private verified tools and copied locked source/dependencies.
  - Deferred: Public ingress payments production-scale/long-term guarantees and a quota architecture redesign; UDP causal attribution remains a measured baseline boundary.
  - What READY Will Cover: TASK-10 isolated user-space remote setup/test artifacts and truthful actual-host verification docs and confirmed browser fixture pacing repair; no application source change.
- Decision:
  - Chosen option: Private current-user Python and matching portable Node/dependencies, local static Release build followed by actual remote native/API/browser execution.
  - Decision reason: Exercises the supplied Windows machine without installing a system-wide compiler or changing global PATH or existing user data.
  - Rejected options: Claim local tests as remote, copy Linux native dependencies, overwrite existing installation or weaken failures.
  - Unverified items: Remote setup and test outcomes; compilation remains local, Linux-only real VPN packets already separately accepted.

## Task Classification
- File changes: yes
- Semantic impact: yes
- Execution tasks: yes
- Tracking required: yes
- Reason: Correct persistent address lifecycle while preserving network isolation.

## Acceptance Matrix
| ID | User Goal Fit | Acceptance Examples | Counterexamples | Non-Goal Boundaries | Expected Path | Negative/Invalid Inputs | Boundary Cases | State/Persistence | Rollback/Cancellation | Error Reporting | Observability | Real Product Path | Validation Type |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| REQ-1 | Fix confirmed address exhaustion during device churn | Full /24 with old archived peers can issue replacement profile safely | Live recent retired or valid-identity mapping never reclaimed | No new endpoint subnet change or certificate deletion | Existing profile allocation after fresh applied node gate | Invalid identity and stale node remain denied | Full pool quarantine edge active sessions and certificate protection | Retain devices certificates and audit; keep active addresses stable | Failed allocation rolls back new certificate; old mappings retained when unsafe | Existing explicit pool exhaustion remains for genuinely full/quarantined pool | Actual allocation and peer counts plus packet denial | Actual Django profile and real OpenVPN namespace reuse | real-product-path |

| REQ-2 | Reliable startup after storage failure | Concurrent processes see same complete persistent key and failed creation publishes none | Empty partial symlink or invalid existing secret is never accepted or overwritten | No silent key rotation no authentication redesign | Fully write fsync then no-overwrite atomic publication | Existing invalid file and injected ENOSPC refused explicitly | Concurrent creation failure before publication and retry | Valid existing key preserved exactly | Failed temp creation removed and retry works after recovery | Actionable startup failure without key disclosure | File presence private permissions and safe fingerprint comparison | Actual filesystem and concurrent Python processes on both platforms | real-product-path |
| REQ-3 | Malformed API JSON never causes hidden500 or domain writes | Valid UTF8 normal and node payloads work; invalid Unicode and nonfinite rejected | Surrogate password causes no registration and raw NaN not accepted | No schema or business feature change | Shared strict JSON object decoder after existing byte limits | Lone surrogate invalid encoding syntax non-object nonfinite rejected | Bounded nesting and8KiB/256KiB limits preserved | No domain rows on invalid payload | Validation before mutation and no input echo | Structured400 invalid_json or413 limit | API errors and no secret logs | Actual Django HTTP public private and both node sync endpoints | real-product-path |
| REQ-4 | Proxy cannot read management signing/data secrets | Different nonroot service UIDs, private proxy config readable by proxy only | Same/root UID rejected in service deployment mode | Local single-user development supported no new role UI | Generator validates identities and service template uses separate UID | Missing unknown same root proxy user rejected before output | Existing private PKI and config folder traversal permissions | Manager CA/database owner retained node gets no CA key | Refuse overwrite; documented owner migration | Clear configuration errors no key/token output | Actual cross-UID permission checks | Real Linux root generator/subprocess read refusal and actual units later | real-product-path |

| REQ-5 | Correct private node transport boundaries | localhost works userinfo/remote plaintext rejected and redirects send no bearer to second origin | Prefix spoof or redirect receives credentials or oversized response consumes100MB | No public ingress redesign or protocol semantics change | Shared validated Python transport and strict C++ loopback origin with bounded responses | Invalid URL credentials query fragment control characters ports and token rejected | IPv6 loopback HTTPS origins slow/oversize response | Journal retry payload untouched and fail-closed forwarding retained | Transport rejection cannot grant data; release lease still bounded | Explicit config/HTTP errors no secret echo | Actual fake-origin request count and response/body timing | Real local HTTP redirect/stream tests C++ Proxy plus native OpenVPN/legacy validation | real-product-path |

| REQ-6 | Strict traffic/device/settlement acceptance | Concurrent order retries credit once and shared usage plus leases never exceed quota | Race oversubscription double credit or malformed report causes no mutation | No new billing/payment semantics or production stress | Real Waitress public/private HTTP on isolated SQLite/PKI | Invalid counts reports ownership and conflicting retry rejected | Exact quota expiry new epoch simultaneous requests | Aggregate events and active reservations independently reconcile account | Cancellation/failed settlement atomic with no partial records | Expected structured errors and no500 | Test result assertions and isolated logs | Actual subprocess real API concurrency plus existing native packet tests | real-product-path |

| REQ-7 | Atomic device lifecycle | Delete and CSR concurrency gives archive/revoke or404 | No ProtectedError500 or active orphan | No schema or quota change | Existing DELETE and profile PUT | Foreign/deleted identity remains denied | Both transaction orderings | Preserve certificate history | Entire device transition atomic | Structured404 or204 | Database state and HTTP outcomes | Actual endpoint/fileSQLite/real CSR and Waitress race | real-product-path |
| REQ-8 | Actual isolated test deployment | Real systemd units and packets with distinct identities | Template-only fixture cannot count as running | No public ingress or unrelated service mutation | Generated configs and mapped units | Invalid permissions fail explicitly | Restart and Docker host forwarding | Private persistent test state retained | Stop owned disposable services safely | Actual logs/readiness | Before-after resources/container IDs | Actual Linux services and standard clients | real-product-path |

| REQ-9 | Finite stability and safe recovery |300s actual mixed traffic with per-protocol ledger and measured resources, faults recover and fenced snapshot restores | Host allowance cannot bypass quota/permit/host drops, no stale restore grant | No production-scale or zero-bug claim | Actual systemd clients control API and read-only SQL | Paused/killed/disconnected services reject traffic | Quota exact tail renewal and restart | Preserve identity/account events and stated restore point | Stop data plane before backup/restore and isolate stale state | Explicit errors and recovery timings | RSS FD thread rows packet counts and exact cleanup comparisons | Actual Linux services and standard clients | real-product-path |

| REQ-10 | Actual remote Windows acceptance | Real isolated native/API/business/accounting and Edge flows with exact counts | Local build/test cannot be labeled remote compilation/execution | No existing instance/security/PATH change | Known-host SSH private runtime/source | Missing tools explicit and tests never silently skipped | Windows platform skips and native compatibility | Private fresh DB/PKI and source hashes | Stop own processes/listeners | Nonzero exits propagate | Logs versions counts paths and before-after | Actual supplied Windows host | real-product-path |

## Master Backlog
| ID | Original plan item | Candidate outcome |
|---|---|---|
| MB-1 | Confirmed archived OpenVPN address exhaustion | Safe address lifecycle repair and regression without old identity leakage. |
| MB-2 | Remaining code reliability review | Inspect current manager account commerce PKI quota proxy adapter UI failure/resource paths; reproduce candidates and fix or record no-change with evidence. |
| MB-3 | Predeployment strict audit and actual test-server deployment | First independently audit and test traffic, settlement and device concurrency and cycle boundaries; then resource-aware actual systemd, private configs and packet validation preserving other Docker workloads. |
| MB-4 | Stability and recovery acceptance | Finite sustained mixed load, process/control faults and backup/restore with measured resources and honest boundaries. |
| MB-5 | Recovered remote Windows acceptance | Use actual test host after SSH recovery, isolated user-space tooling/source, real business/accounting/browser and prebuilt native runtime checks without changing existing services. |
## Design







MB-1 completed actual server93 business14 native CTest2 nft1. MB-2 confirmed read-only probes: original load_secret_key creates final name before writing; injected ENOSPC leaves zero-byte file next call returns empty. Publish a private fully fsynced temporary secret with atomic no-overwrite hardlink; racing creators read one complete winner, valid old key preserved, invalid old key refused with recovery instruction. Keep env override and no private value logs. New standalone maskproxy_manager/private_files.py usable before Django settings initialization; Windows NTFS and Linux actual processes verify. JSON body currently accepts escaped lone surrogate then fails UTF8 encode500, json.loads accepts rawNaN; central strict UTF8 object decoder rejects invalid scalar/keys nonfinite and excessive nesting with structured400 after unchanged body limits, shared by ordinary and both node stream routes. Service templates and generator currently assign same UID to manager and Proxy; read-only mount blocks writes but not reading CA/DB. Require distinct nonroot service/proxy users for production generation, proxy service uses separate UID and shared config traversal group, private CA/data stay manager0700; prove proxy can read only its own0600 config. Preserve local no-service-user development mode. UI already has15s fetch timeout, do not invent a timeout fix; audit/usage retention intentional, measure growth rather than destroy evidence. Domains payments host credential changes remain excluded.

Confirmed further control findings: generator permits localhost HTTP but OpenVPN Manager prefix validator rejects it; http://127.0.0.1:8080@remote.invalid:8080 is accepted despite remote hostname. Actual local fake302 to different origin preserved Authorization header. Resolve origin structurally, forbid userinfo/path/query/fragment/control bytes and nonloopback plaintext, disable redirects and keep verified HTTPS in Python. Share standalone nodes/node_http.py between current and retained legacy adapter; C++ supports validated loopback HTTP origins and explicit64KiB response cap/total request timeout with existing httplib0.70 API. Real origin/redirect/big-response/slow-body tests and native forwarding regressions required. Do not silently downgrade TLS or delete financial retention evidence.

TASK-6 REQ-6 acceptance design: create temporary data/PKI/database and actual Waitress service; seed isolated identities, then exercise public and node HTTP APIs with barrier-synchronized workers. Parse real error responses and reject any unexpected500 or timeout. Independently sum UsageEvent and active epoch lease rows, preserving upload/download/unconfirmed distinctions. Use cryptography CSR and actual certificate issuance for OpenVPN lease cases. Keep native packet tests as separate evidence. No source behavior change assumed; a discovered violation returns to targeted design and a scoped repair.

REQ-7 uses existing transaction through physical deletion rather than catch ProtectedError or delete history; actual deterministic scheduler plus Waitress race. REQ-8 uses unique test units/source/state and disposable namespace clients/targets on actual root host with current templates; compare privilege and workload preservation, stop test ingress after run. TASK-6 test behavior and file scope unchanged; new reservation/debit same-barrier coverage added after separate audit suggestion.

TASK-9 reuse actual private QA units and namespace clients. Drive CONNECT/SOCKS5/VPN separately, keep SQL reconciliation in a consistent read-only transaction while Agent settles, require per-protocol committed measured bytes. Fail-closed tests distinguish API unreachable/permit expiry from fixture routes and assert recovery. Snapshot while data plane quiescent, stop manager for exact private restore preserving matching PKI/secret and known empty journal; no live restore or discarded unknown grants. Remove only registered QA resources and compare baseline host state.

TASK-10 actual Windows inventory confirms fresh QA path Edge only. Use official pinned Python3.13.17 installer identity from python.org release manifest, dedicated current-user target without launcher/PATH/association changes. Copy tested local Node25 and Windowsx64 web dependencies preserving lock, build static Release locally to avoid remote compiler installation, then run core/API binaries and all applicable native Windows product tests and Edge on host. Pack only explicit source/test/runtime files, exclude data/secret/logs; local offline wheel cache avoids unrelated remote downloads. Diagnose actual failures before source changes. Actual remote full Edge first8 pass but ninth hits existing20/minute authentication bucket before VPN flow. Confirmed fixture interference: give final certificate test a fresh real61s authentication window and100s bounded test budget, without changing application limits or assertions.
## Implementation Plan







### TASK-2: Publish persistent startup secret atomically
Covers: REQ-2
Gate Status: READY
Files:
- manager/maskproxy_manager/settings.py
- manager/maskproxy_manager/private_files.py
- manager/control/tests/test_private_files.py
- docs/security.md
- docs/stability.md

Execution Details:
- Move persistent-key filesystem mechanics to standalone stdlib module usable during settings import. Write owner-only temporary file, flush/fsync, atomically link final path without overwrite, clean temporary path, and sync directory on POSIX.
- Preserve configured environment override and valid existing key. Reject invalid empty short oversized non-UTF8 non-regular or symlink existing files with explicit restore/configure guidance; never silently rotate existing keys.
- Add real filesystem and concurrent process creation, simulated ENOSPC/publish failure and retry/no partial publication tests on Windows/Linux; document recovery and precise validation.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected manager/maskproxy_manager/settings.py load_secret_key callers and startup, control/pki.py and node journal publication, runtime/tests and current actual persistent paths.
- Assumption Handling: Verify injected ENOSPC reproduced final empty file and later empty return; valid existing generated64-character keys must persist. Hardlink support required for atomic no-overwrite publication on supported NTFS/Linux filesystems, unsupported filesystem fails clearly.
- Scope Boundary: Verify TASK-2 REQ-2 MB-2 only; no actual key reset no account data changes no new auth design and AGENTS unchanged.
- Real Path / Mock Policy: Verify actual private temp files and concurrent Python processes; injected I/O failure is fixture-only and must leave no final file, not claim host disk was filled.
- Regression Surface: Verify valid legacy file/environment precedence startup system tests and whole business suite, both POSIX and Windows semantics.
- Security/Safety Notes: Verify owner-only new files no secret contents logged no symlink follow no silent rotation and no writes to real instance secrets during tests.
- Shortcut Risk Check: Verify not merely accepting empty keys or overwriting corrupt existing secrets; failure must preserve diagnosis and valid history.
- Reviewer Must Verify: Verify Implementation Quality Contract acceptance matrix real atomic publication race/error cleanup and obvious smaller simpler lower-risk alternative.

Done Criteria:
- Failed first write never publishes a partial persistent key; recovery retry succeeds. Concurrent creators return identical full key.
- Valid old key and environment override unchanged; corrupt or non-regular old paths refused without overwriting bytes.
- Meaningful tests Windows/Linux plus Ruff/migration checks pass and documentation names actual boundaries.

Planned Verification:
- real-product-path: Real files and parallel fresh Python processes on Windows and actual test server, settings helper/environment behavior and whole manager suite.
- fixture-only: Injected fsync or link ENOSPC/permission errors without filling host disk.
- source-only: Ruff format migration drift; no API/schema changes.
- manual-inspection: Check no key output and valid persistent state preserved.

### TASK-3: Validate bounded strict UTF8 JSON consistently
Covers: REQ-3
Gate Status: READY
Files:
- manager/control/security.py
- manager/control/openvpn_views.py
- manager/control/vpn_views.py
- manager/control/tests/test_json.py
- api/openapi.yaml
- docs/security.md
- docs/stability.md

Execution Details:
- Replace three json.loads boundaries with one strict object decoder after existing byte limits; reject invalid Unicode scalar keys/values nonfinite numbers and excessive nesting with400 invalid_json.
- Preserve genuine Unicode credentials finite values domain schemas node auth-before-parse and8KiB/256KiB caps; add actual HTTP negative/no-write and positive Unicode tests.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected security.body password/name encoders, node sync views and account/commerce tests plus OpenAPI request contract.
- Assumption Handling: Verify actual lone-surrogate register500 and rawNaN registration accepted; deep nesting behavior is runtime-dependent and bounded decoder prevents platform-specific failures without claiming all depths were500.
- Scope Boundary: Verify TASK-3 REQ-3 only no business or schema field changes; JSON UTF8 and finite values are existing interoperability boundary.
- Real Path / Mock Policy: Verify actual Django HTTP public/authenticated/trusted-node paths and mutation absence; no fake success response.
- Regression Surface: Verify original account commerce OpenVPN Proxy node tests and valid Unicode password roundtrip, payload limits unchanged.
- Security/Safety Notes: Verify invalid content not echoed or persisted and node token authorization before larger parsing.
- Shortcut Risk Check: Verify shared decoder really used by both custom node streams; do not only catch password exception while invalid keys still reach persistence.
- Reviewer Must Verify: Verify Implementation Quality Contract strict decode acceptance counters, byte/nesting bounds and obvious smaller lower-risk alternative.

Done Criteria:
- Invalid Unicode/nonfinite/non-object/malformed/deep input gives structured400 without writes or500; limits give413.
- Valid Unicode and all existing product flows work; actual node stream paths verified and contract updated.

Planned Verification:
- real-product-path: Actual HTTP tests and complete manager suite on both platforms with live isolated server boundary probe.
- source-only: Ruff format OpenAPI migration drift and valid client regression.
- fixture-only: Malformed/deep byte payloads target parser limits without network attack.

### TASK-4: Isolate Proxy process from management secrets
Covers: REQ-4
Gate Status: READY
Files:
- scripts/configure_nodes.py
- scripts/configure_nodes_test.py
- deploy/maskproxy-proxy.service
- docs/deployment.md
- docs/security.md
- docs/stability.md

Execution Details:
- Require explicit distinct nonroot --proxy-user with --service-user production generation, validate before writing; proxy.json owner is proxy UID and management group traverses root-owned0750 config folder.
- Proxy systemd uses dedicated maskproxy-proxy UID with config traversal group; manager CA/data remain manager0700, root OpenVPN files unchanged. Local no-service-user development preserved.
- Update generator tests to exercise actual nonroot cross-UID reading allowed proxy config and denied CA/data, reject missing/root/same/unknown UID before output, document existing deployment owner migration and explicit account setup.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected deploy manager/Proxy units same UID, generator chown service user and pki private reader, root configuration tests and actual Linux process permissions.
- Assumption Handling: Verify read-only mount does not stop same-UID reading; separate process credentials enforce filesystem boundary without new application API.
- Scope Boundary: Verify TASK-4 REQ-4 only service accounts/config ownership tests and docs; no real host credential rotation or unrelated service changes.
- Real Path / Mock Policy: Verify actual Linux subprocess UID/group read permission checks; Windows skips POSIX-only tests explicitly, real units later MB-3.
- Regression Surface: Verify proxy config0600 readable by intended UID root VPN files preserved manager signing owner unchanged and local developer mode still works.
- Security/Safety Notes: Verify never print CA/key/token and never change existing user data; refuse overwrite and same/root service identities before writes.
- Shortcut Risk Check: Verify no chmod world-readable workaround or giving proxy management data access via group; preserve directory700.
- Reviewer Must Verify: Verify Implementation Quality Contract Unix traversal/key permissions tests actual service template mapping and obvious smaller lower-risk alternative.

Done Criteria:
- Generated production files work with distinct service identities; actual proxy UID can read its config and cannot read CA/data.
- Invalid identity combinations fail before output and local development compatibility remains; docs/systemd/tests consistent.

Planned Verification:
- real-product-path: Real root generator and cross-UID subprocess checks on test server, local Windows baseline generation and existing config tests.
- source-only: Ruff format and service syntax validation; real installed service validation deferred MB-3.
- manual-inspection: Review no private key relocation and documented owner migration.

### TASK-5: Enforce private control origins and bounded responses
Covers: REQ-5
Gate Status: READY
Files:
- nodes/node_http.py
- nodes/test_http.py
- nodes/openvpn/control.py
- nodes/wireguard/agent.py
- backend/src/proxy_node.cpp
- tests/proxy_test.py
- scripts/check.ps1
- scripts/check.sh
- docs/openvpn.md
- docs/proxy.md
- docs/security.md
- docs/stability.md

Execution Details:
- Share a standalone stdlib node HTTP transport with structural origin validation, proper localhost/IPv6-loopback support, no userinfo path query fragment control characters or plaintext remote origin; retain default verified HTTPS. Reject invalid private header tokens without echo.
- Disable HTTP redirects so private bearer never follows to another origin; preserve bounded direct request bytes1MiB and add body-transfer deadline using incremental reads. Use same helper in retained legacy adapter without changing journaling/settlement.
- Enforce C++ private loopback HTTP origin validation before client creation, explicit64KiB control-response cap follow-location false and total request timeout using pinned httplib API.
- Add real fake-origin no-leak positive/negative URL oversize/slow response tests plus C++ native rejection/forwarding tests. Wire standalone node tests into both check scripts and document transport boundaries.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected nodes/openvpn/control.py Manager call, retained wireguard/agent.py urllib calls, generator URL regex, proxy_node.cpp Config Control, pinned httplib header APIs and proxy acceptance harness.
- Assumption Handling: Verify actual baseline localhost mismatch prefix-userinfo acceptance and two local HTTP servers show302 forwards Authorization; no real credentials/external origin used. Existing response limits and socket timeouts are not a claim of every header transfer absolute deadline.
- Scope Boundary: Verify TASK-5 REQ-5 private control transport only; preserve node paths grant/session retry semantics root trust and public ingress policy.
- Real Path / Mock Policy: Verify actual HTTP servers with fake tokens and native C++/OpenVPN paths; fake manager response cases are transport fixtures, not claim of valid business enforcement.
- Regression Surface: Verify default127 origin localhost IPv6 syntax verified HTTPS configuration retained, C++ full Proxy tests and14 native OpenVPN plus retained legacy targeted validation on Linux.
- Security/Safety Notes: Verify no cross-origin bearer/header injection no TLS verification bypass no token logging and no host route/firewall changes in tests.
- Shortcut Risk Check: Verify not string prefix matching or allowing arbitrary redirect as success; cap responses before parsing and preserve fail-closed behavior.
- Reviewer Must Verify: Verify Implementation Quality Contract origin parsing no-leak tests timeout/body boundaries and obvious smaller simpler lower-risk alternative.

Done Criteria:
- Valid configured localhost works; invalid authority/plaintext remote rejected before network. Different-origin redirect target receives no request/bearer.
- Oversized control response is bounded and rejected, slow body cannot progress forever; normal client operations and journaling preserved.
- Standalone transport tests both platforms native forwarding regression C++ strict/lint/format checks pass and boundaries documented.

Planned Verification:
- real-product-path: Actual local HTTP origin/redirect/slow/size tests Windows/Linux, native C++ Proxy and actual OpenVPN plus retained legacy regression using isolated namespaces.
- fixture-only: Fake control responses and tokens do not substitute for real manager packet tests.
- source-only: C++ strict build clang-format Ruff formatting checks and valid endpoint examples.
- manual-inspection: Review default TLS validation preserved and no secrets in logs or snapshots.

### TASK-6: Accept concurrent traffic device and settlement invariants
Covers: REQ-6
Gate Status: READY
Files:
- tests/accounting_test.py
- scripts/check.ps1
- scripts/check.sh
- docs/development.md
- docs/stability.md

Execution Details:
- Add persistent-product-test real Waitress subprocess acceptance with private temporary SQLite PKI and barrier-concurrent public/node HTTP requests. Use actual signed CSR and certificate issuance for OpenVPN lease cases.
- Cover order create/activation/cancellation atomicity, device and Proxy source limits, shared exact budget and partial tail, same-event and same-sync retries, invalid settlement rollback and old-epoch lease isolation. Independently reconcile counter directions with UsageEvent and active lease sums.
- Wire both check scripts and document actual commands and evidence. Do not change accounting behavior speculatively; record and separately repair reproduced violations.

Implementation Quality Contract:
- Existing Pattern Evidence: Inspected tests/proxy_test.py actual subprocess harness, manager settings IMMEDIATE WAL timeout, commerce/node/OpenVPN/vpn services, node_views session checks, models constraints and serial tests.
- Assumption Handling: Existing serial tests do not prove HTTP race behavior; actual native packet tests stay separate. Isolated fixture identities are not production accounts.
- Scope Boundary: TASK-6 REQ-6 acceptance tests scripts docs only; no payment policy account reset or new API.
- Real Path / Mock Policy: Actual HTTP service and on-disk SQLite with independent connections, no mocked accounting or shared in-memory threaded test fixture.
- Regression Surface: Existing control.tests native protocols and browser remain applicable; tests clean child processes and temporary private files.
- Security/Safety Notes: Never use real secrets data CA or host routing. Bind loopback, use private random test credentials and unique temp root; API errors and invalid mutations asserted without echoing secrets.
- Shortcut Risk Check: Verify no placeholder or mock success substitutes for real concurrent requests, no skipped failed assertions and no unsupported completion claims. Exact directional event sums and lease amounts must reconcile persisted counters rather than only the presentation projection.
- Reviewer Must Verify: Check requirement acceptance matrix, event/grant reconciliation race oracles and smaller simpler alternatives; independent source/assurance evidence kept distinct from parent execution.

Done Criteria:
- Independent reconciliation holds after concurrent order/debit/lease/device scenarios with expected structured errors and no partial writes.
- Same-request retry credits once, separate accounts/credentials cannot bypass caps, invalid settlement rolls back, old-cycle lease history does not debit new allowance.
- Tests run on local Windows and actual Linux and are included in both unified checks; docs state boundaries honestly.

Planned Verification:
- real-product-path: Actual Waitress public/private API concurrency and persisted event/lease reconciliation on local Windows and actual Linux.
- fixture-only: Isolated seeded accounts private PKI time/expiry pressure; no public-domain or production-size claim.
- source-only: Ruff format/check and check-script integration; existing build/frontend/native checks retained.
- manual-inspection: Independent scoped accounting audit and tests oracle review, no source behavior change without reproduction.

### TASK-7: Make device deletion atomic with certificate issuance
Covers: REQ-7
Gate Status: READY
Files:
- manager/control/views.py
- manager/control/tests/test_device_race.py
- tests/accounting_test.py
- docs/stability.md

Execution Details:
- Keep physical no-certificate device deletion inside the existing transaction and return within the device branch; preserve archival revocation when history exists and existing credential deletion semantics.
- Add deterministic real file-database concurrency scheduling at the actual physical DELETE and real CSR/profile endpoint. Check either deletion wins with profile404 or signing wins then DELETE archives/revokes, never500 or orphaned active certificate.
- Extend actual Waitress concurrent profile/delete acceptance and preserve rollback, foreign ownership and history. Classify scheduler hook fixture-only and real endpoint/database behavior separately.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected manager/control/views.py delete_resource, manager/control/openvpn_service.py issue_certificate/profile and manager/control/models.py protected FKs, plus independent device-delete-race.py actual reproduction.
- Assumption Handling: Confirmed baseline DELETE500 after real profile200 when deletion is paused outside atomic; no claim of a budget defect from this lifecycle error.
- Scope Boundary: Verify TASK-7 REQ-7 file scope only; reject out-of-scope schema authorization quota or certificate policy changes.
- Real Path / Mock Policy: Verify real-product-path Django endpoints fileSQLite real CA and CSR; fixture-only scheduling hooks do not mock API results. Actual Waitress race is additional product evidence.
- Regression Surface: Existing OpenVPN account device ownership archive limits and native revoked certificate tests plus control suite.
- Security/Safety Notes: Verify private temporary DB/PKI only, no secrets logged and no destructive production mutation, retain certificate/audit history and deny deleted identity.
- Shortcut Risk Check: Verify no blanket exception swallowing, success placeholders or skipped race assertions. Both ordering outcomes must retain intended semantics.
- Reviewer Must Verify: Verify acceptance matrix transaction boundary and meaningful negative baseline, independent review and obvious smaller safer alternative.

Done Criteria:
- No-certificate deletion stays atomic through physical removal; competing issuance cannot produce500 or leave active deleted identity.
- Certificate-first deletion archives and revokes and delete-first profile returns404; ownership and quota semantics preserved.
- Focused concurrency, complete business and actual HTTP tests pass on Windows and Linux.

Planned Verification:
- real-product-path: Actual HTTP profile/delete concurrency plus both orderings on temporary fileSQLite real PKI and full business suites.
- fixture-only: Deterministic thread scheduler exposes the formerly unprotected window, no mocked success or production files.
- source-only: Ruff format migration drift; no schema/API change.

### TASK-8: Accept isolated native Linux systemd deployment
Covers: REQ-8
Gate Status: READY
Files:
- docs/deployment.md
- docs/stability.md

Execution Details:
- Use authorized test host with unique source/config/state/unit names, distinct nonroot management and Proxy UIDs, private CA/data and generated config. Reuse verified dependencies, preserve original instance and existing containers.
- Install mapped versions of existing templates without enabling boot; start actual manager Proxy and OpenVPN and inspect readiness privilege boundaries logs and packet flow. Disposable client/echo namespace network must not change host default route or flush firewall.
- Record any actual service/firewall failure as evidence and return to scoped repair. Test finite restart behavior and state retention; larger load and backup/restore remain MB-4.
- Keep secrets in memory or owner-only test state, record resource/container/firewall before-after without credential contents. Stop disposable ingress after acceptance. Windows remote SSH/WinRM evidence remains explicit if unavailable.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected deploy/maskproxy-manager.service deploy/maskproxy-proxy.service deploy/maskproxy-openvpn.service scripts/configure_nodes.py nodes/wireguard/firewall.py and docs/deployment.md; actual Linux has systemd nft OpenVPN C++ and16 containers, no MaskProxy units.
- Assumption Handling: Template syntax is not actual service readiness; root native network tests do not prove restricted units or Docker-forward policy compatibility.
- Scope Boundary: TASK-8 REQ-8 isolated test services and documentation only; no public ingress domain payment boot enable or unrelated container data changes.
- Real Path / Mock Policy: Actual systemd accounts processes and packet clients, distinguish explicit test-only private target permission from production defaults.
- Regression Surface: Existing native tests and generated config permissions, control runtime heartbeats and budget enforcement.
- Security/Safety Notes: No real instance account reset, no secret logs, no host routing or global firewall flush, audit every owned object before cleanup and preserve other workloads.
- Shortcut Risk Check: Verify no fixture-only template syntax or claimed remote Windows success substitutes for real observed units and packets; record failures honestly.
- Reviewer Must Verify: Verify acceptance evidence privilege isolation Docker/container preservation and smaller safer deployment mapping versus overwriting existing instance.

Done Criteria:
- Mapped installed services run under intended identities with actual fresh capabilities and real packets, persistent test state retained on restart.
- Other containers and unrelated routes/firewall remain intact; any coexistence issue fixed and tested or explicitly blocked.
- Docs record actual commands boundaries and stopped/disabled disposable service state without secrets.

Planned Verification:
- real-product-path: Actual Linux systemd readiness and identities generated PKI/config and standard OpenVPN/Proxy real packet tests.
- source-only: Unit syntax and mapped template/source parity, file ownership and unchanged default-route checks.
- manual-inspection: Compare existing container IDs/status and measured resources before-after; separate actual results from unavailable remote Windows.

### TASK-9: Measure finite mixed stability faults and fenced recovery
Covers: REQ-9
Gate Status: READY
Files:
- docs/stability.md
- docs/deployment.md
- docs/acceptance.md

Execution Details:
- Extend task-evidence-only service acceptance driver to run actual isolated systemd units with CONNECT SOCKS5 and encrypted VPN traffic for300s, sampling RSS file descriptors threads ledger/event rows and elapsed time. Independently verify positive measured bytes for each protocol and exact current-epoch conservation in one read-only SQL snapshot.
- With exact owned Docker allowances still present, exhaust real shared quota and prove both protocols stop then original configuration resumes after administrator renewal preserving usage. Verify timed permits expire with stopped control or paused Agent, host isolation and recovery; crash actual units and observe systemd recovery without invented success.
- Quiesce data nodes before actual SQLite online backup; stop management before restoring that private snapshot, preserve CA/secret and known journal fence, verify identities balances snapshot boundary and original client configuration after restart. State the tested restore point and RPO limitation.
- Stop disabled test units and remove only owned rules/table/interfaces/namespaces/processes/private client context, compare original containers default route and unrelated firewall. Update current acceptance docs and retain honest remote Windows/public/long-run gaps.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected nodes/openvpn/agent.py freeze pending journal restart logic, nodes/wireguard/firewall.py permit/quota and deploy templates plus docs/deployment.md restore policy, actual TASK-8 service and Docker A/B evidence.
- Assumption Handling: Verify finite measured load is not production-scale or proof of no bugs. Mixed aggregate bytes do not prove both protocols; require separate committed events. A quiesced snapshot is not a zero-loss live disaster recovery guarantee.
- Scope Boundary: Verify TASK-9 REQ-9 docs and ignored task-evidence-only runtime scripts only; source defects require a new focused repair scope. No production mutation or public ingress feature.
- Real Path / Mock Policy: Verify real-product-path actual systemd clients and on-disk state. Fixture-only private test identities/networks/target routes and scheduled faults are explicit, no mock success or replacing product enforcement.
- Regression Surface: Verify prior native and concurrent suites remain applicable; final Windows full gate and actual Linux business/network evidence retained.
- Security/Safety Notes: Verify no secrets logged, no host disk-fill no unrelated data deletion, no default route/policy change or global firewall flush. Resolve exact owned target paths before cleanup and stop data plane before restore.
- Shortcut Risk Check: Verify no unsupported completion from short healthy probes or skipped failure assertions; record exact300s elapsed measured resources actual refusals/recoveries and owned cleanup equality.
- Reviewer Must Verify: Verify acceptance matrix fault/quota/restore oracles per-protocol conservation intended RPO boundary and obvious smaller safer alternative than production stress.

Done Criteria:
- 300s actual mixed protocol run completes without unexpected errors, separate measured protocol events conserve shared budget, resource observations stay within stated finite test bounds.
- Hard quota/expired permit/host isolation deny under exact downstream host allowances; control and process faults recover with original identities and usage preserved.
- Private quiesced snapshot restores with full integrity and known identities/ledger, stale data permissions fenced, original client works and all owned runtime ingress/resources removed without disturbing other workloads.
- Current docs report counts duration failures corrected boundaries and unavailable remote Windows honestly; no unverified production claim.

Planned Verification:
- real-product-path: Actual Linux mixed standard clients quota denial renewal pause/stop/kill systemd recovery and online backup/offline restore with independent SQL reconciliation.
- fixture-only: Isolated test users CA network targets scheduled faults and quiesced snapshot, no real instance mutation.
- source-only: Final local Windows full check and unit/config source parity, documentation consistency.
- manual-inspection: Independent scoped script/oracle review and before-after containers route firewall/process resource comparison.

### TASK-10: Accept the actual recovered Windows test host
Covers: REQ-10
Gate Status: READY
Files:
- docs/stability.md
- docs/acceptance.md
- web/tests/vpn.spec.ts

Execution Details:
- Create only a fresh dedicated current-user QA path after verifying absent. Install checksum/signature verified official Python into private target without PATH launcher association or shortcuts; copy matching portable Node25 and locked Windows frontend dependencies from the already tested workspace. Keep requirements/lock bytes unchanged and install Python from local verified wheels when available.
- Transfer source-only snapshot excluding real data/secrets and build matching static Release C++ binaries locally, then execute core and actual API runtime tests on remote Windows. Do not claim that local compilation is remote compilation.
- Run actual remote Django business, transport and concurrent accounting, config/contract/Ruff/migration, frontend type/lint/format/build and actual Edge browser suite with isolated test databases/PKI. Stop all created test processes and keep no public listener, preserve other user data/services.
- Document versions actual counts platform skips and any repair evidence; new product defects return to scoped repair rather than weakening tests or claiming local results as remote.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected README.md manager/requirements-dev.txt scripts/check.ps1 web/package.json web/playwright.config.ts tests/accounting_test.py and actual remote inventory with Edge but no usable Python/Node/compiler.
- Assumption Handling: Verify known-host SSH now works after user retry; earlier inaccessible conclusion withdrawn. Portable dependencies are Windowsx64 like local runtime, no Linux binaries copied. Compiler absence remains a build-location boundary.
- Scope Boundary: Verify TASK-10 REQ-10 ignored task-evidence scripts/artifacts remote private QA setup, docs and web/tests/vpn.spec.ts fixture pacing only; no production data admin reset or global PATH/security changes.
- Real Path / Mock Policy: Verify real-product-path actual remote native executable HTTP Django SQLite PKI and Edge flows. Fixture-only seeded private identities and copied dependency caches do not replace actual remote execution.
- Regression Surface: Verify full existing business/HTTP/frontend gates and native core/API runtime; all source versions fixed and root data paths isolated.
- Security/Safety Notes: Verify host keys and runtime checksums/signature, no credentials in files/logs/argv, no destructive unrelated cleanup, background Start-Process hidden, no existing project overwrite.
- Shortcut Risk Check: Verify no skipped failures unsupported remote-build claim or local-only substitute; command exit and relevant test counts required and child process cleanup checked.
- Reviewer Must Verify: Verify acceptance matrix runtime isolation supply-chain identity source parity actual remote results and smaller safer alternative to system-wide compiler/tool installation.

Done Criteria:
- Actual Windows machine completes meaningful core/API business/transport/accounting/frontend/browser checks with exact documented skips/errors and source parity.
- Runtime installed/copied only under intended QA paths with no global PATH/launcher changes; other user data/services retained and no test listener remains.
- Documents replace obsolete unavailable status with actual results and distinguish remote runtime from local static build, keeping Linux-only packet boundaries explicit.

Planned Verification:
- real-product-path: Actual remote Windows native core/API HTTP business transport/concurrent ledger and Edge flows.
- fixture-only: Private test data/PKI and user-space portable tooling; no real account/secret use beyond SSH authentication.
- source-only: Official installer SHA256/AuthentiCode, local static Release build and remote source/lock hashes, Ruff/type/lint/format/build and migration/contract.
- manual-inspection: Remote process/listener before-after and private path inventory; no production or Linux packet claim.
