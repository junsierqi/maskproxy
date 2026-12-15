# Idea
## Original Idea

Deliver the user-authorized complete usable self-hosted VPN and Proxy version: Python management, Vue website/user/admin UI, C++20 actual Proxy, mature WireGuard, packages and shared quota with cutoff/renewal, device binding limits, repeatable startup and verified documented development controls. Preserve AGENTS.md. Online payment gateway explicitly deferred; administrator authorization activates orders without claiming paid status. Continue item-by-item without interruption.
## Requirements































- REQ-1: Default startup website repair accepted TASK-1.
- REQ-2: Python management migration accepted TASK-2.
- REQ-3: Plans orders manual authorization and shared entitlement accepted TASK-3.
- REQ-4: Real C++20 authenticated Proxy accepted TASK-4.
- REQ-5: Actual WireGuard and shared reservations/cutoff/recovery/device binding cap accepted TASK-5.
- REQ-6: MB-5 complete runtime visibility, startup/deployment controls and final usable-version integration.

## Intake Gate
- Understanding: Finish the authorized usable self-hosted version after both real protocol milestones; retain one-account shared quota and device limits, online payment remains deferred.
- Assumptions: Local/self-hosted software delivery; no public server/domain or payment credentials provided and no public deployment requested. Provide private configuration generation and deployment templates, not invented external availability.
- Acceptance Criteria: Real node heartbeat/applied-policy state drives health/endpoints; stale/missing nodes show unavailable. User sees real quota/device cap/endpoints; admin can manage plans/orders/users. Repeatable setup retains data/secrets. Unified Windows/Linux checks and CI exercise Python manager and real Linux data planes. Old open frontend can load prior assets across rebuild. Final actual browser/protocol checks pass and docs match limits.
- Need Confirmation: no
- Confirmation Reason: User authorized continuous completion and reaffirmed device limits; implementation/startup decisions remain within existing scope. Online payment explicitly excluded.

## Controlled Exploration
- Exploration Needed: yes
- Exploration Mode: option-comparison
- Trigger: Both data planes pass actual traffic tests, but health still hardcoded false, UI foundation labels are stale, startup/checks/CI still favor old C++ manager and deployment bootstrap is absent.
- Constraints: Preserve existing accounts and AGENTS.md, no default passwords or fake online/payments, bounded fail-closed policies, no public deployment, no private keys in frontend network calls.
- Planned Scope:
  - Required Now: TASK-6 REQ-6 MB-5 truthful node readiness/endpoints, quota/device UX, private setup and deployment templates, retained static assets and final integration.
  - Deferred: Online payment gateway, public hosting/domain/certificate provisioning, production-scale benchmarking and independent security review.
  - What READY Will Cover: TASK-6 only; TASK-1 through TASK-5 remain accepted milestones.
- Options Considered:
  - Option A: Integrate the verified components using authenticated heartbeats and applied-policy acknowledgements, bounded config generation and existing single-instance architecture.
    - Hypothesis: Provides a usable documented version without adding a distributed platform.
    - Fit to user goal: Website/control/admin plus actual VPN/Proxy, account/device/quota management and concrete startup.
    - Cost: Small status migration, API/UI integration, setup/check/deployment scripts and real regression.
    - Risk: A heartbeat might falsely imply policy applied; require fresh changed VPN applied-request acknowledgement, not just sync contact.
    - Verification path: Stale/invalid/duplicate acknowledgement tests, real node readiness changes, browser and actual protocol regression, live8080 entrypoints and retained-asset checks.
    - Rejection condition: Any missing node appears available, private config is overwritten, prior data reset, or final tests depend on fake traffic.
  - Option B: New orchestrator, online billing or multi-node distributed control.
    - Hypothesis: Future scale features.
    - Fit to user goal: Unnecessary for this period and payment is explicitly deferred.
    - Cost: Adds unrelated operational dependencies and external decisions.
    - Risk: Delays verified delivery and inflates scope.
    - Verification path: Requires separate confirmed future requirements.
    - Rejection condition: Beyond the current authorized usable-version scope.
- Decision:
  - Chosen option: Option A using existing Python/Vue/C++/WireGuard boundaries and truthful applied readiness.
  - Decision reason: Finish usable integration and documented controls after real data-plane proof, retain fail-closed budget and key semantics.
  - Rejected options: No new distributed orchestrator, fake online/payment state or public deployment.
  - Unverified items: Production throughput, external reachability/TLS infrastructure and independent security review remain explicit limits.
  - Decision adequacy:
    - Alternatives checked: Minimal verified integration versus new infrastructure and financial services.
    - Why selected path is better under current constraints: Fits the authorized period and runs in current local/Linux environments.
    - Not-proven-optimal boundary: Scale and automatic bandwidth borrowing require later benchmarks/product decisions.

## Task Classification
- Semantic impact: yes
- File changes: yes
- Execution tasks: yes
- Tracking required: yes
- Reason: Final integration spans node liveness, UI, startup/check controls and deployment documentation.

## Acceptance Matrix
| ID | User Goal Fit | Acceptance Examples | Counterexamples | Non-Goal Boundaries | Expected Path | Negative/Invalid Inputs | Boundary Cases | State/Persistence | Rollback/Cancellation | Error Reporting | Observability | Real Product Path | Validation Type |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| REQ-1 | Website routes | Default launch and assets200 | Invalid root rejected | No traffic in repair | Accepted TASK-1 | Startup fixtures | Arbitrary cwd | Data retained | Restore verified backup without resetting users | Startup error identifies missing frontend path | Startup log reports resolved database and web paths | Actual browser | real-product-path |
| REQ-2 | Python manager | Accounts migration roles | Foreign ownership rejected | No node in migration | Accepted TASK-2 | Host/input checks | Legacy hashes | SQLite preserves identities and hashed sessions | Atomic import | API codes | Runtime log reports resolved paths and errors | Actual browser/API | real-product-path |
| REQ-3 | Package lifecycle | Immutable orders activation quota renew | Duplicate activation no credit | No payment gateway | Accepted TASK-3 | Permissions/cancel | Expiry/overflow | Epoch/audit | Transaction | UI messages | UI shows used reserved and unconfirmed account budget | Actual commerce UI | real-product-path |
| REQ-4 | Real Proxy | CONNECT/SOCKS5 and exact budget | Revoke/disable/outage close | TCP only external TLS | Accepted TASK-4 | Auth/private targets | Partial final bytes | Receipts | Fail closed | Connection refusal | Real counters | Eight socket cases | real-product-path |
| REQ-5 | Actual VPN device cap | Encrypted packets quota renew binding cap restart | Stale permits drop/foreign keys reject | IPv4 data fixed rate split | Accepted TASK-5 | Keys/overspend/ownership | Unknown lease old epoch | Owner-only fsynced journal preserves lease recovery state | Frozen grants | Visible limits | IP counters | Seven namespace cases | real-product-path |
| REQ-6 | Complete usable integration | Fresh nodes/endpoints setup retained assets unified checks | Stale ack cannot fake readiness/config overwrite refused | No public hosting/payment/scale claim | Setup manager nodes UI | Bad token/config/credentials | Stale liveness/rebuild | Data/secrets retained | Backups/private files | Actionable errors | Heartbeats/applied ack | Real browser both protocols and live routes | real-product-path |
## Master Backlog
| ID | Original plan item | Candidate outcome |
|---|---|---|
| MB-1 | Plan 2: Python management migration | Preserve existing Vue API, account/session/resource behavior and legacy data while moving management to Django. |
| MB-2 | Plan 3: Plans, orders and quota lifecycle | Administrator-authorized activation, cumulative traffic and validity, renewal and expiry; no online payment gateway in this period. |
| MB-3 | Plan 4: Real C++ Proxy engine | Real HTTP CONNECT and SOCKS5, authenticated users, metering, rate limits and quota exhaustion enforcement. |
| MB-4 | Plan 5: WireGuard VPN | Real Linux WireGuard provisioning and traffic enforcement sharing account entitlement with Proxy. |
| MB-5 | Plan 6: Complete usable-version acceptance | Real multi-protocol exhaustion, isolation, recovery, restart, deployment scripts, documentation and user-visible entrypoints. |
## Design






# Final integration design
- Add single ProxyNode liveness/advertised endpoint record and private heartbeat from the bound C++ listener. Public health reports fresh contact, not throughput/external reachability.
- VPN sync contact alone is not ready: Agent includes last successfully applied sync request ID; management refreshes readiness only for a new matching recent receipt. Failed kernel install or replayed old acknowledgement cannot keep it ready. Retain registered keys separate from packet grants.
- Keep account/role/ownership truth server-side, expose device/bound counts and current plan caps, enforce lower credential cap on node admission. Reconcile expired VPN reservations during quota access.
- Generate private local node/environment files with explicit endpoint/egress, no overwrite/default password. Provide Linux systemd examples with separate unprivileged management/Proxy and privileged network adapter. No external deployment performed.
- Python management becomes default development/browser/CI backend; preserve optional C++ compatibility tests. Use one explicit Python Ruff config and pinned development contract validator.
- Keep prior Vite assets on rebuild; no index caching. Document retention and atomic deployment order rather than silently removing files used by open clients.
- Validate source plus real protocols and browser; preserve live database with online backup and migrations. Node readiness, binding cap and shared quota are actual behaviors, not mocked page metrics.
## Implementation Plan































































































































































































































































































































































































































































































































































































































































































































































































Gate Status: READY

### TASK-1: Repair default web startup and verify the live site
Status: pending
Requirements: REQ-1

Files:
- backend/include/maskproxy/server.hpp
- backend/src/main.cpp
- backend/src/server.cpp
- backend/CMakeLists.txt
- tests/api_test.py
- web/playwright.config.ts
- README.md
- docs/architecture.md
- docs/development.md
- docs/acceptance.md

Execution Details:
- Resolve and validate web roots during startup; expose explicit API-only mode and absolute configuration paths in startup output.
- Add subprocess regression tests for packaged defaults, arbitrary cwd and invalid explicit roots; remove explicit web-root from browser server configuration to cover the default launch path.
- Preserve and restart the existing 8080 service against its original database; verify HTML, JS assets and browser flows; update development and acceptance documentation.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify evidence: Source evidence in main.cpp, Config.web_root and server.cpp shows cwd-relative lookup and silent missing-directory handling.
- Assumption Handling: Verify current port owner, asset existence, database path and row counts before restarting; do not assume a new DB is equivalent.
- Scope Boundary: Limit scope to TASK-1 REQ-1 file list; defer quota implementation and language changes.
- Real Path / Mock Policy: real-product-path live 8080 and actual Edge browser; fixture-only packaged HTML regressions do not substitute for actual frontend verification.
- Regression Surface: CTest API account tests, launch-path tests, browser suite with default root and actual localhost asset requests.
- Security/Safety Notes: Verify evidence: Preserve secrets and existing database; no password reset, no destructive file cleanup; stop only the identified process after backup.
- Shortcut Risk Check: Verify evidence: Do not mask missing assets with empty HTML, use a different database silently or claim explicit-root tests cover default startup.
- Reviewer Must Verify: Verify test evidence for launch variants, negative path errors, original data counts and actual frontend loading; compare obvious better alternatives before acceptance.

Done Criteria:
- Launch-path regressions and existing account tests pass; browser suite passes without explicit --web-root.
- Actual localhost 8080 homepage/login/console/admin and referenced assets return 200; prior DB row counts remain intact.
- Documentation explains deterministic discovery, API-only mode and the previously missed verification boundary.

Planned Verification:
- fixture-only: copied executable with minimal packaged assets from unrelated cwd and invalid explicit root checks.
- real-product-path: CTest management tests, real browser suite without --web-root, live 8080 requests and original database row counts.
- source-only: C++ format/build, Vue typecheck for Playwright configuration and updated documentation review.

### TASK-2: Migrate the management API to Python Django
Status: pending
Requirements: REQ-2
Master Backlog: MB-1

Files:
- manager/manage.py
- manager/requirements.txt
- manager/pyproject.toml
- manager/maskproxy_manager/__init__.py
- manager/maskproxy_manager/settings.py
- manager/maskproxy_manager/urls.py
- manager/maskproxy_manager/wsgi.py
- manager/control/__init__.py
- manager/control/apps.py
- manager/control/models.py
- manager/control/security.py
- manager/control/views.py
- manager/control/urls.py
- manager/control/migrations/__init__.py
- manager/control/migrations/0001_initial.py
- manager/control/management/__init__.py
- manager/control/management/commands/__init__.py
- manager/control/management/commands/serve.py
- manager/control/management/commands/bootstrap_admin.py
- manager/control/management/commands/import_legacy.py
- manager/control/tests/__init__.py
- manager/control/tests/test_accounts.py
- manager/control/tests/test_legacy.py
- manager/control/tests/test_web.py
- web/playwright.config.ts
- README.md
- CONTRIBUTING.md
- docs/architecture.md
- docs/development.md
- docs/acceptance.md
- docs/roadmap.md
- docs/decisions/0002-control-plane.md

Execution Details:
- Add Django project, user/session/resource models and migrations, compatible JSON account/admin endpoints and deterministic static file serving.
- Add Waitress serve, safe administrator bootstrap and read-only idempotent legacy import commands.
- Verify auth/ownership/disable and legacy hash/session compatibility, then point the real browser suite to Python and update architecture/development/decision docs.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify evidence: Inspected backend Store/schema and web/src/lib API/session interfaces; preserve the existing public contract and accepted startup fix.
- Assumption Handling: Verify imported data and password/token behavior with fixture source databases and real Python requests; do not infer success from a migration command alone.
- Scope Boundary: TASK-2 REQ-2 MB-1 file scope only; do not implement pending plans, payment or network protocols yet.
- Real Path / Mock Policy: real-product-path Django database and HTTP/browser paths; fixture-only legacy source data tests prove import transformations and source retention.
- Regression Surface: Existing four Edge scenarios, Django account/resource/admin tests, static route and legacy import tests.
- Security/Safety Notes: Verify evidence: Preserve source data and secrets, hash passwords and opaque tokens, no default credentials, custom mutation header and ownership checks.
- Shortcut Risk Check: Verify evidence: No in-memory demo user stores, no disabled authorization, no fake paid orders or network-online claims.
- Reviewer Must Verify: Verify test evidence for account and legacy compatibility, errors and ownership; check obvious better alternatives and outstanding production risks.

Done Criteria:
- Django management tests and existing real browser flows pass with Python backend and persistent SQLite.
- Import preserves legacy password verification, token hashes and owned resource IDs without changing the source database; conflicting import rolls back.
- Startup works from unrelated cwd with explicit data path, and docs explain the new stack and retained C++ node role.

Planned Verification:
- real-product-path: Django tests, subprocess Python HTTP checks and four existing Edge browser scenarios against Python.
- fixture-only: temporary C++ schema import, password transformation, session continuity and repeated/conflicting import tests.
- source-only: Ruff format/lint, Django system/migration checks, TypeScript validation and architecture documentation review.

### TASK-3: Implement plans, orders and account quota lifecycle
Status: pending
Requirements: REQ-3
Master Backlog: MB-2

Files:
- manager/control/models.py
- manager/control/commerce.py
- manager/control/commerce_views.py
- manager/control/urls.py
- manager/control/views.py
- manager/control/migrations/0002_commerce.py
- manager/control/tests/test_commerce.py
- web/src/lib/types.ts
- web/src/lib/api.ts
- web/src/lib/format.ts
- web/src/router.ts
- web/src/components/AppShell.vue
- web/src/views/PlansView.vue
- web/src/views/OrdersView.vue
- web/src/views/AdminPlansView.vue
- web/src/views/AdminOrdersView.vue
- web/src/views/AdminView.vue
- web/src/views/OverviewView.vue
- web/src/views/DevicesView.vue
- web/src/views/CredentialsView.vue
- web/src/style.css
- web/tests/commerce.spec.ts
- api/openapi.yaml
- docs/commerce.md
- docs/architecture.md
- docs/development.md
- docs/acceptance.md
- docs/roadmap.md
- README.md

Execution Details:
- Add versioned plan/order/entitlement/usage/audit models and transactional, idempotent business services.
- Add authenticated customer catalog/order/quota endpoints and administrator plan/order activation APIs with strict input and ownership checks.
- Add customer/admin Vue pages, real quota overview and dynamic record limits; document package renewal, billing bypass and later node boundary.
- Validate service boundaries, snapshots, expiry/exhaustion, double activation, cancellation and negative authorization, then real browser flows.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify source evidence in manager/control/models.py, views.py and Vue account/admin routes; use existing Django transactions, API errors and typed client.
- Assumption Handling: Verify quota/validity arithmetic, immutable snapshots and source-of-truth counters with explicit tests; show renewal semantics to users before order submission.
- Scope Boundary: Verify TASK-3 REQ-3 MB-2 file scope; no payment gateway or actual protocol traffic in this item.
- Real Path / Mock Policy: Verify real-product-path Django/API/browser persistence; test usage inputs exercise internal policy and do not claim actual packet metering.
- Regression Surface: Verify existing account/browser flows plus commerce transactions, duplicate requests, foreign access and expiry limits.
- Security/Safety Notes: Verify secret handling and scope, server-side roles, integer arithmetic, immutable audit and no user-controlled traffic debit endpoint.
- Shortcut Risk Check: Verify no fake payment claim, no double credit, no client-side-only authorization and no invented traffic totals.
- Reviewer Must Verify: Verify Implementation Quality Contract, acceptance counterexamples, documented renewal semantics, obvious better alternatives and later real-node proof boundary.

Done Criteria:
- Real customer/admin pages can create orders, activate once, view quota/expiry, renew and cancel pending orders with persistent state.
- Unit/API tests prove authorization, snapshot retention, idempotency and quota exhaustion/expiry behavior; prior account tests remain passing.
- API contract, documentation and actual Edge commerce scenarios match the implemented manual-authorization lifecycle.

Planned Verification:
- real-product-path: Django transaction/API tests, previous account suite and actual Edge plan/order/admin/renew/cancel scenarios.
- source-only: Ruff, migration/system checks, TypeScript/lint/build and OpenAPI validation.
- unverified: actual VPN/Proxy bytes and disconnect behavior are not accepted until their later owning items pass.

### TASK-4: Real authenticated C++ Proxy node
Status: pending
Requirements: REQ-4
Master Backlog: MB-3

Files:
- backend/CMakeLists.txt
- backend/src/proxy_main.cpp
- backend/src/proxy_node.cpp
- backend/include/maskproxy/proxy_node.hpp
- manager/control/models.py
- manager/control/node_views.py
- manager/control/node_service.py
- manager/control/urls.py
- manager/maskproxy_manager/settings.py
- manager/control/migrations/0003_node_accounting.py
- manager/control/tests/test_node.py
- tests/proxy_test.py
- docs/proxy.md
- docs/architecture.md
- docs/acceptance.md
- api/openapi.yaml

Execution Details:
- Implement trusted node auth/check/debit API and persisted idempotent traffic receipts plus account rate schedule.
- Implement RAII Linux sockets, bounded worker admission, strict CONNECT and SOCKS5 parsers, DNS/address policy, timeouts and duplex relay.
- Test actual sockets for both protocols, bad/missing auth, shared budget exhaustion, renewal, revocation, disable, rate and control outage.
- Document setup, security boundary, accounting semantics and exact measured acceptance.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify models User ProxyCredential AccountEntitlement, security api_view and backend crypto/CMake; use transactions, hashed secrets, existing httplib/json.
- Assumption Handling: Verify Linux WSL runtime support and reject unsupported protocols; test loopback targets with explicit allow_private only.
- Scope Boundary: Verify REQ-4 MB-3 TASK-4; VPN remains required next item and payment is deferred.
- Real Path / Mock Policy: Verify real-product-path subprocess socket tests with real Django database and C++ executable; no mock forwarding.
- Regression Surface: Verify previous manager commerce suites and C++ core build; quota arithmetic and credential revocation tests.
- Security/Safety Notes: Verify RAII bounded workers timeouts strict auth address checks no logged credentials and fail closed.
- Shortcut Risk Check: Verify no quota overshoot, no user-controlled debit API, no fake online status or TLS claim.
- Reviewer Must Verify: Verify Implementation Quality Contract, exact byte counters, revoke/expiry/control outage cutoffs and obvious better alternative check.

Done Criteria:
- Real CONNECT and SOCKS5 traffic flows only with active credential and entitlement.
- Shared budget cannot be exceeded and renewal restores forwarding; disabled/revoked/expired and unavailable control terminate or refuse service.
- Source and actual tests pass with documented limits and no claim of production scale.

Planned Verification:
- real-product-path: actual Linux C++ node socket integration with Django control, persistence and negative enforcement paths.
- source-only: C++ strict build/format and Python Ruff/migrations/OpenAPI checks.
- unverified: high-volume performance and production TLS ingress remain explicit limits; VPN is next required item.

### TASK-5: Real WireGuard VPN with shared quota
Status: pending
Requirements: REQ-5
Master Backlog: MB-4

Files:
- manager/control/management/commands/serve.py
- manager/control/models.py
- manager/control/commerce.py
- manager/control/node_service.py
- manager/control/vpn_service.py
- manager/control/vpn_views.py
- manager/control/urls.py
- manager/control/views.py
- manager/control/migrations/0004_vpn_leases.py
- manager/control/tests/test_vpn.py
- nodes/wireguard/agent.py
- nodes/wireguard/firewall.py
- nodes/wireguard/test_firewall.py
- tests/vpn_test.py
- web/src/lib/types.ts
- web/src/lib/vpn.ts
- web/src/lib/format.ts
- web/src/views/DevicesView.vue
- web/src/views/PlansView.vue
- web/src/views/OverviewView.vue
- web/tests/vpn.spec.ts
- api/openapi.yaml
- docs/vpn.md
- docs/architecture.md
- docs/commerce.md
- docs/acceptance.md

Execution Details:
- Implement public-key peer provisioning, node configuration, transactional lease reservations/settlement and conservative unconfirmed accounting.
- Implement privileged Linux WireGuard adapter and owned nftables rules with quota/rate objects and expiring permits; handle restart and fail closed.
- Add browser local-key generation/config export with manual public-key fallback and no private-key server transmission.
- Verify actual encrypted namespace traffic, kernel budget, shared Proxy budget, lifecycle denial and user ownership.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify Device User AccountEntitlement and Proxy node policy plus official WireGuard quickstart and nftables stateful objects; reuse Django transactions and node authorization.
- Assumption Handling: Verify native WireGuard/nftables/netns probes and actual kernel rules, client key derivation and IPv4-only routing documented.
- Scope Boundary: Verify REQ-5 MB-4 TASK-5; payment deferred and complete deployment acceptance remains MB-5.
- Real Path / Mock Policy: Verify real-product-path namespaces with actual WireGuard encrypted transport and packets, no config-only substitute.
- Regression Surface: Verify existing management tests and actual Proxy shared budget with reservations; failed lease accounting and cross-user ownership.
- Security/Safety Notes: Verify client private keys local, owner-only server config, owned interface/table scope, short kernel TTL and no arbitrary shell interpolation.
- Shortcut Risk Check: Verify kernel hard budget instead of counter polling overshoot; distinguish unconfirmed budget from measured traffic.
- Reviewer Must Verify: Verify Implementation Quality Contract, accepted-byte quota semantics, key validation, restart/lease replay and obvious better alternative check.

Done Criteria:
- User can register own device public key and export usable client configuration; foreign device changes rejected and private key never reaches server.
- Actual WireGuard packets obey shared account quota, device/account lifecycle and kernel fail-closed permits; renewal restores allowed traffic.
- Rules affect only owned interface/table; failed reservations cannot be double spent or reported as measured upload/download.

Planned Verification:
- real-product-path: Django API/lease transactions, actual Linux isolated WireGuard traffic and browser key/config workflow.
- source-only: Python lint/format migrations frontend type/lint/build and OpenAPI.
- unverified: production throughput/public endpoint deployment and whole-period combined acceptance remain MB-5.

### TASK-6: Complete usable-version integration and delivery controls
Status: pending
Requirements: REQ-6
Master Backlog: MB-5

Files:
- web/src/views/AuthView.vue
- manager/maskproxy_manager/settings.py
- web/src/views/DevicesView.vue
- tests/proxy_test.py
- tests/vpn_test.py
- backend/src/proxy_node.cpp
- manager/manage.py
- manager/control/models.py
- manager/control/node_service.py
- manager/control/node_views.py
- manager/control/vpn_service.py
- manager/control/views.py
- manager/control/commerce_views.py
- manager/control/urls.py
- manager/control/migrations/0005_node_status.py
- manager/control/tests/test_runtime.py
- manager/control/tests/test_node.py
- manager/control/tests/test_vpn.py
- manager/requirements-dev.txt
- nodes/wireguard/agent.py
- scripts/configure_nodes.py
- scripts/validate_contract.py
- scripts/check.ps1
- scripts/check.sh
- .github/workflows/ci.yml
- deploy/maskproxy-manager.service
- deploy/maskproxy-proxy.service
- deploy/maskproxy-wireguard.service
- web/src/lib/types.ts
- web/src/lib/api.ts
- web/src/views/OverviewView.vue
- web/src/views/CredentialsView.vue
- web/src/views/AdminView.vue
- web/src/views/HomeView.vue
- web/src/components/AppShell.vue
- web/vite.config.ts
- web/playwright.config.ts
- web/tests/vpn.spec.ts
- web/tests/console.spec.ts
- api/openapi.yaml
- README.md
- CONTRIBUTING.md
- docs/architecture.md
- docs/development.md
- docs/security.md
- docs/deployment.md
- docs/proxy.md
- docs/vpn.md
- docs/acceptance.md
- docs/roadmap.md

Execution Details:
- Add authenticated C++ heartbeat and VPN applied-policy acknowledgement, status/endpoints API and tests for stale/malformed/replayed readiness.
- Update real user/admin device/quota/service views and remove outdated foundation-only claims; enforce current credential caps.
- Add no-overwrite private node setup, env-file startup and self-hosted service templates, unified Python/C++/frontend/API checks and CI.
- Preserve previous built assets, verify an already-open browser after rebuild, migrate/restart local manager with backup, then actual browser/Proxy/VPN and source checks.
- Record final architecture commands test evidence and explicit operational limits, reconcile all requirements and close the period.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify manager status hardcoded false, actual node socket/lease implementations, Vue guards, existing check scripts/CI and package/ownership contract.
- Assumption Handling: Verify liveness versus applied policy, bounded timing and configured endpoint without claiming external reachability; choose explicit private config paths and reject overwrite.
- Scope Boundary: Verify REQ-6 TASK-6 MB-5 only; preserve prior requirements and AGENTS.md. No payments, publication or invented production readiness.
- Real Path / Mock Policy: Verify real-product-path runtime/API/browser and actual Linux protocol tests; fixture registration in browser is labeled and cannot replace packets.
- Regression Surface: Verify prior account/commerce/protocol suites plus node readiness stale/ack cases, private setup no-overwrite, shared device/credential policy and old-page asset loading.
- Security/Safety Notes: Verify secret permissions/ownership no logging/default password, separate privileged agent, bounded body parsing, fresh acknowledgements and fail closed.
- Shortcut Risk Check: Verify no fake online state, no ignored failed checks, no reset data, no static simulated quota and no weakened packet assertions.
- Reviewer Must Verify: Verify Implementation Quality Contract, user-intent fit complete current period, all acceptance counterexamples, obvious better alternative check and documented unverified scale/external limits.

Done Criteria:
- User can identify website/control/admin and real available node endpoints, configure clients under active package, and manage binding limits/quota/renewal.
- Setup/check/deployment instructions match code and preserve data/secrets; default tests run Python and actual network checks remain explicit Linux.
- Final source, browser and real packet regressions pass, live8080 routes/assets work, prior clients survive rebuild and documentation is complete.

Planned Verification:
- real-product-path: node readiness API/liveness and setup commands, real browser flows, actual C++ sockets and WireGuard namespaces, local8080 HTTP/rendering and old-tab asset check.
- source-only: strict C++/Python/TypeScript lint format migrations OpenAPI build and CI configuration review.
- manual-inspection: screenshots and final documentation review.
- unverified: public domain/TLS provisioning, production-scale performance, long-term reliability and independent security review; not claimed.
