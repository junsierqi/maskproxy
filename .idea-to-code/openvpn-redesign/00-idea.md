# Idea

- Title: OpenVPN migration and unified device access with refined portal
- Slug: openvpn-redesign
- Created At (UTC): 2026-12-09T05:14:08+00:00

## Original Idea

User explicitly requests replace WireGuard with OpenVPN, per-device certificate, shared VPN Proxy quota and combined online device count; same device across protocols counts once, not each TCP connection. Redesign real website user console admin for simple professional operation with no placeholder copy. Preserve accounts quota and AGENTS, payment deferred. Related accepted delivery web-root-fix.

## Requirements







































- Target outcome: Replace WireGuard with native OpenVPN and improve the complete real user/admin website.
- Primary user: Subscriber and self-hosted operator.
- Main flow: Register, administrator-activate package, add device, create local key/CSR, download profile, connect VPN or device-bound Proxy, see shared quota and online devices.
- Success criteria: Unique active certificate per registered device; one VPN session per certificate; shared hard traffic allowance; separate VPN certificate-session and Proxy source-IP caps with explicit raw connection counts; responsive polished real UI.
- Non-goals: Payment gateway, public deployment, hardware attestation, custom native client, production scale claims.
- Constraints: Preserve AGENTS and existing accounts/order/quota history. Certificate files are copyable, no physical-device guarantee without secure client keys. Latest user decision: separate VPN and Proxy limits. Proxy counts concurrent source IPs, not physical devices or TCP streams; NAT/credential-sharing caveat disclosed. Agent authorized to choose a reasonable implementation.
- Unknowns: Platform client UX and public endpoint reachability require deployment validation.

## Intake Gate
- Understanding: User explicitly requests OpenVPN migration, separate VPN session and Proxy source-IP policy and professional usable website/admin redesign.
- Assumptions: Public-key CSR client local key generation; one logical Linux node, mature OpenVPN core, existing Python/Vue/C++ boundaries. Preserve old WireGuard sources only for historical tests until explicit retirement.
- Acceptance Criteria: Real OpenVPN encrypted packets obey shared quota and expiry; separate VPN/Proxy caps apply, duplicate VPN certificate rejected, VPN sessions Proxy source IPs and TCP streams visible; no fake data or placeholder copy; actual desktop/mobile browser and network tests pass.
- Need Confirmation: no
- Confirmation Reason: User authorized migration and redesign; latest user authorizes reasonable design after choosing separate VPN and Proxy source-IP caps; no new products or strict hardware identity. Routine reversible architecture decisions remain agent-owned.

## Controlled Exploration
- Exploration Needed: yes
- Exploration Mode: option-comparison
- Trigger: Change VPN identity and data-plane protocol while preserving a shared hard budget and introducing cross-protocol online device admission.
- Constraints: No polling-only quota, client keys remain local, no data reset, no automatic public deployment or payment.
- Planned Scope:
  - Required Now: MB-4 TASK-5 integrated deployment configuration documentation preserved local migration and final regression after accepted MB1-3.
  - Deferred: Hardware-bound keys, payments, native client apps, hosted infrastructure, performance benchmark.
  - What READY Will Cover: TASK-5 only: generator service/check/doc alignment and preserved local8080 migration and full verification.
- Options Considered:
  - Option A: CSR-based per-device signing with private local CA, mature OpenVPN plus owned nftables budgets and transactional device leases.
    - Hypothesis: Existing account quota/leases remain reusable without implementing VPN cryptography.
    - Fit to user goal: Works with standard OpenVPN clients and future integrated apps.
    - Cost: Certificate lifecycle, node adapter, shared admission and UI changes.
    - Risk: Copyable private keys and stale leases require explicit bounds and real failure tests.
    - Verification path: Cryptographic signature/CSR tests followed by real Linux encrypted sessions, packet budgets, mixed protocol slots and browser flows.
    - Rejection condition: Client secret reaches management, copied certificate opens simultaneous VPN sessions, or node failure leaves unlimited forwarding.
  - Option B: Run WireGuard with renamed UI or replace only profile download.
    - Hypothesis: Smaller code change.
    - Fit to user goal: Does not satisfy explicit OpenVPN request.
    - Cost: Low but incorrect.
    - Risk: Misleading behavior.
    - Verification path: Protocol handshake would disprove migration.
    - Rejection condition: Not OpenVPN on the wire.
- Decision:
  - Chosen option: Option A using mature OpenVPN and reusable account budget rules.
  - Decision reason: Satisfies requested protocol and standard clients while retaining proven business boundaries.
  - Rejected options: Cosmetic migration and periodic disconnect as hard quota.
  - Unverified items: Physical hardware identity, public deployment and high-throughput behavior.
  - Decision adequacy:
    - Alternatives checked: Reuse OpenVPN core and packet policy versus cosmetic migration or custom protocol.
    - Why selected path is better under current constraints: Preserves account data and avoids new cryptography while enabling real standard clients.
    - Not-proven-optimal boundary: DCO and OS-specific integrated-client behavior need separate validation.

## Task Classification
- Semantic impact: yes
- File changes: yes
- Execution tasks: yes
- Tracking required: yes
- Reason: Multi-layer protocol identity, shared admission, forwarding and UI migration.

## Acceptance Matrix
| ID | User Goal Fit | Acceptance Examples | Counterexamples | Non-Goal Boundaries | Expected Path | Negative/Invalid Inputs | Boundary Cases | State/Persistence | Rollback/Cancellation | Error Reporting | Observability | Real Product Path | Validation Type |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| REQ-1 | Per-device OpenVPN certificate | Valid CSR gets one uniquely device-bound active cert and old cert revoked on rotation | Foreign device or shared key across devices denied | No hardware attestation | Private PKI initialization and device signing service | Bad CSR signature CA rights or private-key payload rejected | Expired CA certificate and concurrent reissue | Versioned certificate rows preserve revoke history | No-overwrite PKI initialization and transactional issue | Structured missing-PKI CSR ownership errors | Certificate serial fingerprint expiry and audit history | Real CSR signature and OpenSSL verification | real-product-path |
| REQ-2 | Private manager signing PKI | Real matching CA/server key certificates with private files | Existing directory or mismatched authority rejected | No client private keys no production CA hosting | Explicit initialize then CSR signing | Invalid owner permissions files and CA expiry rejected | Partial initialization refuses overwrite | Owner-only files persist across restart | Preserve partial directory for inspection no overwrite | Clear private PKI errors | Public certificate fingerprints and expiry | Actual cryptographic certificates and Linux file checks | real-product-path |

| REQ-3 | Separate Proxy source-IP cap | Actual accepted socket identity counts shared IP once | Forged IP or stale session denied | No physical hardware identity claim | Trusted node admission renewal release | Bad IDs source addresses and ownership denied | Concurrent first connection and lowering limit | Transactional session lease and quota snapshots | Socket close releases slot and stale lease expires | Explicit limit and inactive-session errors | Separate VPN IP and TCP counts | Actual native Proxy plus native OpenVPN tests | real-product-path |
| REQ-4 | Actual OpenVPN sessions and shared hard quota | Standard UDP/TCP clients forward encrypted packets within account allowance | Duplicate certificate forged source revoked identity and stale permits cannot forward | No hardware binding scale or public deployment | CSR profile TLS authorization private management and kernel budget | Bad serial ownership private payload and peer spoof denied | Exhaust renew concurrent devices outage and restart | ORM sessions leases receipts and durable journal | Freeze permits settle stop then restart same client profile | Bounded authorization errors fail closed | VPN sessions node readiness counters and unconfirmed budget | Native OpenVPN13 plus actual mixed C++ Proxy packets | real-product-path |

| REQ-5 | Simple professional real product UI | User exports locally keyed OpenVPN profile and admin manages actual users packages orders and service status | Fake metrics placeholders private-key uploads and frontend-only permissions rejected | No native client payment public deployment or new commercial feature | Real manager Vue user/admin route flow | Permission failures invalid forms and unavailable service visible | Empty state mobile390px large tables and expired quota | Existing records and order snapshots retained | Confirmation for revoke cancel and disable with errors retained | Actionable localized errors no fake success | Real per-protocol counts quota certificate and node readiness | Edge browser against isolated real Python manager and final live routes | real-product-path |

| REQ-6 | Deploy actual accepted OpenVPN product | Generated private configs match adapter and real service routes pass after preserved migration | Legacy protocol default or fake online state fails | No public deployment payments native apps scale promises | Existing PKI to private node files and aligned check scripts | Invalid TLS source preservation certificates and overwrite rejected | Existing DB backups and node ownership | Additive migrations preserve users orders and account usage | Stop data plane before rollback and preserve backups | Explicit command failures and no silent fallback | Current test counts paths and readiness boundaries documented | Full native OpenVPN Proxy and live8080 routes | real-product-path |

## Master Backlog
| ID | Original plan item | Candidate outcome |
|---|---|---|
| MB-1 | Per-device OpenVPN identity | Private CA, CSR signing, revocation and persistence without client private-key upload. |
| MB-2 | Real OpenVPN and separate online policies | Device-bound Proxy, separate certificate-session and source-IP caps with accurate protocol counts, shared kernel budget, restart/outage enforcement and actual network tests. |
| MB-3 | Professional user/admin interface | Refined responsive website console and admin, simple actionable flows and no placeholder copy. |
| MB-4 | Integrated usable delivery | Migration, configuration, startup, documentation and full regression of current live pages and real data planes. |
## Design








Professional service UI extends the existing Vue target. Use a restrained light slate/white and indigo/navy palette with clear Chinese typography, generous spacing, consistent line icons, compact real data cards and responsive tables. Public home explains VPN/Proxy shared allowance without fake uptime, users, locations or pricing. User nav separate from admin nav; admin overview/users/plans/orders/nodes with real protected aggregates and search. OpenVPN device creation exports local P256 private key + signed CSR, receives public cert/CA and builds a standards-based .ovpn; no key leaves browser and no private-key placeholder downloads. Main overview foregrounds actual quota, validity, VPN session cap and Proxy source-IP cap, raw TCP count diagnostic. Simplify repeated engineering/payment banners to user-relevant instructions, preserve honest administrator authorization and certificate/NAT boundaries. Existing destructive confirmations and error handling retained. No external UI package or new paid product. Native protocol and ownership tests remain separate from browser registration fixtures. Current live8080 deployment changes and comprehensive startup docs remain MB-4.
Final integration: configure_nodes uses explicit existing --pki-dir initialized by manager account; copy only CA public and matching server certificate/key into root-owned node config, never CA private key. Validate public chain/key and owner-only source paths. Manager env points to original signing PKI and durable data. Proxy TLS requires PROXYv1 on trusted loopback and document HAProxy send-proxy. Add OpenVPN service separate privilege and preserve legacy service explicitly for migration only. Default native checks use OpenVPN13 plus Proxy11 and reusable nft preflight; old WireGuard tests optional legacy. Update current docs and keep historical evidence. Back up actual SQLite online with integrity and counts then stop only verified owned manager migrate restart same paths and verify routes no node-readiness invention.
## Implementation Plan











































### TASK-5: Integrate OpenVPN deployment and complete preserved local delivery
Covers: REQ-6
Gate Status: READY
Files:
- scripts/configure_nodes.py
- scripts/configure_nodes_test.py
- scripts/check.ps1
- scripts/check.sh
- .github/workflows/ci.yml
- deploy/maskproxy-openvpn.service
- deploy/maskproxy-wireguard.service
- deploy/maskproxy-manager.service
- deploy/maskproxy-proxy.service
- README.md
- CONTRIBUTING.md
- docs/deployment.md
- docs/development.md
- docs/security.md
- docs/proxy.md
- docs/architecture.md
- docs/commerce.md
- docs/acceptance.md
- docs/roadmap.md
- docs/vpn.md
- docs/openvpn.md
- docs/decisions/0003-openvpn.md

Execution Details:
- Align private node generator with existing manager PKI; validate certificate chain and server key, copy no CA key, keep no-overwrite behavior and owner isolation. Require trusted PROXY forwarding for public TLS ingress.
- Add OpenVPN systemd template and align Linux native CI/check commands, retain legacy-only checks explicitly. Add meaningful generator rejection/secret/certificate tests to both platforms.
- Rewrite current deployment and affected documentation with exact startup permissions migration counter semantics OSS references and tested boundaries.
- Run full Windows check/browser and Linux actual network regression, inspect output; preserve AGENTS hash and actual data. Back up live SQLite with integrity and record counts then migrate/restart only verified owned manager on8080 and check all actual SPA/API routes without inventing an attached network node.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify inspected scripts/configure_nodes.py check.ps1 check.sh deploy services .github/workflows/ci.yml docs and accepted nodes/openvpn/agent.py private_file config schema and actual PKI services.
- Assumption Handling: Verify no production credentials infrastructure or public TLS exist; no default passwords. Explicit PKI initialization before generator avoids root-owned signing keys and CA overwrite.
- Scope Boundary: Verify REQ-6 MB-4 integration with existing REQ1-5 only; no new business feature payment native app hosting or benchmark.
- Design Adequacy: Verify reuse actual OpenVPN private adapter and original CA, root copies server files only; preserve single instance SQLite and additive migrations.
- Real Path / Mock Policy: Verify actual native packets business HTTP and preserved live DB routes; isolated browser readiness fixture is never a production-node claim.
- Regression Surface: Verify full business suite browser flows C++ strict build Proxy11 OpenVPN13 real namespaces and nft expiry. Live migrations preserve existing users orders usage and routes.
- Security/Safety Notes: Verify private file ownership and no symlinks/no overwrite; no CA private key in node config; backend API role checks remain. Backup before stopping live manager; never touch unrelated service network routes or secrets.
- Shortcut Risk Check: Verify no legacy protocol default concealed failed tests hard quota bypass fake paid or false node online claim. Linux capability needs genuine module tests.
- Reviewer Must Verify: Verify Implementation Quality Contract acceptance matrix reproducible deploy commands source/runtime parity and obvious smaller simpler lower-risk alternatives.

Done Criteria:
- Generated OpenVPN configuration matches adapter fields with validated certificates and preserved private CA separation; invalid source or overwrite fails before output.
- Production guide gives exact nonprivileged manager/Proxy and root OpenVPN startup, TLS trusted source forwarding and backup migration steps; current README uses correct routes.
- Full Windows and Linux native required checks pass with accurately recorded counts; no unsupported production claims.
- Existing local8080 DB backup integrity and counts preserved; additive migrations and actual routes/assets succeed, AGENTS unchanged.

Planned Verification:
- real-product-path: Full actual manager business suite generator commands certificate verification Edge browser9 native OpenVPN13 Proxy11 and isolated nft preflight; actual localhost8080 route/health parity after preserved migration.
- source-only: C++ strict CTest Ruff formatter migration drift OpenAPI34 TypeScript lint format build and systemd syntax checks when available.
- manual-inspection: Review deployment commands current docs OSS source boundaries permissions and screenshot evidence from accepted TASK4.
- unverified: Public network reachability external TLS certificates production scale external audit native app and payment integration.
