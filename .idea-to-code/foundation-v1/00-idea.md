# Idea

## Original Idea
Build the first maintainable version of MaskProxy using C++ and Vue TypeScript with documented architecture and enforceable development controls.

## Requirements

- REQ-1: Persistent management API with account, session, device, credential and admin operations.
- REQ-2: Public website, authenticated user console and admin UI using the API.
- REQ-3: Consistent conventions, automated checks and durable engineering documentation.

## Intake Gate
- Understanding: Deliver a runnable local management foundation for unified VPN and proxy accounts.
- Assumptions: The user authorized the previously proposed stack and first version. Use SQLite for simple self-hosting; retain a repository boundary for future PostgreSQL and node agents.
- Acceptance Criteria: Fresh build; register/login/logout; users manage only their resources; admins can list and disable users; restart preserves records; frontend handles errors; checks and docs exist.
- Need Confirmation: no
- Confirmation Reason: The user explicitly authorized implementation using the proposed architecture. Local implementation is reversible and requires no deployment or credentials.

## Controlled Exploration
- Exploration Needed: yes
- Exploration Mode: option-comparison
- Trigger: Empty repository needs bounded persistence and application boundaries.
- Constraints: C++ familiarity; Vue and TypeScript accepted; preserve AGENTS.md; no public deployment.
- Planned Scope:
  - Required Now: Working account and resource management across C++ API and Vue web UI, plus quality gates and documentation.
  - Deferred: Live VPN and proxy data planes, production email verification, billing, mobile clients, multi-node orchestration and PostgreSQL migration.
  - What READY Will Cover: TASK-1 implements REQ-1, REQ-2 and REQ-3 as one integrated first-version vertical slice.
- Options Considered:
  - Option A: Modular C++ control service with SQLite and one Vue application containing isolated public, user and admin routes.
    - Hypothesis: Minimizes deployment dependencies while maintaining module boundaries.
    - Fit to user goal: Working self-hosted first version with clear growth path.
    - Cost: Moderate; requires a database migration strategy later.
    - Risk: Single-instance SQLite and no real forwarding yet.
    - Verification path: CTest, real API integration and browser acceptance.
    - Rejection condition: User requires a production multi-node release immediately.
  - Option B: Multiple microservices and separate frontend deployments with PostgreSQL and a message broker.
    - Hypothesis: Supports independent scaling.
    - Fit to user goal: Exceeds first-version needs.
    - Cost: High deployment and maintenance burden.
    - Risk: Distributed authorization and configuration drift.
    - Verification path: Multi-service integration environment.
    - Rejection condition: No established load or team ownership boundaries.
- Decision:
  - Chosen option: Option A
  - Decision reason: Clear module and permission boundaries with a small reproducible local runtime.
  - Rejected options: Option B adds operational cost without current evidence of need.
  - Unverified items: Production performance, external TLS and privileged VPN integration.
  - Decision adequacy:
    - Alternatives checked: Separate apps and microservices versus a modular service and route-separated frontend.
    - Why selected path is better under current constraints: Existing repository is empty and the user needs a reviewable first version.
    - Not-proven-optimal boundary: Scaling decisions require deployment metrics.

## Task Classification
- File changes: yes
- Semantic impact: yes
- Tracking required: yes
- Reason: New integrated application and engineering baseline.

## Acceptance Matrix
| ID | User Goal Fit | Acceptance Examples | Counterexamples | Non-Goal Boundaries | Expected Path | Negative/Invalid Inputs | Boundary Cases | State/Persistence | Rollback/Cancellation | Error Reporting | Observability | Real Product Path | Validation Type |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| REQ-1 | Unified account management | Register, login, manage devices and credentials, admin disables user | Other-user access and regular-user admin request rejected | No network forwarding | Real HTTP API | Duplicate account, bad password, malformed JSON | Last active administrator retained | SQLite survives restart | Logout and revoke invalidate access | Structured errors | Health endpoint and capability flags | tests/api_test.py | real-product-path |
| REQ-2 | Usable public and private pages | Browser registers and manages a device | Unauthenticated private route redirects; error is visible | No fake statistics | Vue to real C++ API | Invalid forms | Mobile width and reload | Server-backed state | Navigation and logout | Inline alerts | Explicit unavailable engine state | Playwright browser suite | real-product-path |
| REQ-3 | Maintainable foundation | Clean builds and documented commands | Lint/typecheck/test failures return nonzero | No deployment | CI and developer scripts | Format and compile errors | Windows and Linux build recipes | Versioned source and migrations | Build artifacts ignored | Actionable check output | Validation record | CMake, npm checks and docs | source-only |
## Design

- Backend layers: configuration/main, HTTP authorization and routes, SQLite repository, platform crypto wrapper. Dependencies point inward; user IDs derive from the session.
- Frontend: one static Vue application with public/user/admin route layouts; shared typed API client; production same-origin API and Vite development proxy.
- Storage: SQLite schema versioning and transactions; unique email; per-device records; hashed sessions and proxy secrets; bounded quotas.
- Runtime: loopback by default, no CORS wildcard, operator-controlled bootstrap admin and explicit unavailable engine capabilities.
- Style: 2-space indentation, LF UTF-8, C++ snake_case functions/files and PascalCase types; TypeScript camelCase and PascalCase components; formatting and lint configs.
## Implementation Plan

Gate Status: READY

### TASK-1: Build the integrated management foundation
Status: pending
Requirements: REQ-1, REQ-2, REQ-3

Files:
- CMakeLists.txt
- CMakePresets.json
- .clang-format
- .editorconfig
- .gitignore
- .gitattributes
- README.md
- CONTRIBUTING.md
- SECURITY.md
- .github/workflows/ci.yml
- backend/CMakeLists.txt
- backend/include/maskproxy/crypto.hpp
- backend/include/maskproxy/store.hpp
- backend/include/maskproxy/server.hpp
- backend/src/crypto.cpp
- backend/src/store.cpp
- backend/src/server.cpp
- backend/src/main.cpp
- backend/tests/core_test.cpp
- tests/api_test.py
- web/package.json
- web/package-lock.json
- web/index.html
- web/tsconfig.json
- web/vite.config.ts
- web/eslint.config.js
- web/.prettierrc.json
- web/src/main.ts
- web/src/App.vue
- web/src/style.css
- web/src/env.d.ts
- web/src/lib/api.ts
- web/src/lib/types.ts
- web/src/lib/session.ts
- web/src/router.ts
- web/src/components/AppShell.vue
- web/src/views/HomeView.vue
- web/src/views/AuthView.vue
- web/src/views/OverviewView.vue
- web/src/views/DevicesView.vue
- web/src/views/CredentialsView.vue
- web/src/views/AdminView.vue
- web/src/views/NotFoundView.vue
- web/tests/console.spec.ts
- web/playwright.config.ts
- docs/architecture.md
- docs/development.md
- docs/security.md
- docs/acceptance.md
- docs/roadmap.md
- docs/decisions/0001-foundation.md
- api/openapi.yaml
- scripts/check.ps1
- scripts/check.sh

Execution Details:
- Implement C++20 HTTP and SQLite management backend with platform cryptographic primitives and ownership checks.
- Implement Chinese responsive public, account, device, proxy credential and administrator screens backed by real API calls.
- Add pinned dependency inputs, build presets, format/lint/typecheck/tests, CI and architecture/development/security/API/acceptance documents.

Implementation Quality Contract:
- Existing Pattern Evidence: Verify evidence: Only AGENTS.md exists; preserve that original contributor guide and establish documented conventions in CONTRIBUTING.md.
- Assumption Handling: Verify evidence: Local self-hosted management MVP, SQLite persistence, operator bootstrap admin; VPN/proxy forwarding deferred and exposed as unavailable.
- Scope Boundary: Verify evidence: No deployment, payments, production email, custom cryptography or fake connected network services.
- Real Path / Mock Policy: Verify evidence: Real C++ HTTP API and SQLite; frontend never falls back to demo data; acceptance uses actual HTTP and browser paths.
- Regression Surface: Verify evidence: Account lifecycle, sessions, resource ownership, disabled users, one-time credentials, routing, responsive UI and clean builds.
- Security/Safety Notes: Verify evidence: OS random, PBKDF2-SHA256, hashed opaque sessions, HttpOnly SameSite cookies, mutation intent header, bounded input, no default administrator password.
- Shortcut Risk Check: Verify evidence: Do not equate control records with a running tunnel, bypass server authorization, hardcode sample users or silently ignore errors.
- Reviewer Must Verify: Verify evidence: Positive and negative account paths, persistence, privilege boundaries, service capability labels and documentation parity.

Done Criteria:
- Clean C++ and web builds pass; real registration/login, owned resource changes and admin disable flow work; negative authorization cases pass.
- User-visible service availability is honest and records survive restart; no default password or committed runtime secrets.
- CONTRIBUTING, architecture, API, security, roadmap and validation docs explain commands, boundaries and limitations.

Planned Verification:
- real-product-path: CTest crypto/store tests and Python HTTP integration including restart, revocation and cross-user/admin rejection.
- real-product-path: Playwright browser registration, device/credential actions, admin routing and mobile layout.
- source-only: CMake build, npm typecheck/lint/format/build, OpenAPI and documentation review; no independent reviewer claim.
