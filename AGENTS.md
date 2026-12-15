# Repository Guidelines

## Project Structure & Module Organization

This repository is currently an empty scaffold: no application code, tests, assets, or package manifests are present. Keep this guide aligned with the actual layout as implementation begins.

Organize new code by responsibility. Suggested locations are `src/` for application code, `tests/` for automated tests, `docs/` for supporting documentation, and `assets/` for static resources when needed. Add only directories the project uses.

## Build, Test, and Development Commands

No build system, dependency manager, or development commands are configured yet. When introducing tooling, document exact installation, local development, build, and test commands in `README.md`. Ensure each command works from the repository root, and include any required runtime versions. Do not assume commands such as `npm test` or `make build` are available until their configuration exists.

## Coding Style & Naming Conventions

Follow the conventions of the language and framework selected for the implementation. Use consistent indentation within each file, descriptive names, and small modules with clear responsibilities. Avoid unrelated formatting changes.

When adding a formatter or linter, commit its configuration and document how to run it. Prefer automated formatting over manually maintained style rules.

## Testing Guidelines

No testing framework or coverage threshold is configured. Introduce tests alongside meaningful behavior changes, covering expected behavior, edge cases, and failures. Use descriptive test names that identify the behavior being verified, and follow the chosen framework's file naming conventions. Document the full test command and how to run an individual test.

## Commit & Pull Request Guidelines

No Git history is available to establish an existing commit convention. Use concise, imperative commit subjects, such as `Add configuration validation`, and keep each commit focused.

Pull requests should explain the problem, summarize the change, link relevant issues, and state validation performed. Include screenshots for visible interface changes and call out configuration changes or migration steps.

## Security & Configuration

Do not commit credentials, tokens, or private configuration. Provide sanitized configuration examples and ignore local secrets and generated output when the relevant tooling is introduced.


## Current Repository Addendum (2026-12-10; mandatory for future sessions)

User workflow update (2026-12-15 UTC): actively monitor every test you start until its original coordinator, owned children/Jobs/peers, cleanup receipts and protected-state checks reach an observed result or a bounded, recorded diagnosis. Use finite polling (normally at most 30 seconds) and give progress updates at least every 60 seconds. Do not leave background tests unobserved or require the user to ask whether work stopped.

After each important scoped milestone, inspect the code/diff, run the required checks, review the result and create a focused local Git commit before moving on. The user explicitly authorized these local checkpoints for rollback and redesign. This does not authorize push/publication. A checkpoint of incomplete work must say so and must not claim release/full acceptance. Follow the active ledger and preserve failures. Before staging, inspect the exact file list and secrets; exclude private contexts, credentials, raw acceptance artifacts, generated output and unrelated files. Preserve byte-exact frozen inputs: Git newline normalization must not rewrite their accepted bytes. See docs/development-rules.md for checkpoint boundaries.

The scaffold description above is preserved historical guidance. The repository now has Django management in manager/, C++20 Proxy in backend/, OpenVPN agents in nodes/openvpn/, shared nftables support and historical WireGuard regression in nodes/wireguard/, Vue in web/, staged desktop device components in clients/desktop/, contracts in api/, tests in tests/, and documentation in docs/. This addendum is authoritative for current layout and development workflow.

Use [repository layout and build ownership](docs/repository-layout.md) for the current module map. Root CMake aggregates native backend targets and related CTest only; Python, Web and desktop packaging have separate entry points. Before physically moving desktop modules, account for the explicit single-package build input policy, isolated workers, import paths, resources and installed archive/CLI verification. Directory cleanup must preserve historical evidence and unresolved acceptance.

Before any engineering work, read [development rules](docs/development-rules.md), [development commands](docs/development.md), [security](docs/security.md), and the relevant protocol/accounting documentation. Inspect .idea-to-code/current.json and resume its active bundle; use its MB/REQ/TASK ledger and evidence rather than chat memory or a competing checklist. Completed historical bundles must remain historical. If the pointer or rules cannot be read, report the missing context instead of guessing acceptance state.

Every material requirement, design decision, security conclusion, fix and acceptance result must be reflected in the relevant repository documentation and active ledger. Distinguish existing behavior, confirmed defects, planned work, executed tests, platform skips and external validation. A passing build, prose rule, generated CI configuration or successful low-load sample does not establish complete development or production security.

Financial and device invariants in docs/development-rules.md are mandatory: no unaccounted forwarding or refund of live escrow; no permissive fallback on uncertain counters; durable idempotent settlement and exact replay; account-owner unbind distinct from certificate revocation; no copied shared certificate treated as physical device proof; subscription download token distinct from node authentication. Add meaningful negative/concurrency/recovery evidence alongside changes. Never relax an assertion or security limit merely to pass tests.

Keep working autonomously within authorized scope, closing one scoped task before switching. Discover and use actual tooling; root commands are documented in README.md and docs/development.md (scripts/check.ps1 on Windows, scripts/check.sh on Linux). Keep credentials and private test contexts out of code, docs, logs and process arguments. Preserve unrelated host services and data; isolate remote acceptance and clean up only owned resources.

Desktop runtime verification is a component, not complete packaging or VPN acceptance. Use an explicit approved runtime context; close its owned child before releasing file pins. Never fall back to PATH or an old installed client. Windows approved core hashes/private ACL/read handles and Linux root-controlled executable/exact version have different trust boundaries; Linux pathname execution is not an immutable FD execution guarantee. Runtime signature/hash/version evidence is not a live vulnerability clearance. See docs/device-client.md and the active ledger for remaining CLI, device switch and platform work.
