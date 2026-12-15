# dev22: immutable SDK84 build

TASK187 / REQ187 freezes version 0.1.0.dev22. TASK187 builds and verifies
the distribution; TASK188 below completes actual Windows/Linux SDK84 component
installation. The previous [dev21 SDK81](desktop-package-dev21.md) remains historical.
Full VPN and MB-4 remain incomplete.

The existing pinned builder ran with build 1.6.1 and setuptools 84.2.1 in the
dedicated build/desktop-build-t57 environment, without requesting downloads.
Its original coordinator and builder returned 0. The new exclusive output is:

    build/desktop-package-t187-dev22-79bc9b2346

## Exact source and archive boundaries

The package has 84 SDK inputs and two packaging inputs, README.md and
pyproject.toml. All 86 copied inputs are frozen after the build. The wheel has
89 members and the source archive 94. The unchanged strict builder checks exact
members, metadata, entrypoint, public runtime resource and source hashes.

Only current README/pyproject metadata advance in this task; parsed project
configuration changes only the version. The three components added since
dev21 are fixed UDP candidate data, owned UDP memory projection and Windows
RuntimeStage. Existing SDK81 bytes remain identical. Current metadata therefore
intentionally differs from old current-root guards; those guards and historical
receipts must not be rewritten. All old copied package inputs and eight
historical archive pairs retain their exact accepted bytes.

The selected provenance map expands from 111 to 118 files. The earlier map
contained SDK84, 25 tests, .gitattributes and scripts/check_entry_test.py; it did
not include root check scripts or package builders. The new seven selections
are README, pyproject, both root check scripts, the builder, its tests and
requirements-build.txt. This is a selected-input map, not a whole-repository freeze.

## Verification and reproducible inspection

From the repository root using build/manager-venv/Scripts/python.exe:

    .idea-to-code/continuous-hardening/artifacts/qa_task187_package_build.py
    .idea-to-code/continuous-hardening/artifacts/qa_task187_package_build.py --self-test
    scripts/build_desktop_test.py
    scripts/check_entry_test.py

The first command rechecks the frozen source and archive records. Do not rerun
--build against the accepted output; construction refuses existing records.
Four provenance tests, 11 builder tests and five entry tests pass with zero skips.
Negative tests reject old-version/new-payload labeling, metadata/dependency drift,
and a real historical wheel renamed as dev22. The old wheel remains unchanged.
Ruff check and format checks cover the scoped QA and unchanged builder/entry code.

The packaging README records acceptance as pending at its source freeze; later
results belong here and in the ledger, without modifying the frozen 86 inputs.
No remote test, local native oracle, system installation, dependency upgrade or
publication occurred. A successful build is not installed behavior or a live
vulnerability clearance. Public Windows connect/recover still refuse before
state access; durable target ownership, filter/controller integration, routes,
DNS, recovery and complete VPN acceptance remain open.

## Immutable receipts

- maskproxy_device-0.1.0.dev22-py3-none-any.whl: SHA256 032b30bfba4d06176ef31578aebc54f2c6d6ea20c6a16f6b13225bacf4523f5a
- maskproxy_device-0.1.0.dev22.tar.gz: SHA256 7823410a0c5872c3c00880f6ad43d8ba89dfb8feb66c91bd50e98f2169824de0
- artifacts/qa_task187_package_build.py: SHA256 1cf0dce7e0b946cb2e0341081f5a3250bbcc2ca6feb6920243884d702abeb446
- artifacts/task187-source-manifest.json: SHA256 7ea952e898caee93e80bc20721891fa088ff4bc1366fd98f20a0b9ab92f837a7
- artifacts/task187-build.json: SHA256 214b915928495e21785dc711604f83635e0b5be9bb889d5667f0055125e9226a
- artifacts/task187-package-build-audit.json: SHA256 33a7692cb97e55bf291ce62c03029f5774f38023f62f4985ae1c9e3c46801658

Raw QA/build receipts remain ignored local evidence; this local commit does not publish them.

## TASK188: actual installed SDK84 acceptance

The final original cohort task188-35d8a91b14 returns coordinator0, observed in
build/task188-installed-fixed-1797338034687.log. Windows17 and Linux14 installed
modes pass, including exact84 SDK origins/hashes, dependency wheel/member closure,
changed dependency rejection/restoration, wrong-origin rejection, actual CLI/SDK
policy refusals and help, installed workers, data contracts and owned TPM fixture
key retirement on each platform. The prior installed81 remains historical.

The new installed dev22 contract checks the exact three new module origins/hashes,
canonical candidate replay and detached projection; four counterexamples reject
noncanonical intent, zero key, invalid stage path/platform and changed buffer.
Selected stage target interfaces are explicit traps; audit hooks count selected
native/write effects. Both counts are zero. This contract creates no real Stage;
actual installed RuntimeStage normal/abort lifecycle is the next task. TASK186
staged success remains distinct from this installed data/refusal evidence.

Windows uses the approved private dev21 tooling interpreter with exact SHA and
original boot, then runs new installed dev22 in
C:/Users/test/mpqa-20261210/t188i-89027de65529. Its six empty WFP and seven durable
native cases retain the byte-identical historical fixture code. Original
child/Job closure precedes runtime pins; approved37file worker runtime remains
exact. Normal cases confirm independent absence and durable closed state;
forced abort preserves exit_code None and durable SQL active. Withheld-startup
and overlap do not fabricate independent absence. These fixtures create no filters.

Linux uses pinned Python3.12 and new file-backed ext4 scratch
/data/maskproxy-t188-data-c7d8e863be85/t188i-ec71aa26c634. All37 resource samples
meet original limits: peak62191464bytes, minimum root234311680/scratch1876123648/
MemAvailable2523205632bytes. Admission1GiB, ongoing scratch768MiB/memory512MiB,
root reserve192MiB and observed fixture128MiB limits remain unchanged. Storage
physically persists; no reboot durability or production install is established.
No old cache/data/service cleanup, mount change or system installation occurs.

The old original178 Windows92/Linux41 protection maps match before/after and
finally; no renewed baseline. Frozen187 package86/source118 and eight historical
archive pairs remain exact. Final check also compares executed coordinator and
remote scripts, native fixture code against the actual old178 executed checker,
installed proofs, owned TPM retirement, resources and protection maps.

### Preserved failed attempt and correction

First cohort task188-bc6c307c47 returns coordinator1 after installing Windows84.
The new QA contract imported its module with alias stage, which made the old
global stage path local throughout invoke. The existing wrong-origin negative
therefore raised UnboundLocalError before its required refusal. No native WFP
or component TPM mode ran, Linux had not started, and finally oldWindows92
remained exact. Its original code SHA is
2c4af98bf6dc002743da1026b403f73a6944b4fbe2266f89d89e2a893d53b79c;
all code, logs and failed installation files remain preserved.

Only the new QA module alias changed to runtime_stage, with a generated symbol
table regression requiring the original path remain global. Existing assertions,
limits and frozen product bytes were unchanged. A new exclusive cohort passed.
Six QA models and Ruff check/format pass. All lifecycle roles use same-agent
evidence; this is not independent review. The Display export encoding refusal
was corrected from UTF16 to UTF8 before recording visibility and edit gates.

The installed component milestone does not open Windows connect/recover, which
still reject before state access. Durable owned-target cleanup, production
filter/controller integration, routes/DNS/recovery/device switching and full VPN
remain incomplete. No package push/publication or local native169 restart occurred.

Final provenance:

- QA SHA256 0719a630ca4203890575214562ac29a990f1bab5a164cdb0a086782e9eafe6cf
- Installed audit SHA256 a89ba3e414b1c411f1fd78462900577ee1350cb2b98a30f883f8ddb77cfd282e
- Final reproduction: build/task188-plan/final_check.py (with documented QA import dependencies).
