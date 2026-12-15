# dev22: immutable SDK84 build

TASK187 / REQ187 freezes version 0.1.0.dev22. This milestone builds and verifies
the distribution; installation on Windows and Linux remains the next task.
The latest accepted installed snapshot is still [dev21 SDK81](desktop-package-dev21.md).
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
