# dev23: immutable SDK96 distribution

TASK208 / REQ208 freezes version0.1.0.dev23 in
`desktop-package-t208-dev23-9655681768`. This is an actual PEP517 build and strict archive
verification, classified source-only; installation is a separate task.
The original coordinator26132 and original builder returned0. Its original log
handle is closed; no background build is left unobserved.

## Source and package provenance

The distribution has96 SDK files plus reviewed README/pyproject metadata,
98 copied inputs in total. The wheel contains101 members and the source archive
106. The unchanged strict producer verifies exact members,metadata,entrypoint,
runtime resource,source hashes and post-build input equality. All98 copied and
current packaging inputs remain frozen after this build. Later acceptance
results belong in this document and ledger,not in the frozen README.

Relative to accepted [TASK207 source142](windows-native-udp-parent.md),only
README/pyproject hashes advance. All96 SDK bytes and the other140 selected inputs
are exact. Parsed project configuration changes only version;the development
comment is updated and README accurately describes source-freeze/pending install.
Both reviewed files retain CRLF. The selected map remains142 files rather than
claiming a whole-repository freeze.

Compared with the old [installed dev22 SDK84](desktop-package-dev22.md),the new
payload adds12 modules:UDP journal,AppID helper/worker/capsule,UDP primitive/writer/
worker/capsule/parent,and readonly query/worker/capsule. Five existing modules
change:RuntimeStage,empty and durable WFP capsules,session and sublayer. Those
changes were accepted in earlier scoped tasks;this task changes no SDK algorithm.
The other79 old SDK files remain identical. Old copied86inputs and all9 historical
archive pairs remain exact,including dev22 itself. Old archives are not relabeled.

Current README SHA256 `2450916f08b4b3a9df16ab9c45a47ea24b93e0d261bbff4a9c5784195e988b5c`;
pyproject SHA256 `f253e0d462246124b609a2f1fc2f81ab3c09a5644df342dd7efa5bf963f7c2cb`.
The historical207 verifier intentionally pins old metadata and is not the current
dev23 verifier;its original scripts/audit/source cohort remain immutable. The new
QA explicitly permits only these2metadata changes instead of resetting old guards.

## Actual validation

Existing Python3.13.13 dedicated build/desktop-build-t57 interpreter uses pinned
build1.6.1/setuptools84.2.1,without requesting downloads or upgrades. Its executable
and unchanged builder hashes match the original approved187 tool record.
Five provenance models pass/0skip2.299s:exact metadata/dependency/comment/README/
CRLF drift,old label with new payload,new label with old or altered payload,
an actual historical wheel renamed as dev23,and source142/delta/history checks.
The real renamed old wheel is rejected without changing the original archive.
Existing builder11 and root-entry5 tests pass/0skip;Ruff/format cover4scoped QA/
producer/test files and the exact diff check passes. These are source/build
models,not installed CLI/native VPN evidence.

Original builder log,executed coordinator and public build intent remain in
`task208-build-beb46fdf40`. The original coordinator log is
`build/task208-build-observed-1797366552022.log`;observed exit/log closure is recorded
in ignored `build/task208-plan/original-coordinator.json`. A PowerShell UTF16
redirect initially prevented the visible-output record from being read;original
bytes were retained and converted to UTF8 before any task edits. No product test
failed and no assertion or limit was relaxed.

From the repository root:

```powershell
build/manager-venv/Scripts/python.exe .idea-to-code/continuous-hardening/artifacts/qa_task208_package_build.py --self-test
build/manager-venv/Scripts/python.exe .idea-to-code/continuous-hardening/artifacts/qa_task208_package_build.py
build/manager-venv/Scripts/python.exe scripts/build_desktop_test.py
build/manager-venv/Scripts/python.exe scripts/check_entry_test.py
```

The second command rechecks accepted frozen inputs and artifacts. Do not rerun
--build against accepted records;construction refuses them. No local native oracle,
remote test,global installation,publication,push,host network change,reboot,old
log clear or unowned-resource cleanup occurred. Hash/version/build provenance is
not a live vulnerability clearance. Same-agent review,no separate supervisor or
subagent and no independent review.

## Immutable receipts

- maskproxy_device-0.1.0.dev23-py3-none-any.whl: SHA256 fb24dfd209011c2c717754fcf2df5df2e72d87289833cb30bb58fd6351a40278
- maskproxy_device-0.1.0.dev23.tar.gz: SHA256 38a65e3a0af6c54560b8db6b37ab301f36de95eca859d417b781c9d8b4281d53
- QA SHA256 62f94c9c433e0dd1ded1dd53b6a2d20a05df2a19d1bffd895c85a5e89b2c26d5
- selected142 manifest SHA256 aafbd2f423ab76fbc6f6672d202d016970f42f1dc1259efeacd8a8c98d4701a6
- build record SHA256 93a22e243a25bad390c4028c65cc08bd79b420da22a3717fd154933fdd5570f3
- build audit SHA256 cf62bf91257a7a6c698d33535a37f77217db6a52d7fe378807f3cd038d764afa

Raw QA/source manifest/archive/build evidence remains ignored locally;the Git
checkpoint records scope and hashes but does not publish those artifacts.
Actual installed96 Windows/Linux/parent behavior is next. Public Windows
connect/recover remain refused;parent-death ordering,global policy,route/DNS,
owned recovery/retention,complete device switching/fullVPN and MB5 remain open.
