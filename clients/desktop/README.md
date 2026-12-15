# Maskproxy device development distribution

At this source freeze, version 0.1.0.dev23 contains 96 SDK inputs and two
packaging inputs (this README and pyproject.toml). New build and installed
acceptance are pending at this freeze; later results belong in repository docs
and the active ledger without rewriting these frozen inputs.

The latest accepted installed snapshot before this freeze is dev22 / SDK84
(TASK188 Windows17/Linux14 component modes, TASK189 installed Stage lifecycle).
Its copied source86 inputs, archives and receipts remain historical and exact.
Version labels alone are not provenance: retain source manifest, build report
and archive hashes for the particular artifact. Compared with that snapshot,
this source has12 added and5 changed SDK modules; it does not replace old archives.

## Current behavior

The CLI provides protected device-key/profile operations, explicit enrollment,
status and staged approved OpenVPN control. Python3.12 or later and
cryptography51.0.1 are required. The distribution installs maskproxy-device
and the equivalent python -m maskproxy_device entry.

Windows connect and recover refuse windows_network_policy_unavailable before
profile/state access. There is no flag or environment bypass. Help, registration,
key operations and readonly TAP inspection remain separate. Existing Linux
control behavior is unchanged. Never clear old pending records to enable access.

New scoped components remain separate from controller activation:

- Fixed UDP BLOCK candidate/projection, durable DPAPI/SQLite mutation journal,
  original native writer, private-ack fixed worker and exact source capsule.
- Original AppID allocation/free helper and fixed worker/capsule; readonly
  exact-key query helper and fixed worker/capsule. AppID/path/hash data is
  neither runtime approval nor authority to adopt a saved operation.
- RuntimeStage creates one fresh approved six-file Windows runtime copy with
  original approval/read pins and core/channel affiliation. Its scoped UDP
  parent holds the core suspended until committed policy and native presence
  checks, then requires a fresh original identity and typed resume receipt.
  On close it retires the original core before policy/jobs/runtime/stage pins.
  Active EOF parks protection until original parent force; uncertain state
  never becomes a normal/durable engine-close witness or cleanup retry.

TASK207 source96 normal/activeEOF/pending-history no-ack graphs pass with actual
native APIs, DPAPI/SQL, original Jobs and ordered pins on the approved Windows
test context. They use a private pinned source cohort and a version-only core,
not installation of this distribution, packet forwarding or complete VPN.
A destination BLOCK can block the VPN server and is not a global killswitch.
Separate-process parent-death ordering remains unresolved.

Stage copy64MiB/free-space256MiB/32 parent-entry and journal32 lifetime-row
bounds remain. No deletion/adoption/recovery or generic-launch API is added.
Retired files and old pending/unknown records remain; owned retention is still
unfinished. Private paths/hashes/read handles are not a same-account or
administrator sandbox, vulnerability clearance or immutable Linux FD execution.

## Build and inspect

From the repository root, prepare a dedicated pinned build environment:

    python -m venv build/desktop-build-venv
    build/desktop-build-venv/Scripts/python.exe -m pip install -r clients/desktop/requirements-build.txt
    build/desktop-build-venv/Scripts/python.exe scripts/build_desktop.py --output build/desktop-package-dev23-unique

Use the environment's bin/python on Linux. Choose a never-existing direct
child of build for each output. The strict builder retains its source copy,
wheel, source distribution, logs and complete hash manifest. PEP517 runs with
the documented pinned build/setuptools versions and no dependency isolation
download. Build dependencies are separate from runtime dependencies.

Review the wheel/source archive members, metadata, entrypoint, approved runtime
resource and exact hashes before an isolated installation outside the checkout.
An offline installation can use a separately verified dependency wheelhouse:

    python -m venv /absolute/new/client-environment
    /absolute/new/client-environment/bin/python -m pip install --no-index --find-links /absolute/reviewed/wheelhouse /absolute/reviewed/maskproxy_device-0.1.0.dev23-py3-none-any.whl
    /absolute/new/client-environment/bin/python -I -m maskproxy_device --help

On Windows use a new private directory under the actual token profile and its
Scripts/python.exe. Never fall back to PATH or an old installed client.
No package publication or system-wide installation is authorized by a build.

## Device and runtime boundaries

Use --state-dir before CLI subcommands; consult --help for current arguments.
Control origin/CA, approved OpenVPN runtime/driver and TPM provider preparation
are separate and documented in docs/device-client.md and docs/development.md.
Never put private key contents, passwords or connection tickets in arguments.

A copied shared profile/TLS key does not prove physical device identity.
Account-owner unbind and target approval are distinct from certificate
revocation and preserve configuration, package and usage. Hardware attestation,
clone resistance and complete A-to-B-to-A client acceptance need their own
evidence. Subscription download tokens are distinct from node authentication.

Full Windows default-route/DNS, crash/reboot recovery, native installer/runtime
distribution, complete device switching and other platforms remain unfinished.
VMess/VLESS/Reality and other requested mature-core integrations are separate
work, not features of this OpenVPN device distribution. Component builds,
hashes/signatures/versions are not live vulnerability or production clearance.
