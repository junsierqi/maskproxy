# Maskproxy device development distribution

At this source freeze, version 0.1.0.dev22 contains 84 SDK inputs and two
packaging inputs (this README and pyproject.toml). New build and installed
acceptance are pending at this freeze; later results belong in the repository
docs and active ledger, without rewriting these frozen inputs.

The latest accepted installed snapshot before this freeze is dev21 / SDK81
(TASK178). Its copied source, archives and receipts remain historical and
unchanged. Version labels alone are not provenance: retain the complete source
manifest, build report and archive hashes for the particular artifact.

## Current behavior

The CLI provides protected device-key/profile operations, explicit enrollment,
status and staged approved OpenVPN control. Python 3.12 or later and
cryptography 51.0.1 are required. The distribution installs maskproxy-device
and the equivalent python -m maskproxy_device entry.

Windows connect and recover currently refuse with
windows_network_policy_unavailable before profile/state access. There is no
flag or environment bypass. Help, registration, key operations and readonly
TAP inspection remain separate. Existing Linux control behavior is unchanged.
Do not clear old pending records to enable connection.

Current new components, separate from controller activation:

- Fixed inactive UDP BLOCK candidate and owned ctypes memory projection.
  Canonical data, paths, hashes and AppID bytes do not authorize system changes.
- RuntimeStage creates one fresh private approved six-file Windows runtime
  copy with original approval/pins and child/channel affiliation. It bounds
  each copy to 64 MiB, requires observed free-space reserves of 256 MiB, and
  admits at most 32 entries in its dedicated parent. Unknown resource closure
  retains the original owner and refuses retries/new staging.
- RuntimeStage has no deletion, adoption, recovery or generic launcher API.
  Retired files remain; durable ownership/cleanup is unfinished. A private
  unique path is not a hostile same-account or administrator sandbox.

TASK180/182 verify the fixed UDP data/projection source; TASK183 independently
compares its memory on Windows. TASK185 source models and TASK186 actual
normal/suspended-abort runs verify RuntimeStage with original child/channel
types and direct observations before each internal pin close. Those staged
source results do not establish installation of this dev22 distribution.
Earlier UDP relay/core TLS and empty/durable WFP component results retain their
own scope. No new filter, route, DNS or controller activation is implied.

## Build and inspect

From the repository root, prepare a dedicated pinned build environment:

    python -m venv build/desktop-build-venv
    build/desktop-build-venv/Scripts/python.exe -m pip install -r clients/desktop/requirements-build.txt
    build/desktop-build-venv/Scripts/python.exe scripts/build_desktop.py --output build/desktop-package-dev22-unique

Use the environment's bin/python on Linux. Choose a never-existing direct
child of build for each output. The strict builder retains its source copy,
wheel, source distribution, logs and complete hash manifest. PEP517 runs with
the documented pinned build/setuptools versions and no dependency isolation
download. Build dependencies are separate from runtime dependencies.

Review the wheel/source archive members, metadata, entrypoint, approved runtime
resource and exact hashes before an isolated installation outside the checkout.
An offline installation can use a separately verified dependency wheelhouse:

    python -m venv /absolute/new/client-environment
    /absolute/new/client-environment/bin/python -m pip install --no-index --find-links /absolute/reviewed/wheelhouse /absolute/reviewed/maskproxy_device-0.1.0.dev22-py3-none-any.whl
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
