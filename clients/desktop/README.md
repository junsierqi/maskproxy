# Development source: dev21 Windows network policy gate

At source freeze: SDK81/dev21 build and installed acceptance are pending.
Later acceptance is recorded in the repository docs and active ledger.
Windows `connect` and `recover` now reject with `windows_network_policy_unavailable`
before profile/state access: the required ownership-preserving network lifecycle
is not yet integrated. There is no flag or environment override. Status, registration,
key operations and TAP inspection remain separate; Linux behavior is unchanged.
Existing records are preserved. The latest accepted installed release is still
dev20/SDK80 and does not contain this source fix. Do not treat core TLS/component
experiments as full Windows VPN support or a new installed release.

Earlier source-freeze/acceptance sections below are historical. Their immutable
dev20 inputs and archives remain unchanged; this is a new development source
version. Fixed-source tests: `python clients/desktop/test_windows_controller_gate.py`.

# Maskproxy device CLI

This staged Windows/Linux Python CLI imports a Maskproxy profile, creates a
protected local device key, registers explicitly and controls an approved
OpenVPN runtime. The versioned wheel installs the `maskproxy-device` command
and the equivalent `python -m maskproxy_device` entry.

Python 3.12 or later and cryptography 51.0.1 are required. Active VPN control
uses Windows x64 with the Platform Crypto Provider and approved TAP/runtime,
or Linux x64 root with the TPM2/OpenSSL provider and checked runtime companion.
Prepare the OpenVPN runtime, driver and system TPM provider separately using
the repository's `docs/device-client.md` and `docs/development.md`.

Build from the repository root in a dedicated build environment:

```powershell
python -m venv build/desktop-build-venv
build/desktop-build-venv/Scripts/python.exe -m pip install -r clients/desktop/requirements-build.txt
build/desktop-build-venv/Scripts/python.exe scripts/build_desktop.py --output build/desktop-package-0.1.0.dev21
```

On Linux use `build/desktop-build-venv/bin/python` for both commands after
creating the environment. Choose a new output directory for each build. The
builder retains its owned staging tree, wheel, source distribution and hash
report for review. Build dependencies are separate from runtime dependencies.

Install the reviewed wheel into a dedicated environment outside the checkout:

```sh
python -m venv /absolute/new/client-environment
/absolute/new/client-environment/bin/python -m pip install /absolute/reviewed/maskproxy_device-0.1.0.dev21-py3-none-any.whl
/absolute/new/client-environment/bin/python -I -m maskproxy_device --help
```

On Windows use a new directory under the actual user profile and its
`Scripts/python.exe`. An offline installation can use a separately verified
dependency wheelhouse with `--no-index --find-links /absolute/wheelhouse`.
Keep source/artifact hashes with the installation evidence.

The normal sequence is `init`, `status`, explicit `enroll`, foreground
`connect`, and explicit `recover` when reported necessary. Every command uses
`--state-dir` before its subcommand. Supply the trusted HTTPS control origin
and optional private control CA separately during initialization. Supply the
explicit approved `--runtime` during connection. Read `--help` for exact
arguments; never put private key contents or connection tickets in arguments.

Account-owner unbind and target fingerprint approval control a device switch.
Unbind preserves the shared configuration certificate and usage. Certificate
revocation is a separate operation. Local key protection proves possession;
remote hardware attestation and complete endpoint clone resistance are
separate assurance boundaries.

This wheel is the Python CLI distribution. Full Windows default-route/DNS,
crash/restart, native installer/runtime distribution and other platform
acceptance are tracked separately in the repository's active delivery ledger.
No package publication or system-wide installation is part of this build.
## Windows network recovery guard (TASK-62, scoped source verified)

The source controller now records a protected `windows-networks.sqlite3` intent
before creating a TAP/core, under a shared per-user Windows network lock. It
retains this last marker until normal writer retirement and a fresh complete
selected CIM/DNS view prove restoration. Unknown or changed state blocks new
connections across profiles. Do not delete pending stores to enable redial.

Legacy pending Windows session/adapter records without this baseline refuse
automatic recovery. Lost whole-Job proof requires a verified actual boot change;
same-boot equality alone is insufficient. A durable normal retirement receipt
can support same-boot recovery after the owner exits, with fresh exact verification.
Physical fault/reboot, installed-package parity and full client delivery remain
separate acceptance work; see the active ledger and stability record.

## Current development distribution

Working version `0.1.0.dev21` has80 SDK inputs. TASK138-142 added the empty
WFP session/worker, borrowed pipe reader, fixed source capsule, explicit pinned
Python3.14.11 runtime and original Job supervisor. These are inactive components:
no filters, route/DNS changes or controller activation. Engine-close records,
observed exit codes and original Job retirement are distinct results. Pipe phase
deadlines do not cancel synchronous Win32 acquisition/launch/retirement calls.

TASK145 added `DynamicWfpSublayer()`. TASK146 changes this staged API before
distribution: construction only prepares an original key and immutable `intent`
bytes, without WFP calls. The integrating writer must durably record that intent
before explicit no-argument `add()` creates its original dynamic engine and one
fixed empty nonpersistent sublayer. Reading intent is not journal durability or
authority to reconstruct an owner. Unused `close()` makes no WFP call and cannot
claim engine closure. The component has no filter/delete/adopt API and
changes no packet decisions. Use only within a separately approved bounded
original worker; it is not integrated into the fixed empty worker/controller.
Run its failure/ownership models from the root with
`python clients/desktop/test_windows_wfp_sublayer.py`. Independent native object
presence/absence and SDK ABI evidence is tracked separately in TASK145.

Historical dev11 immutable package and installed component results are tracked by
`.idea-to-code/continuous-hardening/artifacts/task143-build-final.json` and
`docs/development.md`. Native component proofs do not establish shared-network
ownership, complete recovery, installed acceptance on every platform or full VPN.
TASK147 adds dedicated `WfpJournal` and `DurableWfpSublayer(private_root)`
components. The latter internally prepares its object, commits exact intent,
attempts Add once, and commits its report before returning ready. Original
resource retirement and committed journal completion remain separate. Exact
data replay can resolve commit acknowledgements; native Add is never replayed.
The private history retains up to32 records of at most16384 canonical bytes and
refuses new operations when full or unresolved. It has no history deletion,
automatic rollover or saved-record adoption. Use only inside an explicitly
approved bounded original worker context; fixed durable worker integration is staged in TASK148-149.
Run `python clients/desktop/test_windows_wfp_journal.py` and
`python clients/desktop/test_windows_wfp_writer.py` from the root. Real private
storage tests require supported private ancestors; skipped tests are explicit.

TASK148 staged a separate fixed durable worker and compressed in-memory source
capsule with nineteen fixed source lengths/hashes (working dev20 uses twenty).
Per-file bounded decompression
and full verification precede compilation, with the original192KiB payload cap.
There is no extraction, caller entrypoint or disk-package fallback. The worker
requires an independently approved runtime and original bounded Job parent;
the source capsule approves no interpreter and launches nothing. Its finite
startup/control/records do not cancel synchronous SQL/native APIs. This worker
is supervised by the separately staged TASK149 SDK parent. Run the new source/protocol models
with `python clients/desktop/test_windows_wfp_durable_capsule.py` and
`python clients/desktop/test_windows_wfp_durable_worker.py` from the root.

TASK149 adds `DurableWfpWorker(runtime_root, journal_root, hold_ms=60000)`;
`hold_ms` accepts only1000 or60000. Both directories must already satisfy private
storage policy and be disjoint (neither contains the other). The parent approves
the exact runtime, pins every journal ancestor/root, and starts only its fixed
source capsule (originally19sources; working dev20 approves20) in its original Job. Child retirement precedes root pins and
runtime pins. Typed ready/closed records separate original worker retirement,
engine closure, durable completion, observed leader result and normal release.
Forced retirement preserves pending journal rows and supplies no close witness.
Unknown original root-pin close is never retried; original ownership and the
first resource exception remain retained. Run
`python clients/desktop/test_windows_wfp_durable_supervisor.py` from the root.
This staged component creates only an empty sublayer; no filters, routing, DNS,
controller recovery or saved-record adoption are provided. Dev18 introduced
the explicit retained v2 history described below; TASK163 source/native component acceptance passed.

TASK150 corrects the older `EmptyWfpWorker` completion classification: normal
release requires a completely validated terminal protocol, not only a valid
engine-close record and observed zero. Malformed/extra/truncated trailing output
raises and leaves normal release false while preserving known engine/Job facts.
The durable supervisor remains byte-identical and compatible. Run
`python clients/desktop/test_windows_wfp_supervisor.py` (21 models) and the
31 durable supervisor models. Actual-child reader fault injection is explicit
fixture evidence; no claim that genuine worker code produces malformed output.

Working dev20 contains80 SDK inputs, including the inactive finite IPv4
candidate and the staged original UDP socket owner described below. TASK171
passed24fake lifecycle and5source audit models, with no native execution.
Latest installed evidence at this source freeze is TASK168 dev19/79inputs
(Windows14/Linux11 component modes). New Python UDP native/installed proof
remains pending. Each immutable build
requires its own archive and fresh installed-origin verification; later build
and platform results belong in docs/development.md. Historical dev11 results
apply to its frozen71-input package. All native examples here remain staged
components, not complete VPN, controller recovery or production installation.

Frozen `0.1.0.dev6` has 65 SDK inputs, including readonly route and unicast address
observers. Its fresh Windows/Linux installed component acceptance is tracked in
TASK136. Linux temporary executable tmpfs testing provides no persistent
installation or reboot-durability claim; full VPN acceptance remains separate.

Frozen `0.1.0.dev5` packages 63 SDK inputs. It adds the inactive
complete service transcript, original-channel prepared intake, fixed unsupported
negative ACK and separate terminal service-session owner. The session coordinator
closes only its proven original child/channel/runtime, retaining uncertain owners
and file pins. These components remain disconnected from normal controller VPN
startup; they add no native network effects, adapter ownership, legacy recovery
migration or successful service broker. Exact current build and installed parity
results, including blocked platforms, belong in the active repository ledger.

Historical `0.1.0.dev4` froze 61 SDK inputs, including strict shared
JSON, DPAPI output ownership, readonly TAP inspection and inactive Windows wire,
original-process/channel and startup-journal components, hardened original
native resource release ownership and complete readonly IP-interface rows. These components do not
enable generic VPN startup, migrate legacy guards or establish full installation
or VPN acceptance. Build and installed component evidence is recorded separately.

Historical `0.1.0.dev3` froze 60 SDK inputs before the later resource and
IP-interface additions. Its artifacts and acceptance records remain unchanged.

Historical version `0.1.0.dev2` additionally includes the corrected Windows System4 kernel
lifetime identity and protected legacy observation/restart transition. Historical
`0.1.0.dev1` introduced the DNS/network observers and durable network guard.
Build into a new directory and verify the complete manifest before installing
into a new isolated environment. Historical package evidence does not cover
these additions. Current executed installation and VPN evidence, including its
remaining platform/restart limits, belongs in the active ledger and
`docs/stability.md`; this package excludes the OpenVPN core and TAP driver.

Fresh installed boot/key/origin components do not establish full installed VPN
or retained legacy network restoration. A changed or uncertain network still
retains its guard; do not delete it or adopt a new baseline to permit redial.


TASK140 introduced `0.1.0.dev9` with69 SDK inputs. Its
`windows_wfp_capsule` copies thirteen bundled source files into a bounded,
hash-checked in-memory frame. Its fixed bootstrap loads only that closure and
enters the empty WFP worker; it accepts no caller-selected module or command.
Run `python clients/desktop/test_windows_wfp_capsule.py` from the repository root.
This module launches no process and approves no interpreter. Its frame reads
require a bounded original Job parent. Runtime approval, SDK parent supervisor,
controller activation and full VPN recovery acceptance remain outstanding.
No dev9 archive or installed verification is implied by the working version.

TASK141 introduced `0.1.0.dev10` with70 SDK inputs.
`windows_wfp_runtime.ApprovedWorkerRuntime(root)` accepts an explicit private
Windows token-profile directory containing `python-3.14.11-embed-amd64.zip`
and exactly its37 vendor files. The archive must match bundled official SHA-256;
it supplies the complete file sizes/hashes without caller trust manifests.
The SDK checks existing permissions and pins original ancestors/archive/files;
it downloads, extracts, repairs and launches nothing. Close this context only
after the enclosing original child owner confirms retirement. The fixed SDK
parent supervisor is described below; this context alone is not VPN activation.
Run `python clients/desktop/test_windows_wfp_runtime.py` from the root.
No dev10 archive/installed distribution or live vulnerability clearance is implied.

TASK142 advances the working version to `0.1.0.dev11` with71 SDK inputs.
`windows_wfp_supervisor.EmptyWfpWorker(root, hold_ms=60000)` explicitly creates
its own approved runtime and fixed empty worker. Only1000/60000ms profiles are
accepted. `close()` requests normal release, `disconnect()` closes its owned
input, `wait()` observes the fixed hold and `abort()` retires the original Job.
No caller commands, sources, existing child or trust manifest can be supplied.
The original child must retire before runtime pins; unknowns retain the original
owner and block replacements. Engine-close records, observed exit code, normal
Job retirement and normal release remain distinct results. Pipe phase bounds
are15s startup/10s terminal; they do not cancel synchronous Win32 acquisition,
launch or retirement calls. This is an inactive no-filter component, not VPN
connection or recovery authority. Run
`python clients/desktop/test_windows_wfp_supervisor.py` from the root.
Dev11 immutable archives and installed component evidence are tracked in
`.idea-to-code/continuous-hardening/artifacts/task143-build-final.json` and the active
ledger. An archive or installed component pass does not establish full VPN
recovery, controller activation or persistent Linux installation.

The historical dev11 package has71 SDK inputs plus `pyproject.toml` and its frozen README.
Its installed source capsule reads thirteen exact installed modules. TASK143
checks actual offline Windows/Linux origins, dependencies and component entry
points, plus the fixed no-filter supervisor from the Windows installation.
The native fixture prepares a new private37-file Python3.14.11 runtime from the
exact approved vendor archive; it preserves prior installations and host guards.
Temporary Linux acceptance uses an explicitly approved fresh file-backed
/data scratch root, with no automatic tmpfs fallback or mount changes. It keeps
the192MiB root-disk reserve,128MiB observed fixture budget and original resource
admission/ongoing checks. The test files physically persist; this does not prove
production deployment durability or authorize cleanup of older data. See `docs/development.md` for actual
acceptance results and the distinction between these components and full VPN.


## Retained WFP history introduced in dev18 (TASK163)

The fixed durable worker now selects retained v2 data history. The direct
`DurableWfpSublayer` API keeps its legacy default; `retained=True` selects the
new internally fixed store. Both formats use `wfp-mutations.sqlite3`. V2 has
user_version2 and hot/archived tables; existing v1 is refused before SQL writes
or native owner preparation. There is no migration, alternate-root fallback,
old guard clearing, or native authority from archived receipts.

V2 keeps32hot records and at most4096closed archived records under the same
16MiB/4096page physical bound. Only completely closed hot history is copied
byte-for-byte into the archive, in the same FULL transaction as the next
intent. All history and original-actor exact data replay remain available;
unknown/pending/corrupt history blocks new operations. Capacity/disk exhaustion
still fails closed. Retention/export beyond that finite budget is not supplied.

The fixed capsule has20approved source files and retains its192KiB payload,
15second startup/10second terminal and original runtime/Job/root-pin policies.
No request flag accepts caller source or changes this mode. Run
`python clients/desktop/test_windows_wfp_history.py` for the data tests; a
supported explicit private temporary context is required on Windows. Actual
native, installed-package and full VPN evidence remain separately recorded.

TASK163 final source cohort `task163-98a84720ea` passes312Windows tests/0skips,
33genuine normal original worker operations, exact32cipher archive preservation,
force/pending refusal and a genuine worker over4096synthetic closed records.
Linux private SQLite133tests/0skips also pass. This is source/native component
evidence; TASK164 subsequently passed the immutable dev18 package and installed
component verification. That does not establish full VPN acceptance.

## Inactive finite IPv4 input candidate (TASK167)

Dev19 adds `windows_finite_address.FiniteIpv4Address`, a pure frozen data
contract. It accepts existing validated interface selectors and canonical
unicast IPv4, positive exact integer lifetimes at most60seconds with preferred
at mostvalid, fixed /32/manual origins and SkipAsSourceTRUE. Its `intent` and
`from_intent()` provide exact bounded1024byte canonical JSON encoding/decoding.
Unknown/duplicate fields, aliases, invalid addresses and unbounded lifetimes
refuse. Equal bytes are data replay, never authorization to replay an OS call.

The component loads no DLL, selects no live interface, creates no address,
records no durable intent and supplies no renewal/deletion/ownership authority.
TASK166 actually observed full address-row equality across deletion/recreation;
neither timestamps nor equal rows establish generation identity. TASK167's
independent C/System32 constructor-only80byte ABI check is separate from live
network behavior. The controller and fixed20source WFP capsule remain unchanged.
Run `python clients/desktop/test_windows_finite_address.py` from the repository
root. This source snapshot precedes dev19 installation acceptance; subsequent
results are recorded externally without rewriting the frozen package inputs.


## Staged original Windows UDP owner (TASK171)

Dev20 includes `windows_udp_transport.WindowsUdpTransport(interface, source,
peer, port)`. The controller and CLI do not import or activate it. Explicit
construction on supported Windows amd64 creates one original noninheritable,
exclusive connected IPv4 UDP socket using a validated existing source and
numeric peer. The option is a four-byte network-order interface index with
host-order readback; identities and addresses are readonly observations, never
an immutable interface-generation pin or host configuration authority.

The owner accepts exact bytes of1to16384bytes, one send only, fixed16385byte
receive capacity and200ms IO timeout. Empty/oversize packets, uncertain sends,
state/identity changes and unknown native results refuse; only receive timeout
returns no data. Creator Thread identity and reentry checks protect operations.
Close is attempted once; an unknown close retains the original object and
cleanup_owner without descriptor adoption or retry. Successful send/close is
not a delivery receipt or accounting settlement. Synchronous OS calls are not
guaranteed cancellable by those user-mode deadlines.

Run `python clients/desktop/test_windows_udp_transport.py` for24explicit fake
tests. These tests and TASK171's source audit are separate from native and new
installed verification, which are pending at this source freeze. Prior C
socket/packet fixtures do not establish this Python component's native behavior.
Full VPN, relay/core integration, default route/DNS and recovery remain separate.
Later acceptance results belong in external repository docs without editing
this frozen README or other package inputs.
