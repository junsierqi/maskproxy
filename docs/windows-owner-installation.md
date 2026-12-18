# Windows owner installation and runtime admission

TASK235 / REQ-235 is a source/design checkpoint for the existing MB-4 persistent
owner requirement. TASK234 accepted an isolated SYSTEM directory/state/receipt
fixture. It did not implement a production installer, service restart, recovery
journal or authenticated IPC. The production Windows networking gate stays closed.

## Existing implementation and the missing authority

The standalone native components are in `clients/desktop/windows_service`:

| Component | Existing contract | Authority still supplied by its caller |
| --- | --- | --- |
| `service_host.cpp` | Fixed old `MaskProxyOwner` SCM identity stub; never RUNNING | Installation, storage, executor and recovery are absent |
| `StorageRoot` | Original fixed OS ProgramFiles ancestor admission; no creation | Permission to initialize a new product installation |
| Fixed directory primitive | Exclusive create or existing-only open; no delete sharing | Actual object/SD admission and installation context |
| `StorageIdentity` | Fixed state file, current-user DPAPI, original context and nonce | Service/initializer identity and actual SD before data I/O |
| `StorageInstallation` | Fixed receipt derived from a live verified state | Actual receipt SD before I/O; bootstrap and recovery authority |

SYSTEM membership, service-SID syntax, a parsed receipt, file IDs and matching
hashes each have a bounded meaning. None alone authorizes first installation,
proves an old writer retired or makes existing objects ours. SYSTEM DPAPI is
shared with other SYSTEM processes; public service-SID entropy is context
binding, not another principal or rollback protection.

## Selected composition

Use separate installer-owned initialization and existing-only runtime entry
points. Do not add `--initialize`, a client IPC initializer, a configuration flag
or create-on-missing fallback to the service. Runtime admission must never call
the directory/state/receipt create or commit paths, change an ACL, truncate data,
generate a replacement nonce or delete an unrecognized installation.

The standard Windows Installer route is the selected package direction to
evaluate before writing a custom installer transaction engine. This is not an
accepted MSI implementation. Its package identity, source/signature policy,
exact action ordering, privileged context, service collision handling and
transaction failure behavior still need a separately scoped native experiment.
Do not invent a ProductCode merely to make an authorization predicate pass.

### Fresh installation

The installer is an administrator-authorized machine installation, separate
from an ordinary user's request to connect. A native deferred DLL custom action
can provide a narrow initialization entry. Require the actual non-impersonating
SYSTEM context, the expected installer session/mode and fixed bounded action
data; deny rollback/commit execution of the initialization entry. There must be
no caller-supplied path, service name, SID, SD, executable or replacement record.
Package identity and `CustomActionData` constrain a trusted installation; they
are not secrets or standalone credentials for an ordinary process. Windows
Installer elevation flags do not substitute for inspecting the actual token.
See Microsoft's [custom action security](https://learn.microsoft.com/en-us/windows/win32/msi/custom-action-security),
[deferred actions](https://learn.microsoft.com/en-us/windows/win32/msi/deferred-execution-custom-actions)
and [limited deferred context](https://learn.microsoft.com/en-us/windows/win32/msi/obtaining-context-information-for-deferred-execution-custom-actions).

Keep package/service/image installation distinct from protected store creation:

1. Establish a fresh fixed production service namespace and trusted executable
   location under admitted OS ancestors. Refuse service or image collisions;
   an installer table entry alone does not prove exclusive creation. Verify the
   actual SCM object, configuration, descriptor and original image capability.
2. Resolve the exact new service SID through the OS and construct the existing
   strict native SD. Never calculate a substitute SID or accept client bytes if
   lookup fails. Creating/configuring a service is privileged initialization;
   merely resolving its account name is not.
3. With the original admitted `StorageRoot` bootstrap-parent capability held,
   exclusively create the fixed `MaskProxyOwner` data directory. Admit its actual
   object and exact218 SD before child I/O. A collision is a refusal, including
   an empty directory with apparently suitable permissions.
4. Exclusively create state, admit actual SD, commit and verify its nonce/context.
   Then exclusively create installation receipt from that live identity, admit
   actual SD, commit and verify the complete coupled context. Preserve the
   original roots/directory/data owners through the operation.
5. Retire receipt before state, then directory and ancestors, observing each
   original result. Installation completion and known resource retirement are
   separate facts. Any write/flush/readback/release uncertainty retains the
   affected owner and a bounded UNKNOWN diagnosis.

The selected initial installer experiment must keep its new service disabled
and must not start it inside the MSI transaction. Production enable/start needs
its own proven gate after successful package completion, verified store and
known initializer retirement. Auto-start, repair, upgrade and reboot behavior
remain unaccepted; do not enable an incomplete owner simply to finish packaging.
The [ServiceInstall table](https://learn.microsoft.com/en-us/windows/win32/msi/serviceinstall-table)
and [MsiServiceConfig table](https://learn.microsoft.com/en-us/windows/win32/msi/msiserviceconfig-table)
provide standard facilities, not the missing original-object evidence.

Do not use `CreateFolder` plus a later ACL rewrite as ownership proof for the
protected data root. MSI [folder lifecycle](https://learn.microsoft.com/en-us/windows/win32/msi/createfolder-table)
and [permission application](https://learn.microsoft.com/en-us/windows/win32/msi/msilockpermissionsex-table)
must be reviewed before applying those tables to package-owned image resources.
They must not automatically remove, adopt or reset protected state on failure,
repair, uninstall or rollback. Incomplete exclusive creation may leave a
protected orphan; another install must refuse it until a separately verified
recovery path can establish ownership and old-writer retirement. Do not invent
rollback cleanup from a saved name or ID.

### Runtime admission

The runtime composition opens only an existing store. Its caller must first
authenticate the fixed service, reject thread impersonation and retain the
original admitted service/image context. A generic native component accepting
a trusted SID is not itself that authentication boundary.

1. Acquire `StorageRoot` in inspect mode. Open only the fixed existing directory
   relative to its original parent. Admit the actual original object and exact
   SYSTEM/service-SID descriptor before opening state.
2. Open state existing-only, admit its actual original SD before verify, and
   verify its original-handle context and DPAPI record.
3. Open receipt from that live verified identity, admit its actual original SD
   before verify, then require the matching state nonce/SID and all three
   original object identities. Missing files, aliases, reparse objects, context
   or descriptor conflicts, bad ciphertext and uncertain native results refuse
   admission without initialization, permission repair or cleanup.
4. Publish admitted status only after all checks. Do not expose mutable child
   owners to clients. Retain receipt, identity, directory and original root
   capabilities until explicit retirement in that dependency order. Unknown
   child release blocks parent release and remains observable; no destructor
   retry or error-to-empty conversion.

This admits an existing record, not a live operational journal, exclusive
recovery ownership, authenticated client, rollback freshness or permission to
change networking. Single-writer admission and original-writer retirement must
be established for each later operational mutation. The inactive composition
can be implemented and tested independently before linking a new service host.

## Legacy namespace and observed local facts

`MaskProxyOwner` in the old TASK217 service context and the TASK227 probe remain
UNKNOWN. Do not query them to adopt, reconfigure, start, delete or claim cleanup.
The current215 stub and all accepted26 native input bytes remain unchanged.
A new production service needs a fixed separately registered namespace;
`MaskProxyOwnerV1` is only a candidate, not activated or reserved by this document.
The fixed data-directory leaf is a separate namespace. Its existence never
grants ownership, regardless of service name. There is no implicit migration.
Retain WFP72289/72296 and all old logs/protections.

The TASK235 readonly local coordinator exited0. Its native
`LookupAccountNameW` for the hypothetical account
`NT SERVICE\MaskProxyOwner235NameProbe` failed with1332; no SCM handle was opened
and no service was created or queried. This disproves assuming that any arbitrary
future service name already resolves in this local context. It does not prove
the account's installed state or lookup timing on other hosts. The next installer
experiment must measure lookup after its own exclusive service creation and
must fail closed on lookup failure. Microsoft's [service SID contract](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)
specifies OS lookup; it does not supply installation authority.

Local command discovery found `msiexec.exe` and `dotnet.exe`, and did not find
`wix`, `candle` or `light` through that command lookup. Its exit1 accompanies the
missing commands, not a failed MSI execution. No installer was executed or tool
installed. Absence from command lookup is not proof that no WiX files exist.

Raw readonly facts, source hashes, checks and review are retained in
`build/task235-plan/`. This node uses source-only/manual-inspection evidence and
same-agent review. No new SYSTEM service, package, crash, physical persistence,
network, accounting or full-client acceptance is claimed. Next implement and
verify the bounded existing-only composition, then separately verify installer
authority and native faults/replay/IPC/journal before production activation.

## TASK236: inactive existing-only runtime reader

`StorageRuntime` now encapsulates the directory/state/receipt admission sequence
over a **borrowed original admitted directory** and a complete trusted native
service SID. The caller still authenticates the fixed service/image, admits and
retains OS ancestors, and retains its original directory through explicit close.
This component does not acquire `StorageRoot` or authenticate a caller. SID
format validation does not turn client bytes into trusted input.

The noncopy owner first rejects thread impersonation. It observes the actual
directory object and queries/admits its original native descriptor using218.
It then opens state existing-only, admits that actual object's descriptor before
verify, opens receipt from the live verified identity, admits its actual
descriptor before verify, and compares the coupled current original context.
The three native query-output slots exist before their calls. A successful query
must return a non-null native allocation; an error with a non-null output is
UNKNOWN and retained, not guessed safe to free. Known outputs remain owned until
explicit retirement.

Both child owners are private. There is no create/commit, arbitrary path, policy
callback, initialization flag, permission repair, delete or networking entry.
`record()` publishes a copy only after admission and a fresh original-context
comparison; it does not grant bootstrap/recovery authority. Admission records
an observation, not continuous ACL monitoring, installer identity, freshness,
single-writer ownership or permission for later operations. A later journal
mutation needs its own current authorization and original-writer boundary.

`close()` explicitly retires receipt before state, then the three descriptors in
reverse order and any original query-token handle. A failed/uncertain child or
native release blocks the remainder; there is no destructor retry. It never
closes the borrowed directory/OS ancestors. Retain the whole reader and outer
owners on UNKNOWN. Repeated open is rejected even after a known refusal or
successful close; known completed close is idempotent.

Local evidence uses a new ordinary-user fixture, not a SYSTEM installation:

| Native verification | Observed result |
| --- | --- |
| Refusals |12 exact refusals: null/invalid/wrong namespace/authority/length SID; null/invalid/file/pipe directory handle; ordinary-user descriptor; missing READ_CONTROL; actual self-impersonation |
| Descriptor calls | Two actual queries: one successful allocated descriptor rejected by218 and one access-denied query with no allocation; one known native free |
| Data boundary | No child data handles or crypto calls on these paths; both original four-byte sentinels remain unchanged |
| Retirement | One original impersonation query-token handle closed; thread reverted; seven fixture handles closed; three new objects independently absent |
| Repeat behavior | Fresh record absent, refusal terminal, known close idempotent, closed record absent and reopen denied; borrowed original directory handles survive reader retirement |

Strict pinned MSVC14.36.32532/compiler19.36.32548.0/SDK10.0.22621.0 C++20
static-runtime `/W4 /WX` build and automatic format checks pass. All10 related
CTests pass; the reviewed CTest report records1.22 seconds. Original coordinator
and all configure/build/CTest command exits are observed0. The earlier object
reparse test still records skip1314; no privilege was enabled to remove it.
Existing identity/receipt tests retain their newly generated encrypted corpora
under `build/windows-owner-task236`; old corpora/logs remain separate.

The first passing test had10 refusals. Review added the wrong-length SID and
actual reduced READ_CONTROL case; the next build/test passed12. First logs and
source hashes remain unchanged. An asynchronous copy captured the edited
pre-format test rather than the first test source; that snapshot is preserved
as captured. The separately reconstructed first test is checked against the
first coordinator's recorded SHA256; it is not relabeled as an original copy.
Current reviewed inputs and command records are separate. The implementation
itself did not change during this test coverage addition. Final review also
requires an independent absence query for each of the three new fixture objects;
the final strict build and10 CTests pass in1.10 seconds. All original command
exits are observed; the final runtime test reports12 refusals with the same
known resource counts.

Reproduce with the existing standalone pinned configure/build command using
`build/windows-owner-task236`, then:

```powershell
ctest --test-dir build/windows-owner-task236 -C Release --output-on-failure
ctest --test-dir build/windows-owner-task236 -C Release -R "^storage_runtime$" --output-on-failure -V
```

Native source context is now29 files; old26 bytes are unchanged except standalone
CMake registration of the new component/test. The inactive215 host is still
unlinked. Source142/SDK96/frozen98, historical QA and all UNKNOWN remain exact.
Raw records, hashes, source variants and review are in `build/task236-plan`.
Same-agent source/fixture review only: no positive SYSTEM admission, MSI/service
activation, native release/output fault injection, crash/replay or full-client
acceptance. Next use a fresh dedicated SYSTEM fixture to verify this reader on
the admitted directory and real coupled state/receipt, with original child/Job,
descriptor/DPAPI/SCM lifetime and old protection guards observed to completion.

## TASK237: SYSTEM existing-only reader fixture

TASK237 / REQ-237 adds fresh actual SYSTEM evidence for the inactive runtime
reader. It does not rebind or rerun TASK234's accepted26-source context. New
`MaskProxyStorageProbe237`, `t237-store` UUID input and protected `MaskProxyQA237`
anchor use the current29-source context and16 product code/header inputs.
Historical234/230/236 inputs, raw corpora and all UNKNOWN remain separate.

The only product edit preserves the old manual child's8192-byte native descriptor
bound in `StorageRuntime`, after successful/non-null native query and before218
policy admission. Existing formats, primitives, CMake registration, inactive215
host and source142/SDK96/frozen98 are unchanged. The old236 reader bytes remain
archived; removing the bounded guard restores them exactly. This preserves the
checker being replaced, not a claim that an oversized accepted production
descriptor was observed. Native oversized-output/release faults were not injected.

The parent uses the accepted234 original OS ancestor/directory/state/receipt
creation pattern in a fresh isolated anchor. After both parent data owners close,
an independently created suspended child is atomically assigned to the original
Job with only its reduced original directory and private pipe inherited. Actual
SYSTEM/enabled exact service SID, original image, token, birth and initial Job
membership precede resume. In that authenticated fixture context the child calls
the committed reader, whose private owners admit the directory and each file's
actual object/SD before data verification.

The child checks actual component counters before and after explicit retirement:
three SD queries and three known frees, one state and one receipt decrypt/free,
one state and one receipt data-handle close, and no impersonation query handle.
It publishes its matching coupled nonce and two bounded actual ciphertext lengths
only through the fixed private96-byte message. The parent requires message
version3 and those exact counters after original process/thread retirement and
successful whole-Job active0 and assigned/listed0 queries. Only then may it read
the private proof/EOF and continue owned cleanup. The public400-byte proof also
uses version3; its existing76 DWORD/four-ID layout remains unchanged. Child SD
counters are validated in the native private-message receiver, not added as new
public DWORDs or inferred from a model.

Actual primary cohort: `task237-storage-a4da109f83`. Original coordinator24764
exited0, its log descriptor closed, and the2449-byte native RPC receipt matches
the decoded accepted result and frozen executed sources.

| Actual fixture result | Observed evidence |
| --- | --- |
| Independent reader | Child6236 exits0; original token/image/birth/SID admitted; private version3 coupled proof/EOF accepted |
| Whole Job | Two successful accounting and membership queries; final cumulative total2, active0, limit-terminated0, assigned/listed0 |
| Transient member | One different member observed; image/origin remains unconfirmed, no saved PID opened |
| SD/crypto | Nine parent and three child protected-object SD admissions/frees; two OS-ancestor SD admissions/frees separately; total six DPAPI calls/frees and four data handles closed |
| Data/context | State and receipt written/read and matching nonce/context; actual ciphertext390/406 bytes, receipt plaintext184; lengths are observations, not format constants |
| Original metadata/cleanup | Three live metadata pins and three DELETE handles retired; original no-delete-share store pin transition retains the private parent/current SD-ID/live metadata/known-writer evidence; four new objects independently absent |
| Restricted actor |12 actual path access attempts denied5; this does not identify which individual ancestor/leaf ACE refused access |
| SCM | Original service6248 naturally exits50; original start thread retired; duplicate create1073, one DeleteService, specific absence1060 and all original references closed |
| Outer lifetime | Three worker Jobs and one native reader Job complete before117 reverse-order pins; six Windows/Linux protected snapshots match |
| Negative evidence | Nine models,22 extra query/cipher/version negatives, five allowed diagnostic variants, seven actual local role refusals87;170 mutations of actual accepted receipts refused |

Total Job process count is diagnostic. Query failure, missing membership evidence
or a live/unconfirmed child is never treated as empty. The metadata transition
retains the old proof obligations; names or saved IDs alone cannot authorize
removal. No old service, WFP rule, UNKNOWN context or foreign resource was adopted.

Pinned MSVC14.36.32532/compiler19.36.32548.0/SDK10.0.22621.0 C++20/static CRT
`/W4 /WX`, native/Python format, lint, source parsing and10 local CTests pass;
local CTest report1.25 seconds. The old reparse fixture still explicitly skips1314.
Native QA actor/storage images are168448/187904 bytes, within the unchanged
262144-byte per-image limit. RPC/stdout/raw-output bounds and256MiB reserve are
unchanged. Every original local build/model/grammar/coordinator/auditor command
has an observed exit; no test remains detached or awaiting a result.

The new private `qa_task237_runtime_store.py` exposes bounded local build and
model actions. Its already executed remote context must never be retried or
rebound; a future native experiment needs a new registered context. Preserve
`build/task237-plan`, the new native build directory and the full ignored cohort,
including executed sources, original logs, raw receipts and all previous evidence.
Credentials were stdin only. No reboot, alternate host, tool installation, SDK
copy, production root or network activation occurred.

This is same-agent source/fixture review of actual existing-only SYSTEM reading.
The QA anchor adds an isolated level under ProgramFiles, and the SDK belongs to
the approved controlled test context. Neither proves production installer
authorization, hostile SYSTEM-peer isolation, freshness/rollback protection,
crash/restart, physical durability or operational recovery. Installer authority,
service/image/root composition, write/flush/release faults, original-writer
retirement across crashes, journal/IPC and complete networking/device/client
acceptance remain required. The MB/REQ/TASK master ledger stays authoritative.


## TASK238 actual read-only MSI session context

This is a test-only Windows Installer SDK fixture, not a production installer
or an initialization permit. The 29 product inputs remain byte-exact with
TASK237. Eleven new private QA inputs build and inspect a bounded MSI database,
read-only custom-action DLL and original synchronous client. There are no
application file, registry, service, product publication or reboot actions.
The fixed QA ProductCode is data, not authorization. Three checked synchronous
actions observe immediate, deferred NoImpersonate and commit NoImpersonate
contexts. No custom action creates or initializes the product store.

Actual primary cohort `task238-storage-662314d04e` completed once. Original
coordinator26440 exited0, its log descriptor closed, and its start/exit/hash
receipts remain in `build/task238-plan`. The client received MSI result0 and
three structured records; own ProductCode state was INSTALLSTATE_UNKNOWN(-1)
before and after. Callback registration/restoration and the original immutable
package handle closed successfully. The three phase records respectively show
mode/flags `[1,0,0,0]`, `[2,1,0,0]`, `[3,0,0,1]`; all observed primary/effective
SYSTEM, no thread token, one query-token close and checked supported context
data. No-thread-token is this run's observation, not a guarantee inferred from
NoImpersonate. Default checked synchronous action returns and known resource
close paths establish bounded entry results, not death of shared MSI hosts.
Shared Windows Installer services/processes remain unowned and untouched.

The temporary QA service reports RUNNING with no accepted controls after actual
identity/context checks and before invoking MSI. SCM startup locking can block
starting another service while START_PENDING; both producer and native actor
were updated before execution to admit this explicit QA state. Product service
host behavior is unchanged and never reports RUNNING. The new actor's bounded
ready wait8s was registered before execution; outer15s/RPC90s, image262144,
stdout/raw and memory reserve bounds remain unchanged. No retry after execution.
See Microsoft [service startup](https://learn.microsoft.com/en-us/windows/win32/services/service-startup)
and [custom action security](https://learn.microsoft.com/en-us/windows/win32/msi/custom-action-security).

After MSI returned and owned client resources closed, the existing isolated
store fixture created and removed four objects. Independent SYSTEM reader5048
retired with process/thread exit0, private96-byte runtime proof checking three
actual descriptors and two decryptions, EOF, and two successful whole-Job
queries: Total2/Active0/listed0. The extra membership observation does not identify
another process. Public version4 proof is528 bytes, adding32 MSI DWORDs to the
previous76; original lifetime and metadata no-DELETE transition checks remain.
Three worker Jobs plus the native child Job retired before118 pins closed;
this includes every old117 input and one new immutable package pin. Six old
Windows/Linux protection maps matched. Twelve restricted path attempts refused.
Known creation/private parent/live metadata/current descriptor and identity plus
original writer retirement authorize scoped cleanup, not path or identity alone.

Pinned MSVC14.36.32532/compiler19.36.32548.0/SDK10.0.22621.0, static CRT and
/W4 /WX builds pass. Final actor/storage images are168448/191488 bytes; MSI is
131072 bytes, SHA256 cf1216a9eab9803fabe1e0b36eb64baabb9b922d624eeedd969471e9336355d7.
Local checks pass:10 models,36 additional negatives,5 diagnostic variants,
7 actual role-grammar refusals,3 bad package variants,6 invalid-session DLL
refusals, and364 acquired SDK handles closed. Actual received proof/outer
mutations refused234 cases. Format/lint/parse pass. Product native CTests were
not rerun in this test-only task; TASK237's10 CTests remain historical evidence.

Preserved failures include the initial Windows/MSI header-order compilation
failure, the obsolete never-RUNNING model assertion, and local helper quoting
errors. Reviewed replacements passed before the sole remote execution; no
failed logs, earlier packages/builds, UNKNOWN records or frozen inputs were
rewritten. Source/fixture review is by the same agent, not independent review.
No WiX installation/license agreement/payment, backup-host bypass, reboot,
production namespace, installer activation or network activation occurred.

Preserve `build/task238-plan`, every task238 native build directory and the
ignored cohort with executed sources and raw receipts. Local Git does not
contain these raw materials. Old217/227 UNKNOWN and rules72289/72296 remain.
Next work must establish explicit fresh-initializer authority and production
service/image/root composition. Normal MSI context does not prove rollback,
fault/crash/replay recovery, shared-host retirement, physical durability or
hostile SYSTEM isolation. IPC/journal, complete networking/device/client and
remaining MB requirements stay open.


## TASK239 native deferred-session prerequisite

The separate inactive `owner_installer_session` target adds `InstallerSession`.
It borrows the original synchronous custom-action MSI session and first requires
a successful bounded supported `CustomActionData` query. It then requires the
actual scheduled mode, rejects rollback and commit, and compares the exact public
`MaskProxyOwner/initialize/v1` protocol marker. Empty, altered, oversized or
embedded-NUL data cannot substitute for that marker. The marker is public data,
not a credential, ProductCode or installation permission.

Only after session/data checks does the owner query the actual thread token.
Any impersonation token is refused, including SYSTEM impersonation; it never
reverts the engine thread. It requires a primary SYSTEM token, checking the
native SID is fully contained in its bounded query buffer before Win32 SID
operations. Original token outputs and known close attempts stay in the noncopy,
nonmove owner. Explicit close retires known handles once; uncertain outputs or
release failures retain `native_unknown` and never retry. The borrowed MSI
handle is never closed. State is an observation, not continuous token monitoring.

The component does not authenticate the package, grant fresh initialization,
create files/services, change ACLs or invoke storage. A trusted packaged-code
entry, exclusive SCM/image/root evidence and known initializer retirement remain
caller obligations. Neither the current service host nor storage library links
this target. No production service namespace or ProductCode was selected.

Pinned MSVC 14.36.32532/compiler 19.36.32548.0/SDK 10.0.22621.0, static CRT and
`/W4 /WX` build and format checks pass. All 11 standalone native CTests pass
(CTest reports 1.30 seconds; coordinator measured 1.40 seconds); the historical
reparse privilege skip 1314 remains explicit.
New test evidence is four actual invalid/non-session MSI handle refusals,
including an actual caller-owned MSI record that remains usable afterward;
that original record is closed once. Eight phase combinations and six invalid
data cases are pure fixtures. Refused/closed reentry and fresh/idempotent close
are checked. These local tests do not exercise this component's positive SYSTEM
deferred branch or native token/release failures. TASK238's actual SYSTEM
observations remain historical evidence for a different implementation.

The original build/test coordinator exited zero and its command results/logs
are preserved in `build/task239-plan`. The old 29-file context is preserved with
the old CMake bytes archived before edits; only CMake target/test additions
change those existing inputs. Three new C++ files bring this native context to
32 files. Other product inputs, old QA, UNKNOWN records and raw evidence remain
unchanged. No remote test, installer execution, new tool agreement, service,
root, network or recovery activation occurred. Same-agent source/fixture review
does not establish production installation or full client acceptance.

Next validate the actual new gate in a fresh approved SYSTEM MSI context and
compose the trusted initializer with fixed service/image/root authorization.
Do not turn context admission into a public initializer or create-on-missing
runtime fallback. Installer rollback, write/flush/release faults, crash/replay,
original-writer retirement, IPC/journal and all remaining master requirements
stay open. Preserve all ignored build/bundle evidence and old UNKNOWN objects.


## TASK240 actual SYSTEM deferred-session component

Fresh isolated cohort `task240-storage-15a66c2a03` invokes the exact TASK239
`InstallerSession` product component in an actual SDK-authored MSI. All three
phases receive the same public `MaskProxyOwner/initialize/v1` marker, so stage
refusal is not inferred merely from different input strings. The 32 product
files, including 18 compiled code/header inputs, remain unchanged. Eleven new
private QA inputs and three documentation additions are this task's scope.

The actual immediate and commit calls return ERROR_INVALID_DATA(13), do not
admit and close zero product query tokens. The actual deferred call returns
zero, admits, then closes one original product query token. All three explicit
closes succeed. The separate QA principal query observes SYSTEM/no thread token
in each phase; deferred admission with a contradictory thread-token observation
is refused by native actor, client callback and decoder. Product token policy
was not relaxed. This is the first actual SYSTEM positive for this component;
TASK238 remains evidence for its different read-only probe implementation.

MSI returns zero with three checked synchronous action records. Own QA product
state is INSTALLSTATE_UNKNOWN before and after. Original callback and immutable
package resources retire before the isolated store fixture starts. Shared MSI
services/hosts remain unowned, untouched and not claimed retired. Original
coordinator 29552 exits zero, its log closes, and raw start/exit/hash receipts
remain in `build/task240-plan` with the ignored executed cohort.

The original isolated store graph still creates and removes four objects;
12 restricted path attempts refuse. Independent SYSTEM reader 6824 exits zero;
private runtime proof checks three descriptors and two decryptions. Original
process/thread and whole Job retire before EOF/proof acceptance; two successful
accounting/membership queries observe Total2/Active0/listed0. The extra member
observation does not identify its image. SCM, original metadata/no-DELETE
transition and known scoped cleanup pass. Three worker Jobs plus one native
child Job retire before all 118 pins close, including every old protected input.
Six Windows/Linux old protection maps match. Old UNKNOWN records are unchanged.

New public wire version5 is 576 bytes: 120 DWORDs, four object IDs at offset480.
Each MSI phase contains its old eight observations plus product result,
admission, explicit-close and closed-token count. Actual received proof/outer
mutations refuse 258 cases, including same-length historical version4 and
unknown version6, aliases, phase counters and incomplete lifetime results.
Private runtime proof remains 96 bytes with a distinct new magic.

Pinned MSVC 14.36.32532/compiler 19.36.32548.0/SDK 10.0.22621.0, C++20/static
CRT and /W4 /WX build pass, with format/lint/parse and 11 local models. Also pass:
50 additional negatives, five diagnostic variants, seven actual role-grammar
refusals, three invalid package variants and six actual invalid-session DLL
refusals. All 374 acquired local MSI SDK handles close. No product CTest rerun
was needed for unchanged product32; TASK239's 11 native CTests remain historical.
Original image/package/output/RPC/memory caps and 8s/15s/90s budgets are unchanged.

Before remote execution, review corrected C++ DLL exports to explicit C names
and checked the actual export table. Earlier built sources/packages/logs remain
preserved. Review also corrected a model alias mutation to preserve record
length and added refusal of contradictory deferred impersonation observations.
Historical accepted contexts were not edited or rebound. The actual-receipt
auditors separately checked same-length aliases in TASK238 and this task.
Local helper quoting and preflight expected-count substitution errors were
observed and corrected; neither caused native remote execution. All original
coordinators and local commands have observed exits; no test remains detached.

This same-agent source/fixture acceptance establishes a necessary native entry
context, not sufficient initialization permission, trusted package provenance,
exclusive production SCM/image/root ownership, rollback or crash recovery.
No production service, store, network activation, reboot, alternate host, tool
license/payment agreement or shared-host cleanup occurred. Preserve every
build/bundle/raw artifact; Git checkpoints alone cannot restore ignored data.
Continue trusted initializer/service-image-root composition, native failure and
crash/replay ownership, IPC/journal and the remaining full product requirements.


## TASK241 read-only original service inspection

`inspect_disabled_service` is an inactive read-only prerequisite for the trusted
initializer. Its caller supplies an original borrowed service handle and the
exact quoted command from an independently trusted pinned image. The function
does not open a name, create/adopt/configure/start/delete a service, change an
ACL, or close the borrowed handle. Passing these checks grants no ownership or
initialization permission. Original exclusive creation, image/source/root trust,
actual initializer identity and known writer retirement remain caller duties.

The native query sequence is configuration, SID type, then actual owner/group/
DACL. Each native success precedes interpretation; failure stops later queries.
Fixed 8 KiB buffers bound configuration and descriptor queries. Configuration
string pointers must be aligned, beyond the native header, wholly bounded and
terminated within their original allocation. `pcbBytesNeeded` is not used as
the successful returned size: QueryServiceConfig documents it for insufficient
buffer failure. The expected command is bounded and quoted with no internal
quotes, CR/LF or embedded NUL; comparison does not establish file provenance.

Selected initial configuration is own-process, disabled, ERROR_NORMAL, tag0,
no load group/dependencies, exact command and LocalSystem. SID type must be
UNRESTRICTED, matching the existing tested initial service-SID route; this does
not prove token membership or least privilege. Restricted service tokens remain
a separate permission/behavior experiment. A disabled setting does not prove a
process stopped or an old writer retired. No production service name is chosen.

Service security uses service-specific SERVICE_ALL_ACCESS, not FILE_ALL_ACCESS.
The selected installer-owned policy requires SYSTEM owner/group, protected
self-relative DACL and exactly two plain allow ACEs: SYSTEM and built-in
Administrators, each with SERVICE_ALL_ACCESS. Extra principals, generic/file
masks, inheritance flags, duplicates, missing ACEs, null/empty DACLs and wrong
owner/group refuse. SYSTEM and administrators remain outside the ordinary-user
threat boundary; this is not privileged-peer isolation. Complete native SDs are
the predicate's precondition, not arbitrary serialized descriptor bytes.

This policy has native-structure evidence only. Its actual service-object
descriptor/control-bit persistence, fresh-service positive query, permission
installation timing and composed authorization still require native acceptance.
It is not assumed that a default SCM DACL satisfies this stricter contract, and
the reader never repairs one. See Microsoft [service access rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights),
[configuration query](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfigw)
and [service security query](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceobjectsecurity).

Pinned MSVC 14.36.32532/compiler 19.36.32548.0/SDK 10.0.22621.0, C++20/static
CRT and /W4 /WX build and format checks pass. All 12 standalone native CTests
pass, reported 1.30 seconds (coordinator 1.38 seconds). The existing reparse
privilege skip1314 remains. New evidence:29 configuration cases,21 native SD
cases,20 original descriptor frees and three actual invalid/non-service handle
query refusals. A read-only SC_MANAGER_CONNECT handle is queried as a wrong
object type, then its original owner closes it once; no service is opened,
enumerated or named. These are not positive service-object query results.

The separate `owner_service_installation` static target links only advapi32;
host, storage and MSI targets do not link it. Three new C++ files bring the native
context to35; old32 input bytes are preserved with the old CMake archived before
target/test additions. Other product files and old240/238 executed QA, UNKNOWN
and raw evidence remain unchanged. Original build/CTest coordinator exits zero;
logs and command results remain in `build/task241-plan`. Same-agent review,
source-only and fixture-only evidence do not establish production installation.

Next exercise the actual queries against a separately scoped exclusively created
disabled service with its original handle, including wrong command/config/SD
counterexamples and known scoped retirement. Then compose the trusted package,
protected image, original SCM service and admitted root before state creation.
No runtime initialization fallback or public initializer is introduced. Preserve
old217/227 UNKNOWN,72289/72296 and all ignored bundle/build evidence. Native
write/flush/release faults, rollback/crash/replay, IPC/journal and complete
networking/device/client and remaining master requirements stay open.


## TASK242 partial: coordinator failed before remote activity

Three new private QA inputs implement a bounded never-started service probe,
strict original-service/query/SD receipt validation and a versioned primary
coordinator. The native program's two staged product code/header inputs and
all35 product files remain unchanged. A new ordinary test-account actor was
planned to create only `MaskProxyDisabledProbe242`, compare legacy and modern
handle-based DACL API readbacks, run wrong-command/SID/ACL/start-setting checks,
restore its own settings and consume original Delete/absence/SCM handles.
No service process was to start. This planned native path has not executed.

The actual original coordinator30904 exits1 and its log descriptor closes.
`KeyError: 'transport'` occurs at generated entry line9: the inherited entry
requires `frozen["transport"]`, but the new `facts()` schema omitted that field.
The exact source fails before cohort creation, credential JSON consumption,
host connection, upload or RPC. This is a coordinator integration defect;
compiling generated code and checking RPC callability did not exercise its
complete preparation contract.

Bounded diagnosis uses the original exit/log and exact synchronous source stage,
not remote lifecycle measurements. No remote connection/RPC/native process,
service action, remote pin scope or guard snapshot ran. There is no new native
UNKNOWN resource from this attempt. Zero guard maps is not a six-map pass.
Existing217/227 UNKNOWN,72289/72296 and old accepted contexts remain untouched.
The default SCM owner/group, actual DACL control persistence, two native setter
results, actual product query positive and original service retirement are all
still unverified. No production or complete client acceptance is claimed.

Local evidence remains valid within its scope: pinned MSVC14.36.32532/compiler
19.36.32548.0/SDK10.0.22621.0 C++20/static CRT /W4 /WX build, format/lint/parse,
seven models,90 generated-validator counterexamples and seven actual invalid
argument refusals87. Those invalid-argument branches return before any SCM action.
Explicit synthetic Win32 SD vectors and copied historical outer receipts are
fixtures, not this attempt's native service results. Two complete-but-refused
observation variants are distinct from unknown lifecycle. Product CTests were
not rerun; unchanged TASK241's12 CTests remain historical evidence.

The planned ordinary topology derives114 SDK/image/interpreter pins, not the118
SYSTEM/MSI topology. Original15s/RPC90s/image/output caps and256MiB reserve remain.
The probe preallocates expected commands before SCM resources, records actual
STOPPED/PID0/type before Delete, never starts services or adjusts privileges, and
retains unknown slots rather than retrying close/Delete. These source rules are
not evidence that a remote lifecycle ran. The test-account context also does not
establish access by an unelevated non-administrator.

Preserve `build/task242-plan`, both native build directories, first-built source
snapshot, every static-check/helper failure and coordinator log, plus ignored
`task242-service-partial.json`. The latter records exact source/build/log hashes
and the pre-RPC diagnosis. Initial dict-style lint issues, a helper's overlapping
AST literal replacement syntax error and later annotation placement issue were
preserved and corrected before the original attempt. They caused no native SCM
execution. The original compiled source/image and failed driver remain immutable.

Next register a new driver task/context that reuses these unchanged native bytes
and SDK worker contract, adds the required actual transport binding and executes
the exact preparation path during preflight without opening a connection. Do not
retry/rebind this failed coordinator or weaken product35/SD/lifetime assertions.
Then perform the still-missing primary native acceptance once. Trusted package,
production image/service/root composition, initializer writes, faults/rollback/
crash/replay, IPC/journal and all remaining master requirements stay open.


## TASK243 partial: native failure body was not preserved

The new driver repairs the confirmed transport-field defect under existing
REQ242. Its real entry and preflight execute the same read-only preparation
function, verifying actual transport binding, immutable failed242 evidence and
unchanged native build. Eleven models and exact preparation pass with format/
lint/parse. No native source or image is rebuilt; product35 remains unchanged.
The old242 failed source/image/log/partial receipt is not edited or rebound.

The sole actual new cohort `task243-service-8e909c90c5` reaches the primary host.
Original coordinator26176 exits1 and its log closes. Original native process1712
is observed with the approved boot, test-account SID, original birth and exact
uploaded image, exits1, and stdout reaches EOF with136 received bytes. The outer
SDK records closed/exit-confirmed/Job-drained/Job-terminated true, exit1 and
`job_empty_before_close=false`. Four before/finally Windows/Linux old protection
maps match. The normal after stage did not execute; this is not six-map acceptance.

SDK source intentionally attempts natural-empty observation only for exit0;
exit1 takes the mandatory forced-close/drain path. Thus the false natural flag
does not itself prove a live residual child or a failed forced drain. The
original owned Kernel Job is forcibly drained and closed, but that does not
prove arbitrary SCM resource cleanup. The worker asserts `normal_job_closed`
before persisting/parsing the136 bytes. Its failure handler omits that raw body,
so the native error, phase, creation/Delete/SCM-close and SD/API observations
remain unavailable. Do not infer them from byte length, source guesses or the
leader's exit. This is a failure-observer defect in addition to the unconfirmed
native cause, not a reason to relax the SDK's normal-retirement predicate.

The worker reports zero of114 input pins explicitly closed, no pin trace and no
normal worker retirement receipt. Preserve the entire
`C:/Users/test/mpqa-20261210/t242-scm-8d212cfb3d53` context and the
`MaskProxyDisabledProbe242` historical namespace as UNKNOWN. Do not rerun,
reconfigure, adopt, delete or reuse that context, nor open saved PID1712. Original
217/227 UNKNOWN and72289/72296 remain separate and untouched. Actual service
query positive, DACL control persistence and original SCM retirement are not
accepted. No production initializer or full client acceptance is claimed.

A distinct bounded read-only diagnostic coordinator17516 exits0, log closes,
and both of its own manager references close once. It queries only the fixed
new name, with no mutation or saved-process lookup. Current OpenService returns
1060 (absent), while its separate manager create-access check succeeds. These
are later observations, not the original creator's receipt or past token proof;
they neither establish the native error nor clear the historical UNKNOWN.
No service object handle was returned by that absent query. Do not call its
two reference closes the original SCM handle closes or114 pin closure.

Raw sources/build/first failure, actual cohort scripts/input/native RPC stderr,
four maps, both original coordinators and separate diagnostic source/results
remain in the ignored bundle and `build/task243-plan`. The partial receipt stores
their exact hashes, original observations and conservative diagnosis. All local
commands and started coordinators have observed exits; no test is left detached.
Initial planner wording and an annotation-placement lint issue were corrected
before execution, with failures retained; neither explains the native exit1.

Next verify failure observation without creating another service: a fixed
no-external-state program must deliberately exit1 and produce malformed data,
while its supervisor saves raw bytes before any normal-exit/business assertion
and records original EOF/process/forced-Job closure separately. Do not change
SDK `normal_job_closed` or generalize a no-external-state fixture's forced close
to service/WFP/financial cleanup. Then a new separately scoped service experiment
can retain the first actual native error/phase before interpretation. Keep the
strict product policy, old failure evidence and quarantined namespace intact.
Trusted production image/package/service/root initialization, faults/rollback/
crash/replay, IPC/journal and all remaining master requirements stay open.


## TASK244 partial: safe observer built; caller refused before connection

REQ244 is a technical fix for F243's lost failure body, under the existing
failure-evidence obligation. The new private fixed native fixture only reads
and writes borrowed standard pipes. Success exits0 with valid JSON, intentional
fixture failure exits1 with labelled synthetic error13, and malformed output
exits0 with four fixed non-JSON bytes. It has no service, WFP, DPAPI, network,
application-state file, child-launch or privilege operation. Product35, SDK96,
source142 and frozen package98 remain exact.

The supervisor saves each stdout chunk before checking normal exit or parsing
business output. Original exclusive raw logs are pre-owned before children;
flush/fsync/close and hash readback precede interpretation. Normal SDK retirement
is still false for exit1. Forced Kernel closure may establish retirement only
for this exact no-external-state fixture; it is never service/WFP/billing cleanup
authority. File sync/readback is not a physical power-loss durability test.

The pinned native build, four source/receipt models,57 generated invalid receipt
cases, actual local three-mode byte-exact IO and seven invalid-argument refusals
pass. The actual local private logger verifies two writes, sync, explicit close,
hash readback and refusal of a second close. These are local/fixture evidence,
not acceptance of the remote supervisor or service installation.

The sole coordinator13380 exits1 and its log closes, before any host connection.
The caller supplied the stdin context field host; the actual transport requires
hostname, and its fixed-host guard refuses before creating an SSH client.
There are zero SSH connections, RPC calls, uploads, native children, input pins
or protection snapshots. Cohort task244-observer-5bc281df48 preserves exactly
the executed driver, create/run scripts and empty guards map; no remote input
file was generated. This is a caller execution mistake, not a native failure.
task244-observer-partial.json and build/task244-plan/diagnosis.json preserve
the original log/source/build/artifact hashes. No new native UNKNOWN is created.

TASK244 remains partial. Next use a new versioned caller, the correct hostname
contract, and the unchanged built fixture/worker in a fresh context. Do not reset
the old one-attempt guard, overwrite logs or rerun the old cohort. Actual remote
three-case observer, original Jobs/logs/114 pins/six maps still require acceptance.
REQ242 service installation is also pending;243/217/227 UNKNOWN and72289/72296
remain protected. No production initializer, recovery or full client acceptance.


## TASK245 actual fixed failure observer accepted

Under existing REQ244, the new versioned caller checks the actual hostname/
username dictionary contract before cohort creation or connection. Four local
models, formatting/lint/parse and shared read-only preparation pass. The244
native image, create/run worker and validators are byte-exact; no native rebuild,
SDK change or product35 edit occurs. Old244's one-attempt guard still refuses.
Its original preconnection failure and all243 historical UNKNOWN remain intact.

Actual cohort task245-observer-ef0d440f4d completes on the primary Windows host.
Original coordinator29460 exits0 and its log closes. Three original children
4004/4800/7764 have observed approved boot, account SID, original birth and exact
image; EOF and exits are respectively0/1/0. Each original Kernel Job closes with
known exit/drain/termination. Natural-empty and normal-retirement are true for
success and malformed-zero, false for the intentional exit1, as designed by
the unchanged SDK. No saved PID is reopened.

Each of the three exclusive logs records two actual writes, then flush/fsync/
close and matching local readback hash. Downloaded bytes match exactly: success
60 bytes, intentional failure83 and malformed30, including the waiting record.
The labelled synthetic error13 and all four malformed payload bytes remain
unchanged; neither is replaced with success or claimed as a WinAPI error.
All three original Jobs and log writers retire before114 reverse-order input
pin closes. Six before/after/finally Windows/Linux historical protection maps
match. The independent same-agent audit rejects85 mutations of actual receipts,
including false normal success for exit1, missing sync/close/hash, changed
identity and premature/reordered pin release.

The bounded evidence is fixture-only: this exact source-pinned native child has
no SCM/WFP/DPAPI/network/application-state file/child-launch/privilege operations.
Expected forced Kernel retirement proves only this fixture's resource scope;
it never authorizes external service cleanup, WFP recovery or escrow refund.
File sync/readback is not physical power-loss durability. REQ244's failure-
capture prerequisite is accepted; REQ242 service inspection is still pending.

Audit/source/build/raw hashes are preserved in task245-observer-audit.json and
build/task245-plan/actual-review.json. All started coordinators have observed
results and closed logs. The old244/243 failures are not retroactively accepted.
Keep MaskProxyDisabledProbe242/root8d212cfb3d53/pins UNKNOWN,217/227 and72289/72296
untouched. Next use a new isolated service namespace and persist exact native
phase/error/SCM ownership and cleanup receipts before any business assertion.
Trusted production installer/image/service/root authority, journal/IPC,
write-flush-release faults, crash/replay, full clients and master scope stay open.


## TASK246 partial: strict query positives; retirement probe refused

The new MaskProxyDisabledProbe246 fixture keeps product35 and the strict
service security policy unchanged. It reports owner/group presence as actual
metadata rather than treating a nullable field as generic fatal permission.
Microsoft documents that successful owner/group retrieval may return NULL when
the descriptor lacks that component; such metadata never grants authorization.
See [GetSecurityDescriptorGroup](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-getsecuritydescriptorgroup)
and [GetSecurityDescriptorOwner](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-getsecuritydescriptorowner).

The strict pinned build, four local models,106 generated invalid receipts,
seven actual invalid-argument refusals and actual no-go refusal pass. Two full
nullable-metadata models correctly remain strict-policy nonacceptance. A local
wrapper's missing INPUTS namespace entry was corrected before any remote run;
the first successful native build/first source snapshot and failed checks remain
preserved. The unchanged native image is not needlessly rebuilt.

Actual cohort task246-service-1dfe820dc8 coordinator29368 exits1; its log closes.
Original native8060 has observed approved boot/owner/birth/image, EOF and exit1.
Unlike243, all3671 raw bytes survive: exclusive log is explicitly closed,
memory/file download hashes agree, and the complete raw file is downloaded even
when normal-retirement checking fails. The bounded1024-byte diagnosis prefix
does not pretend to be the whole body. Four before/finally protection maps
match; the normal after stage did not execute.

All eight native observation records are independently decoded and agree with
raw SD bytes. Actual owner/group are both present and SYSTEM in this run; nullable
metadata is not its failure. Default SD is rejected. The legacy and modern DACL
calls return0 and exact protected SYSTEM/Admin service DACL checks pass at
indices1/2/7. Wrong image command, SID_NONE, narrower SYSTEM-only DACL and
DEMAND_START are rejected; original DISABLED/SID/ACL values are restored.
These actual strict query positives do not establish complete fixture retirement.

The raw failure is phase6/error183 after created1, stopped1/PID0/state1/type16,
one successful original DeleteService and original service-handle close.
The first named presence probe reaches the success branch (absence_error remains0).
The fixture then either fails closing that new query reference with183 or reaches
its explicit ERROR_ALREADY_EXISTS classification; the record lacks a separate
query-close result, so these paths cannot be distinguished. Do not call183 an
observed CreateService conflict or claim the returned name is an original object
or replacement. Manager close and the two descriptor frees are not confirmed.
No retry, current-name query, saved PID lookup or follow-up remote cleanup occurs.

SDK Kernel Job closed/exit-confirmed/drained/terminated are true, exit1, while
natural-empty and normal-retirement are false. They do not prove external SCM
cleanup. Zero of114 input pins close explicitly and no release trace exists.
Preserve MaskProxyDisabledProbe246 and
C:/Users/test/mpqa-20261210/t246-scm-9d1ad6d7aa4b with114 protections as a new
historical UNKNOWN, in addition to243/217/227 and72289/72296. Full query/lifetime
REQ242 remains partial. task246-service-partial.json and build/task246-plan/
diagnosis.json preserve exact raw/source/build/observed state and hashes.

Next use a new namespace and pre-owned bounded query-reference slots. A successful
read-only named probe must close only its own reference, record that result, and
may continue the existing finite absence observation without adopting, deleting
or reconfiguring any named object. Unknown close still fails with no retry; a
named object surviving the original bounded window is nonacceptance. Exact1060
absence, original manager/descriptor/Job/log/pin retirement remain mandatory.
Also record individual operation/close outcomes so a synthetic conflict cannot
be confused with a native failure. Do not weaken product permissions or budgets.
Trusted production initialization, faults/crash/replay, journal/IPC/fullclients
and master remaining scope stay open. All started commands have observed exits.


## TASK247 partial: native service retired; generated validator lacked import

The new MaskProxyDisabledProbe247 fixture pre-owns20 distinct query-reference
slots. It records each open/error/close-attempt/close-error/closed outcome and
separates native API failures from QA requirement checks with operation markers.
Only the returned read-only reference is closed; no named object is adopted,
deleted or reconfigured. Original20 polls/25ms interval and required1060 remain.
The [DeleteService contract](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice)
requires stopped state and all service handles closed before removal; an
[OpenService reference](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openservicew)
belongs to its calling process and can be closed without claiming object ownership.

The strict pinned native build, five models,123 generated invalid receipts,
seven actual invalid-argument refusals and actual no-go refusal pass. Exact20
probe samples are accepted only with terminal1060;21 are refused. Complete
nullable models remain nonacceptance. Pre-build helper syntax/lint errors were
observed and corrected; no native execution occurred in those failed checks.
The native image is built once. Product35/SDK96/source142/package98 remain exact.

Actual cohort task247-service-d923891677 coordinator10644 exits1 and its log
closes. Original native child exits0, EOF and natural original Kernel Job
retirement are known; its exclusive raw log is synced/closed, full raw file
downloaded and hashes agree. All eight actual SD/query/conflict records pass
independent complete native validation with strict positives1/2/7. Original
STOPPED/PID0 precedes one DeleteService and original service close. Probe0
opens a read-only reference and closes it once with error0; probe1 returns1060.
The original manager closes and both descriptors are freed, final operation72.
This is complete native service fixture evidence, unlike246. It does not
retroactively prove246's ambiguous branch or authorize touching old contexts.

After this native retirement, generated Python validation raises NameError:
struct is not defined. The worker import block lacks struct. Local pure
validator tests injected struct into their test namespace and therefore hid
the actual generated script dependency. Compilation alone did not detect it.
The completed inner native/log/Job receipt can be validated locally, but the
outer scope never produces its normal retirement receipt: zero of114 input
pins close explicitly, no trace, four before/finally old maps match rather
than six. Do not fabricate the missing outer boot/free/SDK/pin receipt.

Preserve t247-scm-bf83a349fffd and114 input protections as historical outer
UNKNOWN. The original native service removal is confirmed by its exact
receipt, so this is not a new unconfirmed service lifetime. Keep246's
MaskProxyDisabledProbe246/root9d1ad6d7aa4b UNKNOWN,243/217/227 and72289/72296
unchanged. No follow-up remote operation or saved-PID lookup occurred.
task247-service-partial.json and build/task247-plan/diagnosis.json preserve
the full source/build/raw/inner/native/outer/guard evidence and exact hashes.
REQ242 end-to-end fixture remains partial.

Next a versioned driver adds the missing standard import to the generated
worker and executes its pure definitions with only imports actually present
in that script. The old generated source must reproduce NameError; the new
source must validate complete actual247 data and negative receipts without
test-injected struct. Reuse unchanged native bytes, an exclusively new root
and only the native namespace whose original removal was positively observed;
CreateService remains exclusive and collision-refusing. Never rerun the old
cohort or manipulate its pins. Native retirement does not establish production
installer/image/root authority, physical durability, recovery or full clients.


## TASK248 whole original service inspection fixture accepted

REQ242's bounded native service inspection acceptance now passes in new cohort
task248-service-ffa88fe097. The versioned driver changes the generated worker
only by the new t248-scm root prefix and the missing explicit struct import.
It reuses immutable247 native bytes without rebuilding. Its facts require247's
positively observed original service removal before allowing another exclusive
CreateService of that native fixed name; collision still refuses. No old
outer-root/pin context is reused, adopted, queried or cleaned.

Four local models pass. The pure regression starts with builtins only and
executes standard imports, literal expected constants and pure definitions
actually found in the generated script. The old script reproduces NameError
for struct; the new script validates actual247 native and inner-case receipts,
then rejects123 mutated native receipts. There is no test-supplied struct,
old module mutation or dependency injection to hide missing imports.

Original coordinator7056 exits0 and its log closes. The original native child
has the approved boot/account SID, observed birth and exact image, EOF, exit0
and normal original Kernel Job retirement. The exclusive raw log records two
writes, flush/fsync/close/readback; normal and finally downloads match exactly.
All eight raw SD observations agree with independent decoding and native
product results. Default SD is rejected; strict protected SYSTEM/Admin
service-rights policy is positive at1/2/7. Wrong image command, SID_NONE,
SYSTEM-only DACL and DEMAND_START are rejected, with restored original values.

Original STOPPED/PID0 precedes one DeleteService and original service close.
The first read-only named reference is closed once with error0; the second
probe returns1060. The original manager closes, both descriptors free and final
operation72 is observed. Service/query/manager/descriptors, original Job and log
retire before all114 reverse-order input pins close. Six before/after/finally
Windows/Linux historical protection maps match. The same-agent actual-receipt
audit rejects159 mutations, including123 native graph/SD/query-trace mutations
and malformed Job/log/identity/pin/lifetime claims through actual-import code.

Audit/source/build/raw hashes remain in task248-service-audit.json and
build/task248-plan/actual-review.json. Product35, SDK96, source142, package98,
old failures and all original protected data remain exact. All started tests
have observed exits and closed logs. Old247 outer-root114 UNKNOWN and246/243
service UNKNOWN,217/227 and72289/72296 remain historical and untouched; this
acceptance does not retroactively close their resources or authorize cleanup.

This is fixture-only acceptance of the inactive read-only original-handle
service inspection component. It is not production installer or initialization
authority, trusted packaged image/root composition, service token minimum
privilege, restart/crash/rollback or physical durability. The product host
remains unlinked to these components and networking remains gated. Continue
the production composition and remaining master requirements; full product
development and Windows/Linux/multiplatform client acceptance are not complete.


## TASK249 inactive original installation image reader

InstallationImage adds the missing original file acquisition/content mechanics
from TASK235. It is a separate static native component; the old service host
does not link or call it. It opens only existing maskproxy-owner.exe relative
to a borrowed original image-directory HANDLE. FILE_OPEN never creates a missing
file; READ_DATA/READ_ATTRIBUTES/READ_CONTROL/SYNCHRONIZE and FILE_SHARE_READ
permit metadata queries and readers while refusing new write/delete opens.
Original output slots exist before NtCreateFile; unusual success, pending or
failure with an output remains native_unknown and is retained.

Acquisition uses existing storage_object regular-file/directory, two-sample ID,
single-link, no-reparse and no-delete-pending checks. It retains the original
file. The caller must admit the actual file SD through its metadata-only
borrowed file() before verify, admit/retain the complete original parent/
ancestor chain, and independently authenticate the expected release digest.
This component does not manufacture those proofs or accept an arbitrary leaf,
pathname, policy callback, execution request or initialization flag.

Verification happens once through the same original file: nonempty size at
most16MiB, bounded reads/EOF, SHA256 and pre/post original directory/file IDs
and size. The one-shot CryptHashCertificate2 API is already used by
storage_identity.cpp; reuse avoids a new crypto-handle/provider framework.
The bounded local read buffer is at most16MiB and allocation failure refuses.
This is an implementation limit for the staged owner image, not a new user
feature or whole-process memory bound. The observed built stub is107520bytes.
Digest/ID copies are observations, not installation authority or physical
immutability against privileged/existing mapped writers. Actual ACL and
trusted package/release provenance remain caller duties.

record() publishes only after verification and while the original file remains
held. Explicit close consumes the original known HANDLE once; known close is
idempotent, and uncertain output/close retains native_unknown without retry.
The borrowed directory is never closed. No create/write/delete/execute,
permission repair, missing-file fallback, package/signature authentication or
production service/store initialization is introduced.

Strict Windows x64 MSVC14.36.32532/SDK10.0.22621.0 C++20 static-CRT /W4 /WX
build and all13 standalone CTest entries pass; observed CTest wall time1.76s.
The new ordinary-user file fixture passes18 cases with19 image owners retired,
29 fixture HANDLEs closed and two queried descriptor allocations freed.
Evidence includes SHA256 abc, independently computed65537-byte and exact16MiB
vectors, wrong digest, empty/missing/directory/hardlink, existing-writer refusal,
two readers retaining the same object, new write/delete sharing refusal,
invalid/pipe/file parent refusal, parent rename refusal, no reentry, record
invalidation after close and16MiB+1 refusal before read/allocation/hash.

CMake file(SHA256) independently hashes the actual freshly built host; the
native test copies that exact file as data, hashes its original HANDLE and
matches the independent oracle. The host is never executed. Its exact fixture
SHA256 is5d618aeacc941976e9ce37086c6a74034ff59ee6af1d1c08d42cb754e732a5b5.
The new reparse fixture is explicitly skipped because CreateSymbolicLink
returns1314; no privilege adjustment or fallback occurs. The older storage
object reparse test independently retains its existing1314 skip. Neither is
claimed as executed reparse refusal. Native uncertain-close/read-fault injection
and trusted SYSTEM/image-parent/ACL/package composition remain unexecuted.

Before editing CMake, all35 old native inputs were copied byte-exact to
build/task249-plan/native35-original. Only CMake changes among those35; the
other34 remain exact. The new context has39 files, preserved in first-local/
native39-inputs and native-context.json. Original source142/SDK96/package98
facts still exactly match the pre-edit snapshot. Do not rewrite old35 acceptance
to describe39 or rerun old35 current-source guards against a changed context.
First logs, owned file fixtures, new build, independent hash artifacts and
code/frozen-source reviews remain under build/task249-plan; all started
coordinators have observed exits and closed logs. No remote SCM or old UNKNOWN
resource was accessed. Historical247 outer114,246/243 service,217/227 and
72289/72296 remain untouched.

This is source-only/fixture-only inactive file-mechanics acceptance, not a
production trusted image installation. Next compose actual protected image
directory/file SD and OS-ancestor admission with authenticated package/release
input, original service and admitted SYSTEM installer session before creating
protected state. Rollback/write-flush-release faults, crash/replay, journal/IPC,
network activation, full clients and master remaining requirements stay open.


## TASK250 file-aware image object security gate

The inactive ProtectedInstallationImage now enforces the actual object SD
precondition of249: original directory descriptor admission precedes fixed
image-file acquisition, and actual file descriptor admission precedes hashing.
The child reader and two descriptor owners are private; callers cannot supply
a policy callback or use a mutable lower-level child to skip this order.
Original directory/file identities must agree with the final verified record.

The explicit app-image policy requires protected self-relative native SDs,
non-defaulted SYSTEM owner/group and exactly two allow ACEs for SYSTEM and
Builtin Administrators, both FILE_ALL_ACCESS. Directory ACE flags are exactly
OBJECT_INHERIT|CONTAINER_INHERIT; file flags are0. Duplicate/extra principals,
generic/SCM/read-only masks, defaulted/missing owner/group/DACL, wrong object
kind, inherited/other flags and over8192-byte native descriptors refuse. This
file/directory policy does not change the older SCM or protected-state policies.
It describes an initial LocalSystem app-image boundary, not least privilege.

InstallationImageSecurity is a small file-specific native-output owner. It
observes original object kind/metadata and calls GetSecurityInfo(SE_FILE_OBJECT)
on that same HANDLE for OWNER/GROUP/DACL. The output slot exists before the
call; error plus non-null output remains UNKNOWN. Successful output must be
non-null, valid and no more than8192 encoded bytes before policy interpretation.
This is an accepted-descriptor bound, not a guarantee about allocation inside
the Windows API. No SACL, privilege adjustment or pathname query is used.
See [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo).

Query facts and native retirement are separate. A known allocation is freed
once explicitly; unknown output/release is retained without destructor retry.
The private image file retires before file-SD then directory-SD allocations.
Uncertain release blocks the remainder and borrowed-parent retirement. The
borrowed original directory is never closed here. record/file access is
published only while the wrapper is admitted and has not begun closing.

The first implementation deliberately cross-checked bounded GetKernelObjectSecurity
against the file-aware API. Its byte-equality test failed. A new diagnostic
preserved all four complete104-byte native snapshots before assertions:
directory views matched, but the file differed only at byte85. The kernel
view had ACE flags0 while GetSecurityInfo retained INHERITED_ACE0x10. The
provisional kernel query was therefore replaced; the product does not clear
or ignore that marker to make tests pass. The regression requires the
file-aware inherited marker and equality of other ACE type/extent/rights/SID
bytes. Kernel raw observation remains diagnostic only, never policy authority.

A second fixture assumption also failed:601 repeated ACEs constructed a12052-
byte descriptor, but both post-set queries observed only128bytes. The exact
normalization layer was not asserted. The corrected DATA fixture uses distinct
explicitly synthetic domain SIDs and first verifies its post-set required size:
10928bytes. The file-aware owner then refuses1338 and retains its known output
until explicit free. The8192 limit and strict permission predicates were not
relaxed. All four earlier failed source42/build/log/DATA contexts and their
incomplete explicit retirement evidence remain preserved; they are not
retroactively accepted, reopened by saved PID or cleaned.

Final strict pinned Windows x64 native42 build and all14 CTest entries pass;
observed CTest wall time2.24s. New evidence includes71 native SD model cases,
73 fixture descriptor frees, two independent actual query pairs, one recorded
inherited-marker difference, four product-query allocation frees, nine actual
refusals and four original fixture HANDLE closes. The real deliberately
permissive DATA directory is rejected before image open/hash: hash calls and
content bytes read are0. Invalid handles/kinds/pipes and the actual10928-byte
descriptor also refuse. All query allocations and private owners have known
retirement on this final run. The data fixture contains only abc, no credentials
or executable payload; permissive/oversized ACL writes apply only to that new
owned negative fixture.

Old13 regressions pass, including249's18 file cases and independent built-host
CMake digest. The older object and image reparse cases retain their explicit
native1314 skips; privileges remain unchanged. This local run does not establish
a live SYSTEM protected-image positive, whole OS ancestor/path admission,
authenticated package/release input, concurrent ACL-change resistance or
native release-fault/crash recovery. Those remain required before production
composition; an SD/hash observation is not initialization permission.

All39 prior native inputs were copied byte-exact before editing; CMake is the
only changed old native file and the other38 remain exact. The new context42
and final inputs are frozen in build/task250-plan/final-local/native42-inputs.
Original source142/SDK96/package98 still match prior facts. First failure,
raw-SD diagnosis, file-aware failure and allocation diagnosis remain in their
separate build directories; final evidence is in native-final-build, code-review
and the active ledger. All started coordinators have observed results and
closed logs. Host linkage/public networking and all old UNKNOWN/protected
contexts remain unchanged; no remote SCM operation occurred.

Next run a dedicated fresh SYSTEM fixture for the exact42-source object gate,
including protected image positive, file/dir policy conflicts, wrong digest,
inherited-file refusal and restricted-client access. Then compose the admitted
OS ancestors and authenticated release/MSI/original-service context before any
protected state creation. Journal/IPC, fault/rollback/crash/replay, full clients
and master remaining requirements stay open.

## TASK251 actual SYSTEM protected image object gate

TASK251 accepts a new isolated SYSTEM fixture for the exact TASK249 image reader
and TASK250 file-aware security gate. Production native context42 remains
byte-exact. Nine new private QA sources reuse the accepted TASK237 original
service/storage/independent-reader owner, with a new service name, private
cohort and protected anchor. No historical executed source or UNKNOWN resource
was rebound. This is component fixture evidence, not production installation,
authenticated release, PE validation or permission to initialize storage.

The new688-byte version4 proof retains the original76 DWORD fields/four24-byte
object IDs and appends72 DWORDs: eight eight-word case records plus eight
aggregate fields. Each case records native result, actual descriptor queries,
hash calls, bytes read, image HANDLE closes, descriptor frees, record publication
and explicit owner close. Fields are saved before policy assertions; a failure
does not trigger guessed cleanup. Separate deletion slots verify original
file IDs; only the fixture's fresh objects may be removed.

The actual primary SYSTEM/no-thread-token run passed all eight cases:

| Case | Result | SD queries/frees | Hash calls/bytes | Image HANDLE closes |
| --- | --- | --- | --- | --- |
| Protected SYSTEM/Admin directory and plain file | 0; record published | 2/2 | 1/3 | 1 |
| Wrong digest | 13; refused | 2/2 | 1/3 | 1 |
| Inherited file ACEs | 5; refused | 2/2 | 0/0 | 1 |
| Wrong file ACL | 5; refused | 2/2 | 0/0 | 1 |
| Wrong directory ACL | 5; refused before image open | 1/1 | 0/0 | 0 |
| Hardlink | 13; refused | 1/1 | 0/0 | 1 |
| Missing image | 2; refused | 1/1 | 0/0 | 0 |
| Directory as image | 5 on this host; refused | 1/1 | 0/0 | 0 |

The fixed independent SHA256/abc vector exercises actual bytes and descriptor
ordering; it is not an executable or authenticated release claim. Production
code still takes only a held original directory and trusted digest. QA hardlink
setup uses the supported CreateHardLinkW API after a bounded original-HANDLE
final-path query and fixed private251 prefix/hex/Image5 checks; deletion remains
relative to original directories and checks original IDs. The initial attempt
to use nonexistent SDK FILE_LINK_INFO/FileLinkInfo failed compilation and its
source/build/logs remain preserved. No product API/policy or cap was relaxed.
See Microsoft's [file information classes](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ne-minwinbase-file_info_by_handle_class)
and [CreateHardLinkW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createhardlinkw).

The restricted actor acquires the original Image0 directory before restricted
impersonation, then makes two NtCreateFile-relative image read/write attempts;
both deny5. Thus these two results do not rely on an ancestor-path denial.
The original twelve storage probes also deny5. Revert/no-thread checks and
original image-parent close complete before control I/O continues. All eight
product owners close, freeing12 queried descriptors and closing5 image HANDLEs;
five construction descriptors and24 QA HANDLEs retire. Nine created directory
entries and seven file entries (including the hardlink alias) have16 known
removals before the original anchor's retirement.

Strict pinned MSVC14.36.32532/SDK10.0.22621.0 C++20 /W4 /WX/static CRT builds pass:
actor169472 and storage208384 bytes remain within the original262144-byte
per-image cap; the aggregate three-image cap/deadlines/reserve remain unchanged.
Local format/lint and12 tests pass, including the actual generated worker's
stdlib imports/decoder and raw-before-parse/release ordering. The initial model
version3 mismatch was corrected to actual producer/parser version4; that
failure, the pre-build receipt-field failure and all local logs remain distinct.

Original local coordinator31052 failed importing paramiko before main/context
read/cohort creation, with no SSH/RPC/upload/native operation. Its exit1 and
closed original log are retained. Diagnosis showed Node's subprocess lacked
the user-site dependency path used by the successful local checks. A private
explicit bootstrap adds that same existing local dependency directory; no
installation, PATH fallback or host-key-policy change occurs. The exact
coordinator interpreter/home and dependency import were checked before using
stdin-only contexts. This did not rebind an executed remote cohort.

The first actual remote cohort is task251-storage-4727e886df. Original
coordinator3412 exits0 and its log closes. The original native actor reports
known service/process/thread/SCM retirement and all three outer Jobs plus the
independent reader's child Job close before117 reverse-order pins; all six old
protection snapshots match. The raw actor stream is written in two chunks
before parsing/child release, fsynced, closed and hash-read back. Its3481 bytes
download identically, with four raw frames matching the accepted receipt.
There are172 rejected mutations of these actual image/access/resource/log/Job
receipts; generated-decoder tests use actual stdlib imports, not injected
convenience globals. Exact42/142/SDK96/package98 and historical sources match.

Private sources/build receipts/audit/raw output remain under the active bundle's
artifacts and build/task251-plan. Executable builds and raw evidence are not Git
content. The old failed native build, pre-remote build and superseded receipt
are retained; original command/session results and logs have been observed.
No old SCM/WFP/UNKNOWN context was adopted or cleaned, no reboot or push occurred.

Next inspect the existing fixed-directory, service-command and release-digest
contracts, then compose production original OS image ancestors, authenticated
release/package and MSI/original-service authority before protected state
creation. This fixture does not cover native release faults, continuous ACL
changes, rollback/write/flush failure, crash/replay, IPC/journal or full clients.
The remaining master requirements stay open.

## TASK252 original OS image ancestor capability

TASK252 adds inactive InstallationImageRoot, privately composing StorageRoot
inspect-only OS ancestors, the fixed existing ProgramFiles/MaskProxy directory
and the exact TASK250 protected image gate. The binary leaf is
maskproxy-owner.exe, following the existing241 configuration example. The
MaskProxyOwner data leaf is separate. This path contract is not ownership of
an existing directory or an active service. MaskProxyOwnerV1 remains a candidate;
no production service was installed or started.

The wrapper retains original OS ancestors, uses FILE_OPEN/no delete sharing for
the fixed binary directory, then enforces actual directory/file-SD-before-content.
It checks same volume, distinct directory identity and the original ProgramFiles
identity again. Before admission, a bounded GetFinalPathNameByHandleW query and
ordinal comparison bind the generated quoted DOS command to the original file's
actual normalized name. There is no path reopen, caller path/provider, ACL
repair, creation, write, SCM or execution API.
See [GetFinalPathNameByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew).

Only an admitted owner publishes its borrowed file, record and command.
The bounded formatting helper is lexical only, using complete non-overlapping
buffers. Explicit close retires image/descriptor owners, binary directory and
OS ancestors in order; child uncertainty retains the remaining chain. No
destructor retry or mutable child is exposed. The caller still authenticates
the release digest. This point-in-time context is not continuous ACL/DOS-device
mapping protection, package authentication or permission to initialize storage.

All42 prior native inputs were copied byte-exact; CMake is the only changed old
input, other41 remain exact, and three new files form context45. The host is
unlinked. The first strict build failed C4456/WX for a shadowed query-error local;
only its name changed. Original source45/build/logs remain preserved. Final
pinned MSVC14.36.32532/SDK10.0.22621.0 C++20 /W4 /WX/static CRT build and all15
CTests pass (1.86s reported). New tests cover37 command formats and2 actual
state/impersonation refusals, one original token close and observed no-thread
restoration. They never open/create the fixed image directory. Older object and
image reparse1314 skips remain explicit.

Nine new private QA sources reuse the accepted251 original SYSTEM service/
storage/independent-reader/raw-log owner. New848-byte version5 proof retains
old688 bytes and appends four eight-word root cases plus eight aggregate words.
It records original ancestor depth, actual hash/bytes, total HANDLE closes/SD
frees, publication and explicit close; original exclusive directory creation
records native0/completion0/FILE_CREATED2 before assertions.

The SYSTEM fixture first exclusively FILE_CREATEs fixed MaskProxy from the
original ProgramFiles bootstrap handle. A collision refuses before product
reads of any existing image folder; no adoption/repair/preexisting deletion.
The original creator deliberately lacks DELETE, allowing coexistence with
the product's no-DELETE-share pin. A separate original-ID-checked directory
deletion handle is used after all product owners close. File content is the
independent abc/SHA256 vector, not a PE/authenticated-release claim.

Actual cohort task252-storage-f25ade24c5 passed:

| Composite case | Result | Ancestor depth | Hash/bytes | HANDLE closes | SD frees |
| --- | --- | --- | --- | --- | --- |
| Owned directory, missing image | 2; refused | 2 | 0/0 | 3 | 3 |
| Protected image/exact original command and IDs | 0; published | 2 | 1/3 | 4 | 4 |
| Wrong digest | 13; refused | 2 | 1/3 | 4 | 4 |
| Actual self-impersonation | 1346; refused before paths | 0 | 0/0 | 1 | 0 |

All four owners close then refuse reopen, totaling12 HANDLE closes/11 SD frees.
Only the positive publishes. The original thread reverts once and observes
ERROR_NO_TOKEN before protected I/O; uncertain thread context also blocks
diagnostic-file I/O. The fixture's fixed directory/file have4 QA closes and2
known removals. Original IDs precede deletion; explicit readonly path-absence2
checks follow file/directory closure before removal counters/outer retirement.
Source review added these because the fixed directory is outside the old
private anchor. The earlier passing QA build and receipt remain archived.

Old eight image-object cases and14 restricted deny5 probes (including two
held-parent-relative image attempts) pass again. Original service/process/
thread/SCM and three outer Jobs plus the independent reader child Job retire
before117 reverse-order protection pins; six old snapshots match. Original
coordinator11096 exits0 and its log closes. The4121-byte actor stream in3 writes
is saved before parsing/child release, fsynced, closed, hash-read back and
downloaded identically; its four frames match the receipt.

Format/lint and13 QA tests pass, including actual generated-worker imports/
decoder and new root-word mutations. There are252 rejected mutations of actual
image/root/access/resource/log/Job receipts. Original per-image262144/three-image
aggregate/RPC/output caps,8s/15s/90s budgets and256MiB reserve remain unchanged.
Native45/source142/SDK96/package98 and historical QA match. All started original
commands/coordinators have observed results and closed logs.

Evidence remains under build/task252-plan, separate native build directories
and ignored active-bundle task252 artifacts/cohort. Raw/executable evidence is
not Git content. First failed native build and both pre-remote QA builds are
distinct; no executed remote cohort was rebound/retried. Old UNKNOWN contexts,
WFP72289/72296 and logs remain protected. No reboot/network change/push occurred.

Next inspect old entry/host and packaging contracts before binding trusted
packaged release inputs, a new fixed disabled original service and installer-owned
fresh state/receipt. Keep runtime existing-only and preserve the old host/
UNKNOWN namespace. Initializer authority, native release/write/flush faults,
rollback/crash/replay, IPC/journal and full clients remain unimplemented here.

TASK252 workflow chronology correction (F-252-2): D2523 design clarification advanced plan1232 to1233, but the task gate was not refreshed before subsequent QA/docs edits. Closeout correctly rejected the stale role record. Original gates, tests, sources and logs remain timestamped as executed; no retrospective gate approval is claimed. Current Planner/READY/display/lease/pre-edit are now refreshed at revision1233. Same-agent source/receipt review reconfirms the unchanged native45 and original actual11096 evidence; this correction adds documentation only and does not rerun or rebind the native cohort. See the ledger for both the gap and corrected closeout.

## TASK253 canonical installation release binding

The accepted252 image capability still needs an independently trusted expected
release digest. Existing184-byte installation receipts bind the nonce, service
SID and original data-root/state/receipt IDs; they do not identify a release
image. TASK253 adds an inactive separate352-byte ReleaseBindingData codec for
that missing coupling, preserving the old codec/storage/host bytes. This is a
technical MB4 prerequisite, not a new client feature, persistence or authority.

| Offset | Bytes | Content |
| --- | --- | --- |
| 0 | 16 | MPOWNERRELEASE domain, version1 and fixed zero |
| 16 | 184 | Unchanged canonical installation receipt, including its existing checksum |
| 200 | 24 | Original release-binding file volume/file ID |
| 224 | 24 | Original image-directory volume/file ID |
| 248 | 24 | Original image-file volume/file ID |
| 272 | 32 | Expected release SHA256 |
| 304 | 4 | Little-endian image byte count |
| 308 | 12 | Reserved zero bytes |
| 320 | 32 | Public SHA256 of the preceding320 bytes |

The six IDs (including three embedded installation IDs) must be distinct and
on the same volume, matching both fixed ProgramFiles locations. Image size
uses the existing249 bound,1..16MiB. Nonce/digest/ID contents remain opaque;
zero opaque fields are not inventedly banned. The embedded SID is canonical
format data, not an OS lookup or proof of an installed/enabled service.

Encode/decode reuse the unchanged184 codec and established native
CryptHashCertificate2 SHA256 API. They enforce exact352 bytes/domain/version/
reserved values, little-endian fields and semantic bounds. No serialized byte
buffer is cast into a native SID/structure. Complete unaligned byte input is
supported, and failed calls leave output unchanged. There is no allocation,
application-file I/O, DPAPI, SCM, permission change, process or network API.

Public checksums detect damage, not forgery, freshness, rollback, release
provenance or installation permission. A test deliberately changes a valid
opaque image digest and recomputes the checksum; decoding succeeds, as a data
codec must. Actual file SD/original identity, protected SYSTEM persistence,
coupled verified state/receipt and trusted initializer/package context remain
mandatory before using this data as expected-image input. Runtime must then
admit the actual image/hash/IDs before publishing whole-owner admission.

Validation is source-only/fixture-only. The independent Python hashlib/struct
vector supplies all352 expected bytes and both inner/outer digests; the native
encoder matches it exactly. Seven positives cover vector/old184 byte equality,
unaligned input, size endpoints, opaque zeros and the public-checksum limitation.
763 decoder refusals include every352 truncation and every352 single-byte
corruption. Of these,57 have valid recomputed inner/outer checksums to exercise
real domain/reserved/SID/alias/volume/size field rejection;24 encode refusals
also preserve output. Six-object alias tests cover all15 pairs, with five
volume conflicts. Native hash-API failure injection remains unexecuted.

Pinned MSVC14.36.32532/SDK10.0.22621.0 C++20 /W4 /WX/static CRT build and all16
CTests pass. The two older object/image reparse1314 skips stay explicit. All45
old native inputs are archived byte-exact; CMake alone changes among them,
other44 remain exact, and three new files form context48. Source142/SDK96/
package98/history remain exact. Host/initializer linkage and root CMake/
Python/Web build ownership remain unchanged.

Original local exec session29583 reports exit0 (not an OS PID observation), with build/test results and
closed logs. Independent vector, exact48 snapshot, command logs and review
remain in build/task253-plan; generated/raw evidence is not Git content. No
remote/SYSTEM/file/SCM/persistence test was started for this task. No reboot,
push or old UNKNOWN/WFP72289/72296 change occurred. Current plan/gates remain
revision1237 throughout implementation and closeout.

Next implement the protected release file using the existing SYSTEM DPAPI and
original-handle one-write/flush/readback/existing-only pattern. Actual release
file SD/ID and coupled receipt must precede trust in its image digest; create
requires a live verified image and trusted initializer, runtime never creates
or repairs. Then complete trusted MSI/new disabled original service/fresh state,
new runtime entry, native faults/rollback/crash/replay/IPC/journal/full clients.
The old215 host still expects legacy MaskProxyOwner and is not a new-service
binary; old schemas and UNKNOWN contexts stay protected.

## TASK254 protected release file: local component checkpoint

TASK254 stages inactive StorageRelease for the fixed release file. This is
source/local-guard evidence only: actual SYSTEM file creation/write/read,
corruption/context/concurrency/reopen/fault acceptance remains required in255.
The host/initializer/runtime is not linked or activated. Passing17 CTests does
not establish protected release persistence or production initialization.

Writer create requires live written StorageIdentity/StorageInstallation,
an admitted InstallationImageRoot, a complete trusted native service SID and
strict native SD. Reader open_existing requires the original data-directory
handle and a live admitted StorageRuntime. The owner retains borrowed parent
references through known explicit close. Parsed record copies or client paths
are not substitute capabilities; fixed service/initializer authentication and
OS ancestor admission remain caller responsibilities.

Before file I/O the component rejects thread impersonation and requires actual
primary LocalSystem token user. Native SID format/equality is not an OS
fixed-service lookup. It samples original directory/file metadata and queries
actual GetSecurityInfo descriptors, applying existing218 SYS/service-SID policy:
four descriptors for writer(root/state/receipt/release), two for reader(root/
release). Complete native descriptors must fit the existing8192 accepted-length
bound. The API may allocate before that bound is checked.

The only file acquisition is NtCreateFile relative to the held original data
directory, fixed release leaf, share0 and separate FILE_CREATE/FILE_OPEN entry
points. Exact native status/completion/FILE_CREATED-or-OPENED and output
ownership are required. There is no overwrite/truncation/delete/repair or
runtime initializer route. Original IDs and live parent records are checked
before/after I/O; writer also retains the exact live image context.

The protected envelope is24-byte header (16-byte MPRELEASEFILE/version magic,
four-byte little-endian ciphertext count, four zero reserved bytes), followed
by current-user SYSTEM DPAPI ciphertext with UI forbidden. It preserves the
existing16384-byte accepted ciphertext bound and uses the exact352-byte253
payload. Entropy is224 bytes: distinct domain16, unchanged canonical184-byte
verified installation receipt and original release-file volume/file ID24.
These bounds constrain accepted lengths, not internal native API allocations.
There is no LOCAL_MACHINE/current-user fallback or new cryptographic scheme.

Commit is one attempt: require empty file/live context, encode, protect through
preowned output, perform one WriteFile and check actual count, FlushFileBuffers,
then exact original-handle readback/decrypt/canonical-context match. Partial
write, flush or readback uncertainty remains write_unknown without retry.
Even a reported zero written count does not prove no side effect. Existing
verify reads exact bounded length/EOF, checks header/size stability, decrypts
once and matches canonical context/own ID before data publication. Runtime
must subsequently admit the actual expected image/hash/IDs before whole-owner
publication; DPAPI/parsed data do not grant initialization, freshness or recovery.

Tokens, NT output/IO status, four SD outputs and two DPAPI outputs have preowned
slots. Failed APIs with non-null/unusual outputs retain native_unknown. Explicit
close frees only known original allocations/handles, never borrowed parents,
and stops on uncertainty; no destructor cleanup or close retry. Business
ReleaseOutcome/error stays separate from native_unknown/closed/close_error,
so release failure cannot replace a prior data result. SD observations retain
actual query result/length/profile facts separately from native retirement.
Caller must retain the whole owner and code/object lifetime on unknown; safe
shared-MSI-host lifetime is not implemented by this component.

Local execution is source-only/fixture-only. The independently sampled primary
user is not SYSTEM. Four actual state/ordinary-primary/self-impersonation cases
pass, closing three product query handles and one control token, with observed
RevertToSelf/ERROR_NO_TOKEN. All have zero file acquisitions/SD queries/DPAPI
calls/writes. No successful SYSTEM file path or data-I/O fault is claimed.

Final pinned MSVC14.36.32532/SDK10.0.22621.0 C++20 /W4 /WX/static CRT build and
17 CTests pass. Older object/image reparse1314 skips remain explicit. Initial
build failed test C4389/WX for a signed comparison; explicit DWORD comparison
and explicit cstdint includes corrected it. The passing second build is also
retained: source review found prepare_context collapsed an encoder error into
13; final code forwards the actual error. That fix is source-confirmed, not
an executed/injected native crypto failure. First failed, second passing and
third final source51/build/logs remain distinct.

Original exec sessions62622(exit1),16696(exit0) and99354(exit0) have observed
results/closed logs; these are execution-session IDs, not sampled OS PIDs.
Source48 is archived byte-exact, CMake alone changes among it, other47 remain
exact, and three new files form51. Source142/SDK96/package98/history and current
plan1241 remain exact. Evidence is in build/task254-plan and separate native
build directories; generated/raw artifacts are not Git content. No remote
test, reboot, push, new SCM/WFP write or old UNKNOWN change occurred.

Next255 must execute exact51 under an approved original SYSTEM owner with live
written state/receipt and admitted image before writer parents close, then a
separate existing-only reader. Require actual strict SD/ID/context/hash/DPAPI
results, collision/concurrency/corrupt/truncate/wrong-context/closed-parent
refusals, no repair and complete original Job/SCM/pin/guard evidence or bounded
UNKNOWN. Do not activate a new service, infer shared installer-host death or
rebind an old failed context. Trusted MSI/new disabled original service/fresh
state/runtime, write-flush-release faults, rollback/crash/replay/IPC/journal/
full clients and master remaining scope remain open.

## TASK255 actual SYSTEM protected release write and read

TASK255 accepts a bounded real native component path for exact committed51,
not production initialization or full persistence/recovery. Fresh dedicated
cohort task255-storage-65b858697c uses the original252 ownership coordinator
with a new service, private data root and exclusive fresh fixed image folder.
It never adopts an existing folder/service or old UNKNOWN. The abc image is
QA data, not an executable product image, and is never executed.

Image admission and StorageRelease create/commit/readback execute before the
original live written state/installation parents close. Actual primary SYSTEM,
no thread token and strict original root/state/receipt/release SDs pass. Writer
create0/commit0 reports four SD queries/frees, two DPAPI calls/frees, two own
handles closed, one write of606 bytes followed by flush/readback. Ciphertext
is582 bytes within the existing16384 bound. Repeated commit refuses1247;
a second create while the original release is held refuses183, closes known
resources and reports no native_unknown. These are held collision cases,
not a simultaneous threaded creation race or write-fault test.

After release/image and writer parents close, an existing-only StorageRuntime
and release reader admit the same original context and full binding. Reader
open0/verify0, two SD queries/frees, one DPAPI call/free and two handles close;
the actual original image directory/file IDs, SHA and byte count match before
combined acceptance. Held reader collision refuses32. Repeated verify refuses
1247. An intentional closed-Runtime-parent case refuses13 before any release
content read or DPAPI call; its known resources close. The runtime object
remains alive through this negative; no dangling reference is manufactured.

The separate original child independently reads state/installation/release,
decrypts the coupled context and admits the actual image from its expected
hash, comparing all IDs/hash/bytes. Its96-byte private message revision4 is
validated by the original parent: nine SD matches/frees, three DPAPI calls/
frees and eight native component handle closes, plus inherited directory and
control token close. Child PID/birth/image/token/Job and full natural retirement
are independently checked by the original coordinator. This is separate-process
evidence, not reboot/crash recovery or trusted initializer authentication.

The new private proof is1000 bytes/revision6, retaining prior object/child/image
facts and adding32 release fields plus its original ID. All three raw actor
log writes total4729 bytes, persisted before parsing/caps, flushed/closed and
hash/readback matched. Ready/done facts agree on original objects and ciphertext.
Own release removal uses the observed original ID and separate DELETE handle,
then verifies exact relative-name absence. Original image file/directory absence
and all old owned object cleanup also pass. Three outer Jobs and the child Job,
SCM service/process/thread/handles retire before117 protection pins; six old
Windows/Linux snapshots match. Coordinator OS PID2864 naturally exits0 and its
original log descriptor is fsynced/closed. No original lifetime is reacquired
through a saved PID.

The inherited eight image/four OS-root cases and14 restricted access denials
pass as regressions. Those14 denials concern old storage/image paths; they do
not establish restricted-token access refusal for the new release leaf. Local
13 models and66 added release receipt negatives pass. Review of actual native
receipts rejects318 mutations across image/root/release/access/resource/log
boundaries. These are validator tests, not318 executed native corruption cases.

All compiled26 product headers/sources are byte-exact members of unchanged51;
source142/SDK96/package98 and historical252 remain exact. Strict pinned
MSVC14.36.32532/SDK10.0.22621.0 C++20/W4/WX/static CRT builds the QA images.
Two earlier strict compilations produced264192-byte tools and were rejected by
the original262144 per-image cap before any remote execution. Their complete
source/builds remain in task255-native-9reqw34k and task255-native-robb3m7q.
The second build refutes the initial embedded-data-size hypothesis: moving
owners to retained pointers did not reduce file size. Third build applies/O1
only to four QA cpp files, product13 cpp files retain default Release flags;
the actual tool is245760 bytes, actor169984. No cap or assertion was relaxed.
First ambient lint invocation used no project config and failed unrelated
rules; explicit manager/pyproject.toml matches the existing QA lint policy and
passes. Exec sessions64799/55822 exit1 and64294 exit0 are observed tool session
IDs, not sampled OS process IDs. Raw build/model/native evidence remains under
build/task255-plan and ignored active-bundle artifacts, excluded from Git.

Next256 must add actual damaged/truncated/envelope/context-copy and strict-SD/
restricted-release refusal evidence in a new owned fixture, followed by actual
threaded concurrency and write/flush/close faults in bounded scopes. Preserve
all failures and current51, original caps and known absence; do not rebind the
completed255 cohort. Trusted MSI/new disabled original service/fresh-store and
runtime composition, rollback/crash/replay, IPC/journal, complete Windows/Linux
clients and MB5-9 remain open. WFP72289/72296 and217/227/243/246/247 UNKNOWN are
unchanged. No product host activation, reboot, network mutation or push.

## TASK256 partial native release damage experiment and resume boundary

TASK256 is partial and REQ256 has not passed. The product51 is unchanged.
Local strict pinned MSVC/SDK C++20/W4/WX/static QA build passes, actor170496
and tool251904 bytes remain within the original caps. Four QA cpp inputs alone
use the previously selected/O1; product13 cpp defaults remain unchanged.
Thirteen models and437 additional generated-receipt/archive negatives pass.
Those local checks do not establish twenty real System cases or cleanup.

Initial native build task256-native-4xqj4ror fails C2039/C3861 because the QA
source omitted storage_security.hpp. Explicit include fixes it; all first
sources/builds/logs remain, no product/policy/assertion change. Exec sessions
13676(exit1),32315(exit0),38360(exit0),20547(exit0) are observed tool sessions,
not OS PIDs. The earlier source connector69783 exit0 was collected after a
dependent local runner had started: an execution-order mistake, not clean
observed sequencing. Snapshot/current-source reconciliation confirms final
executed inputs. The user also had to ask about progress; the reporting and
result-collection lapse is recorded without claiming uninterrupted monitoring.

Fresh real cohort task256-storage-add478f946 reaches System native stage38,
then fails phase3/error13. Original coordinator OS PID23184 exits1, original
log descriptor fsynced/closed. Raw encrypted input archive22840 bytes contains
fifteen complete case records0..14 with independent Python SHA matches; fourteen
cases0..13 complete. These cover baseline image admission and real damaged
magic/reserved/count/empty/truncated/trailing/oversized/DPAPI-blob refusal.
Recorded product failures keep exact input bytes unchanged and known resources
close. This remains partial evidence, not REQ256 acceptance.

Case14 actual missing-service-SID file SD causes product open refusal5, zero
content reads/DPAPI, known explicit close and unchanged payload. The fixture
then fails in the SD restoration verification path: second SetSecurityInfo
returned0 and a fourth descriptor query was attempted. Existing telemetry
cannot distinguish that query/result/descriptor validation from the subsequent
full-byte/profile checks. No actual original/narrow/current/restored SD blobs
were persisted before assertion. Do not invent a control-bit explanation,
claim the restored policy matches, identify a product defect, or weaken the
assertion. Cases15..19, the separate final child and full cleanup are unexecuted.

Original native actor reports joined/process_retired, exit13, Delete calls0,
service_absent false. Before/actor outer Jobs are forced/drained/closed; after
Job did not run. Zero of117 protections have recorded close; no normal whole
graph/pin retirement receipt exists. New UNKNOWN must retain service
MaskProxyStorageProbe256, private control root
C:/Users/test/mpqa-20261210/t256-store-fa44c2443a19, protected root
C:/Program Files/MaskProxyQA256-fa44c2443a19, fixed image folder
C:/Program Files/MaskProxy and all associated evidence/protections. Process
death, a later named query or known Set return does not grant cleanup/adoption.

Readonly diagnosis coordinator OS PID10848 exits0/log closed and downloads
failed.bin1704; ready.bin/done.bin are absent. It performs no service/process/
file mutation or saved-PID reacquisition. Full actor raw log is7289 bytes,
including the20-byte waiting line plus7269-byte collector suffix. Each suffix
hash matches the original diagnostic, and the full file frames match the
diagnostic frames. An initial local diagnosis compared full file to suffix
and failed; both the failed analysis and corrected source/hash explanation
remain. No native bytes were lost. Windows/Linux before/finally protection
maps match; this does not settle the new unknown scope.

All frozen51/compiled26/source142SDK96/package98/history255 inputs remain exact.
Evidence lives in build/task256-plan (failure-review.json, failure-diagnosis.json,
preflight/model/build reviews, original coordinator/readonly results) and the
ignored active artifacts/cohort. Keep the complete working directory and build;
Git alone does not contain raw/native acceptance evidence. No credentials are
written into this record. No reboot, push, product activation or old cleanup.

User requests a pause after this current diagnosis/checkpoint to exit/re-enter.
On resume read AGENTS.md, development-rules/development/security, current.json
and its active ledger before edits. TASK255 commit ee2594a is accepted bounded
write/read evidence; TASK256 remains partial, not a complete product. First
review the actual SD-query/restore observability gap; future controlled repair
must persist each original/own-post/restored SD and distinct native results
before assertions, without relaxing security or restoring external changes.
Do not edit/rebind/retry this native-executed256 cohort. Primary fixed image
namespace is now UNKNOWN and cannot support another fresh exclusive fixture.
The backup Windows10.20.30.10 was not used in TASK255/256. Historical TASK78/79
and TASK153 already record source/runtime/native evidence for that same host.
Audit those existing artifacts and current host/runtime/toolchain provenance
before new native use; do not assume an unused host, repeat bootstrap blindly
or transplant the primary approved context. Source diagnosis/planning
can continue while that is unresolved. Restricted-token release access, races,
write/flush/close faults, rollback/crash, trusted initializer/runtime integration,
full Windows/Linux and later platforms plus master remaining MBs remain open.
Old72289/72296 and217/227/243/246/247 UNKNOWN are preserved alongside256.

## TASK257: local SD restoration diagnosis, SYSTEM acceptance still open

A fresh ordinary-user owned-file fixture executes the same GetSecurityInfo and
SetSecurityInfo DACL roundtrip as TASK256. Four complete original/narrow/current/
restored descriptors and separate API, validity, length, control, revision and
comparison records are written to exclusive files and fsynced before assertions.
The original file HANDLE is used throughout; no service, shared directory,
network state, product source or old UNKNOWN resource is changed.

The first actual local run task257-sd-2pzjirt2 exits0. Both descriptors are160
bytes; the original control is0x9004 and restored control0x9404, differing at
byte3 only. The intermediate narrowed descriptor also has control0x9404.
The own-post comparison passes; all native token/file handles and seven native
allocations have explicit known close/free receipts. The owned test file stays
under its private ignored build cohort for inspection. This is a local native
fixture observation, not a claim that raw equality or the product strict policy
passed. TASK256 remains partial: its missing raw descriptors cannot be supplied
retroactively, and its exact SYSTEM failure cause is still unestablished.

Microsoft documents that security-descriptor operations update control bits and
that SetSecurityInfo applies automatic inheritance rules; see
[descriptor operations](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-operations)
and [automatic propagation](https://learn.microsoft.com/en-us/windows/win32/secauthz/automatic-propagation-of-inheritable-aces).
Those documents support investigation, not permission to weaken the exact
product predicate or to overwrite external ACL changes. A subsequent controlled
fixture must either prove supported restoration with exact original bytes and
strict policy, or avoid restoration by isolating the permission-negative case
after all positive readers and retaining exact own-post cleanup evidence. Neither
route may treat changed control bits as an accepted original descriptor.

Backup Windows10.20.30.10 was inspected read-only after the user restored
in-memory authentication. The original SSH command exits0; current build26300,
boot2026-12-16T02:24:10.3691140Z, no mpqa-20261210 directory, MaskProxy
service or fixed image folder was observed. That directory name belongs to the
primary context, so its absence says nothing about the historical backup runtime.
The corrected read-only audit follows actual TASK78 operation/result evidence to
C:/Users/test/mpqa-20261213-7bcb07594b63: the original SSH command exits0 and
finds the historical python/src/core-stage directories, ownership.json and both
archives. Ancestors are checked as directories without reparse before descent.
This inventory is not current runtime hash/ACL/marker approval or native execution;
those remain to verify against actual78/79/153 evidence. No bootstrap was repeated. Raw bounded output
and host-key digest are retained under build/task257-plan. The first collector
incorrectly rejected nonempty PowerShell stderr despite exit0 and did not save
those first raw bytes; a fresh read-only observation saved both streams before
validation. No native SYSTEM fixture has been started on this host in TASK257.

The source-only history review covers1207 Git blobs and32 contextual findings:
parser markers, rejected userinfo URLs, test literals and labels; it is a limited
pattern scan plus context review, not an exhaustive secret guarantee. Existing
master through f2d45e8 was pushed to the user-authorized GitHub repository.
A classification script initially omitted two negative-test paths and asserted;
the shell still proceeded with that authorized push after the earlier manual
context review. The error and corrected classification are retained, and future
pushes use checked sequential calls. Private QA, raw evidence, build output,
credentials and the unrelated zero-byte local file are excluded from Git.

Final formatted-source run task257-sd-_46yxmj7 exits0 with the same byte3/0x0400
observation. All three fresh local cohorts retain51 events, four raw descriptors
and9 explicit known native closures each. Independent Python decoding checks the
relative header, owner/group SIDs, ACL bounds and exact full-access ACEs: original
and restored owner/group/DACL entries match, but raw bytes/control do not. Source
SHA256 is60b44c5bccfaa153b3dfc56f468cb80b4ce62a4a0329105b406781b5e9883701;
Ruff checks/format pass. All51 product inputs and executed256 QA hashes match.
The two earlier source revisions and their executed copies remain historical.

The initial257 prose overgeneralized the primary-directory absence as absence
of an expected backup runtime. This correction preserves the original raw result
and commit1012883, records the exact historical-root inventory separately in
build/task257-plan/backup-history-readonly.json and makes no deletion/adoption
or runtime execution. The historical78 source path was inspected too late; future
preflight parameters must be derived from the owning artifact before remote reads.

## TASK258: terminal permission-negative fixture source and build

TASK258 continues partial REQ256 with a new QA fixture; product51 remains exact.
The baseline release read and original independent child now finish before all
adversarial cases. The same twenty case identities and expected product outcomes
remain:0..13,15..19, then14 (missing service SID). The permission-negative file is
not restored. Its payload stays unchanged, and its exact narrow descriptor is
observed again after refusal and immediately before QA deletion via the verified
original-ID deletion HANDLE. This eliminates the test-only restoration cycle;
it does not accept changed control bits as an original descriptor or relax the
product predicate. The old256 run, its failures and every UNKNOWN remain frozen.

A separate release-sd.bin archive is capped at65536 bytes/16 events/4096-byte
writes. Version2 records have88-byte headers with the actual API return, error,
pointer presence, validity, bounded length, control call/result/revision, strict
profile result and SHA256, followed by exact native descriptor bytes. Each event
flushes before the caller asserts its result. Stages10/18/20/30/40 record original
query, DACL accessor, narrowing setter, narrow query and terminal own-post query;
stage50 repeats exact own-post comparison before deletion. Ready holds all five
native SD owners and the archive; done closes them explicitly. The new version8
1736-byte proof adds eight SD facts and distinguishes ready/done counters. Old
version7/1704-byte readers must reject it; a new actual coordinator is still needed.

Independent archive decoding checks frame order/caps/SHA, raw relative header,
SYSTEM owner/group, bounded ACL/ACE/full-access entries, the exact caller-provided
expected service SID and unchanged own-post bytes. That expected SID must come
from a separately trusted current context, not from the archive. Five local model
methods pass: ready/done, each of84 header-word and6 digest mutations, malformed/
truncated/duplicate/oversized records, recomputed-hash structural corruption and
all20 case identities with14 last. These are synthetic codec fixtures, not native
SYSTEM observations. A recomputed-digest mutation initially revealed that a mere
service-namespace check accepted another service SID; requiring the explicit exact
expected SID fixes the reader without weakening the negative assertion.

Final strict pinned MSVC14.36.32532/SDK10.0.22621.0 C++20/W4/WX/static build
in task258-native-d9rvg5zo passes. Actor171008 and tool253952 bytes both remain
under the original262144-byte per-image cap. QA-only/O1 applies to four inputs;
all13 product translation units keep original Release defaults. All26 compiled
product inputs/51-source context match; inherited child/image cases, data variants,
DPAPI context construction and expected product errors remain unchanged apart from
new QA namespace/path metadata. No WFP or unsupported setter import was added.
Ruff/format and selected native clang-format checks pass.

First source generation stopped before compilation on an ambiguous nonce-clear
replacement. Its snapshots are retained under build/task258-plan/first-generation;
a broad task-number replacement was also found to affect numeric buffer sizes and
was replaced with explicit identifier-only substitutions before any build. The
first successful build task258-native-sw1fq13i is retained with its exact source,
images/logs/receipt; formatting and explicit raw API return fields produced a fresh
second build. No native executable was run in either cohort. Later pure decoder
changes leave build/frozen/require/sha AST bodies identical to the executed final
builder; both builder hashes and actual compile inputs are retained in the review.
Two source-review assertions initially failed to account for the intended QA path
rename and a forward declaration; their checks were corrected after inspecting the
actual diff, without changing source behavior or claiming a native pass.

Current backup audit reads the actual TASK78 root. Its34 Python files, ownership
marker and runtime/source archives exactly match historical hashes. ACL snapshots
and current boot/user metadata are retained privately; no old source, core stage,
marker or archive was overwritten and no bootstrap was repeated. Inventory/hash
agreement alone is not execution approval: original runtime/source read pins,
current native identity, child/Job/SCM retirement, guards and raw receipts must be
observed in a fresh authorized cohort. No new SYSTEM/service/network/runtime
installation or full client acceptance occurs in this source/build checkpoint.
Evidence: build/task258-plan/review.json and the immutable private build records.

## TASK259: current backup ordinary Jobs and runtime retention

Actual task259-preflight-530c17b9805a passes the current-backup process component.
The existing explicit TASK78 Python3.13.17 runtime is reused after current token/
profile, private-directory,34-file hash and marker/archive checks; no bootstrap or
PATH fallback occurs. Seven current process-support modules are staged, including
private_storage's actual key_process signal-guard dependency. This is a current
source subset, not an installed96 SDK or a new immutable seed-launch guarantee.
The trusted QA seed uses the explicit verified historical Python path; its pins
protect its owned children and do not retroactively establish immutable seed load.

Three original NativeWindowsProcess Jobs execute exact Python --version (0),
actor with no argument (87), and storage --invalid (87). Both malformed native
commands return before their service entry; no System/SCM/network/VPN fixture is
activated. Each has actual EOF and unchanged runtime/source pins through closure.
Independent QueryInformationJobObject calls on each still-owned Job HANDLE return
success1/error0/exact48 bytes, total2/active0/terminated0. Each total matches the
original leader plus one member tracked through its original completion port;
its cause is unassigned. The SDK closes those original wait-only member handles,
process/Job/port/stream/auxiliary resources before any pin is closed. This is not
saved-PID adoption. Do not replace member reconciliation with an assumed total1.

The SDK job_empty_before_close field means natural leader exit0 plus emptiness;
it remains true for the version case and false for both expected87 cases. It is
not rewritten to make a test pass. Separate raw kernel accounting proves actual
emptiness before close for all three; the existing SDK close then proves final
retirement. The exact source7 origins and all53 file/ancestor pins are observed.
Every one of53 pin closes has a directly preceding snapshot of all three retired
original graphs and a successful close receipt. The original run/other four RPC
coordinators all exit0 with channels closed; the original local coordinator also
exits0 with stdout/stderr closed. Independent raw review verifies118 sequential
events/62502 bytes and exact result readback. The82 selected historical hashes
(34 runtime,3 marker/archives,45 old source inputs) match in all four guard phases.
Minimum observed freeC13673619456 bytes exceeds the original256MiB admission.
Staged input payload509235 bytes is below1MiB; this is an input byte bound, not a
physical disk allocation claim. Child phases retain5s each/30s aggregate checks;
cleanup is observed separately under the40s outer run-channel bound. No arbitrary
kernel/filesystem-stall or full performance/security guarantee is established.

All first failures remain in their own immutable sources/contexts/raw receipts:

- bdc5a2101feb: shell command-length rejection before PowerShell, original exit1;
  later read-only stage absence and runtime/marker/archive equality verified.
- 64fd457cab2e: custom ReadToEnd bootstrap times out20s; original channel has no
  exit result. Read-only diagnosis observes no stage and one matching PowerShell
  peer. This remains UNKNOWN; no saved PID was adopted, killed or declared retired.
  Its fixed script can stage only its own private namespace and received no native
  execution command. Preserve its possible late-writer scope and all evidence.
- 2542d6c60595: accepted historical ReadLine framing, but missing param binding;
  original exit1 before any stage creation. The actual ParamBlock is now checked.
- 6c05cb4a1608: preflight/stage/ready0, then omitted dynamic key_process import;
  original Python1 before token-owner acquisition/pinning/native Job creation.
  Replanning changes exact origins6 to7 and pins52 to53; no limit is widened.
- aaf8ad5e9149: actual version0 and actor87 close, then the QA oracle wrongly
  requires the natural-zero flag for87. Exact9-event/2467-byte log is retained;
  no explicit53 pin-close receipts are invented after the observed seed exit1.
- 9325d27cd2d6: independent raw Job query reveals total2, contradicting a QA total1
  assumption. The native failure-close is known; zero explicit pin closes remain.
  Automatic raw readback and failure-post0 retain unchanged82 selected hashes.

The transport repair reuses the byte-exact accepted78 bounded ReadLine bootstrap
with InputFormatText/OutputFormatText and its original131072-byte frame cap.
Small metadata/code frames admit new directories; exclusive SFTP x+ uploads are
then hash/readback/Flush(true) checked. All commands, output4096/32768/8192 caps,
original handles and namespace boundaries stay explicit. Missing API evidence
never becomes a success. The product SDK and native51 sources are unchanged.

One local text-rendering snapshot used CRLF while the actual remote runner input
was LF. Neither file is rewritten. A separate read-only SFTP download actual-runner.py
matches the original input SHA and manifest exactly; the local rendering remains
identified as a rendering. Native/frame/module inputs and frozen bytes are exact.
Ruff/format and independent raw/source review pass. Review is same-agent, with no
claim of independent personnel or full product acceptance. GitHub connector CI
status could not be read because that connector is not connected; local evidence
does not establish remote CI results. Actual SYSTEM twentycase/SCM/wholegraph,
installer/runtime integration, recovery and full client remain pending. Older
UNKNOWN scopes, including the new64fd bootstrap, must not be adopted or cleared.

## TASK260 actual SYSTEM terminal release cases and wholegraph

The fresh backup cohort e4c71a5ee5f4 accepts the revised REQ256 twentycase
component using the immutable TASK258 actor/storage images and the TASK259
current Python34/seven-module execution context. All20 original outcomes remain;
positive and independent-child reads precede the terminal missing-service-SID
refusal. Product51, compiled26 and the current SDK are unchanged. The failed
TASK256 restoration experiment remains failed, with its original UNKNOWN scope.
This acceptance follows D-260-1; it does not retrospectively accept that run.

Before activation, the target verifies the new service258 name, fixed image root
and UUID-specific protected root are absent. OS sc.exe showsid supplies SID data
in its own original Job; this is metadata, not process ownership or immutable OS
tool approval. Target CryptHashCertificate2 null-empty, buffer-empty and abc
results match independent SHA256. A calling0 intent is flushed and closed before
the actor receives go. The native actor retains its original SCM/process/thread
identity checks and owns its independent reader/Job. The actor exits0 only after
the intentional service exit50, natural retirement and original service deletion.
The storage frame's restored boolean concerns thread-token RevertToSelf, not SD
restoration. No production service, runtime installation or network is activated.

Independent local decoding verifies7673 raw actor bytes/four frames, exact1736-byte
version8 ready/done proofs, all20 ordered encrypted input records/26070 bytes and
six version2 SD records/856 bytes. Original SD control is0x9004; narrow/current/
predelete controls are0x9404 and their raw descriptors are byte-identical.
The original descriptor has the exact target service SID plus SYSTEM; the final
descriptor grants SYSTEM alone. Native deletion still verifies original file ID.
The native archive counters report ready5events/8writes/open and done6/10/closed;
all input recipes, hashes, denied access/error/crypto/close counters are retained.

Both original outer Jobs have raw48-byte QueryInformationJobObject evidence:
return1/error0, total2 matching leader plus one tracked member, active0/terminated0.
Original handle/port/member/stream/allocation retirement precedes every54 explicit
pin-close pairs. The131-event/48507-byte log, result and archives are downloaded
and independently checked. All five original coordinators exit0/channel closed;
the original local coordinator exits0/streams closed. Four guard maps retain all82
historical hashes; exact service/fixed/protected image absence is checked again.
Payload538263 stays below1MiB and minimum freeC13675737088 exceeds256MiB. Original
15s/16384-byte actor output,5s process and40s outer coordinator bounds are retained.

Source-only checks include10 model tests,642 fixed-word model negatives,109 SD
model negatives and766 mutations of actual downloaded receipts, plus Ruff/format
and frozen-input review. An initial model adapter treated historical hex text as
bytes and failed before target execution; its correction changes only synthetic
fixture conversion. Two local diagnostic readers initially assumed wrong build
metadata shapes; the final preflight checks the actual native51 map/product26 list.
These local failures are retained. The fresh actual cohort passes on its first run.
Review is same-agent. Private source, contexts and raw artifacts remain ignored.

This is finite component evidence. Restricted-token release-leaf isolation,
simultaneous races, write/flush/close faults, rollback/crash/initializer/runtime/IPC
integration, packaging and full clients remain open. The trusted QA seed is not
an immutable startup guarantee; remote CI remains unverified. Primary256 and
backup64fd/older UNKNOWN scopes remain protected without PID adoption or cleanup.

## TASK261 restricted release-leaf fixture source and build

REQ257 continues the release-leaf isolation obligation explicitly deferred by
REQ256. Existing14 actor attempts cover ancestor and image access; a full-path
release denial could stop at an ancestor. The new private native fixture instead
uses the original SYSTEM-held store directory HANDLE and the fixed relative
release leaf. Four primary-SYSTEM opens request READ_DATA, WRITE_DATA, WRITE_DAC
and DELETE respectively, each with READ_ATTRIBUTES/SYNCHRONIZE. Each verifies the
original release file ID and closes without reading, writing, deleting or changing
permissions. The same four requests are then issued under a restricted SYSTEM
impersonation token, requiring exact NTSTATUS0xc0000022/error5/null output.

CreateRestrictedToken uses DISABLE_MAX_PRIVILEGE and exactly World as the
restricting SID. Actual token queries check SYSTEM user, one World restricting
SID, no enabled privilege except permitted change-notify, primary/impersonation
type and exact impersonation level. The current thread token is checked again.
This is restricted-SYSTEM-token evidence, not ordinary account-user identity.
The [Microsoft restricted-token contract](https://learn.microsoft.com/en-us/windows/win32/SecAuthZ/restricted-tokens)
requires both enabled-SID and restricting-SID access checks. The strict leaf ACL
grants SYSTEM/service SID; it has no World grant. No WRITE_RESTRICTED,
SANDBOX_INERT, new IPC, parent-handle transfer or temporary ACL change is used.

All outputs are preowned; unknown NT outputs and failed consumed closes retain
their original slots. One reversion and observed no-thread state precede token
closure/control-file I/O. An uncertain thread also blocks the final SCM status
call. Four positive IDs/closes, four exact refusals/no-output facts, six identity/
thread flags and four token closes occupy a28-DWORD/112-byte tail. The old1736-byte
layout retains its offsets; full proof is1848/version9 with service261/new
t261-store/protectedQA261 namespace. All20 cases and14 actor denials remain.

Final strict build jxiccspy uses pinned MSVC14.36.32532/SDK22621/static CRT/W4WX,
five QA-only O1 units and unchanged product13 translation units/26 inputs/51 files.
Actor171008 and storage261632 bytes remain below262144. The final exclusive build
receipt is task261-isolation-build.json; executed builder/input/image bytes match
exactly. Six inherited native modules differ only by declared QA identifiers and
formatting; actor comparison removes only the new tail check and expected version
change. Original frozen inputs remain byte-exact. Ruff and clang-format19.1.5 pass.

Three build cohorts are retained. wk46pjt6 fails C4324 under W4WX due to explicit
member alignment/padding; a typed union fixes alignment without warning suppression.
8w3zsloa succeeds before the final SCM-thread guard; its original build receipt
task261-storage-build.json remains unchanged. jxiccspy is the final guard build.
All original build coordinators reach observed exits; a bounded read-only
command-line snapshot finds no matching cmake/MSBuild/cl/link peer in these three
namespaces. It does not establish PID ownership or authorize process cleanup.
The first normalized-source reader also omitted newline/main-include filename
context; corrected formatting comparisons remain separate from exact build bytes.

This checkpoint accepts source/build only, in same-agent review. No new native
fixture has executed and REQ257 remains partial. TASK262 must independently decode
the actual version9 tail, pair positive/refusal results and observe original whole
SCM/process/child/Job/pin/guard retirement on a fresh cohort. All old failures and
UNKNOWN scopes, trusted-seed limits and remaining fault/full-client gates persist.

## TASK262 actual restricted-SYSTEM release-leaf isolation

Fresh backup cohort f032da52e238 accepts the scoped REQ257 restricted-SYSTEM
leaf component using exact final261 jxiccspy images and current Python34/seven
modules. Four primary-SYSTEM Nt-relative opens of release succeed, each verifies
the original file ID and closes. The same four access masks under the inspected
restricting-World SYSTEM impersonation token return exact0xc0000022/error5/null
HANDLE. All six token/thread flags, four token closes and four positive IDs match
the native28-word tail in both1848-byte version9 proofs. Token remains SYSTEM;
ordinary account-user identity is not established. No leaf contents, ACL or
disposition are changed by the access probes.

The original20 cases,14 actor denials and independent reader pass unchanged.
Target OS SID/SHA ABI and exact absence precede durable calling0/go. Original
actor exits0 after native service50/thread/process/SCM retirement and deletion,
without force. Both original outer Jobs independently report raw48-byte total2,
matching one tracked member plus leader, active0/terminated0, before original
handle/port/member/stream/allocation close. All54 pin-close pairs follow complete
retirement, native archive decoding and exact service/fixed/protected root absence.
All five original coordinators exit0/channel closed and original local coordinator
exits0/streams closed. No background acceptance test remains unobserved.

Independent review verifies8121 actor bytes/four frames,26070 input bytes/20
recipes and856 SD bytes/six records; original9004 and exact terminal/predelete9404
descriptor bytes retain target SID and original-ID deletion checks. There is no
SD restoration. The131-event/48688-byte log/result/archive readbacks match their
original hashes. All82 historical hashes match four guard maps. Payload546590
stays below1MiB, minimum freeC13674135552 above256MiB; original15s/16384-byte
actor,5s process,40s outer and131072-byte framing limits remain unchanged.

Ten codec model tests include698 fixed-word and109 SD model negatives. Independent
mutation of downloaded actual receipts rejects822 counterexamples, including every
new tail word in both phases. Ruff/format, exact final12 inputs/product51/current7,
old260 source/codec and Desktop baseline checks pass. Review is same-agent.

Original metadata remains frozen: the coordinator retains the inherited
req256_accepted key for its twentycase portion and writes
task262-system-release-audit.json. The separate review explicitly derives REQ257
component acceptance from the new native tail and original graph evidence; neither
legacy label is treated as that proof. A local readback adapter initially expected
an isolation-named audit and failed; correcting the reader uses the exact existing
file and measured48688-byte event length. No target rerun or raw rewrite follows.
An inherited prelaunch comparison sentence also names258/259; actual manifest,
image hashes and decoded evidence bind final261/current260, as independently checked.

This finite restricted-SYSTEM component is accepted on its first actual run.
Ordinary-user identity, simultaneous admission/create races, write/flush/close
faults, rollback/crash/initializer/runtime/IPC/packaging/fullclients and remote CI
remain open. Trusted QA seed/OS metadata limits persist. Old256 failure and all
primary/64fd/older UNKNOWN scopes remain protected without adoption or cleanup.

## TASK263 synchronized release admission fixture source and build

REQ258 continues the actual race work deferred by REQ256. Two independent
StorageRelease owners on two original native threads borrow one admitted Runtime
and original directory/SID. Runtime remains unchanged and alive throughout both
children: inspected const getters use local copies/cursor-free object metadata;
each Release has its own buffers, token/SD/file/output slots and close state.
Two independent runtimes would risk testing an earlier state/receipt collision,
and sharing one mutable Release would be invalid. This scope tests existing-only
release admission; concurrent create is still separate.

Six private unnamed noninheritable events provide ready0/ready1/start/attempt0/
attempt1/release phases. Main starts after both ready events and releases file
owners only after both open attempts are observed. Exactly one open0 and one
sharing32/native0xc0000043 is required, in either row order. Winner verifies DPAPI
and the complete canonical record against the freshly written expected binding;
loser must perform zero data reads/crypto. Both close known original children.
Each22-word row records actual outcome, error/status, token/SD/read/crypto/handle
counts, no-write flags and close result. The12-word parent and16-word coordinator
records include observed original thread waits/exits, two thread/six event closes,
parent liveness and child-before-parent closure. New72DWORD/288-byte tail follows
the old1000-byte positive baseline, giving1288/version10. Actor validates every
field and exact unchanged race tail across ready/done.

One aggregate5000ms deadline governs waits and the final elapsed check. It cannot
preempt an arbitrarily stalled synchronous OS call; later actual outer-coordinator
bounds and honest UNKNOWN handling remain mandatory. No forced thread termination,
saved identifier adoption or native close retry exists. Abort signals retain their
actual result/error and never imply successful retirement. Worker mutable data is
read only after known original thread exit. All eight native handles close before
the Runtime; uncertain children/close retain the whole owner and block ordinary
proof/cleanup/SCM status. This also respects the
[wait-handle lifetime contract](https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject).
Windows synchronization functions provide the required
[memory ordering](https://learn.microsoft.com/en-gb/windows/win32/sync/synchronization-and-multiprocessor-issues).

The dedicated fixture reuses immutable255 positive/image/independent-child source
to retain size headroom. Its positive cases and14 actor denials remain; historical
262 twentycase/leaf evidence is unchanged and is not claimed rerun by this fixture.
Only new service263/t263-store/protectedQA263 and the audited backup actor SID are
compiled. Product51,13 product translation units/26 compiled inputs and SDK remain
byte-exact. Five QA units alone retain O1; static CRT/C++20/W4WX and original pinned
MSVC14.36.32532/SDK22621/per-image262144 caps are unchanged.

Final build1z49h8fd succeeds with actor170496/storage249856. Its exclusive
task263-race-build.json, executed builder,12 native inputs, copied26 product inputs,
image/import hashes and static1288/288/88-byte layout assertions match exactly.
Ruff/clang-format19.1.5 and same-agent source/ownership review pass. Four inherited
child/image modules match declared identifier/format changes; actor comparison
retains every original check plus the new tail logic. Old255/261/262 and Desktop
baseline remain unchanged. No matching own-namespace compiler/build peer appears
in the bounded read-only snapshot; this is not PID ownership/cleanup authority.

First build lroet_c6 compiles0 but fails the original cap at319488 storage bytes;
its source/binaries/logs remain and no success receipt is created. Complete large
Runtime/Release owners with nonzero initializers inflated static initialized data.
Moving their whole preowned State allocation before the first native API follows
the existing retained-owner pattern. Pinned linker header evidence shows .data raw
size dropping from0x19800 to0x8600. No check, buffer, warning or cap is relaxed.
The formatter completion in that first local build sequence was collected after
other checks started; all originals are now observed and final exact build bytes
were separately verified. Final formatting completed before its build started.

This checkpoint accepts source/build only. No new native race fixture has run;
REQ258 remains partial. TASK264 must independently decode actual1288/version10
rows, verify both physical attempt phases and original service/process/thread/
child/Job/pin/guard retirement in a fresh cohort. Controlled two-thread contention
does not establish same-cycle execution, fairness, create races or stress capacity.
All old failures/UNKNOWN, trusted-seed limits and fault/full-client gates persist.

## TASK264 actual synchronized existing-release admission

Fresh backup cohort53830d4715c2 accepts the finite REQ258 existing-release race
using exact263 final1z49h8fd images and current262 runtime/process context.
Two original native threads own separate Release objects and borrow one unchanged
Runtime. Both ready and both first-attempt events are observed before file-owner
release. Row0 opens0/verifies0/read_verified and matches the complete original
binding; row1 returns sharing32/native0xc0000043 with no record/data reads/crypto.
The decoder accepts either physical winner order, requiring exactly one of each.
Both rows retain primary-SYSTEM/no-write/known-close/error0 facts. Winner has two
SD queries/frees, two data reads, one crypto/free and two handle closes; loser has
one SD query/free and one handle close. Observed winner ciphertext count is582.

The exact72-word tail reports two original thread waits/exits0, two thread and six
event HANDLE closes before parent Runtime close. Parent reports descriptor3/free3,
zero token closes and state/receipt crypto/free/file-close1 each, outcome closed.
Ready and done1288-byte/version10 files match the actor's hex frames exactly;
the race tail is byte-identical across both phases. Independent raw5881-byte/four
frame review retains the original positive/image/14-denial/independent-child checks.
No damage-input or SD archive is expected or fabricated by this focused fixture;
historical262 twentycase/leaf coverage remains unchanged and is not claimed rerun.

Original service50/process/thread/SCM retirement and deletion are known, actor0
and OS SID query0 outer Jobs retire naturally. Each original raw48-byte Job query
returns1/error0, total2 matching leader plus one tracked member, active0/terminated0.
Original handle/port/member/stream/allocation close and native proof decoding
precede all54 explicit pin-close pairs. All five original coordinators exit0 with
closed channels; the original local coordinator exits0/streams closed. No active
acceptance test is left unobserved. Service/fixed/protected image absence is checked
again, and all82 historical hashes match four guard maps.

The131-event/48582-byte log/result and both native proof files are independently
downloaded and checked. Payload524540 stays below1MiB; minimum freeC13672714240
exceeds256MiB. Original15s/16384-byte actor output,5s process,40s outer and131072
framing caps remain. Native5000ms wait/finalcheck is source-enforced; there is no
claim of arbitrary synchronous-call preemption or separately measured race duration.
The controlled contention window does not establish same-cycle execution, fairness,
stress capacity or concurrent create behavior.

Five source-only codec model tests pass, including492 fixed-word mutations, both
winner orders, no/double winner, changed physical row order across phases, malformed
frames and corrupt/missing independent files. Independent mutations of downloaded
actual evidence reject535 counterexamples; for semantic mutations the supplied
proof files are changed with the wire, so mere readback mismatch cannot explain
their rejection. Exact final12/product51/compiled26/current7/runtime34, old262,
Desktop baseline, Ruff/format and same-agent original-graph review pass. The fresh
actual cohort succeeds on its first run; new audit uses explicit REQ258 labeling.

Concurrent create, write/flush/close faults, rollback/crash/initializer/runtime/IPC,
packaging/fullclients and remote CI remain open. This is finite component evidence,
not production bootstrap/security approval. All old failures and primary/64fd/older
UNKNOWN scopes remain protected without adoption, retry or cleanup.

## TASK265 synchronized release creation fixture source and build

REQ259 continues the creator race explicitly left open by REQ256/258/264.
Two independent Release writers and private binding results borrow live written
state/receipt and one admitted image. Inspected parent getters and metadata calls
are read-only; parent close/free counters must remain zero in both snapshots.
Each snapshot records state/receipt outcomes3/3, image/context match1/1 and close/
free sums0/0. Separate result objects avoid a C++ data race even if an unexpected
double creator succeeds. The accepted reader race264 remains historical.

Six original unnamed events/two native threads retain ready/start/attempt/release
ordering and the5000ms wait/finalcheck contract. Both first create attempts precede
owner release; one creator0 and one collision183/native0xc0000035 are required in
either row order. Winner performs actual primary-SYSTEM DPAPI, one write/flush,
readback and typed parent/image/original-file-ID binding match. Its22-word profile
requires written_verified, crypto2/free2, SD4/free4 and two handle closes. Loser
must have no data/crypto, SD3/free3 and one handle close. All original threads,
child owners and eight event/thread handles retire before the trial is removed;
parents remain live for the unchanged positive baseline writer.

QA opens only its trial release relative to the original parent, matches the
winner's observed original ID, and records its exact own-post SD. An independent
DELETE handle must match that ID and the same strict SD byte-for-byte before one
disposition. Both original opens close, then exact2/native0xc0000034/null absence
is observed. There is no overwrite, ACL repair/restoration, arbitrary cleanup or
hostile-SYSTEM atomic CAS claim. A later recreated baseline may reuse an opaque
filesystem ID; the trial ID is not required globally unique across deletion.

Separate creation-sd.bin retains two112-byte headers plus bounded safe relative
SD bytes/SHA before policy assertions: stages10 metadata and20 predelete. Header
contains14 DWORDs/API-object-pointer/control/profile facts, original ID24 and SHA32.
GetSecurityInfo pointers are read only on known success/valid self-relative form;
unknown output stays preowned. A failed SHA stores its diagnostic error in the
otherwise-zero reserved field and still attempts durable safe-byte capture before
rejection. Accepted records require the canonical zero field and exact digest.
Two LocalFree successes/archive close are explicit. The
[GetSecurityInfo buffer contract](https://learn.microsoft.com/en-us/windows/desktop/api/aclapi/nf-aclapi-getsecurityinfo)
and [relative descriptor flag](https://learn.microsoft.com/en-us/windows/desktop/SecAuthZ/absolute-and-self-relative-security-descriptors)
govern this capture. Writes stay <=4096 and archive <=65536. Unknown output/close
retains the whole original context and blocks ordinary proof/cleanup/SCM status.

Creation tail376 bytes contains two22-word rows,12 parent,16 coordinator,16 cleanup
words and trial ID24, following the unchanged1000-byte positive baseline. Full
proof is1376/version11; SD header is112 with ID offset56/digest80. Actor validates
all profiles/cleanup counters and exact same creation tail across ready/done. New
service265/t265-store/protectedQA265 and audited backup principal only; historical
262 damage/leaf and264 reader-race coverage is not claimed rerun by this fixture.

Final r8a3orjc pinned MSVC14.36.32532/SDK22621/staticCRT/C++20/W4WX build succeeds:
actor171008/storage254464 remain below original262144. Five QA-only O1 units and
13 unchanged product units/26 inputs/51 files remain. Exclusive
task265-create-build.json and executed builder/current12 inputs/copied26/image/
import bytes match exactly. Four inherited child/image modules and all prior actor
checks are preserved with declared identifiers/version; old255/263/264/Desktop
baseline is unchanged. Ruff/no-cache and clang-format19.1.5/source ownership review
pass in same-agent review. Bounded own-namespace peer snapshot0 does not establish
PID ownership or authorize process cleanup.

Failures remain: a generation selector matched both write/read parameter tails;
11 pre-fix generated files are archived, then selection is limited to write.
First strict ajhto030 build fails C4057 DWORD-pointer/wire uint32 mismatch and
C2678 missing InstallationImageRecord equality. Correct wire pointer type and
existing component's explicit directory/file/digest/size comparison fix the QA
adapter without product edits or warning suppression. Both original build
coordinators reach observed exits. A concurrent Ruff cache write warning is retained;
separate no-cache check passes without cache permission changes. The archival
completion was collected after the selector correction; its11-file list and
unchanged pre-fix file bytes are retained, not presented as a new execution input.

This accepts source/build only; no native creator fixture has run and REQ259 is
partial. TASK266 must decode real1376/version11/raw SD/ID/creator/commit/deletion
and complete original SCM/child/Job/pin/guard retirement on a fresh cohort. Neither
source nor models prove actual creation, fairness/stress, arbitrary synchronous
call bounds or rollback freshness. All old failures/UNKNOWN and remaining write/
flush/close fault/crash/initializer/fullclient/CI gates remain open.

## TASK266 actual synchronized exclusive release creation

Fresh backup cohort eb27f1da01bb accepts the finite REQ259 creator component with
exact265 finalr8a3orjc images and current264 process/runtime context. Both original
native threads publish ready and first create attempts before owner release.
Row1 creates0/commits0/written_verified and matches the complete typed parent/
image/original-file binding; row0 returns collision183/native0xc0000035 with no
record/data/crypto. Winner ciphertext582/written606, one write/flush/readback,
crypto2/free2, SD4/free4 and two handles are observed. Loser SD3/free3/one handle
and both primary-SYSTEM/known-close profiles match exactly. Either winner order is
accepted; no baseline-cipher equality is assumed.

Parent snapshots before/after remain(3,3,1,1,0,0). Both original thread waits/exits0
and two thread/six event HANDLE closes precede QA trial removal. Exact original
trial ID matches metadata/predelete observations; two raw SDs have control0x9004,
SYSTEM owner/group, exact target service SID/allow ACL and identical bytes. The
448-byte creation-sd.bin contains two112-byte headers/two112-byte descriptors,
four writes and two events, with exact independent SHA. Native SD queries2/frees2,
one disposition, two original file closes, exact2/nativec0000034/null absence and
archive close are known before the unchanged baseline writer proceeds. No ACL
repair/restoration or privileged atomic CAS occurs. Trial ID differs from the later
baseline in this run; decoder/model explicitly allow legitimate post-deletion reuse.

Original1376-byte/version11 ready/done files match actor hex bytes, and the376-byte
creation tail remains identical across lifecycle. Independent raw6233-byte/four-frame
decoding retains all original positive/image/14-denial/independent-child checks.
Historical264 reader-race and262 twentycase/leaf evidence is not claimed rerun.
Original native service50/SCM/thread/process/independent child retire naturally,
actor0 and OS SID query0 outer Jobs each report raw48-byte total2 matching original
leader/tracked member, active0/terminated0. Handles/ports/members/streams/allocations,
native data/absence checks and wholegraph retirement precede54 pin-close pairs.

All five original coordinators exit0/channel closed and original local coordinator
exits0/streams closed. The131-event/48869-byte log/result/proofs/archive readbacks
match hashes; all82 historical hashes match four guard maps, and exact new service/
fixed/protected roots are absent. Payload534975 remains below1MiB and minimum
freeC13671620608 exceeds256MiB. Original15s/16384-byte actor output,5s process,40s
outer/131072 framing/native5000ms wait-finalcheck contracts remain. No active test
is left unobserved or arbitrary OS-stall/fairness/stress guarantee inferred.

Seven model tests include524 fixed-word negatives, both creator orders, differing
trial/baseline cipher sizes and allowed later ID reuse; SD/header/ID/digest and
rehashed matching malformed descriptor counterexamples are separate. Independent
mutations of downloaded actual wire/files/SD/frame evidence reject627 cases.
Semantic wire mutations carry matching independent file bytes, and malformed SD
semantics mutate/recompute both records to avoid crediting simple readback/equality
mismatch. Exact final12/native51/product26/current7/runtime34/old264/Desktop,
Ruff-no-cache/format and same-agent source/original ownership review pass. This
fresh actual cohort succeeds on its first run.

Planning failures remain recorded: compressed Regression Surface wording lacked
concrete references, then a repaired plan needed backlog resynchronization before
READY. Explicit native wire/actor paths and model command pass; current1289
display/lease/pre-edit preceded all actual QA edits. No stale gate was used.
This finite creator component does not close write/flush/close fault, rollback/
crash/initializer/runtime/IPC/packaging/fullclient or remote CI gates. QA seed/OS
metadata trust and every old failure/primary/64fd/older UNKNOWN remain explicit,
without retry, adoption or opportunistic cleanup.


## TASK267 controlled completed-write failure source and build

REQ260 is a finite subcase of the existing REQ254/256 write/flush/close failure
obligation. It does not assert a newly discovered product defect. TASK266's actual
creator evidence remains accepted and immutable. Fifteen new private native QA
inputs and qa_task267_write_fault.py reuse that baseline in a distinct service267,
t267-store and protectedQA267 namespace. No product51/SDK source changes occur.

The executable is explicitly **QA instrumented**. task267-instrumented-release.cpp
includes the byte-exact storage_release.cpp after native declarations, substituting
only WriteFile and FlushFileBuffers names. Other twelve product translation units
compile normally. There is no production injection interface, private-member
access, native source rewriting, natural disk-full experiment or borrowed-handle
sabotage. It cannot establish an unmodified executable's natural OS-failure behavior.

Only the successful exclusive creator arms the one-shot hook immediately before
commit. It delegates the original synchronous WriteFile arguments exactly once.
Only real success with the full actual byte count triggers a reported FALSE/error29;
real failures and short writes retain their native results and fail this case's
oracle. Separate counters preserve requested/delegated/native success/count/error
and reported success/error. Duplicate calls cannot perform another native write.
The flush wrapper delegates normally but must observe zero calls during this trial.
Two subsequent commit/verify attempts must return1247 without I/O. The hook is
disabled before the original normal positive baseline, which still writes, flushes
and reads back its full record.

Expected trial business state is commit29/write_unknown6, no accepted record,
zero reads, one crypto allocation/free, four SD queries/frees, two known handle
closes, and unchanged error/outcome after close. The collision owner retains its
183/c0000035/noIO profile. Native reference closure is distinct from data outcome:
actual full bytes can have been written despite a reported failure; without a flush
this case proves no physical durability. The original trial file ID is captured
before close, independently of an unavailable accepted record.

Version12/1424-byte proof keeps the1000-byte positive/image/independent-child prefix
and appends424 bytes: original creator376 plus twelve DWORD injection facts at1376.
Fields are enabled_once,write_calls,requested,delegated,actual_success,actual_written,
actual_error,returned_success,returned_error,flush_calls,commit_retry_error,
verify_retry_error. Expected values are(1,1,total,1,1,total,0,0,29,0,1247,1247), with
total24+cipher and cipher1..16384. Ready/done compare the entire new tail. Hook data
is private to the winner until its original thread wait; no loser hook access.
Original two-thread/six-event retirement/live parents/5000ms wait-finalcheck, two
112-byte-header originalID/strict same own-post-SD observations, once disposition,
known closes and exact absence are retained. No SD restore, privileged CAS or
post-deletion global ID uniqueness is inferred.

First build5y03_rrd passes pinned MSVC14.36.32532/SDK10.0.22621.0/C++20/static CRT/
W4WX with QA-only O1 and the original262144-byte cap: actor171008 SHA256
3799045d57b2426e013cabd5b3e84d7a9abff3bb9f8fb109b1c4f0078312c9f3;
storage254976 SHA256
1737cf6ec7dbae487f8acd929d4872a336226e5e1dd11f9c427292d7f458cee2.
Exclusive task267-write-fault-build.json and build/task267-plan/review.json retain
all15 input hashes, compiled26 exact bytes, frozen51, old265/266, compiler/linker,
import/format/Ruff/source/ownership review. Builder SHA256 is
15cb8e634fbf2b17e947c298aae82831eefdfba5fb98de36115af78f22bfb38f.
Same-agent review only. Planner evidence initially lacked literal REQ/TASK and
requirements terms and was rejected before READY; corrected evidence passed.
Review's initial LF-versus-CRLF comparison failed; only its comparison projection
was corrected, retaining exact frozen input bytes. A malformed shell quoting attempt
made no edit and is not a test result. No skill rule change is proposed.

This is source/build acceptance only. Actual SYSTEM injected outcome, direct1424
receipt/SD decoder and complete original native/SCM/child/outerJob retirement before
pins/guards require TASK268. Flush/close faults, crash/rollback/recovery, initializer,
runtime/IPC/fullclients/CI and every historical UNKNOWN remain open. No service or
remote resource was started by TASK267.


## TASK268 actual controlled completed-write failure

Fresh f12aec4951f8 uses the exact final2675y03_rrd images and current266 runtime/
process context, new t267-store/service267/protectedQA267 only. This is explicitly
the QA-instrumented completed-write error case, not a natural OS failure or an
unmodified binary. First actual run passes. Winner row0 creates0 and the real
WriteFile succeeds once with606 actual bytes, yet its substituted return is FALSE/
error29. StorageRelease returns29/write_unknown6, no record, no reads, no flush;
second commit and verify both return1247 with no additional I/O. Exact injection
facts are(1,1,606,1,1,606,0,0,29,0,1247,1247). Cipher582, crypto1/free1, SD4/free4,
handles2 and original close succeed; business error29/outcome6 remain. Loser row1
refuses183/nativec0000035 with no data/crypto I/O. This directly demonstrates that
a reported failure cannot imply no bytes were written. No physical durability or
successful record is inferred from the native write count.

Written state/receipt/image parent snapshots remain(3,3,1,1,0,0) twice. Both original
ready and first attempts precede release; two original thread waits/exits0 and two
thread/six event closes precede trial removal. Original trialID, two same strict
SDs/control9004/target serviceSID/SHA and own-post bytes match before once disposition,
known metadata/delete closes and exact absence. Archive448 has two112 headers and
two112 descriptors/four writes; native SD queries/frees are2/2. Hash is
448c7c0e5af15cca335e82631fa504697bf5de1c94938178783847d1b2ac0156.
The ordinary positive writer then runs with hook disabled, including real flush/
readback. Positive image/14actor denials/independent child prefix also passes;
historical264 reader race and262 twentycase/leaf evidence is not claimed rerun.

Direct1424/v12 ready/done files match raw6425-byte/four-frame actor output and the
entire424-byte tail.131 original events/48934 bytes/result match independent hashes;
event SHA256 b0d98551d53021e5d6f743131a9c32d76eb6e320190122db54c098a0736634ca.
Native SCM/service50/thread/process/independentchild retirement and both original
outerJobs0/0 precede54 explicit pin-close pairs. Raw48-byte Job records each have
total2/active0/terminated0 matching one tracked extra member; native service exit50
is the intentionally unsupported fixture outcome, not production readiness. All
five original preflight/stage/ready/run/post coordinators exit0/channelclosed; local
Node-owned coordinator exits0/closed/empty stderr.82 protected hashes remain identical
in all four maps, exact service/fixed-root absence passes. Payload535831/freeC minimum
13670162432 preserve original1MiB/256MiB limits; actor15s/16384 and outer40s unchanged.

Seven source-only model methods/548 fixed-word negatives pass, including either
winner order, independent trial ciphertext and permitted post-deletion ID reuse.
651 actual downloaded-receipt mutations are refused: every fixed native/returned
fact, exact proof files/fulltail, SD header/ID/digest, matching rehashed malformed
SD semantics, wrong SID, malformed frames/files and exact booleans. Semantic wire
mutations carry matching readback files, preventing file mismatch alone from being
credited as semantic validation. Frozen15/native51/product26/current7/runtime34/
old266 exact, Ruff-no-cache/format and source/wholegraph review pass. Same-agent
review only; source SHA256 fda25ae0f2497e35ef86852c03f50743c647686b977eeeeb97521a316a93aa2a,
runner ceb2b419636545a1eea4592ea54067c21efe5f97a551b1e055a4be340b658370,
codec362a988bf65e0b76dcd05952b42ea7353fef4ecd616fc3a2bdaa6993593bda4a.
Raw authority remains the exclusive task268-system-write-fault-audit.json/cohort;
independent review is build/task268-plan/review.json. Build267's native_executed:false
remains its historical build-time statement, not a reason to rewrite that receipt.

Prelaunch first rejected stale builder265 reference, then inherited input count12;
both were corrected before remote execution to exact267 builder/15 inputs. Original
failure outputs remain; no target was rerun. Node kernel idle reset explicitly did
not execute the first import; reimport completed before the original coordinator
was launched. TASK267 finish console printed stale TASK265 text; Git0b6f37e's subject,
six-file staged review/ledger and original push0 establish the actual267 checkpoint.
Do not use that stale sentence as acceptance or rewrite historical artifacts.

REQ260's finite completed-write injection component is accepted. Flush/close faults,
uncertain native retirement/crash/rollback/recovery, production initializer/runtime/
IPC/fullclients/CI, QA-seed/OS-metadata trust limits and every old primary/64fd/older
UNKNOWN remain open. No saved-PID adoption, SD restoration/repair, privileged CAS,
global ID nonreuse, ordinary-user fallback or production activation is inferred.


## TASK269 controlled completed-flush failure source and build

REQ261 isolates the already documented REQ254/256 flush-error obligation after
TASK268's finite write-error component. Fifteen private QA inputs and
qa_task269_flush_fault.py derive from exact267 sources in newservice269/t269-store/
protectedQA269. Frozen native51/product26/SDK/old267268 and allUNKNOWN remain exact.
No new product defect or feature is asserted. The explicit QA-only translation-unit
wrapper includes byte-exact storage_release.cpp with only two native API name
substitutions. Twelve other product translation units remain normally compiled.
This is not an unmodified executable or natural OS-failure experiment.

The exclusive winner arms a one-shot hook before commit. Original synchronous
WriteFile arguments are delegated once; its real success/count/error is returned
unchanged. FlushFileBuffers receives the original HANDLE exactly once; only actual
success becomes reported FALSE/ERROR_GEN_FAILURE31. Real failures and short writes
retain native results and reject the controlled oracle. Duplicate attempts cannot
delegate another native write/flush. Separate native and returned fields cover both
APIs; disabled hook preserves the ordinary positive baseline's real flush/readback.

Expected business result is commit31/write_unknown6/no-record/read0 with actual
full write and actual flush success, crypto1/free1/SD4/free4/handles2/knownclose,
write_attempt1/flush_attempt1. Two1247 commit/verify guards issue no extra I/O.
Error31/outcome6 must survive native close. Collision183/c0000035 remains noIO.
Original trialID is retained independently of an absent accepted record. Original
two-thread/six-event wait/exit/close, live-parent snapshots,5000ms wait-finalcheck,
strict same ownpostSD/originalID/two112header archive/once disposition/closes/absence
are unchanged. Native UNKNOWN blocks proof/SCM/parent release; no close sabotage,
consumed-close retry, restoration or privileged CAS is introduced.

Proof1448/version13 keeps the positive1000 prefix and448-byte tail; eighteen DWORD
injection fields start at1376. First twelve are enabled,write_calls,requested,
write_delegated,native_write_success,native_written,native_write_error,
returned_write_success,returned_write_error,flush_calls,commit_retry,verify_retry.
Additional six are flush_delegated,native_flush_success,native_flush_error,
returned_flush_success,returned_flush_error,reserved. Exact expected tuple is
(1,1,total,1,1,total,0,1,0,1,1247,1247,1,1,0,0,31,0), total24+cipher1..16384.
Ready/done compare all448 tail bytes and actor validates both native/returned facts.
Microsoft documents the nonzero-success/zero-failure contract and per-file flush
operation in [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers).
This test records the API result, without powerloss/crash/rollback recovery claims.

First native w1oazo8m config0/build0 passes fixed MSVC14.36.32532/SDK22621/C++20/
staticCRT/W4WX/QA-onlyO1 and original262144 cap: actor171008 SHA256
191e03f322f78e4f9c3bd44cbbc7817e4f80979dcb1dd6003baf63ba6cf6f16e;
storage254976 SHA256
733d76093e270353c1fed73b2a27860f103520fcca3b3024d7d408f00537a04c.
Exclusive task269-flush-fault-build.json/build/task269-plan/review.json bind all15
inputs/26 byte-exact compile inputs/native51/builder/images/imports. Builder SHA256
79dba4f4a50f81ed5278493763a255aa25adeedc11e35e8e1605d3ef0f603104.
Ruff-no-cache/clang-format19.1.5/source/owner review passes, same-agent only. Review
initially retained mixed-case/uppercase267 rename projections and rejected inherited
child comparisons; only the comparison harness was corrected, no accepted input was
rewritten. Initial harness string escaping emitted a SyntaxWarning; raw string
construction removes it. Original failures remain. No skill changes are proposed.

Source/build only; TASK269 starts no remote service or test. Actual SYSTEM injected
flush result/direct1448 decoder/whole original SCMchildJobs-before54pins82guards
requires TASK270. Close-failure/uncertain retirement/crash/recovery/initializer/
runtime/IPC/fullclients/CI and every oldUNKNOWN remain open.


## TASK270 actual controlled completed-flush failure

REQ261's finite injected flush-error component passes on fresh56bc9a9139be's first
actual run, exact269w1oazo8m images/current268 runtime/process context and new269
namespace. Explicit QA instrumentation remains: this is not a natural OS failure,
unmodified executable, powerloss/crash durability or full recovery acceptance.
Winner row0 creates0, original WriteFile succeeds with606 bytes and returns that
success unchanged; original FlushFileBuffers succeeds once, then its substituted
return is FALSE/error31. Exact eighteen facts at1376 are
(1,1,606,1,1,606,0,1,0,1,1247,1247,1,1,0,0,31,0).
Commit returns31/write_unknown6/no record/read0; cipher582/crypto1free1/SD4free4/
handles2/knownclose, write_attempt1/flush_attempt1. Both subsequent commit/verify
attempts return1247 with no extra native write/flush. Business error31/outcome6
survive native closure. Collision row1 refuses183/c0000035/noIO. A reported flush
failure does not imply no write or no completed flush; no data admission follows.

Original written-parent snapshots remain(3,3,1,1,0,0) twice. Two original workers/
six events retain ready2/attempt2 before release and original waits/exits0/eight
handle closes before trial cleanup. Original trialID matches both strict SDs/
target serviceSID/control9004/SHA; same ownpost bytes precede once disposition,
known closes and exact2/c0000034/null absence. Archive448/two112 headers/two112
descriptors/four writes/SD2queries2frees/archiveclose pass; archive SHA256
08802ed9c1feacbc66d9cba2b34fd092d1ce2f5861d32046f26d368f6a6dc835.
Normal positive write/flush/readback runs hook-disabled; the positive image/
14actor-denial/independentchild prefix also passes. Historical264/262 is not rerun.

Direct1448/version13 ready/done binary files match raw6521/four actor frames and
all448 tail bytes.131 events/48952 bytes match result and independent log hash
1d522d41c17e6b10a1f2a0b2e580a4a133896f0e80c722355365b919bec1e703.
Native SCM/service50/thread/process/independentchild and two original outerJobs0/0
retire before54 explicit pin-close pairs. Raw48-byte Job records each total2/
active0/terminated0 match one tracked extra member. All five original SSH
preflight/stage/ready/run/post coordinators exit0/channelclosed, local Node-owned
coordinator0/closed/empty stderr.82 protected hashes match all four maps and exact
service/fixed-root absence passes. Payload536240/freeC minimum13668888576 preserve
original1MiB/256MiB and all framing/actor/process/outer bounds. Service exit50 is
the fixture's intentional unsupported result, not production service readiness.

Seven source-only model methods/560 fixed-word negatives and663 actual downloaded
receipt negatives pass. These cover either physical winner, all eighteen native/
returned facts, live-parent/thread ownership, exact proof files/fulltail, two SD
headers/IDs/digests/targetSID, matching rehashed malformed SD semantics, malformed
frames/files and exact native booleans. Semantic wire mutations carry matching
proof files, rather than relying on file mismatch. Actual record mutation is not
native fault execution. Frozen15/native51/product26/current7/runtime34/old268 and
Ruff-no-cache/format/source/originalgraph review pass. Same-agent review only.
Source SHA2569f6a2750df0ef0dfb393dfdad46650ab9286310ee7775f9133a86007b867472f,
runner a38b7ccb5a586d6286906d7c691f64e3c4c8b35a0cb2f456d24cecac6a1bc2cd,
codec cb0616f812c95d5b490eabe39780ca816f9aeb12047909095dc67093b367b385.
Exclusive task270-system-flush-fault-audit.json/cohort and
build/task270-plan/review.json preserve authority/provenance and original receipts.

Before QA edits/remote execution, semantic plan review found inherited exploration/
assumption phrases still said error29/no-flush/write-error/old267266 although the
new execution contract required31/flush1/exact269-current268. D2702 corrects those
current plan sections and refreshes backlog/READY1305/display/lease/preedit before
edits. Earlier1303 gate/step outputs remain unused and historical. This execution
mistake shows substring replacement is not semantic review; no skill rule change
is claimed. An idle Node reset explicitly executed no launch; imports were restored
before the one original coordinator. No actual target failure/rerun occurred.

REQ261 finite flush-error component is accepted. Close-failure/native-uncertain
ownership needs an original child/process/wholeJob retirement strategy, never
close-and-retry or saved-PID adoption. Crash/rollback/recovery, production initializer/
runtime/IPC/fullclients/CI, QA seed/OS metadata trust limits and every primary/64fd/
older UNKNOWN remain open. No SD restore/repair, privileged CAS, global opaque-ID
nonreuse or production activation is inferred.

TASK270 checkpoint command initially rejected compressed validation labels
fixture-only56/source-only7 before writing checkpoint records. Existing role
evidence remains; corrected label spacing is retried only for checkpoint/Git
steps, without duplicate role records or any target test rerun.


## TASK271 original-child close-failure lifetime source and build

REQ262 covers the existing REQ254/256 close-error obligation after finite write268/
flush270 components. It asserts no new product defect. Fifteen private QA inputs and
qa_task271_close_fault.py derive from frozen255's positive/image/normal independent
reader baseline, newservice271/t271-store/protectedQA271 only. Product51/compiled26/
SDK/old269270 remain exact. QA-only task271-instrumented-release.cpp includes the
unchanged storage_release.cpp after native declarations, mapping only CloseHandle.
Other twelve product translation units compile normally. This is not a natural
OS close failure or an unmodified executable.

New fixed --close-fault-reader first admits Runtime/Release/full parent binding and
independently verifies/closes the admitted image. Only then it arms the hook with
the original Release file ID. The first original file HANDLE is observed as that
file/known valid, but no native CloseHandle is delegated; return is FALSE/error31.
The hook borrows that view without closing, duplicating, reopening by path or
treating a numeric handle/ID as new authority. Release.close must returnfalse with
native_unknowntrue/closedfalse/close_error31 while business read_verified5/error0
survives. Record becomes unavailable, second closefalse and commit/verify1247 cause
no extra hook/native-close call. Release frees its two SDs/one crypto output before
the failed file close; closed_handles remains0. Runtime stays admitted with no
native closes/frees, and the original inherited directory remains valid/retained.
Complete ChildState allocation precedes APIs and is never deleted; original Release,
Runtime and directory stay in that heap owner through natural child exit. Only the
independent control token and diagnostic pipe explicitly close in this branch.

The192-byte diagnostic is separate from the normal96-byte successful-close receipt.
Its96-byte prefix uses different magic4d504346/version5; SDmatches9/frees6/crypto3/
frees1/nativeknowncloses4/directoryclose0/read1/tokenclose1, original PID/private
nonce/state and receipt ciphertext match. Additional24 DWORD facts are exactly
(1,1,0,0,31,1,1,1,0,0,1,0,31,5,0,0,1247,1247,2,1,0,1,0,1): armed,hookcalls,
nativeclosecalls,returned,error,IDmatch,validbefore,validafter,firstclose,secondclose,
nativeunknown,closed,closeerror,outcome,error,record,commitretry,verifyretry,SDfrees,
cryptofrees,closedhandles,runtimeadmitted,runtimecloses,directoryretained. These
are UNKNOWN native-close diagnostic facts, never a successful native-close receipt.
The parent stores exact pipe bytes only after validated original process/wholeJob
retirement, writes bounded exclusive private close-child.bin192 via its existing
flush/close helper, then wipes its raw copy. Private test nonce is not public output.

The parent uses original atomic Job-list/handle-list CreateProcess/suspended token/
SID/path/birth checks, original process/thread waits+exit0, complete original Job
accounting and membership empty before closure. Fault Job keeps active-process1
and omits kill-on-close; normal Job policy remains historical. Fault accounting
terminated must be0 in parent and actor, so emptiness cannot conceal forced member
termination. Fault inherited_handles_closed is1 for the explicit pipe only; original
process/Job retirement separately establishes kernel reference retirement. A failed
or missing graph/diagnostic blocks ordinary proof/cleanup/SCM and pin release.
Host/process crashes remain UNKNOWN; no saved-PID adoption/force/retry follows.

Proof1280/version14 preserves1000 positive bytes and adds280: original fault-child
telemetry120 at1000, diagnostic96 at1120, cleanup64 at1216. Child+diagnostic216 bytes
match ready/done. Cleanup facts follow actual phases: ready has one captured SD/
no frees/no disposition/open archive; done has two captures/frees/same bytes/once
disposition/known closes/absence/closed archive. Ready does not fabricate done facts.
Parent-held original release metadata captures SD/ID stage10 after writer close,
before either child; independent deleteHANDLE stage20 is after fault graph retirement.
Both use strict targetSID/SHA/self-relative raw descriptor and unchanged ownpost
bytes/original releaseID before once disposition/closes/absence. close-sd.bin has
two112-byte headers/rawSDs<=8192/archive<=65536/chunks<=4096; safe raw/API facts flush
before assertions. Two LocalFree calls and archive close are explicit/once. No SD
restore/repair, privileged CAS, global opaque-ID nonreuse or recovery is inferred.

Microsoft [CloseHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle)
documents its result/handle contract; [process termination](https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-process)
closes that process's kernel references but does not terminate descendants. Hence
original wholeJob emptiness is required in addition to process completion.

Final _uvjk1lv config0/build0 passes fixed MSVC14.36.32532/SDK22621/C++20/staticCRT/
W4WX/QA-onlyO1 and original262144 cap: actor171008 SHA256
8170bfb33b5051a428a2a69166b407bffd29ca821244e12510aab3dda6b8aa3a;
storage251392 SHA256
9dd6b7eb2d2573372ba9961a15c3d56873124adb40bfa25880726a586f66a1d2.
Final exclusive task271-close-retirement-build.json and build/task271-plan/review.json
bind15 inputs/product26/native51/builder/images/imports. Builder SHA256
1c2ec727029ede6800ff74255e884ba60d7c16ef06427cdba995ba968ebeab8a.
Ruff-no-cache/clang-format19.1.5/source/layout/ownership review passes, same-agent only.
Original coordinators were observed; limited command-line-matching native build peer
inspection found0, not a claim about all unrelated host processes.

Failures remain: initial broad generator selector matched3 write/read calls, second
missed the actual function signature; nine unexecuted first-generation files remain
in build/task271-plan/base-first-generation. First fhorltoj configure0/compile1 lacked
object-observation and CryptHashCertificate2 declaration headers; explicit includes
fix declarations without casts or warning suppression. Middle t0ydj69v config0/build0
remains immutable task271-close-fault-build.json, before the terminated0 guard; no
actual middle test ran. Final uses a new exclusive receipt, never overwriting it.
Review initially forbade any TerminateProcess import; both earlier269 images also
import it, and pinned MSVC CRT gs_report.c160/throw_bad_alloc.cpp22/28 call it. That
import-only assertion was ungrounded; actual fixture source still forbids explicit
process/thread termination, and actual retirement/terminated0 evidence is mandatory.
No skill rule change is proposed.

Source/build only, no remote service/test begun. TASK272 must execute exact final
receipt/current270 approved context with direct1280/192/112SD independent decoder,
full original native/SCM/child/outerJobs retirement before54pins82guards/exactabsence
under original15s/16384/40s/caps. Natural OS errors/crash/rollback/recovery/initializer/
runtime/IPC/fullclients/CI and every old primary/64fd/older UNKNOWN remain open.


## TASK272 local preflight blocks the misbound close-failure fixture

Actual REQ262 SYSTEM acceptance is **blocked, not passed**. Before any272 QA edit,
credential use or remote launch, inspection finds final271's frozen header still
uses historical primary root C:/Users/test/mpqa-20261210/t271-store- and principal
SHA2569ca39b1f2d680aa033bb828c1b12cfd0ff424de4916431c9e42adef2bf0a47e8.
Current accepted270 backup context instead requires
C:/Users/test/mpqa-20261213-7bcb07594b63/t271-store- and native userSID SHA256
4f2ed56602bf2058224c33c4d70a55e04d79bcb31ca82a10546b386880fa6ab6.
The old255-derived constants escaped271's source/build review. This is a confirmed
private QA fixture/host-binding defect and a missed review check; no new product
defect is asserted. Build success and original coordinator exit do not establish
approved-host compatibility. Final271/middle/failed build inputs remain unchanged
and must not be executed or silently rewritten for the backup host.

D2722 reduces current TASK272 to a local-only preflight QA source and two docs;
the earlier1312 actual-ready display was neither displayed nor leased/preedited or
used. Refreshed1314 display/lease/preedit precede edits. No272 actual decoder,
cohort, SSH coordinator, native program or remote service was created. Source name
qa_task272_system_close_fault.py remains, but its only CLI is --preflight; it imports
no network/subprocess module and cannot run a remote/native test.

The guard verifies final27115 input hashes/native51/product26/image bytes/cap and
the exact frozen270 context/coordinator/codec provenance. It extracts exactly one
fixed C wide-string macro each for task-prefix,actorSID,service,account and protected
prefix; approved root and native userSID hash come from that context. Both observed
prefix and actorSID mismatches reject271. No primary-host fallback or old UNKNOWN
adoption is attempted. The five source-only test methods cover actual two-mismatch
rejection, a corrected in-memory model, each fixed macro mismatch independently,
missing/duplicate/malformed declarations and corrupt/missing/extra/nonbinary inputs.
Corrected memory bytes are not edited, compiled or installed native inputs.

Final five-method run and Ruff-no-cache/format pass. Exclusive
task272-host-preflight-final.json/build/task272-plan/review.json retain the rejection,
source SHA2565c19d3fc26a8b016b3f21ad2a4f60e545679174061acddfe826f8dbbe0e9a4c9,
source-only/model boundary and no-remote result. Initial preflight models passed
despite Ruff B023 loop-capture diagnostics because separate PowerShell native
commands continued after lint failure. Preserve its original source byte-exact in
build/task272-plan/preflight-first.py and original task272-host-preflight.json;
bind lambda defaults and rerun through check=True sequencing into a new exclusive
final receipt. No original result is overwritten or relabeled lint-clean.

Local helper aliasing also placed some272 CLI step outputs in build/task271-plan
because an inherited run function retained its original module globals; current
ledger/root/slug/returned gate arguments remained correct, and append-numbered
outputs were preserved without replacement. Future runner calls use explicit
local output ownership rather than nested mutable module aliases. This is an
execution-helper mistake, not evidence that the skill or native product ran tests.

The originally proposed actual decoder's privacy boundary remains: raw192's nonce
is opaque externally; native parent's compiled equality check binds the private
baseline nonce before archiving. storage_receipt.cpp has no all-zero nonce ban, so
no new nonzero/independently-known nonce oracle is invented. Hashes are byte provenance,
not authentication. That future actual work has not been implemented or executed272.

Next273 must stage distinct corrected native inputs and a new build receipt, then
the local guard must accept that actual header/build against exact270 context and
still reject271. Only a subsequent fresh task may perform actual1280/192/SD/native
close-error/retainedparents/original process-Job terminated0/SCM/54pins82guards
acceptance. All product51/SDK/old sources/UNKNOWN and crash/recovery/initializer/
runtime/fullclients/CI limitations remain. No blocked actual requirement is marked
covered merely because the local rejection guard passes.


## TASK273 corrected isolated close-failure host binding source and build

This repairs the confirmed private QA defect from272; it is not actual REQ262
native acceptance. Fifteen distinct273 native inputs derive from the exact final271
sources, preserving every byte of271/272/270/product51/SDK/UNKNOWN. Only task/service/
account/protected-root/magic namespace substitutions and the two approved host
constants change. New header prefix is
C:/Users/test/mpqa-20261213-7bcb07594b63/t273-store-, with approved native actorSID
hash4f2ed56602bf2058224c33c4d70a55e04d79bcb31ca82a10546b386880fa6ab6.
Neither environment/PATH nor fallback to primary determines these values. This is
explicit QA target metadata, not service authentication or physical device proof.

New builder qa_task273_close_fault.py freezes unchanged272 checker SHA256
5c19d3fc26a8b016b3f21ad2a4f60e545679174061acddfe826f8dbbe0e9a4c9 and the exact270
context/coordinator/codec provenance. Before compiler/stage creation, the checker
still rejects actual frozen271's root/SID and accepts the actual273 source header:
all five prefix/actorSID/service/account/protected macros are exact and unique.
The guard repeats after build; its actual header/context/checker hashes and result
are included in exclusive task273-close-retirement-build.json. Corrected in-memory
models alone cannot satisfy this source/build check. Fifteen extra negative cases
mutate each actual273 macro, then remove or duplicate each; all reject.

All15 source projections compare exactly against final271 after the declared
namespace/two-constant changes and formatting. No close/lifetime oracle changes:
1280v14/1000positive prefix/96normal versus192UNKNOWN diagnosis/24facts/280tail/
phaseaccurate112SD archive, heap Release/Runtime/directory retention/no delegated
close/no retries, original process/thread/wholeJob/terminated0, noKill faultJob,
normal baseline policy, private192 capture/wipe and originalID/ownpostSD/once
deletion/absence remain unchanged. Unknown diagnosis never becomes native-close
success; opaque nonce/private native-parent equality boundaries remain explicit.

First rf2mjoe7 configure0/build0 passes fixed MSVC14.36.32532/SDK22621/C++20/
staticCRT/W4WX/QA-O1 and original262144 cap: actor171008 SHA256
354ef31f67f19bbfebae33d82cadbe302edcf5ed52047964ac1be5bad5f83afd;
storage251392 SHA256
79d9df1140c525dfb4d5935792a70e09c8d7837d324539ff41bf4f56e0f61d1c.
Builder SHA2567adbdf6e8741ceb55dc3b227af155234a47562ee7c85fd9bcab59cd02c722290.
build/task273-plan/review.json binds actual context guard/15logic projections/
native51/product26/staged copies/builder/images/imports/15negatives/old270271272.
Ruff-no-cache/clang-format19.1.5/source/build review pass, same-agent only. The
original build coordinator is observed0; no remote program/service/test starts.
Explicit local-output CLI runner keeps this task's step logs in273, avoiding the
earlier nested module-global alias mistake. Prior271/272 defects remain historical.

Source/build/context component only, REQ262 still partial. Next fresh274 must use
this exact new receipt/current270 approved process context, newt273-store UUID and
direct1280/192/112SD decoder. It must observe actual no-delegation close31/UNKNOWN/
business5error0/no retry/retainedparents, then original natural child/wholeJob/
terminated0 and complete native/SCM/outerJobs before54pins82guards/owned-ID-SD cleanup/
exactabsence under original caps. Natural OS failures/crash/rollback/recovery/
initializer/runtime/fullclients/CI and every oldUNKNOWN remain unverified; no
known-misbound271 target test or frozen receipt rewrite is authorized by this repair.


## TASK274 actual original-child close-error retirement

REQ262's finite controlled close-error/retirement component passes on fresh
c2d0c3e0ab3a's first actual run. Exact273rf2mjoe7/frozen270 approved process context
and repeated273 actual-header guard are used, newt273-store/service273/PFQA273 only.
No misbound271 target run occurs;272 remains the historical local blocked result.
This is explicit QA no-delegation CloseHandle instrumentation, not natural OS
failure/unmodified executable/crash recovery or complete production acceptance.

The actual fault child first verifies full Runtime/Release/image binding. Hook
observes original file ID/valid-before-after but delegates zero native closes and
reports FALSE31 once. Release first/second close bothfalse; native_unknown remains1,
closed0/close_error31 while business read_verified5/error0 survives. Record becomes
unavailable, commit/verify1247 cause no additional hook call. SDfree2/cryptofree1/
closedhandles0 and admitted Runtime/nativecloses0/original directory retained match
the exact24word diagnostic. Independent control token/pipe close, while heap
Release/Runtime/directory remain referenced until natural child exit.

Raw close-child.bin192 matches the distinct magic4d504346/v5 prefix and all24 proof
facts. Its prefix records SDmatches9/free6/crypto3/free1/knownnativecloses4/
directoryclose0/read1/tokenclose1 and original PID/state/receipt ciphertext. SHA256
0b17992dd43f8c6bc80db0c604ec7ec8a55f02af070c31eb9c0ccac3dcb41a58 binds its bytes to
the original decoded event. No nonce plaintext is public. Native compiled parent
checks private nonce/canonical binding before capture; external decoder cannot
reconstruct that baseline nonce or treat hashes as authentication. All-zero nonce
has no codec ban, and models deliberately accept opaque32 values without inventing
a semantic nonce oracle.32 later opaque-byte changes remain structurally allowed
but break original event-bound diagnostic/nonce hashes; these are provenance checks,
not semantic decoder refusals or native wrong-nonce experiments.

Original fault child process/thread exit0; original Job accounting/membership
queries2/2 observe total2/active0/terminated0/final members0 with one transient extra
member observed. Original process/thread/parent references/attributes/Job close
known. Explicit inherited_handles_closed is1 for the pipe, not a fabricated
directory native close. The complete original process/wholeJob retirement proves
the retained kernel references are gone; it does not turn the UNKNOWN diagnosis
into a native-close-success receipt. Normal96-byte child/positive image/14actor
denial prefix also passes. Historical race264/leaf262/write268/flush270 are not
claimed rerun by this focused fixture.

Direct1280/version14 ready/done match raw5849/four actor frames. Child+diagnosis216
bytes match; cleanup reflects actual phases: ready oneSD/0frees/224archivebytes/
2writes/openarchive, done twoSD/2frees/448bytes/4writes/once disposition/known metadata
and delete closes/exact absence/closedarchive. Both112headers/two112descriptors
match original parent-held releaseID, strict target serviceSID/control9004/SHA and
unchanged ownpost bytes across stages10/20. close-sd.bin SHA256
40abb5c675953ccea0594dd5da455af39c9f69c763ee19301e11dfd3cd928e8e.
No restoration, repair, privileged CAS or global opaque-ID/PID nonreuse is inferred.

131 original events/49313 bytes/result match independent hash
2601bb6e430659dcaac97ef47b4a684ae42d14f0c52132119e33a0bf904c6f99.
Native SCM/service50/thread/process/normalchild/faultchild/wholeJobs and both
original outerJobs0/0 retire before54 explicit pin-close pairs. Outer raw48-byte
Job records each total2/active0/terminated0 match one tracked extra member. Service
exit50 is intentional unsupported fixture behavior, not production readiness.
All five SSH preflight/stage/ready/run/post coordinators exit0/channelclosed; local
Node-owned coordinator0/closed/empty stderr.82 guard hashes match all four maps,
exact service/fixed/protected-root absence passes. Payload533538/freeC minimum
13646667776 preserve original1MiB/256MiB and framing131072/actor15s16384/process5s/
outer40s bounds. Startup seed/OS metadata/native-stall limits remain unchanged.

Seven source-only model methods/480 fixed-word negatives pass.655 actual downloaded
receipt semantic negatives refuse, including fixed native/UNKNOWN facts with
matching proof files,24 consistent two-phase+raw-diagnostic mutations, actual
per-phase SD byte/write counters,192diagnostic header/facts/length, SD-ID/header/
digest/expectedSID/matching rehashed malformed SD semantics, JSON/frame/file limits
and exact booleans. The32 opaque-nonce provenance checks are counted separately.
Frozen15/native51/product26/current7/runtime34/old270/273 context guard, Ruff-no-cache/
format and source/wholegraph review pass, same-agent only. Source SHA256
8c6c9a8371cd09f95e618954cb6197abaf7d171fd158f21f86764e0c9ef7314f;
runner933bb21416fa1972987a7b1310d5f5a7b365b2d5128c277a420477d8c443f216;
codec9edda2a8dfc284005f99e7f5d1202a7806ca94b0b5b7ebea81328ede0938d13f.
Exclusive task274-system-close-fault-audit.json/cohort and
build/task274-plan/review.json preserve original source/raw evidence. First Node
idle-reset import call explicitly executed no code; reimport preceded the single
original launch. No actual failed target cohort or rerun occurred.

This component separates native-close UNKNOWN from independently observed process/
wholeJob retirement and owned cleanup. It is not automatic persistent-state recovery.
Every old primary/64fd/older UNKNOWN and271/272 failures remain unchanged. Next
inspect existing initializer/runtime/ownership/recovery requirements and actual
callers before choosing the next scoped implementation; do not invent more fault
cases or mark full MB4/packaging/VPN/security/CI complete from this finite result.


## TASK275 inactive installed runtime composition: partial

`InstalledRuntime` privately owns the existing image root, data ancestors,
owner directory, Runtime and Release readers. It opens existing objects only.
No-thread-impersonation, actual primary SYSTEM and a single enabled non-deny
service SID precede filesystem access. Token buffers and returned SID pointers
are bounded. Admission binds the live receipt to the actual image directory,
file ID, trusted digest and byte count. No child handle or mutable owner escapes.
Close retires dependent readers before their directory, ancestors and original
tokens; uncertain outputs or close failure retain parents without retry.
Business outcome remains separate from native retirement status.

This class is inactive: no host, MSI, IPC or networking linkage. Its trusted native
caller must authenticate the fixed service, package/current executing image and
release digest independently. SYSTEM membership, SID format and parsed records
do not supply that authority. Admission is an observation, not continuous ACL
monitoring, rollback prevention, original-writer recovery or network permission.

Pinned MSVC14.36.32532/SDK10.0.22621.0 C++20 static-CRT/W4WX configure and build
passed in `build/windows-owner-task275-y3lytrxl`. Original configure/build/CTest
coordinator exits were 0/0/8; all three output logs closed. CTest ran all18 cases:
17 passed, including the new eight installed-runtime native context/refusal cases.
Independent fake-SID absence, two original context closes, one control-token close,
no filesystem/crypto acquisition, terminal refusal and own-thread restoration
passed. Image reparse was explicitly skipped with native1314, without privilege
adjustment. Actual SYSTEM composition/binding mismatch/unknown lifetime and
recovery acceptance remain unexecuted. This checkpoint is partial, not acceptance.

The unchanged storage_installation test failed at its valid-but-wrong fixture
encoding. Read-only fsutil observations of its retained a/state/installation IDs
are respectively 0x000000000000000000030000001ea0f4 / ...a0f5 / ...a0f6.
Its root.file[0] XOR1 creates the actual state ID, violating the codec's distinct-ID
precondition. The codec correctly refuses the malformed candidate. Preserve the
first source snapshot, failed log, retained encrypted corpus and fixture directory;
no cleanup retry or passing result is inferred from test-process exit1. Next fix
only the test candidate construction so it remains valid and differs from all
three original IDs, then rerun the complete native suite. Do not weaken the codec.

All original51 native inputs are archived byte-exact before the CMake edit in
`build/task275-plan/frozen51`, with Git cbdbcac provenance and hashes. New native
input set54 adds three files and ten CMake lines; original other50 and product26
CPP/HPP remain exact. Source-record.json binds all54 to the executed snapshot.
Old acceptance requiring current51 must use its archived inputs, never silently
accept the changed CMake/current54. Python packaging and root CMake are unchanged.
Same-agent review only; old UNKNOWN states and failures remain historical.


## TASK276 native fixture identity collision repaired

The test-only root mutation now considers three distinct nonzero XOR masks,
excluding the actual state and receipt IDs. At most two alternatives can collide;
all differ from the original root and preserve volume/other context. Deterministic
examples force zero, one and two candidate collisions; each remaining context
encodes canonically. Native DPAPI sealing and valid-but-wrong reader rejection
remain unchanged. Product codec, admission limits and lifetime assertions are not
relaxed. Only storage_installation_test.cpp changes among native54 inputs;
other53, including all product sources and CMake, remain byte-exact from275.

Fresh pinned MSVC14.36.32532/SDK10.0.22621.0 C++20 static-CRT/W4WX build
`build/windows-owner-task276-lxd7inra` passed. Original configure/build/CTest
coordinator exits0/0/0 and all output logs closed. All18 CTests passed. Native
receipt test: deterministic collision cases3, refusals27, valid semantic refusals6,
actualSD28, receipt crypto14/frees12/handles closed26, directories closed4,
state crypto9/frees9, fixture handles closed37, native memory freed32,
fixture crypto freed6 and owned objects absent13; encrypted corpus18 retained.
New installed-runtime eight local negatives also pass, with context closes2,
independent control close1 and original thread restored. Storage-object and image
reparse subcases were explicitly skipped1314 without privilege adjustment.

The original275 failure source snapshot/log/corpus and directory remain preserved;
its exit1 did not establish normal fixture cleanup. This repair does not rewrite
that failure, old51 archive or old UNKNOWN records. New54 exact source snapshot,
toolchain and original results are in task276-plan/build-result.json and the
isolated stage. Format/source/diff review is same-agent. REQ264's fixture repair
passes; this completes the full local-suite check following partial275, but actual
SYSTEM InstalledRuntime binding/mismatch/lifetime, initializer/caller authentication,
recovery, packaging, VPN and fullMB4 acceptance remain pending.


## TASK277 staged SYSTEM installed-runtime fixture

Build-only staging for REQ263 passes in `task277-native-dq87ye2d`; no target
execution occurred. Twelve private native QA inputs and one builder derive the
immutable255 positive/normal-child/image/release base, plus an owned fixed-data
composition module. All current54 native inputs remain unchanged from276;
actual compiled product28 headers/sources include unmodified StorageRelease and
InstalledRuntime. Original51 archive and ten255 inputs remain byte-exact.
This preserves the fixed product path and principal checks without a bypass.

The staged module requires absent `C:\Program Files\MaskProxyOwner`, then QA
exclusively creates it with strict actual SYSTEM/service-SID security. It writes
state/installation/release using existing components and the QA-owned fixed abc
image. Five planned cases are: absent data root, wrong trusted digest, full live
binding read, simultaneous exclusive-state refusal with first reader unchanged,
and a new reader after known close. These cases have NOT executed yet.
D2772 corrects initial release-stage wording: actual state open uses share0 and
rejects the second composition before Release. No assertion or product sharing
rule is changed to reach the initially imagined branch.

All owners and native output slots precede API calls and remain held on UNKNOWN.
Five24-DWORD case records, four original IDs, sixteen lifetime counters, SD byte
lengths and two phases of four128-byte raw-SD slots append1680 bytes to the
unchanged1000-byte positive prefix (distinct magic/version15), total2680.
Before/after SD queries validate strict policy/control9004 and exact original IDs
and bytes. Producer/reader closures precede original-ID metadata/delete opens,
once dispositions/known close/exact absence; image cleanup follows data cleanup.
Actual lifecycle/SD/receipt evidence and all numerical runtime expectations are
pending the separate278 decoder/coordinator and real SYSTEM execution.

Fixed host macros are checked against byte-exact approved270 backup context using
unchanged272 assess_wire before and after build. Its obsolete working-tree51
frozen() is deliberately not called: current54 and archived51 are verified
explicitly, without a fallback. Bad271 still rejects prefix/SID. Fifteen mutated
fixed-header cases refuse; six renamed child/image/release source projections
match. Format/Ruff/import/current54+28/provenance/ABI review passes, same-agent.
Per-image262144/rawactor16384/outer131072/upload1MiB and existing process/Job
bounds remain. Actor=171520 bytes SHA256
506728f2e96196d99ce0b91c74697039bcccdbe2f853474b40a67b7d2cfe414f; storage=258048 bytes
SHA256 acad46ed3e1e160aa438f1323255e02f0859fda55091b5b2be13b54af04d56f6.
Builder SHA256 3be11ff903c7e95b1a660ab085388eacdef73bf3f2fa7e63835b549049c0f197; exclusive
task277-installed-runtime-build.json binds exact inputs/toolchain/images.

Two original failed build snapshots remain: u_hcbp1f configure0/build1 with a
missing QA module in add_executable (link2019), and _82hl5cg configure0/build1
with nonexistent StorageRelease::file() (C2039). The final builder checks all five
actual QA translation units. QA now uses a separate read-attributes/READ_CONTROL
metadata open, checks its ID against the public release file_identity(), and
keeps it through cleanup. No product raw-handle accessor was added. Final pinned
MSVC14.36.32532/SDK22621/staticCRT/C++20/W4WX configure0/build0 logs closed;
no remote or native fixture tests ran. First projection-review check used the
wrong assumed filename for formatter main-header ordering; corrected review
uses the actual task277 filename, without changing accepted build inputs.

Next278 must independently decode exact2680/proof phases/rawSDs and actual source
expectations, enforce fixed data-root absence before target, preserve all original
coordinators/SCM/process/thread/wholeJobs/54pins/82guards and caps, and observe
original cleanup receipts. abc/QA service context is not production package/current
executing-image authentication. Image replacement mismatch/composed close-fault/
crash-writer recovery/initializer/fullMB4/client/VPN/CI remain unverified. All
old UNKNOWN and original275 failure evidence remain preserved.


## TASK278 actual installed-runtime attempt remains partial

Fresh native278 derives frozen277 without rewriting it. Canonical standard Base64
encodes each full2680-byte version16 proof in3576 characters, preserving8192 per
line, four frames,16384 actor and131072 outer limits. Product54/current28 inputs
remain exact. Pinned q5ef6a7g configure/build0/0 passed; actor172544/storage258048
remain below262144. Eleven namespace projections, fifteen extracted native encoder
vectors versus Python, eight source-model methods/365 semantic or framing negatives,
Ruff/format/header guard/exact inputs passed. Model raw7881/maxline7373 and event
under4096 preserve limits; payload541015 remains below1MiB. First extracted-encoder
harness failed because Windows CRT text stdin interpreted CTRL-Z as EOF; binary
harness correction retains the exact native encoder function. Old snapshot and
bounded separate reproducer13 are preserved, not relabeled a product actor failure.
These models did not establish correctness of their hard-coded read-count oracle.

One actual backup SYSTEM cohort d466a6bad653 ran, no rerun. Original preflight,
stage,ready/run/failure-post SSH coordinators exit0/0/0/1/1; all channels closed.
Original local Node-owned Python coordinator exit1/closed; no PID adoption.
First idle Node reset explicitly executed no code before initialization/one launch.
Original calling0 was fsync/closed before go and raw actor7625 bytes EOF/closed
before inspecting result. Three frames exist, not four successful frames.

Downloaded original2680 ready file exactly matches native Base64 stdout. Two
fixture-oracle errors explain the ready rejection: successful cases2 and4 each
record release_reads2, while native actor/independent decoder expected1. All other
five24-word case entries match their planned tuples. Actual product
StorageRelease::read_record increments read_calls for payload and the separate EOF
read (storage_release.cpp lines352/357). Two reads are correct existing behavior;
there is no product defect or reason to weaken its checks. Raw ready contains
successful live-binding reads and known reader closes, but that partial observation
does not establish the complete fixture, native cleanup or REQ263 acceptance.

Actor rejected ready before checked/restricted-access/cleanup. Native producer
subsequently recorded failed prefix magic4d503278/version16/phase3/error1460/stage60
(bounded checked-marker timeout). Actor exit13 emits failed created/captured/joined/
process_retired flags, service_absentfalse/delete_calls0; no complete original
independent whole-Job receipt follows. Original outer failure close records exit13,
job_drainedtrue/closedtrue but independent_emptyfalse/job_empty_before_closefalse.
Those flags cannot substitute for the missing original Job-accounting/SCM/cleanup
proof. Normal child evidence in ready is separate from that unresolved graph.

Original result acceptedfalse/native_safefalse/jobs_retiredfalse;54 pins have zero
explicit close receipts and are retained UNKNOWN.21 original events/4497 bytes SHA256
9ab699c89e3f9d7763536237b7074f80110295d01c5f472d9185b66372cf54c4
match the independent file. failure-post stops at named service present before
post hash maps; no completed after-protected-state check is claimed. Retain the
entire t278-store-d466a6bad653/control cohort, service MaskProxyStorageProbe278,
fixed MaskProxy image, fixed MaskProxyOwner data and PFQA278-d466a6bad653 names and
their protections as UNKNOWN. Presence is directly observed for the named service;
other names remain protected possibilities, not a fabricated complete inventory.
No saved PID/Job adoption, unknown cleanup, close retry or second actual run occurs.

Original executed native/coordinator/runner/codec/context/ready/failed/output and
failure result stay byte-exact and private. actual-failure-diagnosis.json records
the exact two mismatches, original exits, source explanation and bounded UNKNOWN.
No successful task278 SYSTEM audit is written. Next separately correct only fresh
fixture expectations to two reads, retain EOF/product assertions and rerun local
build/models. A further real fixed-path run requires a fresh explicitly approved
isolated Windows context: backup278 and primary256 fixed-root UNKNOWN cannot be
cleaned or silently adopted to make room. Caller/initializer/recovery/fullMB4/
VPN/packaging/CI remain unverified. Full cleanup is not inferred from process exit.


## TASK279 source-backed read-count oracle repair, local only

Fresh279 fixes only successful cases2/4 expected release_reads from1 to2 in native
actor and independent codec. Namespace/magic/version17 distinguish these inputs;
all other case, security, lifetime, EOF and limit assertions remain unchanged.
Twelve native source projections and exact codec projection verify this boundary.
Product54/current28, all executed278 coordinator/codec/native/context/raw/failure,
frozen277 and original51 archive remain byte-exact. No remote coordinator or
actual279 target run exists. Backup270 header guard is a build reference only,
not readiness or permission to reuse backup278's UNKNOWN fixed names.

Pinned local pkn_e_b7 configure/build0/0 and closed original logs pass. Actor172544
SHA256 7158d934b5ee17d2b85e155b8d760134fec3687d1f37e194dc25faa39bf32a2c; storage258048 SHA256
e6d4551b1956523eae0696e789489e31b16e732bef1d986d3b25806ae1098bd7 preserve262144 limit.
Builder SHA256 c7efc69c2bd6a578cbdb11e8529775076c67ea07d93ae7c50c6b06367d9f3bb3; codec
3c00c69445a96d0c8f517bf5576bf8ab57c8e406a55bd517d2da62063c35a8c3. Exclusive task279-installed-runtime-build.json
binds exact inputs and toolchain. Canonical2680/Base64 four frames/8192line/
16384actor/131072outer/upload1MiB bounds are unchanged.

Nine source-model methods/372 negatives pass, including explicit0/1/3 wrong
counts. Regression directly compares all five expected case tuples to historical
actual278 ready, verifies both successful counters2 and both product source
increments/payload+EOF reads. Only a memory copy's namespace/version is normalized
to parse that historical partial ready; four original captured SDs are independently
validated with the old OS-reported service SID. The old failed three-frame stream
still refuses full acceptance. No done/cleanup/after-protection evidence is forged.

Six extracted native C predicate cases also pass against historical ready, using
exact old/new functions from their immutable compiled snapshots. Original ready
produces oldfalse/newtrue; changing both counts to1 produces oldtrue/newfalse.
Zero/three counts, nonzero SD padding and impossible state-crypto on the sharing
refusal reject. This checks native case/SD parsing, not SCM/principal/runtime or
new SYSTEM execution. All original configure/build/test coordinators exit0 with
closed output. First local predicate harness ac2y_g35 configure0/build1 missed
the C11 setting required by the existing header's _Static_assert; corrected
generated harness uses C11 like the real fixture. Preserve its original snapshot
and C2143 log. Product/native fixture inputs were not changed by this harness fix.

Source/format/Ruff/import/caps/provenance review is same-agent. Local oracle repair
passes; REQ263 remains partial because actual278 failed and no new whole original
process/Job/SCM/cleanup/postguard proof exists.54 pins with zero explicit close
receipts, fixed names and cohort stay UNKNOWN. A fresh explicitly approved isolated
Windows context has been requested asynchronously; none has been supplied at this
checkpoint. Do not clean, adopt, close-retry or run279 in backup278/primary256 fixed
roots. Further actual acceptance, trusted initializer/caller, recovery/fullMB4/
client/VPN/packaging/CI remain pending. No additional product requirement is inferred
from the fixture error or from the unavailable test environment.


## TASK283 fresh Windows context bootstrap remains partial

User supplied a new full Windows test host and independently provided its
Ed25519 public key. It exactly matches the presented SSH key; only then was
that key appended to existing known_hosts and password authentication used.
No credential was stored in an artifact or command argument. Authenticated
original read-only survey0/channelclosed/local0closed observes Windows11Pro
26100/64bit, token administrator/profiletest/localNTFS/about24GiB free, sshd
Running/Auto and absent fixed MaskProxy/MaskProxyOwner directories and old
217/256/259/278 service names. Its cloned account SID equals the old backup;
SID is not host or physical-device identity, and this does not prove retirement
of any old host's UNKNOWN. Actual new host/context facts remain separately bound.

Fresh283 QA selects the exact historical78 runtime zip11,441,267bytes/SHA256
9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38,
34 runtime files and7 current explicitly labeled QA source modules. It derives
the inspected78 profile/ACL/archive/outside helpers, excluding startup-stop or
PID recovery modes, and retains259's exact original3case/53pin Job runner with
only namespace change. Pinned279 actor/storage argument-refusal images are for
ordinary preflight, not permission to execute279 SYSTEM. Product54/28/source142/
SDK96/package98, executed78/259/279 and all historical UNKNOWN remain byte-exact.
Six source methods/99 negatives, full runner/helper projections, catalog/path/
type/cap checks, Ruff/format and both bootstrap/wrapper PS parsers pass. The
small hashed-script launcher keeps command1473chars and original stdin65536
bound; exact generated phase packets are about36KiB. Signature/full runtime/
native readiness cannot be inferred from these source checks.

One actual cohortf2c49d557a4c: create0/channelclosed in6.943seconds creates a
new private QA root and records before/after equal environment, Python registry,
associations and service-definition snapshots. Archive transfers complete, but
extract has no observed exit within60.007seconds; channelclosed and original
local coordinator1/closed. Retain its exact root, marker, archives, scripts,
context and failure evidence as UNKNOWN. No retry/adoption/removal or original
retirement is inferred from channel closure. Managed QA directory creation is
not product native atomic ownership; the QA user and SYSTEM remain trusted.

Separate original read-only diagnosis0/closed finds python/src still empty,
preflight child absent and fixed product directories absent; matching-wrapper
process metadata exists but is not original-handle retirement authority. No
ordinary Job,53pin stage, argument child or SYSTEM service/target was started.
No accepted283 audit/result is written; required native result/events are absent.
No completed post-system guard or runtime signature result is claimed.

A bounded read-only staged probe also times out30seconds before its first body
marker. A tiny transport probe prints transport:entered then waits in the same
Console.In.ReadToEnd call until its15second bound; its code never executes any
bootstrap body. A separate raw stdin probe consumes exactly36,217bytes without
waiting for EOF, verifies SHA256
009e976b2a4da5dc672862d893b132ad1195922096b8f5154ef587891030013b,
and exits0/channelclosed/local0closed. This proves full input delivery for that
raw probe and observed ReadToEnd waiting in the text probe; it does not establish
the underlying OpenSSH/Windows cause or fabricate an exit for the original
extract/probe. Unknown remote readers/processes remain unresolved. There is no
evidence for blaming runtime signature trust, ZIP verification or product Job
logic; the native jobs were never reached.

Next use a fresh namespace and bounded exact-length input framing, preserving
the65536 total bound, exact public script hash and all original runtime/signature/
ACL/manifest/Job/EOF/onceclose/pin/poststate assertions. Any ordinary runner adapter
must consume its already flushed/hash-bound immutable context without depending
on unreliable transport EOF, while keeping the original native runner bytes.
Keep original60second bounds and quarantine this private root; do not silently
resume it, widen timeouts, clear failures, skip signatures, use PATH/global Python
or request another machine because this unrelated private bootstrap stalled.
Fresh ordinary preflight must complete before a separately planned SYSTEM run.
No production, installed96, complete REQ263, Windows VPN or fullMB4 acceptance.

Private evidence fingerprints: {"bootstrap_sha256": "4680ec6af59f9d44c81fcd77df1857b30e07e1d008bc9eea02b68b27d833f491", "cohort": "task283-context-f2c49d557a4c", "coordinator_sha256": "0da237bf4abf2165753904fb68a60873a7504b89d8fd7d272eff91205c45c500", "create_exit": 0, "extract_exit": null, "extract_seconds": 60.0067362000118, "fixed_system_paths_created": false, "local_exit": 1, "old_private_root_retained_unknown": true, "ordinary_jobs_started": false, "raw_input_probe": {"bytes": 36217, "readonly": true, "sha256": "009e976b2a4da5dc672862d893b132ad1195922096b8f5154ef587891030013b"}, "runner_sha256": "2c1756189cedbab5bad8dbfdb18372eca25ba783ce7dbfc514f83bf66ee76a55"}.


## TASK284 bounded transport works; caller diagnostic oracle remains partial

Fresh284 addresses283's observed transport EOF dependency without reusing its
failed private root. A4-byte little-endian length precedes strict UTF8/JSON,
body<=65532/total<=65536, exact public script hash and command<=8192. All60second
phase and runtime34/source7/signature/ACL/path/archive/guard limits remain. SFTP
socket10second/whole-transfer60second bounds are explicit. The ordinary entry
reads its flushed private manifest with exact size/hash and bounded65537 read,
checks the original runner's size/hash before exec, then supplies memory-backed
stdin. Original259 runner bytes change only the stage namespace; native child
EOF/exit/independent Job accounting/onceclose/53pin requirements are unchanged.
No product54/28/source142/SDK96/package98 or executed283/old inputs change.

Eight source methods/110 negatives,8 actual local PowerShell decoder vectors,
full original runner/helper projections, Ruff/format and both PS parsers pass.
Valid frames decode and short headers/bodies, zero/oversize lengths, invalidUTF8/
JSON/object shapes refuse. Tests execute only the decoder, not bootstrap on the
local machine. Public markers add observation without changing predicates.
Initial model lint findings were corrected before actual execution.

Actual fresh cohort9ea7582a5119: create/extract/stage/ready/original ordinary RPCs
all0/channelclosed. Runtime34 and current7 hashes verify; Python's actual native
Authenticode statusValid/PSF publisher and thumbprint
BC3C0F36FC89EE2CAB2F6A91C724C8C0DB625032 match the old accepted archive; exact
python.exe7c2fc2b303a4ee3cc14cc17b47bc6e8bca98c78792edd123b846a560da44b203.
This identifies provenance, not vulnerability clearance or product installation.
The preparation no longer waits for transport EOF. No global runtime/PATH/
registry/association/service/network change or fixed product-root creation occurs.

The unchanged original ordinary runner exits0 and writes acceptedtrue for all
three cases: Python version0, actor wrong-argument87 and storage wrong-argument87.
Each has EOF and independently observed original Job accounting before close:
API1/error0/length48, total2=known2, active0/terminated0, including its one observed
child. All original graphs close/drain/retire and clear native outputs;53 pins
close only after all three Jobs. The complete118events/62502bytes SHA256 is
c6a321128dd2e721f155778b311a4953cf15b746849b97b082b48830fa83fa52.
Raw records downloaded independently match original stdout and event hash.

The new outer caller then rejects its own extra oracle: it demanded the product
diagnostic job_empty_before_close=true for all exits. Actual flags are true for
version0 and false for both expected87 refusals. Product NativeWindowsProcess
_drain_job explicitly attempts that natural-exit diagnostic only for integer
exit0 (vpn_process_windows.py lines468-480); nonzero exits leave it false and
still perform mandatory hard-close/accounting. The original259 retired predicate
does not require this diagnostic; it requires actual closed/exitconfirmed/drained/
independentempty and no live outputs, all observed here. That flag therefore is
not an all-exit natural-retirement receipt. This is an evidenced new QA oracle
mistake, not grounds to alter product cleanup, suppress native child EOF or drop
the mandatory independent accounting. A correction must explicitly expect true
for0 and false for87 and add raw original event/order checks, not ignore the flag.

Original outer local coordinator1/closed is retained as failed; no successful284
audit is written or retroactively manufactured. Because its rejection precedes
the planned post RPC, a separate original read-only post observer0/channelclosed/
local0closed verifies55 hashes and unchanged environment/service-definition
snapshots against ready. Independent raw recomputation confirms all three48-byte
accounting records, all53 before/after close events and case-close-before-first-
pin ordering. This separate observation is not a rewritten original coordinator
success. Native Jobs/pins have known terminal receipts here; no unknown process
is adopted/closed/retried, and no cleanup or directory reuse is requested.
Old283 private root/readers and all historical Windows UNKNOWN remain untouched.

Next separately correct only fresh caller/model per-exit diagnostic expectations,
anchor it to actual284 and product's exit0-only branch, require all raw Job counts/
53pin ordering and rerun a fresh full ordinary cohort with unchanged limits.
The same supplied Windows host remains usable; no new machine, product patch or
public service activation is justified by this fixture mistake. Until a complete
fresh outer run and post guard succeed, this TASK is partial. SYSTEM composition,
trusted caller/initializer/IPC/recovery/installed96/fullVPN/fullMB4 remain pending.

Private evidence fingerprints: {"bootstrap_sha256": "d8209d4e742748b3b35ae32a1a5538076f35c12033887e865d62b108efe30f9d", "cohort": "task284-context-9ea7582a5119", "coordinator_sha256": "1c5ecc16b9c55d1feb39be805cea59304118a1c43c0f126aafc2e38d11ebf494", "events_sha256": "c6a321128dd2e721f155778b311a4953cf15b746849b97b082b48830fa83fa52", "full_task_not_accepted": true, "local_exit": 1, "native_jobs": 3, "native_ordinary_exit": 0, "native_pins_closed": 53, "runner_sha256": "e5136df8850c8ffb92f6031959f32275a376f5b7eaad60fe5eef50fca77b1013", "runtime_signature_verified": true, "separate_readonly_post_guard": {"guard_hashes": 55, "independent_raw_accounting_cases": 3, "native3Jobs_retired": true, "native_expected_nonzero_natural_marker_false": true, "no_original_result_relabel": true, "old_local_coordinator_failed": true, "pins_closed_after_original_jobs": 53, "post_guard_equal": true, "readonly": true}}.


## TASK285 ordinary new Windows context accepted; SYSTEM still pending

Fresh285 corrects only the new QA caller's per-exit diagnostic oracle: require
job_empty_before_close=true for integer exit0 and false for the expected87
argument-refusal paths. This is directly anchored to frozen product _drain_job's
exit0-only branch and actual284 flags, not a weakened cleanup rule. The original
259 native runner remains byte-identical except the new namespace. Every original
closed/exitconfirmed/drained/independentempty/no-live-output/native childEOF/code/
onceclose/53pin/signature/ACL/byte/time and poststate requirement remains.

New independent raw validation requires contiguous bounded/hash-bound events,
exactly three successful original48byte Job-accounting records, raw total==
known==1+observedchildren and zero active/terminated before close, all three
case closes before the first pin release,53 adjacent before/known-close pairs in
order with the same retired graphs and a terminal no-failure receipt. Models
directly reparse immutable284 native bytes (source-only reparse, not new runtime
acceptance), prove old outer refusal/new per-exit semantics, inspect the actual
source branch and reject altered API results/counts/raw bytes/flags/reordered/
missing receipts.10 source methods/132 negatives, Ruff/format and PS bootstrap/
wrapper parse pass. The framed decoder is byte-exact with284's8 actual local
PowerShell vectors; that retained codec evidence is not an unrun fresh test.
Product54/28/source142/SDK96/package98 and all executed283/284/archive inputs match.

One actual fresh cohort9bc637e4389f completes create/extract/stage/ready/ordinary/
post RPCs0/channelclosed (3.925/5.520/3.294/3.445/2.557/3.213seconds), with original
local coordinator0/closed/stderr empty. All34 runtime/current7 QA-seed bytes and
actual PSF signature match; private Python3.13.17 is invoked by its explicit
approved path with isolated/-B mode, never PATH or global installation. Public
framed script input stays within65536 total/65532 body and command8192, all phase
deadlines60seconds unchanged. Context bytes come from the flushed size/hash-bound
private manifest through the unchanged trusted memory-stdin adapter; no SSH EOF
is treated as a product retirement receipt.

Cases version0/actor-argument87/storage-argument87 all observe outputEOF, original
independent Job emptiness and exact expected diagnostic flags true/false/false.
Three original Jobs (including observed console children) fully retire before
all53 pins close. Raw118events/62502bytes SHA256 is
b19f8654cc0bba1f1e9ffcbe3b0350dc435b233d3ce221af9c5fe07618432bcb.
The stricter independent event validator passes all three raw48byte records and
53 ordered closes. Required native result/event readback hashes match stdout.
Final55 hashes and environment/Python registry/associations/service-definition
snapshots equal the admitted ready/baseline; no fixed product directory, SCM test
service, driver, network policy or device authorization was created or exercised.

Private task285-new-windows-context-audit.json acceptedtrue records only this
ordinary QA context. It is not installed96, SYSTEM composition, trusted production
service/caller/initializer/IPC/recovery or fullVPN/MB4 acceptance. Account/SYSTEM
are trusted; managed QA root creation is not native product ownership proof;
signature/hash/version provenance is not vulnerability clearance. The cloned
account SID is not physical-device identity. Same-agent review only.

Keep283 root/unknown readers and284's original outer1 exactly as recorded; neither
is relabeled successful, retried or cleaned.285 uses another fresh private root on
the same authorized host; no additional server is needed for those QA corrections.
The ordinary prerequisite is now accepted, while parentREQ263 remains partial
until a separately planned fresh actual SYSTEM composition run closes original
process/Job/SCM/cleanup/postguard evidence. Next adapt native QA namespace/private
root/independent OS SID context from this approved runtime, rebuild with pinned
toolchain and preserve all corrected two-read/five-case/full2680/Base64/security/
lifetime bounds before any actual SYSTEM launch. Production entry stays closed.

Private accepted-audit SHA256 40d78e6c9e4c5c0290e54ce188ac38e02406dea288f58959b06b410dc415b74f; source 9ad296c623138d4496a0f4257c9ab32243c28c632d71bdc85959fc7eda1672fb; bootstrap 7c70512113d999da9b2fc386f52d72e3fd460c5166ce553e2337823b4bb2a882; runner 70f4a2dd163d754b55a990a91b82b01d2f8931302bc35e5ef7394468d59ba68e.


## TASK286 new-context native fixture build; actual SYSTEM pending

After285 ordinary admission, fresh286 preserves all corrected279 native behavior
and adapts only the fresh task/service/account/protected-prefix names, admitted
private-root constant, magic and outer wire version18. Each of12 native inputs
has an exact reversible substitution projection; codec differs only namespace,
magic/version/encoding label. Two-read expectations, five cases, complete2680
proofs, canonical Base64, raw service-SID SD semantics and all original lifetime,
EOF, close, cleanup, byte/time/security limits remain unchanged. Product54 and
actual14 product translation units/28CPP-HPP match276/279 exactly; source142,
SDK96/package98 and every old failed/cohort/UNKNOWN artifact remain unchanged.

The local guard hash-binds the exact accepted285 ordinary audit and coordinator,
executed runner/bootstrap, private root/runtime34/55guard equality and independent
hostkey record, then checks exact actual header root/actor/service/account/
protected prefix/magic. It grants no production authentication or physical-device
identity; the cloned account SID is QA context only. Managed QA root creation,
private ACLs and runtime signature/version are not native product ownership or
vulnerability clearance. No remote command/SCM/filesystem target was invoked.

Initial admission refused before compiler because session-summary hashes described
normalized LF constants, while original executed files were saved by Windows
write_text with CRLF. Frozen files were not changed. The guard now binds their
actual raw bytes; a regression separately proves normalized text equals the
frozen coordinator constants and the distinct byte hashes must not be confused.
This was an execution-context transcription mistake, not evidence of corrupted
remote files or permission to normalize any accepted input.

Pinned MSVC14.36.32532/compiler9fcd0c.../linke41113.../SDK10.0.22621.0/C++20/static
CRT/W4WX local configure0 and build0 complete, original output streams closed.
Actor172544 and storage258048 stay within262144 each; import checks retain all
forbidden broad-authority/forced-thread limits. No target executable was run.
13 source-model methods pass, including372 codec/framing/case/SD negatives plus
wrong/duplicate context macros and six corrupt frozen-admission inputs, exact
12native/codec/product28 projections and explicit LF-versus-CRLF provenance.
Model stream7881/maxline7373 remains within original16384/8192 limits. Ruff check,
format check and clang-format dry-run pass. Same-agent review only; local build
and synthetic/historical-ready reparse do not establish actual SYSTEM cleanup.

REQ263 remains partial. Next separately scope a framed SYSTEM coordinator using
this exact build and admitted285 runtime/context, retaining source7/34runtime/
55oldguard/baseline and original Jobs/SCM/fixed-root cleanup before54pins close.
Use memory-backed bounded manifest input instead of waiting for SSH stdin EOF.
Only one fresh monitored actual run may establish that component; trusted caller,
installer/initializer/IPC/recovery/fullVPN and MB4 remain pending. Preserve old278/
256/259/283UNKNOWN and original284failure; no oldroot adoption/cleanup/retry.

Private task286-installed-runtime-build.json SHA256 c386b0b70590abf49bed047a4542bfcb7727cfd8a053defa65a34b838b5314e0; actor SHA256 6e49bc9ee07d295f6459b24033e2536e2d46c2808b29aeb1bf2146a86e7fcfa3; storage SHA256 b042bb323eedc432c788be0c1615bd8e3b8e513b6f91a11665a9ecd26f2ffa8c.


## TASK287 actual SYSTEM InstalledRuntime component accepted

The separately staged coordinator uses exact286 build and approved285 private
runtime34/current QA seed7 on the new authorized Windows host. Original278 native
runner is unchanged except namespace286; no product54/28/source142/SDK96/package98,
native12/codec/build binary or old failed/UNKNOWN input changed. The transport
uses byte-exact285 length-framed decoder (body65532/total65536/command8192) and a
size/hash-bound private manifest/runner memory-stdin adapter. Native child EOF,
original actor15s/outer40s and every original proof/cleanup bound stay mandatory.
The actual full-stage packet is36814bytes/command3325chars, not an increased cap.

Before remote launch, five source-model methods/264 negative cases pass for
original48byte Job API/accounting and once-close/pin order, result/context/frame
bounds and exact old runner/frozen native projections; Ruff/format and native
PowerShell parser pass. Synthetic model proofs are explicitly source-only.
No model, successful build or login identity is used as actual SYSTEM authority.

One original actual cohort b42943a1f0b8 completes: preflight/stage/ready/run/post
RPCs all0/channelclosed, two independent admitted285 pre/post bootstrap RPCs
also0/channelclosed, and original local coordinator0/closed/stderr empty. The
PowerShell phase stderr contains CLIXML module-preparation progress, not an error;
raw streams and hashes remain retained. Actual actor runs as non-impersonating
SYSTEM with its admitted enabled service SID and completes all five existing-only
composition cases: missing root refusal, wrong release digest refusal, valid
admission/binding, sharing collision refusal, and reopen after known close.
The two successful cases each report exactly2 release reads (payload and EOF),
not the old rejected1-word oracle. Four canonical bounded actor frames contain
full2680byte ready/done proofs; independent file readback and strict native-SID
raw descriptor checks pass. Four112byte SDs match before/after; all fixed counters,
actual file IDs, live binding, original child/producer/native cleanup receipts
are checked by the frozen actor and independently re-decoded locally.

Two original outer Jobs (each including its observed console child) have exact
raw48byte accounting total==known==2, active0/terminated0 before known close;
exit0, outputEOF and fully retired graphs are observed. All54 pins close in
ordered once-only pairs after both Jobs, with native_safe/calling/final receipts.
Three original native-name checks observe absent test service and fixed image/
data/protected roots before/between/after owned activity. Captured131events/
49759bytes SHA256 is
6ea41f077020ed0f378ea0c25d90789a414bee6a712c2680adebec305adc9d21.
All55 admitted runtime/source/marker/archive/old ordinary-stage hashes match
before/after and independent outside environment/Python registry/associations/
service-definition snapshots equal the admitted baseline. New private fixture
and evidence files remain retained; old278/256/259/283UNKNOWN and original284
failure remain untouched, not adopted, retried, retired or rewritten successful.

This accepts the fresh actual positive/refusal/binding/collision/reopen component
of REQ263, resolving the earlier278 fixture-oracle blocker. REQ263 remains open
for separately scoped composition uncertainty/failure/concurrency/recovery
obligations; its broader requirement must not be auto-closed from this component.
QA account/SYSTEM and native fixture setup are trusted; parameters, path hashes,
cloned account SID and lookup metadata do not authenticate a production caller.
Trusted package/service/current-image admission, installer initializer,
authenticated IPC, durable recovery/fullVPN and fullMB4 remain pending. Same-agent
review only. Next inspect composition close/uncertainty ownership against current
native tests and existing fault evidence, select the smallest missing required
component, then plan/build/validate it before production linking or activation.

Private task287-system-installed-runtime-audit.json SHA256 5e2e5d2c51d6f133c0c38e6e5a260f844aa79ba56964bf8c1bfe6ef151de223d; executed coordinator SHA256 072f68b284013ba58a431167c2cefbc53c5a40144eaa15ca79d277e38d1e32a7; runner raw SHA256 d1106d1effdd53d65ec1602216ed6014bac1157e8ac2b62e7e500977fda0fff6.


## TASK288 ordinary token-close uncertainty boundary accepted

Source inspection after287 found no token-close failure case in the eight native
InstalledRuntime context/refusal tests. A private QA copy replaces exactly the
single token-loop CloseHandle call. Its wrapper calls the actual original OS
CloseHandle once; only after success does it increment the real-close receipt,
set ERROR_GEN_FAILURE31 and return FALSE. No production test flag/seam/API or
product byte changed. The complete original54 snapshot remains frozen, including
original CMake and tests; only the isolated QA build graph selects the explicit
instrumented translation unit and new test executable. Canonical formatting is
used in memory to compare code projections, never to rewrite accepted files.

The derived native test preserves all original fake-service-SID absence checks,
no-file/root/image/data/crypto observations, control-token close, fresh/invalid
cases and original own-thread restoration. Only the two token-owning refused
owners take the injected branch: ordinary principal refusal with its actual
process token, and self-impersonation refusal with its actual thread token.
Each observes one real native close followed by false31, native_unknown true,
closed false/close_error31, no published record, unchanged refused business
outcome/original error and zero acknowledged context closes. A second close
returns false without another hook/native close; reopening is terminal without
new token queries. Unknown owner objects remain referenced through original test
process exit, with no destructor cleanup, stale-HANDLE retry or PID adoption.
The operation thread explicitly returns to the original no-token state.

Pinned MSVC14.36.32532/SDK22621/C++20/staticCRT/W4WX configure0/build0/test0 complete
in fresh local stage, all original stdout/stderr streams closed. Native output
reports eight context cases, two real original token closes/two injected31
observations, two unknown owners/no retry, independent control close and restored
no-token identity; group_queries0 is the observed local ordinary context.
Test runtime0.071seconds; original test stderr empty. Seven negative in-memory
projection/admission models reject changed hook/reentry/fake-SID/no-files/owner
retention/native-header/accepted287 bytes. Exact native54/frozen inputs/current
source142/SDK96/package98/old UNKNOWN remain unchanged. Ruff/format and native
clang-format dry-run pass; imports exclude child/service creation, privilege
adjustment and forced-thread termination. No remote, SCM, root or network test
was launched, and the actual fixture creates no subprocess or Job of its own.

This is an actual native token lifecycle with an explicitly injected failed
observation, not evidence that OS CloseHandle itself failed. The physically
closed token is not retried even though the composition cannot acknowledge it.
It verifies the bounded refused-owner unknown latch/business-result/once-close
contract only; it does not prove positive SYSTEM data/image-parent retention,
partial native acquisition, crash recovery or production caller authentication.
The unchanged original unit-test suffix says SYSTEM positive is unexecuted in
this local fixture; actual positive287 remains separate accepted evidence.
Same-agent review only; wholeREQ263/fullVPN/MB4 remain partial. Next choose the
missing positive composition dependency-retention fault after reviewing287 and
historical274 original-child exit/Job/independent-cleanup proof. Keep this local
scope and all historical failures/UNKNOWN immutable; never use its synthetic
return as permission to clean or activate production resources.

Private task288-token-fault-build.json SHA256 afad08298b56b868a9654665a53a508a05509ac812de9362ebefa70e02719317; native test image SHA256 5a6c87e599c750d05233080f5c4d30f4cc72b8d8f41f8ed97bb96c7768a15561.


## TASK289 retained-child composition closefault build; actual pending

Fresh289 adds the missing positive composition uncertainty experiment after287
positive/refusal/binding/sharing/reopen and288 ordinary token-close evidence.
The normal child and five installed cases remain. A second original native child
runs only after the fixed producer and all five known-close cases are ready.
It opens InstalledRuntime with the actual SYSTEM/enabled service SID and trusted
fixture abc-image digest, verifies its live binding and inherited-directory ID,
then arms the explicit historical no-delegation Release close hook for the exact
original release ID. The hook observes a valid original file/ID, delegates zero
native closes and reports false31. This is controlled QA instrumentation, not
natural OSfailure or an unmodified production executable.

The child requires admitted business outcome/error0 to survive while composition
native_unknown/closed0/close_error31 suppress publication and reopening. Two close
calls produce exactly one hook call; Runtime descriptor frees/data closes and
composition context closes stay0, image hash/context observations stay fixed,
and the original release HANDLE/file ID plus inherited directory remain valid.
The complete owner stays heap-referenced through natural process exit, with no
destructor cleanup, parent close or retry. The exact source-derived ancestor
attempt count is4 (two data plus two image ancestors); no guessed6 is used.
The independent control token and pipe close, while inherited directory remains
until original exit. NoKillOnJobClose is set for the fault Job. Parent requires
original process/thread retirement, successful wholeJob accounting/membership,
zero active/terminated/member list and known original references before marking
the child graph known or permitting owned fixed-store cleanup. Unknown child
state also blocks final SCM status publication; failed results remain protected.
This is not automatic persistent-state recovery or permission to adopt old PID.

Complete outer proof becomes2936/version19 with original2680 bytes/offsets and an
additive256: actual120byte child telemetry,24 diagnostic words, raw192child SHA,
exact length/reserved. Parent checks the private nonce against its original
producer before storing/wiping a separately flushed private raw192 capture.
Native actor checks the whole fixed tail and before/after equality; strict
canonical Base64 codec independently binds full ready/done and downloaded raw192
bytes/context/diagnostics. Opaque nonce has no external semantic oracle/all-zero
ban;32 model changes with matching new hashes remain structurally possible but
fail captured-hash provenance, not invented semantic rejection. Raw files/private
contexts remain ignored and unstaged; no nonce plaintext enters public docs/logs.

Only13 original product CPPs plus an explicitly instrumented Release derivative
are compiled; all14 original CPP/14header references and current54 remain frozen.
The wrapper includes exact unchanged storage_release.cpp under a QA macro; it is
never misrepresented as14 uninstrumented TUs. Four image/release positive helpers
remain exact286 namespace projections. Builder checks the actual new header
against the admitted285 context/hostkey and preserves old286/287/288/273 evidence,
archived51 inputs, source142/SDK96/package98 and every historicalUNKNOWN.

First strict build configure0/build1 reports C4456 for a new hash-loop index
shadowing an existing predicate index; only that index was renamed, W4WX stayed.
Original failed source/logs/output closure remain in sac91juc. The following local
l7z45ity build succeeded but review caught an unsupported cross-lifetime PID
nonreuse predicate. Normal and fault child identities are proven by their own
original capabilities/birth/Job evidence; old numeric PID may be reused after
retirement. The predicate was removed, an explicit allowed-PID-reuse model added,
and only concurrently live actor/producer PID comparisons remain. Original
pre-review build receipt task289-installed-runtime-build.json and its complete
stage/executed source remain unchanged. Final builder uses a distinct exclusive
task289-installed-close-fault-build.json receipt, never overwriting that history.

Final qsdpafrh pinned MSVC14.36.32532/SDK22621/C++20/staticCRT/W4WX configure0/build0
completes with original outputs closed. Actor173568/storage260608 fit unchanged
262144 each; imports preserve authority/termination restrictions. Nine source
methods/394 semantic-framing negatives and32 separate opaque-nonce provenance
cases pass. Exact compiled native installed_matches/proof_matches functions pass
390 local vectors:386 fixed-word refusals and4 positives including PID reuse;
all original configure/build/predicate-test0/outputsclosed. These pure predicates
are source-only evidence, not target SCM/filesystem execution. Complete synthetic
stream8562/maxline8053/event2280/Base643916 fit original16384/8192/4096 bounds.
Ruff/format and clang-format dry-run pass. Same-agent review only.

No actor/storage target or remote SYSTEM run occurs in289. Next separately scope
one actual coordinator on admitted285 runtime/source7/55guards, using this exact
final build/codec, original54pins/framed manifest input and old15s/40s/caps. Read
full2936 proofs plus raw192 independently; retain native/process/thread/wholeJob/
SCM/owned-cleanup/postguard evidence or boundedUNKNOWN before checkpoint/push.
REQ263's bounded existing-only component remains partial until that run; trusted
production caller/package/current-image authority, initializer/IPC/durable recovery
and fullVPN/MB4 remain separate pending work, not newly invented class features.

Final private build-record SHA256 c1e35f040c541dde3c087cdad5766fef95d8bfa99d6951911c37da025be43cf6; actor SHA256 b1857ae1368a738d6d651f693988b1d5d820f7284bb65d5735c2cee9a5340827; storage SHA256 073249400ec3f2faa3b27f519ef2873736698c6aae8101e1bf1a6475734b361a.


## TASK290 actual retained-child composition uncertainty accepted

One fresh original actual cohort4bdf55d3fcec uses exact final289 qsdpafrh native15/
explicit instrumented Release and admitted285 runtime34/current QAseed7/root.
No native/product54/reference28/source142/SDK96/package98 or executed289/287/288/
oldUNKNOWN input changes. Fresh coordinator adapts only native namespace289,
full2936 proof bounds and mandatory raw192 codec/readback to the executed287
framed PowerShell/memory-manifest path. Source gates pass6methods/264 negative
Job/accounting/order/pin cases, exact runner/source/proof substitutions, Ruff/
format and PowerShell parse; frame36814/command3325 stays within prior bounds.

Original preflight/stage/ready/run/post5RPCs exit0/channelclosed; independent
admitted285 outside-before/outside-after2RPCs also0/channelclosed. Original local
coordinator0/closed/stderr empty. All raw streams and executed sources remain
retained. The original native normal child and all five existing-only installed
cases pass, including the exact two Release reads in both positive cases.
The second actual SYSTEM child opens the full live InstalledRuntime and verifies
producer binding. Its explicit QA hook observes the exact original release file/
valid HANDLE, delegates0 native closes and reports false31 once. Composition
business outcome remains admitted2/error0 while native_unknown1/closed0/error31
suppress record and reopen1247; both close calls use only one hook call. Runtime
SDqueries3/frees0/datahandles0, Release SDqueries2/frees2/closedhandles0 and context
closes0/imagehash1 match all24 diagnostic words. Actual native code additionally
checks fixed token/principal/ancestor/runtime-crypto/read2/no-write properties.
The entire composition and inherited directory stay referenced until natural
original child exit; control token/pipe close explicitly, without native retry.
This is controlled no-delegation failure, not a natural OS close failure.

Independent local canonical decoder verifies all four actor frames, complete
2936byte ready/done and separately downloaded192byte child file. Its SHA256 is
17a4f974e67852505c3542acb9e1267062357a668e71a3db7addcb4058a6703d.
The additive256 bytes are identical across phases; all original cases/IDs and
four112byte actual service-SID SDs remain bound to their native before/after
captures. Private raw contains the native nonce; it stays ignored/unstaged and
never becomes a public semantic oracle. Only compiled parent checks that nonce
against its original producer. Cross-lifetime PID reuse remains allowed; original
process/thread capability, birth observations and wholeJob retirement are used.

Both normal and fault original child Jobs have two successful accounting and
membership queries, total2/active0/terminated0/finalmembers0 and one extra member
observed. Original child process/thread/parent references/attributes/Job all close
known; the fault child explicitly closes one inherited pipe, not its retained
directory. Whole original Job/process retirement establishes those retained
kernel references are gone; it does not rewrite UNKNOWN close as success. Parent
then cleans only its own original fixed store/image/SCM resources. Original actor
reports native service/root absence, and three independent native-name checks
plus postbootstrap confirm fixed image/data/protected roots and test service
absent. Two outer original Jobs each total==known==2/active0/terminated0 before
known close; all54 pins close once in order afterward. Raw131events/50052bytes
SHA256 is
d6dbd4265b45a38a2c58004903ed0990f12f479f20e819bee0afe2f639bc344b.
All55 admitted context hashes and outside environment/Python registry/association/
service-definition snapshots equal the original baseline. No old278/256/259/283
UNKNOWN,284failure or289 failed/pre-review build is adopted, retried or cleaned.

Two reporting corrections preserve original sources/results: the executed290
coordinator actually writes task290-system-installed-runtime-audit.json; the first
read-only review helper assumed a close-fault suffix and got FileNotFoundError.
Only that helper path was corrected, not the executed coordinator/audit or actual
result. TASK289's aggregate394negative_models includes362 semantic/framing refusals
and32 captured-hash provenance refusals; it also separately executes32 accepted
opaque-nonce changes with matching recomputed hashes. Earlier prose calling all
394 semantic negatives plus32 separate provenance refusals overstated that label.
The original counts/source/JSON are unchanged; this is the authoritative split.
390 extracted native-predicate vectors remain386fixed refusals/4positives.

This accepts actual admitted-composition dependency retention/once-only failure
and original-child retirement-before-owned-cleanup, complementing287 positive and
288 ordinary-token evidence. Same-agent review only. REQ263 remains partial for
the already documented same-digest different-image-file identity/binding mismatch
experiment; wrong digest287 is not that case. Do not add unsupported concurrent
method calls to a class whose contract requires one trusted operation thread.
Automatic writer/crash recovery is a separate missing production-owner obligation,
not an invented feature of this existing-only component. Trusted fixed service/
package/current-executing-image caller, installer initializer/IPC, fullVPN and MB4
remain pending. Next inspect original image-fixture ownership and add the smallest
independently owned image-identity replacement/refusal/restoration experiment;
no product change or test is justified merely to force a passing oracle.

Private executed task290-system-installed-runtime-audit.json SHA256 07051bb9dc91db44bd1599643c1596d69843c8146cc1e54fbf6bef8356650ee2; coordinator SHA256 06e2fc5e00cedfcfbc29ef6f42f15e8aa43085bdbb14f6fc846536e18144bf96; runner raw SHA256 3a6af5dd2f0f2041af46f701625e13b0a036916457c2c8b523cd0522c558c62b.


## TASK291 local image-identity build and ordinary rename probe

After290 actual retained-owner close uncertainty, the already documented missing
REQ263 experiment is equal-digest/bytes but different actual image-file identity.
Fresh291 keeps the normal child, all five existing-only cases and14 uninstrumented
product CPPs/reference28/current54 unchanged. Two extra private QA owners use the
same open/close/capture functions as the original cases. The mismatch case must
reach complete image/data/Release verification yet return13/refused1/no-record,
then known-close all resources; wrong digest earlier in287 is not equivalent.
After exact owned original namespace restoration, the second extra owner must
admit and match the original producer binding, then close known. All seven native
owners are preallocated in one homogeneous array; original five indices remain.
The controlled namespace experiment is not automatic crash/writer recovery.

The QA-only swap helper receives the original image-directory owner through its
original QA module and checks the actual old image ID against the original release
binding. It holds the original file across a no-replace handle-relative rename,
exclusively creates another abc file with the captured original SD, checks exact
new SD bytes and distinct IDs while both file references coexist, flushes exactly
three bytes and closes the write/delete creator before product read. Only after
known mismatch-owner close may it dispose the exact owned replacement, observe
relative name-not-found, rename the original back without overwriting any target,
check a new metadata reference against the original ID, and release its DELETE
reference so the restored positive reader can open. Restored metadata stays held
through the positive case. Any uncertain output, rename or close stops later
operations and retains the whole helper; no destructor cleanup/retry/adoption.
Five original helper handles and both SD allocations have once-only receipts.

The chosen primitive is one NtSetInformationFile FileRenameInformation10 call,
original file/RootDirectory capability, ReplaceIfExistsFALSE, bounded struct-plus-
name buffer, and exact return0/completion0. Pending/informational/incomplete output
is uncertainty; no Win32-then-native fallback or repeated operation exists. No
POSIX replacement, existing ACL change, privilege adjustment or path fallback is
used. The fixed simple leaf stays bounded; a direct character loop preserves the
old slash/colon rejection without a general lookup template. Microsoft describes
[the native rename structure](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)
and [the native set-information call](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/content/ntifs/nf-ntifs-ntsetinformationfile).
These references informed design; actual local behavior is separately observed.

Complete proof2936/version20 keeps all original2680 offsets and adds256: full24word
mismatch and restored tuples, two actual24byte file IDs, phase flags8191, forward/
restore errors0 and fixture-closes5. Native actor and independent canonical Base64
codec check every case word/phase flag, same-volume concurrent distinct IDs and
full before/after equality. No global opaque-ID/PID nonreuse or all-zero-ID ban is
invented. Native caller checks original-image identity against its own live
producer; external decoder is not a substitute production image authenticator.
Full modeled stream8562/maxline8053/event2415/Base643916 stay within original
16384/8192/4096 bounds. Both additional tuples require image hash1, RuntimeSD3 and
full crypto/read2/known retirement, preventing an early unrelated13 from passing.

Three earlier local strict builds configure0/build0 but fail the unchanged remote
actor/storage262144-byte cap before the builder's ordinary probe: yrbpey2f263680,
id2nzegh263168 and oimkw2j5262656. Original sources/logs/coordinator closures remain.
Sharing QA open/close/capture bodies with explicit noinline, one7-owner array,
bounded leaf loop and QA-only O1/Ob1 reduce size without removing assertions;
all14 original product CPPs keep Release defaults/bytes. Final wuy578vz actor173056
and storage262144 meet the original cap exactly; source/model changes must be
rebuilt and rechecked because there is no spare storage-image size margin.
No cap, warning level, product code or full-proof requirement was increased.

A separate local probe coordinator first refused before launch because its helper
mistakenly imposed the remote upload-image cap on the separate local-only test
executable. Only the helper was corrected; the probe is never in the remote11file
catalog. Its subsequent original id2nzegh ordinary Win32 probe exits1/outputsclosed
at the collision assertion before swap.begin, leaving its private root preserved.
The exact original collision return was not captured, so its cause remains
unverified; read-only observation finds collision-source abc and collision-target
xyz intact. No failed scope is retried, cleaned or relabeled successful. Buffer
minimums and diagnostics were corrected and the direct native implementation was
chosen before a new fresh cohort; later success does not prove the old cause.

Final original ordinary probe exits0 in0.075seconds, stderr empty/outputclosed.
It proves no-overwrite collision with independent source/target IDs unchanged,
two live distinct same-content files, original namespace/ID/abc/EOF restored,
five helper and nine control/probe handles closed once, and private SD freed.
Independent readback finds only the three intended retained files with original
abc/abc/xyz bytes. Those are deliberately retained local fixtures, not leftovers
claimed deleted. No probe-owned child/Job, remote SCM, fixed ProgramFiles root,
network or product InstalledRuntime path is executed by this ordinary test.
The earlier failed private scope remains separate; process exit is not rewritten
as native-close success or permission to adopt its namespace.

Seven source methods/363 negative models pass for original cases/SDs/counters,
all new tuple words/flags/volume-ID/before-after/frame/file/version boundaries.
Exact compiled installed_matches/proof_matches functions pass418 local vectors:
416fixed-field refusals/two positives, original configure/build/test0/outputsclosed.
These are source-only predicates, not actual SYSTEM acceptance. Pinned
MSVC14.36.32532/SDK22621/C++20/staticCRT/W4WX final configure0/build0, imports,
Ruff/format/clang-format and frozen54/28/current142-SDK96-package98 checks pass.
Same-agent review only. No remote actor/storage image is run in291.

Next292 must use these exact final native15/builder/codec bytes, approved285
runtime34/current7/55guards and original framed/memory-stdin coordinator, full2936
proof/54pins/outer2Jobs/nativeSCM-cleanup/poststate and old byte/time limits. No
raw192 fault-file dependency belongs to this image-substitution protocol; do not
copy290's fault adapter blindly. Actual SYSTEM full-binding refusal and restored
positive are still unverified. ParentREQ263 stayspartial; trusted production
caller/package/current-executing-image authority, initializer/IPC/durable recovery
and fullVPN/MB4 remain separate pending work. Every old accepted/failed/UNKNOWN
input remains immutable and no new server is required by this local correction.

Private task291-image-binding-build.json SHA256 ebe83c0c9aa88223ab30415030b265a0b36f33a21c0192815f057add15100aec; actor SHA256 ba32cfb7df6dd9274510fe155ce203d2f475d6deb10c8ff77340116d5e37eba9; storage SHA256 180b136506fadbe763e7353b0837cf4742d4813081155069d93df366e5094c43.


## TASK292 actual same-digest image identity binding accepted

One fresh original actual cohort25af91309ebe uses exact final291 wuy578vz native15/
codec/full2936-v20 and approved285 runtime34/current7/context. All14 uninstrumented
product CPPs/reference28/current54/source142/SDK96/package98 and every historical
accepted/failed/UNKNOWN input remain unchanged. Coordinator is the executed287
framed/memory-manifest path with only namespace291/fullproof2936 substitution;
four-argument codec and no raw192 fault file. Source gates6methods/264 negative
accounting/order/pin cases, exact source/native/protocol substitutions, Ruff/
format/PowerShell parse pass before the single actual launch. Frame36814/command
3325 and original actor15s/outer40s/byte-image-upload limits stay unchanged.

Actual original normal child/five existing-only cases pass. The extra case holds
its original file reference, no-replace renames it and exclusively creates a
sameabc/sameSHA256/three-byte replacement with the exact captured SD. Independently
observed concurrent old/new file IDs differ in the same volume. The runtime image
reader admits/hash-verifies the replacement, then the complete composition rejects
its mismatch against the original protected release binding: error13/outcome
refused1/native_unknown0/record0/closed1/close_error0. This reaches full context,
not an early wrong-digest/permission rejection: thread/process/group/directory/
imagehash each1; contextcloses2; Runtime SDqueries/frees3/3/statecrypto1/receipt
crypto1/datahandles2; Release SDqueries/frees2/2/crypto1/free1/read2/handles2/write0.
The original refused business result survives known close and terminal reentry.

Only after that reader closes known does the original helper dispose its exact
owned replacement, observe relative absence, restore the original object without
overwriting a target and verify a new original-ID metadata reference. The next
native owner admits the original producer binding with tuple0/admitted2/record1,
then known-closes all resources. Both complete24word tuples and two actual24byte
IDs are in the additive256 tail. Actual flags8191, forwarderror0/restoreerror0 and
fixturecloses5 validate all defined ownership/SD/flush/rename/restore/close stages.
Original references prove concurrent identity distinction; no arithmetic/global
opaque-ID or PID nonreuse assumption is used. This is controlled QA namespace
restoration, not automatic crash/writer recovery or production image provenance.

All original preflight/stage/ready/run/post5RPCs exit0/channelclosed; independent
admitted285 outside-before/outside-after2RPCs also0/channelclosed. Original local
coordinator0/closed/stderr empty. Canonical four-frame actor output, full2936byte
ready/done, strict actual service-SID rawSDs and independent file readback match.
Extra image tuples/IDs/flags are identical across phases; original cases/read2/
producer IDs and four112byte descriptor captures remain coupled. Two original
outer Jobs have successful raw48byte accounting total==known==2/active0/
terminated0 before known close; all54 pins close once in order afterward. Native
SCM/process/thread/child/owned object cleanup completes and independent fixed
image/data/protected root/service absence checks pass. Raw131events/50182bytes
SHA256 is
8b5df5c7f3212634ea67ef5e4b4807b8e5b9ba8dd0aee29d944361598549f503.
All55 admitted context hashes and outside environment/Python registry/association/
service-definition snapshots equal the original baseline. Old278/256/259/283
UNKNOWN,284failure,289/291 failed/pre-review builds and failed local291 Win32 scope
are untouched, not adopted, retried, cleaned or rewritten successful.

Bounded REQ263 coverage review leaves its original contract unchanged: native54
still matches276's all18 standalone CTests (including the disclosed historical
reparse1314 skip);275/276 cover ordinary/fresh/invalidSID/self-impersonation/context
and terminal no-files paths.287 proves actual SYSTEM positive/missingroot/wrong
digest/live binding/concurrently held-owner sharing refusal/known-close reopen.
288 proves ordinary process/thread token-close observation uncertainty.290 proves
admitted composition unknown Release close/retained dependencies/no retry and
original child/wholeJob retirement before owned cleanup.292 now supplies actual
same-digest different-image identity refusal and original-restored admission.
No unsupported simultaneous method calls are invented for a single trusted
operation-thread contract, and no more speculative faults are added just to delay
this existing-only component's closure. Original failures remain historical.

REQ263 is accepted only as the inactive privately owned existing-only composition.
The caller must still independently authenticate fixed service/package/current
executing image/release digest. The class still has no create/initialize/repair/
rollback/recovery authority, continuous ACL monitoring, writer-retirement proof
for later mutations, network permission, host/MSI/IPC linkage or vulnerability
clearance. These explicit original non-goals are not relabeled complete; REQ235/
214/223 production owner/initializer/authority/recovery, REQ10/11 and fullVPN/MB4
remain pending. Same-agent review only. The next existing obligation is the
separate trusted fresh-install initialization composition: inspect exact current
InstallerSession/disabled-service/image/state/receipt/Release caller and lifetime
contracts, freeze current54 before any native-context change, then plan the
smallest inactive component. Do not invent ProductCode/signing authority or a
public init mode; real MSI/package/caller/recovery acceptance stays separately
required. No additional test server is needed by this successful component run.

Private task292-system-installed-runtime-audit.json SHA256 bf8c8cb1aa31fe259eba8b39830cb73cd3d9a300e9da30d550943e28bdac4390; coordinator SHA256 3c4fcc61c96d4cf9681982903ac94e8ed01dc1bbec0fed9412cf40b5c5672516; runner raw SHA256 cdabd9eb94f489a7c6e485bddecfe8c7484af1d75c48e82cbfdccb3c11f7fd14.


## TASK293 inactive fresh-install composition: source checkpoint

Existing MB4/REQ235 now has an inactive `InstalledInitializer` component
(REQ267), separate from existing-only `InstalledRuntime`. It owns the MSI
context gate, original image/OS ancestors, exclusive fixed data directory,
state/installation/Release writers and actual descriptor allocations. No mutable
child or original handle escapes. This static library is not linked into the
service host or runtime; it is not an MSI entry point, installed package or
public initialization command.

The synchronous trusted caller supplies its real borrowed MSI session, original
exclusively created fixed disabled service, complete stable service SID and
independently authenticated release digest. Public CustomActionData/SID syntax,
SYSTEM and STOPPED/PID0 observations do not authenticate package/code or service
ownership, or prove old-writer retirement. Package/current executing-image
authentication and the original SCM owner's lifetime remain caller obligations;
no ProductCode/signing identity or public marker is invented as authority.

The existing native MSI scheduled/nonrollback/noncommit/primary-SYSTEM/no-thread-
impersonation checks precede all SCM/image/root operations. Read-only disabled
service configuration/security and STOPPED/PID0/controls0 observations precede
creation and repeat before publication; they are snapshots, not atomic locks.
A never-started service may retain error1077, so exit-code0 is not required.
The initializer does not require an enabled service SID in its own MSI token,
does not enable/start the service and does not change its configuration.

After those gates, the method constructs a strict protected selfrelative
SYSTEM-owner/group, plain two-Allow-ACE SYSTEM/service-SID descriptor in fixed
private buffers. Actual directory/state/installation file kind and SD are
admitted through original handles before child creation or commit. Release
performs its own actual-SD admission. Fixed MaskProxyOwner/state/installation/
release acquisition is exclusive create-only. Complete durable write/flush/
readback and live state/receipt/Release/image coupling precede publication;
record() rechecks original directory and live coupling and returns nothing
after refusal, close or uncertainty.

Business outcome/error and native/write uncertainty/close result are separate.
A failed commit after a write attempt retains the entire dependency graph;
unexpected native output or close failure stops retirement without retry.
Known close orders Release, receipt, state, file SDs, original data directory,
directory SD, data ancestors, image, then MSI token owner. Original SCM/MSI
borrows are never closed here. Known refusal may close known resources while
leaving an incomplete protected store; it never authorizes adoption, deletion,
rollback, repair or retry. No destructor cleanup, runtime create fallback,
networking, IPC or service activation was added. One trusted operation thread
with stable native inputs and unchanged context is required.

Source validation froze the original54 inputs/CMake/Git blobs before edits.
The context is now57: original53 non-CMake files remain byte-exact, three new
files plus additive CMake targets/test. Pinned MSVC14.36.32532/linker and
SDK10.0.22621.0, C++20/static CRT/W4WX build all19 standalone CTests successfully.
New real-native local test has nine cases: fresh zero-resource close, five
invalid complete SID forms, null/invalid service borrows, and actual MSI session0
refusal. It checks terminal no-reentry, no SCM/roots/image/data/crypto/writes or
publication and known idempotent close without consuming borrowed handles.
No mocked successful MSI/SYSTEM context substitutes for acceptance. Historical
storage/image reparse privilege1314 skips are disclosed and retained.

This is a partial source/build/local-refusal checkpoint. Actual scheduled MSI
positive initialization, durable readback/reopen, collision/uncertainty/retained
dependencies and original SCM/process/Job retirement require separate real
acceptance. Production caller/package authority, activation, IPC, writer-crash
recovery, CLI/VPN and full MB4 remain pending. Current57 must be explicitly
bound in new fixtures; prior54 QA guards remain historical and cannot silently
fall back to current sources. Root backend CMake, Python/Web/SDK/package inputs
and old failure/UNKNOWN contexts are unchanged. Same-agent review only.

Private build stage: windows-owner-task293-1ilsvbyi; original three configure/build/CTest command receipts exit0/outputs closed; final review SHA256 9d91351e3738806a32a3c6195a704ee1ebb83dabab1b2d15d31182422506e333.

The first byte-frozen build passed all19 tests. A comment-only CMake clarification triggered a second fresh snapshot; its three commands also passed, but its coordinator ended1 while exclusively creating an already-existing summary filename. The source/tests did not fail. The original records and both snapshots are preserved; the bounded artifact-name diagnosis is recorded separately. The future helper now writes stage-local summaries; no test was left running or unknown.


## TASK294 real MSI initializer fixture built; target acceptance pending

REQ267 now has a private build-only synchronous MSI custom-action fixture,
compiled against exact current native57 and16 unmodified product C++ translation
units/32 corresponding reference files. It is not a product package or public
initializer. A distinct exclusively created never-started QA service supplies
the original disabled SCM handle and OS-resolved service SID; the running actor
service cannot substitute. A separate actual InstallerSession gate precedes all
deferred fixture mutations. Immediate/commit branches require the actual product
MSI-context refusal before any SCM/image/root access. A format-only placeholder
SID is used only on these pre-MSI refusal paths; deferred initialization replaces
it with the actual fixed-name LookupAccountName result after exclusive service
creation. Neither public CustomActionData nor the QA package GUID is authority.

The deferred branch is built to create its own protected inert abc image, strict
disabled service and then invoke the real private InstalledInitializer. It must
capture the live full binding and original metadata IDs/actual SDs, observe known
component close/no-record/no-reentry, reject a second exclusive initializer with
183/no-fallback, and independently read back through generic StorageRuntime and
StorageRelease. Those readers are not full InstalledRuntime/service execution.
Original writer/reader known closure precedes exact ID/SD-matched metadata-to-
DELETE transitions, fixed owned object absence, bounded original SCM/query
reference closure/absence, image/ancestors/context/descriptor retirement. No
service start, asynchronous CA, rollback cleanup, close retry, external-host
ownership or killing shared Windows Installer services/CA hosts is implemented.
Unexpected outputs or failures preserve the whole original graph; a failed MSI
action without a complete receipt must remain UNKNOWN rather than imply cleanup.

The private phase is exactly960 bytes:40 DWORD observations,352 bytes containing
an opaque SHA256 commitment to the private canonical binding plus six original
IDs/known image digest+size/zero reservations, and four112-byte captured QA SDs.
The plaintext installation nonce is never sent to MSI messages/logs. Native code
compares complete original live records internally before hashing and wipes the
private encoded copy after known cleanup. The commitment is not authentication;
its32 nonzero one-byte variants deliberately remain structurally acceptable in
models, separate from506 actual model refusals. The112-byte projection is a
fixture capture expectation, not a new product SD policy. Current native57 and
old54/240 inputs remain byte-exact; prior guards cannot fall back silently.

Pinned MSVC14.36.32532/linker and SDK10.0.22621.0, C++20/staticCRT/W4WX build,
export inspection and local SDK package authoring/inspection pass. DLL194560
bytes and MSI217088 bytes fit the unchanged262144 caps. Four exact C exports are
checked. Three original zero-session calls return1603 while observations show
native error6/no SCM/files/data/crypto/publication, with the deferred QA gate
stopping before the product owner. Original DLL reference closes once after
these synchronous zero-resource calls. No local MSI installation or protected
store/service creation occurred. The valid package has no product publication
actions; all SDK authoring/inspection handles close. Six model methods pass,
refusing506 phase/lifetime/bounds/alias/reservation/SD/message/schema mutations;
two invalid SDK package variants account for209 explicitly closed handles in the
final model run. Formatting/lint pass after explicit import/check=False/regex-
name corrections; normalized AST review proves these post-build driver edits
are equivalent. Exact executed builder and native inputs remain archived.

The first build's three native commands passed but its1651200-byte DLL was
refused before loading, package generation or target use. Eight statically
embedded nonzero-initialized complete graphs caused the size overhead. The new
fixture preallocates its complete heap graph before native outputs and retains
it, preserving the same ownership/no-retry contract and all product code/caps.
The first stage remains untouched; the second original coordinator exits0 with
all three commands0/outputs closed. Initial weak plan-evidence text and four lint
findings were corrected before acceptance; no policy/assertion was weakened.

This is a partial source/build/SDK-negative checkpoint only. Actual SYSTEM
scheduled MSI positive/collision/readback/cleanup, causal callback completion,
original client/SCM/process/Job retirement and outside-state checks still require
a separately reviewed fresh target coordinator. Write/close uncertainty,
crash/recovery, production caller/package/current-image authority, activation,
IPC, CLI/VPN and full MB4 remain pending. Previous failures/UNKNOWN and the19
product CTests (including disclosed1314 skips) remain historical unchanged
evidence; product tests were not rerun for this QA-only source task. Same-agent
review only. The existing new Windows context is available; no new test server
is required for the next preparation step.

Private task294-initializer-msi-build.json SHA256 e7c0218e29aaa30122e03bde7184870d056cbec77357cab35e9e03d8db47b7d5; DLL SHA256 58c1800a06fe3fed6ea44a7f3d4aacc26f4caeaf05c19f036c0dbd9f27d32688; MSI SHA256 437a86c80e0c9918a6684742363bf2d041730ff81114743c4c9d8b828c4e7fed; final review SHA256 60b6536acb46bcb8d19b6c05d35638e89990ffd85dd7db985565878398313fd7.


## TASK295 partial: native MSI succeeded, CRT framing rejected

One actual fresh cohort task295-msi-b00564656eaa uses the frozen294 DLL/package
and exact current native57. A new small enabled-admin client calls the real
per-machine MSI; it does not pretend its own process is SYSTEM. The actual
deferred NoImpersonate action still passes the native SYSTEM/no-thread gate.
Client has only the unchanged StorageObject helper; original16 product C++ DLL
inputs and all57 source inputs remain unchanged. Client159232 and local pure
predicate executable122368 bytes fit the unchanged262144 caps. Source7 SDK and
runtime34 match the approved285 archive byte-for-byte.

An explicit QA-only process derivative changes five named policy/doc spans:
Job limits0 before resume, read-only original-HANDLE/process and actual
total==known/active0/terminated0/member-empty pre-close checks, natural-only
drain, and once-only close. Every other source byte is restored/compared to the
original SDK; no termination API is called. This variation is not product SDK
acceptance and does not claim ownership of shared Installer services/CA hosts.
Native callback parses serialized960-byte phase facts/SDs through bounded pure
byte checks, never native SID/SD APIs on unchecked wire memory. Full original
records remain privately compared in294, with no plaintext nonce in MSI output.

Local pinned native build, formatting/lint, PowerShell syntax/generated-worker
tests pass.529 actual compiled predicate vectors match the independent Python
decoder:493 refuse,36 accept (including32 explicitly opaque commitment variants).
Four native bounded-input reader refusals pass.104 client-frame/context mutants,
seven isolated unit Job-guard refusals and21 event policy/accounting/identity/
pin mutants pass. Initial signed/unsigned optional comparison warning stopped
the first build under unchanged W4WX; unsigned constants fix it in a fresh
snapshot. Initial model default/hand-counted-length and event index payload
issues were corrected before target execution; no assertion or cap was relaxed.

Actual ordinary admin/SID metadata and two no-kill Jobs are observed. Original
client PID8964/birth134420530179115312 and exact original image come from its
live original HANDLE; no saved PID is reopened. Client EOF/exit0 and each raw48
Job record show total==known==2/active0/terminated0; native membership headers
are assigned0/listed0, returned length8, and limits queries return144/flags0.
Both complete original SDK graphs close known, naturally, with job_terminated
false while all54 input pins are still held. Shared Installer hosts remain
unowned and are not killed or claimed retired.

The native real MSI result is0; product state remains UNKNOWN before/after,
three ordered phase records are complete, callback/UI/package/SID references
retire. Independent diagnostic decoding of the ORIGINAL binary3016-byte proof
matches all strict immediate/deferred/commit words and actual SDs. Actual
initializer succeeds, publishes the live full binding, closes known, refuses
second exclusive creation183 with no fallback, independently reads back through
generic Runtime/Release and completes all recorded ID/SD-owned object/service/
image/ancestor/context cleanup. These are observed normal component facts,
not full execution acceptance, production authority or crash-writer retirement.

The actual native frame is6064 bytes and ends CRLF. Source main uses narrow C
stdio in Windows text mode: fputs newline is translated to CRLF, but the frozen
Python protocol requires one LF. The strict decoder raises ValueError after
the native group closes. Original target worker exits1, local coordinator exits1
and closes, no accepted audit is written. Worker retains all54 pins without
EXPLICIT close receipts and reports pins_closed0/native_safefalse; this original
failed result is preserved. Do not rewrite it successful, normalize its captured
bytes, adopt its old pins, retry close, clean or reuse its private stage.

A separate real invocation of the exact OLD client on the development path
reproduces the CRT CRLF, with native prefix/admin refusal before installation
and facts.ran0; its original process/outputs close. This is a real writer
regression, not another MSI attempt or mock positive. The failure is in the QA
wire emitter; a product initialization defect is not established.

Four of the five original target RPCs exit0/closed; run exits1/closed. Failure-
post independently confirms fixed MaskProxy/MaskProxyOwner and own QA service
absent and all55 protected hashes equal. A subsequent separate read-only285
comparison exits0/closed and confirms all55 hashes plus outside environment,
registry, association and service definitions equal. This does not rerun MSI
or clean native resources. Both original owned Jobs and native normal CA resource
closure are positively observed, so fixed data/service namespace reuse in a NEW
exclusive scope has evidence; the failed private cohort/pin-close uncertainty
remains historical and protected. No additional Windows server is needed.

Next correct the native emitter to binary stdout BEFORE any MSI action, preserving
the strict LF contract, old294 package, original295 failed source/images/proof
and all limits. Add a real no-install native-main emission regression (a Python
model alone missed CRT translation), then perform a separately gated fresh
cohort. No full REQ267/MB4, uncertainty/recovery, production caller/package trust,
activation/IPC/CLI/VPN or vulnerability clearance is claimed. Same-agent review.

Private raw client output SHA256 aa29eab62d6dc18b6fe9e392c9bae6843478a06b0be2fdae94e72d8aae8f97e5; raw events SHA256 fe1e1f34fc904dedd5e05035d76d3a1dc4fbbd931bd55d7c67cb0092115d3adb; bounded diagnosis SHA256 f84333457c89d34dfb50059a9fd899043bfa93b3c85b16c7db67253165f7f70f; exact frozen old main remains at task295-native-jd_gd155.


## TASK296 strict LF emitter and normal MSI acceptance

Corrected the private QA native emitter at its source: checked stdout binary
mode before execute/MSI. Strict single-LF decoder, 3016-byte protocol, all caps,
frozen295 client/predicate/no-kill profile and original294 DLL/package stay
unchanged. Old295 CRLF failure and its private pin-close uncertainty remain
historical/protected; this does not convert the old run to accepted.

Pinned MSVC14.36/SDK22621 W4WX builds pass. New client160256 and predicate122368
bytes fit262144. Actual original local old/new processes both refuse740 before
MSI (ran0, EOF/exit observed): old6066-byte CRLF is rejected; new6065-byte LF
is accepted only as a diagnostic frame. This is real CRT evidence, not a Python
writer simulation or positive installer test. New coordinator is exact source
projection plus import sorting; target RUNNER and PowerShell remain byte-exact.
The first lint check found rename-induced import order; sorted imports and
subsequent lint/format/native-format/generated-worker4 tests/PS parser pass.

Fresh actual cohort task296-msi-985d2ae3598a on the existing authorized Windows
host completes normally. Original admin client PID12692/birth134420546606570714
and image are observed from its original HANDLE. MSI returns0; strict6063-byte
LF frame decodes all three immediate/deferred/commit phase records. Actual
NoImpersonate deferred SYSTEM gate, fresh initializer/full live binding/known
close, second creation183 refusal, independent existing-only Runtime/Release
readback and recorded owned resource cleanup all pass. Product state remains
UNKNOWN before/after; original callback/UI/package/SID references close.

Both original no-kill Jobs retire naturally: raw flags0, accounting total==known
with active0/terminated0, independent assigned0/listed0 membership headers,
known once-only complete graph close and job_terminated false. All54 pins close
in order after both Jobs;130 events/23669 bytes have SHA256
 a4da3324b68210c152679b4af430dadb8d2360998e0fc3ec8995b14dac9b1235.
All five original RPC channels exit0/closed; original local coordinator exits0,
stdout/stderr close. Fixed owned roots/service are absent;55 protected hashes
and outside environment/registry/association/service definitions remain equal.
Shared Windows Installer hosts are unowned and are not killed or claimed retired.

This closes only normal-path frame correction and execution acceptance. All57
product inputs, source7/runtime34, old294/295 sources and raw failures remain
byte-exact. Inactive production initializer still has no production caller or
activation/IPC authority. REQ267 write/close uncertainty, crash recovery, package
trust and full MB4 CLI/UI/VPN acceptance remain pending. Same-agent review.


## TASK297 durable initializer issuer-close regression

Added installed_initializer_fault_test and its isolated issuer fixture TU to
standalone Windows CTest. The test compiles unchanged installer_session.cpp
with three test-only API substitutions: public MSI property/mode responses and
CloseHandle reporting. Actual OpenThreadToken/OpenProcessToken/user-SID checks
and original native CloseHandle remain real. Independent actual primary-token
observation must be nonSYSTEM/no thread token; actual SYSTEM skips77 before
fixture execution and is explicitly registered as a CTest skip. No fake SYSTEM
identity, real MSI fault acceptance or production injection hook is introduced.

Two complete owners test known close versus uncertainty after actual nonSYSTEM
ACCESS_DENIED refusal. The known original process-token handle closes once.
Selected fault delegates the actual successful close once, then reports FALSE/
ERROR_GEN_FAILURE; parent preserves business refusal5, native_unknown true,
closed false, generic close_error13 and no published record. Repeated close and
initialize calls do not retry the native handle or query MSI again. All SCM,
filesystem/image, crypto/write and release-acquisition counters stay zero.
Complete owner graphs survive through original test process exit on failure;
there is no attempt to clean or retry an uncertain recorded handle.

Pinned MSVC14.36/SDK22621 W4WX/staticCRT final snapshot81ae5tas configures/builds
and runs all20 CTests with original command EOF/exit0 observed. New two-case
fixture passes unskipped with two actual delegated closes. Existing two reparse
fixtures still disclose1314 skips; they are not new platform successes. First
snapshotnm0xui7d build refuses C4389: the new conditional expected-error value
was signed. Explicit DWORD expected value fixes the test without relaxing the
assertion or warnings. Original failed snapshot/log remains preserved.

Native import inspection confirms the fixture test has real CloseHandle but no
MSI DLL dependency, while original initializer test retains msi.dll. MSI imports
use ordinals: an initial review incorrectly expected named MsiGetPropertyW in
imports, then corrected that inspection to compare actual DLL dependencies.
Runtime case5 versus original invalid-MSI6 also confirms the explicit phase
fixture is selected. Only this test target compiles the substitution TU.

All original56 non-CMake native inputs and historical294-296 sources/proofs
remain byte-exact. CMake adds only the test, giving native59 and tracked535.
The old57 manifests remain historical and correctly reject a changed source
context; do not fall back to old runtime/source guards. Root backend build,
product SDK/package and remote hosts are unchanged. This is last issuer-close
propagation under an explicit fixture, not initialized-store write/flush/earlier
close retention, actual MSI faults, concurrency, crash recovery, authenticated
production caller, activation/IPC or full MB4/VPN acceptance. Same-agent review.

Run after the documented standalone native configure/build:
`ctest --test-dir build/windows-owner -C Release -R "^installed_initializer_fault$" --output-on-failure -V`.


## TASK298 unexpected token output stays retained

Extended only the two297 test TUs. A fourth explicit test-only substitution
calls real OpenProcessToken once, then reports FALSE/ERROR_GEN_FAILURE while
preserving its actual non-null original token output. This is a contradictory
status injection, not an observed Windows API defect or real MSI/SYSTEM fault.
Actual primary nonSYSTEM/no-thread-token prerequisite, native allocations and
identity checks, original normal and delegated-close-failure cases remain.

Third/final owner refuses31 before any SCM/filesystem/image/crypto/write. Parent
native_unknown is true, write_unknown false, closed false, close_error MAXDWORD,
record absent and issuer closed tokens0. Repeated close/initialize do not call
native CloseHandle, allocate again or query phase/property again. Read-only
GetHandleInformation on the same actual original output succeeds before and
after these refusals. No PID/name reopen or unknown-output adoption/close/reset
occurs. Complete owner graphs and original output remain referenced through
original test process exit. CTest observes natural test exit0/EOF; kernel process
lifetime retirement is distinct from application-level known close.

Pinned MSVC14.36/SDK22621 W4WX/staticCRT snapshotz8zqje0v configures/builds and
passes all20 native CTests with three original commands exit0/output closed.
New three-case fixture passes unskipped: two delegated actual token closes plus
one retained live unknown output before/after refusal. Existing two reparse
1314 fixture skips stay disclosed. Native format/import inspection and exact
source/history checks pass. Product implementation, CMake and57 other native
inputs remain byte-exact; native59/tracked535 remain the current context.
Old297/294-296 snapshots/proofs/failures stay historical/protected.

This closes only the durable unexpected issuer-output propagation case. It does
not prove initialized-store write/flush/earlier-close uncertainty, actual MSI
faults/concurrency/crash recovery, production caller/package trust/activation/
IPC/CLI/VPN or full MB4. Source fixtures are not substituted for those remaining
acceptance obligations. Same-agent review. The existing documented
`installed_initializer_fault` CTest command now runs all three local cases.


## TASK299 partial metadata lifetime experiment

A local ordinary-user probe links only unchanged StorageRoot/StorageObject/
StorageCreate primitives from current native59. A fresh private directory lies
under its new local build, not Program Files or a remote host. Its original
suspended child is assigned an active1/no-kill Job before resume, with explicit
three-handle inheritance and original image/token/PID/birth checks. Child uses
real owner-directory and share0 State creation, writes/flushesabc and retains
creator handles through natural process exit. No SYSTEM/MSI identity is faked.

First build3cat9xlp refuses C4324 due explicit alignment padding. A naturally
aligned uintptr_t array preserves4096-byte attribute storage without disabling
W4WX. Next built probez29aiqxw returns1 but has only generic native diagnostics;
original Python coordinator records native PID30408/exit1/output EOF. Local
owned-812bd2786b74 remains protected with missing original-child/Job receipts.
Do not infer retirement or cleanup from elapsed time, saved PID or absence.

Added source-location and original-HANDLE-only bounded failure diagnostics,
preserving old sources/images/captures and never reusing the old scope. Fresh
w4utohkc native build succeeds; original parent25404 exits1/output EOF in3.13s.
Failure is line359 in the archived executed source: the combined guard checks
TotalProcesses1/TotalTerminatedProcesses0 and membership consistency. Actual
raw field values were not saved before the assertion. We cannot identify which
clause failed, claim a specific counter value, change1 to2, drop limits or claim
whole-Job retirement. Last Win32 error87 is stale diagnostic state, not a proven
cause. SDK counters or another previously accepted fixture do not fill this gap.

The original execution reached and passed live child PID16744/birth checks,
metadata-only SHARE_ALL opens for owner/state, actual original IDs and two
native SD observations/frees. Data-read and DELETE requests both return exact
STATUS_SHARING_VIOLATION with no handle. The child then acknowledges and original
process/thread exit0/once-close checks succeed before the failing Job guard.
Thus separate metadata-only FileObjects can be held while this real share0
creator lives. That is bounded local sharing evidence, not full lifetime or
cleanup acceptance. Both metadata pins have0 explicit closes and dispositions0;
whole Job remains UNKNOWN and owned-5b04dbd48494 is protected. No old context
is adopted, deleted or reused; no termination API or remote operation occurs.

Protocol negative-vector replay is NOT executed: native failure correctly stops
before positive-frame decoding. Lint/native formatting/pinned compilation pass;
full normal local lifetime/Job/cleanup acceptance does not. All59 product inputs
and old294-298 evidence remain unchanged. Original active tests have exited or
have bounded recorded UNKNOWN; no PID-based process takeover is authorized.

Next use a new scope with completion-port association before any process joins,
record complete raw flags/accounting/membership and native notification IDs
before assertions, then derive known-process counts from actual owned Job
observations. Keep active1/no-kill policy and strict retirement/cleanup gates;
limit/unknown events must remain failures. Numeric notification IDs are not
permission to reopen or control a process. No further privileged initializer
fault run until this diagnostic gap is resolved.

Microsoft documents cumulative associations and limit-related accounting;
those semantics do not identify this run's missing raw values. See
[JOBOBJECT_BASIC_ACCOUNTING_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information).
Actual SYSTEM/MSI write/flush/early-close/concurrency/crash/recovery, production
caller and full MB4 remain pending. Same-agent review; partial checkpoint only.


## TASK300 original Job diagnostic evidence

New local diagnostic-only scopej41hptte links the same three primitives/current59.
All299 sources,219 historical build/source/image/raw/diagnosis files and older
294-298 inputs remain byte-exact. Original299 scopes remain protected, with no
reuse/cleanup or saved-PID adoption. Completion port is associated with the fresh
unnamed Job before assignment; fixed16 records and16 diagnostic PID capacity do
not increase active-process limit1. No port is inherited or user-posted by the
probe. Public key1 is a context tag, not an authentication credential; source/
original native port provenance and local same-user trust remain necessary.

Four fixed360-byte snapshots retain actual API success/errors,144-byte limits,
48-byte accounting and native membership return length/data. Zero-filled buffer
tail is explicitly not returned PID data. A prior-query-failure bit and first
non-timeout port error cannot be overwritten by later successes. Preassignment,
suspended, live metadata and post-original-child-H-close observations occur
before policy predicates. Separate explicit80-byte child proof remains unchanged
except fresh magic; original child body is byte-exact to299. No numeric PID is
opened; no SetFileInformationByHandle or termination call remains in this probe.
It always reports execution_accepted false, pins_closed0 and dispositions0.

Pinned MSVC14.36/SDK22621 W4WX/staticCRT/nativeformat/Ruff pass. New180736-byte
imageSHA bc317c8a01f057c7c79d8c51c8475db4490015314769473f376aa9bacf656183
fits unchanged262144 cap. Original native parent32128 exits0/output EOF in0.22s:
this is successful diagnostic capture, not accepted execution or cleanup. Raw
single-LF frame3534 bytes has SHA256
8fc1eec078ef2fb437595f07c876f70c513149ce70c55d642ecfdc614f9df40d.
Independent parser recomputes old_guard false and verifies32 canonical/type/
length/proof/policy/context negative vectors. Max16-record frame stays<=4096.

Actual snapshot rows (total,active,limit-terminated,assigned/listed) are:

| Observation | Values | Native membership bytes |
| --- | --- | --- |
| Fresh before assignment | 0,0,0,0/0 | 8 |
| Original child suspended | 1,1,0,1/1 | 16 |
| Live metadata held | 2,2,0,2/2 | 24 |
| Original child/thread0 and known H closes completed | 2,0,0,0/0 | 8 |

All12 snapshot query results succeed/error0. Flags remain8/active limit1 and no
kill/breakaway bits. Original child PID33128 is checked through original process
HANDLE/image/token/birth. Port notifications are NEW33128, NEW18736, EXIT33128,
EXIT18736, ACTIVE_PROCESS_ZERO. No limit/abnormal notification is observed;
last poll ends WAIT_TIMEOUT258 without overflow or prior query failure. The
second member's executable/creation authority is unknown: numeric18736 is only
a captured diagnostic identifier, never permission to reopen or control it.
EXIT messages and limit-terminated0 are not universal proof against external
termination. Our probe calls no termination API and independently observes the
whole original Job empty. This cannot rewrite older299 missing raw evidence.

New raw evidence shows the old total==1 assumption fails in this cohort: it
observes a second associated member even with configured limit1. Do not change
expected count to2 or present the limit as a universal one-member guarantee.
No metadata/port/Job/image/root cleanup is claimed. The diagnostic intentionally
retains its graph through original parent exit and preserves its private scope;
old299 UNKNOWN remains separate. No real SYSTEM/MSI or production mutation.

The child uses only its explicitly inherited parent/output/ack handles. An
obvious smaller next experiment than adding general peer-identity management is
an explicit console-detached child, keeping strict total1/no-kill/active1 and all
original lifetime/metadata/deletion gates. Microsoft distinguishes hidden console
launch from DETACHED_PROCESS; that documents the launch semantics, not the
identity of historical18736. See [process creation flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags).
Next run a separately gated fresh local fixture with DETACHED_PROCESS and restore
cleanup only after every strict original-child/Job condition passes. If peers
remain, investigate live original Job-member identity without saved-PID adoption.
Product SDK/core launch policy is not changed by this QA experiment.

AuditSHA 2b49c48335fbf1356f517466934b3e11ee10943f1272011252be276c655b7173.
Actual SYSTEM/MSI initializer write/flush/earlier-close faults/concurrency/crash/
recovery/productioncaller/fullMB4 remain pending. Same-agent partial checkpoint.


## TASK301 strict detached writer lifetime and cleanup

Fresh ordinary local scopeujtxgm2q removes only the child console dependency:
CreateProcessW receives EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|
DETACHED_PROCESS (reported524300/0x8000c), with the same explicit three inherited
root/output/ack handles and preassignment Job. The child uses no console APIs;
its body is byte-exact to300, apart from the fresh outer proof magic. No product
SDK launch policy changes and no identity claim about historical18736 follows.
Microsoft documents [the console-detached flag](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags);
this experiment additionally observes the actual resulting native Job.

Active-process limit1, flags8/no-kill/no-breakaway, total1/limit-terminated0 and
all original child-H/thread/Job checks remain strict. Port association precedes
CreateProcess. Snapshot tuples(total,active,limit-terminated,assigned/listed)
are0,0,0,0/0;1,1,0,1/1;1,1,0,1/1;1,0,0,0/0. All12 native queries succeed with
error0/no prior failures. Returned membership bytes8/16/16/8 contain only the
original child25512 while suspended/live. Notifications are exactly NEW25512,
EXIT25512, ACTIVE_PROCESS_ZERO; no second member, limit, abnormal or overflow
message is observed. Independent parser recomputes the unchanged old_guard true.
This fixes this pipe-only QA lifecycle without accepting a counter2 exception.

Real owner-directory/State primitives create inside a fresh local ordinary
fixture root, not Program Files. Child writes/flushesabc, then retains creator
handles through original process exit. Parent's separate metadata-only SHARE_ALL
opens are admitted while share0 State is live, matching originalIDs and actual
SDs; data-read and DELETE requests both refuse STATUS_SHARING_VIOLATION. Original
child image/token/PID/birth/thread0 and known original-H closes precede complete
Job empty/strict port gates. Only then do two actual post-SD observations match
byte-for-byte and new DELETE handles match the live metadata identities.

One disposition each removes State, owner directory and the newly owned fixture
root. Two metadata pins close explicitly; all14 parent slots, four parent SD
allocations, original process/thread references, attribute list, Job/port and
image pin close known once. Child graph retirement by process exit remains
distinct from application-level close. Native and Python checks confirm the
fixture absent. Old299 and diagnostic300 directories remain protected and are
never cleaned/reused or justified by this different cohort's retirement.

Pinned MSVC14.36/SDK22621 C++20 W4WX/staticCRT build, native format/Ruff and46
independent canonical/type/length/proof/policy/account/member/notification negative
vectors pass. Original parent21252 exits0/output EOF in0.15s; image185344 bytes
SHA c0e6092c093a1df1e6b6be8e0d57b7119af5996d2ce88a93f768d0140a9a0af1
fits262144. Raw strictLF frame3520 bytes SHA
719253694fb3e14513f5f6396ace81df94a28ab4074830d3dedb5988264fe7f0;
auditSHA44fcc10a76dc33a8b51061e7857ef17236475e6755e0c724a1f95ece87a946e0.
No frame/image/time or process limit was increased. Precision correction:300
role evidence's4068-byte nominal maximum assumes successful timeout258; allowing
the largest DWORD error and false completeness yields4076, still within4096.

All59 product inputs,219 frozen299 files and75 frozen300 files remain byte-exact.
No root/backend/Python SDK/package or remote host change. Acceptance is limited
to ordinary local primitive sharing/original-writer lifetime/owned cleanup. It
is not actual SYSTEM initializer write/flush/earlier-close fault, genuine MSI
fault/concurrency/crash recovery or production caller/activation/IPC/fullMB4.
Next use this verified lifecycle when designing the separately scoped owned
SYSTEM initializer fault producer; keep real MSI authority distinct from any
explicit public-phase fixture. Same-agent review, scoped component acceptance.


## TASK302 MSI host observer build and local refusals

This private QA prerequisite observes the lifetime of an original genuine MSI
host before an uncertain initializer write is attempted. It changes no product
source. The DLL uses the unchanged InstallerSession gate before any file or
child output. A proposed detached SYSTEM helper receives only an original host
read/query/synchronize handle and an output pipe, with a bounded five-second
wait. The native client must exit before the outer worker can establish host
retirement. Actual remote invocation has not run in this task.

Source review found I-302-1: the first design tried to duplicate an I/O completion
port into another process. Microsoft explicitly says this is unsupported, even
when DuplicateHandle appears to succeed; see
[DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
and [I/O completion ports](https://learn.microsoft.com/en-us/windows/win32/fileio/i-o-completion-ports).
All 112 frozen v1 source/build/capture files remain unchanged. No target ran v1.
Version 2 removes this mechanism and transfers five read-only capabilities:
process, thread, Job query, pipe read and original host query/synchronize.
The capsule remains 128 bytes, with version 2 and an eight-byte zero spare;
old version and nonzero spare values are rejected.

The unnamed Job retains active-process limit 1 without kill-on-close or
breakaway. Source checks require initial total/active 0/0 and suspended 1/1,
with zero limit terminations and the exact original child membership. Future
receiver acceptance must independently query these native facts before ACK,
then observe original process/thread signaling, total 1/active 0/terminated 0,
empty membership and pipe EOF. There is no expected-count-2 exception. The
original SDK completion port stays within its creating process.

The sender verifies the live receiver's birth, approved Python path/hash/file
identity and native user SID before duplication. Target-local integers are
never used as local handles by the sender/client. No token, termination,
write or Job-set capabilities are transferred. A bounded client USER-message
ACK must follow receiver admission before ResumeThread. Pre-resume failure
may cancel only the original fully verified, still-suspended owned helper;
the shared MSI host is never terminated. Unknown outputs/close results retain
their graph. This cancellation and all actual cross-process handoff remain
unrun. The current parent diagnostic does not expose every post-gate failure;
review this before real-target diagnostics are claimed complete.

Fresh build task302-native-2urcy5u8 passes ten original build/check commands,
including pinned MSVC 14.36/SDK 22621, C++20/static CRT/W4WX, native format and
Ruff. Helper/DLL/client sizes are 152576/146944/164352 bytes; MSI is 167936,
all below the unchanged 262144-byte cap. Package construction closes 66 SDK
handles; the accepted inspection closes 50. Missing-no-impersonate and
publication variants are rejected. Package tables are the frozen TASK294 AST
projection with QA302 metadata, without RegisterProduct/Publish/file payloads.
The formatting-only failed stage task302-native-4v_mv89i is preserved.

Actual local DLL load calls three invalid MSI-zero exports: each returns 1603,
with observed gate errors 6/6/6 and zero file/child calls; the original DLL is
freed once successfully. Original helper PID14864 exits 5 and native client
PID34936 exits 740, with observed output EOF; neither reaches MSI or intent
creation in this ordinary non-SYSTEM/non-admin environment. The five synthetic
positive records and 74 wire/context negative vectors are fixture-only,
including old version, spare, receiver binding and timeout-not-retirement.
They do not establish native SYSTEM or successful handoff.

All 59 product inputs and historical 299/300/301/v1 evidence remain byte-exact.
No remote host, Program Files, service, state store, DPAPI, VPN or SDK change.
Time/frame/image/context limits are unchanged. This is a source/build checkpoint
with actual local refusal evidence, not real MSI-host retirement acceptance.
Next gate a fresh read-only run on the already authorized Windows test host;
keep ACK/handoff/cancellation/host timing failures bounded and protected.
REQ267 write/flush/earlier-close faults, concurrency/crash recovery, production
caller/activation/IPC and full MB4 remain open. Same-agent review only.


## TASK303 preflight refused changed OS context

The private controller/receiver for the frozen TASK302v2 images was implemented
and locally checked. The generated worker performs native original-handle
process/thread/host binding and SYSTEM token queries, pipe/Job queries, ACK
before resume, original-H waits, typed 96-byte observation and strict Job
retirement before input pins. These receiver branches remain source-only:
the actual remote run never reached upload, worker or native MSI execution.

Local Ruff/format/generated-worker compile pass. There are 74 frozen protocol
negative vectors and 19 independent event-audit counterexamples. The original
local self-process native query and unadmitted-close-before-API refusal pass;
neither is SYSTEM or MSI proof. Explicit12-file payload is631790 bytes, below
unchanged1MiB; the additional file is helper.exe and expected input pins55.
Pretarget original command PIDs28536/784/35740 each exit0/outputEOF. Product59,
SDK and all302v1/v2/299-301 inputs remain byte-exact.

Original controller7744 exits1/outputEOF. Its first original protected-context
RPC exits1/channelclosed in7.30s: the frozen admission requires Windows build
26100 and throws Explicit new OS context. No calling marker/audit exists, no
upload or native helper/MSI starts. The attempted cohort is preserved locally.
The failure-post read-only RPC exits0/channelclosed and its55 original protected
hashes exactly equal the accepted285 baseline. The independent full outside
definitions check did not complete, so this is not an accepted environment.

I-303-1 is a confirmed controller diagnostic bug: failure before baseline
assignment referenced before and raised UnboundLocalError, while preserving the
original preflight error as the cause. The current source initializes the
baseline explicitly; failure_guard records unavailable baseline as unknown,
compares equal baselines, and rejects changed inputs. All three regression
branches pass. Original executed source, traceback and pretarget receipt are
unchanged. The corrected controller was not rerun remotely, and the original
cohort cannot be reused.

Separate read-only OS diagnosis33160 exits0/outputEOF; its original RPC exits0
with channel closed. It observes Windows11 Pro64, build26300/version10.0.26300,
64-bit PowerShell, the same accepted account SID digest and absent new remote
stage. The prior diagnosis37596 exits1/outputEOF because its generated path was
incorrectly escaped; those original script/error receipts are preserved, and
the corrected diagnostic uses forward slashes. Nothing is inferred about the
reason for the OS-version change or physical machine identity.

I-303-2 records that current26300 does not match historical26100 acceptance.
Do not replace that historical version assertion or rename it a pass. The same
authorized host can undergo a new explicit26300 context admission with original
host key/SID/runtime/source55/privateACL/outside checks. No additional server is
needed for that step; no old UNKNOWN directory is cleaned, reused or retired.
Only after that scoped evidence can a fresh gated trueMSI observation run.

TASK303 is partial/preflight-refused, not host-retirement acceptance. Actual
USER handoff/receiver admission/SYSTEM helper/host timeout/cancellation remain
unrun. No ProgramFiles, service, data store, DPAPI or VPN operation occurred.
REQ267 faults/concurrency/crash recovery/production caller/fullMB4 remain open.
Same-agent review; all time/frame/image/process limits are retained.


## TASK304 current context admission remains partial

An explicit26300 profile preserves the original26100 script and changes only
its one entry-version literal, adding current OS/SID metadata. Other predicates
remain byte-exact. The controller frames only readonly post mode; no bootstrap,
extract, upload, native worker/helper/MSI, SCM or store operation is performed.
Ruff/format, exact projection,72 context negative vectors and bounded framing
pass. Original local check PIDs36788/35976/20980 exit0/outputEOF.

Original admission coordinator8696 exits1/outputEOF. Its before RPC exits1 with
channel closed in5.955s at Outside system definitions changed; no after snapshot
runs and no accepted304 audit exists. Original source/calling/profile/frame/error
receipts remain preserved. Source control reaches this check after the readonly
file/ACL/hash checks, but there is no accepted native304 hash/outside receipt.
The separately observed303 failure-post55 equality remains historical evidence.

I-304-1 identifies a planning/model omission: outside itself contains
windows_build. Changing only the entry version leaves a necessarily different
historical outside baseline. Initial synthetic positive data also combined new
26300 metadata with old26100 outside. Current validation now requires these
native fields to agree; an explicit old26100/new26300 counterexample is rejected.
The positive model is now a consistent synthetic current baseline, not an
admission or rewrite of the real historical snapshot. Format/Ruff and all72
existing negative vectors plus that added regression pass after the fix.
The fixed controller is not rerun remotely and cannot manufacture a pass.

Bounded diagnostic15332 exits0/outputEOF, original readonly RPC0/channelclosed
in3.866s. It executes only original Hash/Registry/Outside function projections,
with stdin framing and unchanged command8192/frame65536 bounds. Compared with
the old baseline, exactly three summary keys differ: windows_build26100 to26300,
service_count274 to252 and service_definitions_sha256. All other outside summary
fields match, including account, PATH/PATHEXT, Python registry/uninstall,
associations, OpenVPN process count, TAP image and coordination existence.
This does not identify which services changed or prove why. Old snapshots hold
a digest/count, not the old raw service list, so do not infer a22-service diff.
The first diagnostic31352 exits1/outputEOF with command line too long before
PowerShell execution; preserve its receipts. The framed successor is a separate
readonly diagnosis, never a second context admission or native test.

I-304-2 records the actual service-summary variance. Current26300 cannot be
accepted as equal to historical26100. No old assertion, baseline file, protected
directory or service is changed or cleaned. All59 product inputs, SDK and frozen
299-303 source/captures remain byte-exact. OS metadata/digest equality is not
vulnerability clearance, physical-device proof or client acceptance.

Next inspect the bounded current native service inventory read-only and form a
separate explicit current-context decision with its variance documented. Keep
the old baseline immutable, require exact current snapshots to remain stable,
and compare every unaffected field; do not silently ignore the service digest.
No new server is required merely to inspect this already authorized host.
Only a separately gated accepted current context may run the genuine MSI
observer. Actual SYSTEM handoff/host retirement, REQ267 fault/concurrency/crash
recovery/production caller and fullMB4 remain open. Same-agent partial review.


## TASK305 separately observed current context accepted

Current Windows26300/service252 is admitted as its own test context, using the
independent304 readonly snapshot fixed before this task. It is not equal to the
historical26100/service274 environment. The original baseline file and all old
source/assertions/captures remain unchanged. The disclosed differing fields are
exactly windows_build,service_count and service_definitions_sha256; every other
outside summary must still equal the old snapshot. Cause and old raw service
identities remain unknown.

Named reversible profile transformations preserve all other old285 bytes:
exact26300 entry gate; capture the same native sorted service array already
used by Outside; compare the on-disk historical baseline separately against its
original value; compare fullcurrent Outside against independent304 expected;
append typed current metadata/bounded name+definition-hash service inventory.
Only readonly post is framed. No wildcard, skipped service digest, learned
expected value from this invocation, oldfile rewrite or newserver is used.

Actual original coordinator10808 exits0/outputEOF with empty stderr. Its before
and after RPCs each exit0/channelclosed in5.618/5.219s. Full native snapshots
and service inventories are identical, including identical stdoutSHA
3e51b22c1c58a40cd532bc682906f5d44aefa2b4856588fa564959eb38521358.
Each snapshot reports actual26300/version10.0.26300/64-bit OS+PowerShell,
original account SID, original root/profile/privateACL/reparse/link checks and
all55 runtime/source/archive/ordinary-stage hashes equal historical values.
The separate historical baseline also matches its unchanged native file.

The same native service array produces the unchanged current full-definition
digest08e71d5d8e21161c209c4889a4762442f0ab554fab8135ddeb39175e22935f06
and252 unique bounded service names/per-definition hashes, stable twice. Names
were inspected; msiserver/sshd are present, no MaskProxy-prefixed service exists.
Native readonly checks find fixed ProgramFiles MaskProxy and MaskProxyOwner
absent. Inventory emits no raw service command lines/credentials. This does not
infer which old services changed or evaluate every service's security.

Original local check processes28036/32140/12736/34700 exit0/outputEOF: Ruff
format/check,87 context/inventory/OS/typed-variance negative vectors, and native
PowerShell parser success without executing the profile. Named transformation
inverse recovers the old profile byte-for-byte. Full bootstrap frame39989 bytes
fits65536, command fits8192, each RPC keeps20s/stdout65536 limits. The first
synthetic test incorrectly labelled an unchanged null-to-null assignment as a
negative; its failed observation is disclosed and the mutator now guarantees
an actual value change. No implementation assertion was relaxed. Boolean/int
aliases in flat outside records are explicitly rejected.

All59 product inputs, SDK and frozen299-304 evidence remain byte-exact. No
remote upload/extraction/runtime/nativeclient/helper/MSI, ProgramFiles, service,
store, DPAPI or VPN mutation/cleanup occurred. Host key/account/runtime hashes
are context evidence, not physical-machine proof or vulnerability clearance.
Acceptance covers only this explicit current readonly environment. Actual
SYSTEM handoff/helper/sharedMSIhost retirement remain unrun; REQ267 faults,
concurrency/crash recovery/production caller and fullMB4 remain open.

Workflow learning: profile model positives must represent one coherent native
snapshot, and expected external changes must be independently fixed before
running. Reviewing a single version predicate misses composite snapshot
constraints. The old false-positive304 model and originalfailed attempt remain
historical. No installed skill or repository policy was changed.

Next separately gate the frozen302v2 genuineMSI readonly observer using this
accepted current profile and the reviewed303 receiver. Use a new actual local
cohort; the compiled remote t302-host-76aeb928c9ee namespace has never been
created or used. Recheck its absence before any upload, never reuse a protected
old scope. Observe every original coordinator/process/thread/Job/pipe/host and
input pin, record timeout/unknown as partial; no shared MSI host termination.
Same-agent scoped review; no full development or packaging acceptance claim.


## TASK306 pipe permission defect found before target

The planned actual observer was blocked during its required API-rights review,
before any target connection/upload/MSI/helper invocation. Frozen302v2 grants
the receiver pipe only FILE_READ_DATA|SYNCHRONIZE (0x100001). Frozen303 admission
calls GetNamedPipeInfo; Microsoft's documented contract requires GENERIC_READ
for this read pipe. See
[GetNamedPipeInfo](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-getnamedpipeinfo)
and [PeekNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe).
This invalidates the frozen transfer candidate, not the admitted305 environment.

I-306-1 is reproduced with real ordinary local native APIs, no mocks or SYSTEM
claim. Original CreatePipe reader/writer remain live; DuplicateHandle creates
two admitted same-process readers. NtQueryObject reports granted masks exactly
0x100001 and0x120089 (mapped GENERIC_READ). On0x100001, GetNamedPipeInfo returns
false/error5 both with all optional outputs null (matching303) and with flags;
PeekNamedPipe succeeds/error0. On0x120089, both information calls and Peek succeed.
Actual WriteFile/ReadFile transferabc through the reduced reader; data reading
alone therefore did not expose the missing query capability.

Original native probe process30024 exits0/outputEOF. All four original handles
close explicitly once, with no remaining owned native outputs. Format/Ruff
processes13956/35784 also exit0/outputEOF. No child/Job, remote host, filesystem,
service, shared MSI host or token operation is involved. The raw granted-access,
call results/errors and source/command receipts remain private and preserved.

All59 product/SDK inputs and frozen299-305 evidence are byte-exact. The actual
306 controller was not created or run; no package/stage/calling marker exists.
Native302v2 images and source remain immutable but must not be used as a working
handoff candidate. Task306 is partial/replan, not actual MSI-host acceptance.

Next make a new frozen-source build derivative changing only the pipe grant to
documented GENERIC_READ (mapped read-data/read-EA/read-attributes/read-control/
synchronize). This adds no write, delete, token, process termination or Job-set
capability. Keep every other native source byte, five-capability128-byte ABI,
real MSI gate, receiver binding/ACK, source cancellation policy, active1/noKill
Job, process/thread/host retirement and limits unchanged. Rebuild in a fresh
run/compiled namespace, preserve v1/v2 and all old contexts, then separately gate
the actual observation with accepted current305 checks. Do not remove the
receiver query or loosen its assertions to hide this error.

The missing API-access contract was not covered by earlier local non-SYSTEM
refusals or pure protocol models; those historical passes keep their original
scope. Source review plus actual least-rights feasibility evidence is needed
before target handoff. No installed skill or product policy is modified.
REQ267 store fault/concurrency/crash recovery/caller and fullMB4 remain open.
Same-agent review of the bounded prerequisite defect only.


## TASK307 documented pipe read access derivative built

The new private parent source differs from frozen302v2 by exactly one byte-
projected expression: pipe DuplicateHandle requests GENERIC_READ in place of
FILE_READ_DATA|SYNCHRONIZE. Reversing that statement recovers the complete old
parent source byte-for-byte. Every other native helper/client/wire-v2/package/
codec/model/CMake/product input remains unchanged. The documented grant maps
to0x120089, matching306 actual successful GetNamedPipeInfo evidence. It adds
read-EA/read-attributes/read-control, not write/delete/token/process-control or
Job-set access. The receiver query and all admission/retirement gates remain.

The private builder uses named fresh output/receipt/source-slot substitutions,
an exact CMake filename adapter, extra frozen-history checks and accepted305
context lineage. Its normalized AST equals the preserved expected projection.
The first generator asserted before producing/executing a builder because an
overbroad stage-prefix substitution also matched the old CMake name; its helper
is preserved. The corrected generator targets only the exact prefix literal.
No failed target or native build was hidden by that source-generation stop.

Fresh task307-native-h1y93mbd passes all ten original pinned build/check commands:
MSVC14.36/SDK22621/C++20/staticCRT/W4WX, native format, Ruff and74 frozen pure
protocol counterexamples. Helper152576/DLL146944/client164352 bytes and MSI
167936 bytes stay below262144. Their SHA256 values are respectively
30c9935b3a4102d3915a8255698b3940d295f6f08d7f610b55e586948233ca62,
9b1e483bfdfd370729f2a359439520410897bf331de8028b2d73dc1561c4e182,
65759e13e8bfe909cdff1ca4edc28566aefb51379808db196c380d599f791b29,
and19c2f0f5834214fb013b60524f054e0239d1666fb7c3ab3d2eeae4e1099cb4cd.

Actual local DLL load invokes three invalidMSI0 gates: all1603 with errors6/6/6,
zero file/child outputs, then originalDLL free once succeeds. Original helper
16280 exits5 and client19280 exits740, outputEOF observed; no actual MSI/intent
creation in this ordinary non-SYSTEM/non-admin context. Package construction
closes66 SDK handles, accepted inspection50; missing-no-impersonate/publication
schema variants reject. Pure models are5 synthetic positive/74 negative records,
not real SYSTEM/handoff evidence.

The new compiled runfef054db5ab7 has a fresh remote namespace and carries the
accepted305 current-context receipt hash. Public protocol/QA metadata remain
version2 and QA302 names/ProductCode; these names are not authorization and
none of the old compiled runs is reused. Old invalid302v2 receipt/images remain
historical. No target connection/upload/installation occurs in307.

All59 product/SDK inputs and frozen299-306 source/captures remain byte-exact.
Same128-byte five-capability wire, trueMSI gate, receiver native binding/ACK,
suspended-own-helper cancellation boundary, active1/noKill/noBreakaway Job,
total1-active0-term0-members0, original process/thread/host/EOF and unknown-close
retention remain unchanged. No frame/image/context/time or process limit rises.
No ProgramFiles/SCM/store/DPAPI/VPN operation or old cleanup occurs.

This source/build checkpoint addresses I3061 but does not accept actual SYSTEM
pipe transfer, USER callback ACK, helper cancellation or shared MSI host timing.
Next separately gate one fresh trueMSI readonly observer using these frozen307
images, unchanged303 worker/receiver, and accepted305 current context. Observe
every original coordinator/Job/child/pipe/host/input pin or bounded partial;
never kill the shared MSI host or turn timeout into retirement. REQ267 faults,
concurrency/crash recovery/caller and fullMB4 remain open. Same-agent review.


## TASK308 upload path mapping failed before MSI

The current305 context and corrected307 binaries were selected with byte-exact
303 worker/receiver. Original local pretarget processes26672/12840/37240/35408
exit0/outputEOF: native profile parsing without execution, format/Ruff,
controller projection,74 wire/19 event/87 context negative cases. Initial lint
process9004 refused an unused struct import; its original source/logs are kept
under first-lint, the import was removed before the reviewed actual attempt.

Original actual coordinator31884 exits1/outputEOF. Current305 outside snapshot,
preflight and exclusive newstage creation succeed. The first SFTP exclusive
open then fails ENOENT, before any run/ready/calling marker/native worker/client/
helper/MSI invocation. I-308-1 is confirmed: the archive uses maskproxy_device/
member names, but deployed imports and native stage allowlist require
support/maskproxy_device/. Seven files were mapped without support/. Counting
12 entries and validating bytes alone missed this path-contract defect.

Original preflight/stage/failure-post RPCs all exit0/channelclosed. Independent
current305 full snapshots before/after failure are byte-identical. Original55
hashes, ACL/SID/root/currentoutside/native252-service inventory/fixed namespace
absence remain consistent with accepted305; the failure receipt explicitly
authorizes no cleanup. No308 accepted audit/calling marker or native evidence
files exists. Keep the newly created fef054db5ab7 private stage/manifest and all
raw source/context/error receipts; do not reuse/delete it or reopen saved PIDs.
The generated worker and55 native input pins never started, so there is no
native helper/Job lifetime result to infer.

Current source fixes the mapping explicitly: archive member set must equal the
seven approved immutable maskproxy_device paths; deployment adds support/ while
preserving every file byte/hash. An exact12-path check independently matches
the frozen PowerShell stage allowlist. A regression with the previous bad
12-entry set is rejected; count equality is no longer enough. The same74/19/87
cases, new allowlist/path regression, format/Ruff and post-fix projection pass.
Original executed source and pretarget expected projection remain immutable;
a separate post-fix expected projection records the change. No remote rerun.

All59 product/SDK/native307/302-307 history and accepted305 remain byte-exact.
No ProgramFiles/service/store/DPAPI/VPN mutation occurs. The compiledfef stage
is now already created and cannot meet a new untouched-stage contract. Next
make a fresh metadata/run binding build from the unchanged307 native source,
with only new output/stage/receipt identity, then gate a new actual controller
using the corrected explicit inventory. Preserve failed308 and all UNKNOWN;
no additional Windows server is needed for a new private run namespace.

TASK308 is partial/upload-failed, not genuineMSI/SYSTEM transfer/host retirement
acceptance. No source limits/retirement assertions are relaxed. Parent postgate
diagnostics, actual handoff/host timing/cancellation, REQ267 faults/concurrency/
crash recovery/caller and fullMB4 remain open. Same-agent review.


## TASK309 fresh compiled observer binding

Fresh task309-native-yu37ec_k uses every native C++/header/package/codec/model
input byte-exact to307, including the corrected GENERIC_READ pipe grant. Only
builder output/stage/receipt/self-input names and frozen308 checks differ;
the normalized AST matches its named expected projection. Failed308 stage and
all old receipts remain protected. Fresh run identity is independently generated;
no old namespace or binary is substituted for the new compiled binding.

All ten original pinned MSVC14.36/SDK22621/C++20/W4WX/staticCRT checks/builds exit0
with observed output closure. Native format/Ruff and74 frozen protocol negatives
pass. Helper/DLL/client remain152576/146944/164352 bytes, MSI167936 below262144.
Actual invalidMSI0 DLL calls return three1603/errors6 with zero file/child output,
then original free once succeeds. Original helper and client processes return
5 and740 with outputEOF; package SDK construction/accepted inspection close
66/50 handles, and both invalid schema variants reject.

No target connection/upload/MSI install, service/store/DPAPI/VPN mutation or
old cleanup occurs. All59 product/SDK/302-308 source/captures remain exact.
ABI2, real MSI gate, original bindings/ACK/Job/host/EOF/pin retirement and all
limits are unchanged. This is only a fresh source/build checkpoint; actual
SYSTEM handoff, callback/cancellation and sharedhost retirement remain unrun.
Next use the fixed308 exact support deployment inventory and current305 checks
in a new actual310 attempt, preserving every old scope. REQ267 faults/recovery/
production caller/fullMB4 remain open. Same-agent scoped review.


## TASK310 genuine MSI readonly host lifetime accepted

The corrected exact support deployment contract and fresh309 images pass one
actual Windows26300 test on the admitted305 context. Source/worker/native images
remain frozen: only the controller selects309 inputs and310 receipts. Original
local pretarget processes36084/23252/32708/13256 exit0/outputEOF: format/Ruff,
named projection,74 protocol/19 audit/87 context negatives plus exact12-path
allowlist/old-bad-path refusal, and both native PowerShell profiles parsed
without execution. No receiver query, native gate or limit was weakened.

Original coordinator9876 exits0/outputEOF with empty stderr. All five original
preflight/stage/ready/run/post RPCs exit0/channelclosed. Both independent full
305 native snapshots and252-service inventories are byte-identical before/
after. Original55 hashes/privateACL/SID/root/profile/currentoutside and fixed
service/file namespace absence remain equal. Historical26100 baseline and
all failed/private scopes remain unchanged.

Actual ordinary-admin native client5480 (birth134420666187632053) invokes the
real MSI package and completesMSI0, one capsule, callbackerror0, restored
callback/UI and known intent/package closes. Product state remainsUNKNOWN
before/after. The unchanged DLL requires its genuine scheduled deferred,
nonrollback/noncommit, primarySYSTEM/no-thread-token InstallerSession gate
before child/file outputs. This is not a mocked public MSI phase.

Receiver4820 binds its original self handle/birth and pinned approved runtime
FileID/SHA. It admits exactly five target-local capabilities after native image/
birth/thread/SYSTEM query-token/pipe/Job checks. Both original helper and MSI
host SYSTEM query-token handles close known. Native helper Job snapshot before
ACK is total1/active1/limit-terminated0 with only originalhelper4468; flags8,
active limit1/noKill/noBreakaway. ACK follows native admission while the original
helper is still suspended; only then does the DLL resume it and close sender
references through the explicit ownership handoff.

The original native client exits0/outputEOF. Its original SDK Job policy flags0
is natural-only; the strict accounting/member gate sees total2 equal known2
(root plus one actually observed SDK peer), active0/limit-terminated0, empty
membership. This is the original known-member predicate, not a count2 exception
for the separate helper Job. Original client/peer/port/Job/streams/identity
allocations are retired known, without forced Job termination, while55 pins
are held.

Original host4824 (birth134420666196194860) signals naturally, observed through
its original read/query/synchronize handle. Helper4468 (birth134420666197425050)
reports typed96-byte proof: SYSTEM/noThread, Wait0/error0/hostexit0 in109ms,
own host-read/query-token closures. PipeEOF and original helper process/thread
signals and exitcodes0/0 are observed. Application pipe-close is not fabricated
inside the wire; actual EOF plus original process/thread retirement follows.
This measures this one original MSI host, not every shared Windows Installer
process or future host latency.

Receiver closes admitted original thread then process once. Native helper Job
afterward is total1/active0/limit-terminated0, membership0/0 and8-byte empty
header. Only then do pipe/host/Job handles close once. All55 input pins close
explicitly after complete original graph proof. All135 bounded events23020
bytes haveSHA3149a77f82654b1ff211d9cd78cae90aa54a6cef5da4aaa0ac78103571c2edad.
Independent native frame/capsule/context/capture/event review recomputes the
result. No savedPID adoption, sharedhost kill or unknown-close retry occurs.

All59 product/SDK/302-309 source and historical evidence remain byte-exact.
No ProgramFiles/service/store/DPAPI/VPN mutation or historicalcleanup occurs;
only owned private test inputs/intent/evidence are created and retained. No
frame/image/context/time/process limit increased. Accepted305 remains a context
observation, not device proof or vulnerability clearance. Full desktop packaging,
VPN, installer production caller and installed96 acceptance remain unproved.

This closes the scoped genuineMSI readonly lifetime prerequisite, enabling
design of real MSI initializer write/flush uncertainty with original host
retirement evidence. It does not test failed handoff/cancellation, arbitrary
host retention, write/close uncertainty, concurrency, crash recovery or complete
REQ267/MB4. Next inspect actual initializer ownership and stable external
metadata/service creator lifetimes before designing one fault fixture. Keep
unknown graph retention and distinguish OS retirement from native knownclose.
Same-agent review, scoped fixture acceptance only.


## TASK311 real MSI fault ownership design

This is a source/API review and design decision, not a new native acceptance.
[InstalledInitializer](../clients/desktop/windows_service/installed_initializer.hpp)
requires the original genuine MSI action thread and trusted exclusively created
disabled service handle; it never closes either borrowed context. Its failure
and close code retains the whole graph on write/native uncertainty, suppresses
record and prevents retry. [StorageIdentity](../clients/desktop/windows_service/storage_identity.cpp)
sets write_unknown before WriteFile and retains that outcome on short/failed
write, flush or readback. No product API or mutable-child exposure changes.

SC_HANDLE is a process-local SCM context, not a DuplicateHandle capability;
[OpenService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openservicew)
returns a handle valid only in its caller. The initializer must keep using its
real creator handle. An external test observer may independently OpenService
while that creator remains alive, but this is a different QA-owned reference,
not an initializer authority substitute. Successful exclusive creation and
overlapping live references are required; service name/SID alone is not object
ownership. [DeleteService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice)
marks deletion; final removal requires no running service and all open refs gone.

| Owner | Original resources | Required lifetime boundary |
| --- | --- | --- |
| Genuine SYSTEM MSI host | Exclusive disabled QA service creator/SCM, real session, initializer and uncertain native outputs | Retain original graph without retry until original host process retirement; OS retirement is separate from application knownclose |
| Approved ordinary-admin observer | Its own SCM/service reference, native config/SID/SD observations, original client/helper/host capabilities and input pins | Acquire service reference while creator is live and blocked on USER ACK; retain through host retirement; never reopen a saved name after losing ownership |
| Owned SYSTEM cleanup helper, proposed | Only separately acquired read-only metadata/ancestor handles plus original host read handle and proof pipe | Wait original writer host signal before ID/SD-matched owned QA cleanup; no product mutable writer handle or crossprocess SCM context |

First build/verify a dedicated retained-service-reference prerequisite, then
run it separately on the admitted305 host. Genuine parent creates a fresh
never-started disabled QA service after the real gate, sets exact SYSTEM/Admin
service policy, and intentionally retains original service/SCM references
through host exit. During its bounded USER handoff, observer opens only
QUERY_CONFIG|QUERY_STATUS|READ_CONTROL|DELETE, verifies the expected native
configuration/SID/SD and still-live original host, then ACKs. No service starts,
stops, production file or state store is involved. Original creator remains
the only handle the later initializer may borrow.

Require actual original MSI host retirement with those retained references,
original client/helper/thread/wholeJob/EOF gates, then one owned DeleteService,
one observer/manager close and bounded native service absence. All current305
outside/service definitions must restore exactly. Native source must record
intentional retention instead of reporting a successful CloseServiceHandle.
If observer admission, creator retirement, delete or any close is uncertain,
retain the complete original owner and evidence; no retry/adoption/old cleanup.
TASK310's109ms readonly sample does not prove this new retained-SCM scenario.

Only after that prerequisite consider one first-State-write fixture. A test-
only storage_identity translation unit may delegate exactly one byte to the
original WriteFile, then report FALSE/error31 on that same original handle and
thread. Every other product source/native API remains real. Expected outcome
is refused/write_unknown, no record, blocked parent close, no dependency closes
or retry, receipt/release untouched. Keep DPAPI plaintext/nonce out of the wire.
This is fault injection with genuine MSI authority, not a fabricated phase.

Separate metadata-only opens while share0 writer lives must match original
native file/directory IDs and actual SDs; acquire via admitted original ancestors,
not path-only adoption or new public getters. TASK301 establishes ordinary
sharing mechanics, not this unrun SYSTEM transfer. Proposed helper inherits
only explicit read-only metadata, never mutable writer handles. After original
writer host retirement it must revalidate IDs/SDs and obtain owned deletion
handles, close every resource once, then retire its own original process/thread/
wholeJob before observer releases input pins. A cleanup actor's active Job is
not the writer's retirement proof. Shared MSI host is never assigned/killed.

Any later file deletion is external cleanup of newly exclusive QA objects after
writer retirement, not initializer rollback, store adoption or production crash
recovery. The captured product outcome stays write_unknown even after OS exit.
Financial/device invariants, genuine creator borrow, time/frame/rights limits
and all historical UNKNOWN remain unchanged. Current design is unverified for
SCM rundown/namespace lifetime, metadata handoff and fault cleanup; source/build
and actual runs need their own gates. All59 product/SDK/302-310 evidence remains
byte-exact. No test or remote mutation occurs in311. Same-agent design review;
REQ267 concurrency/crash recovery/caller/fullMB4 remain open.


## TASK312 retained SCM observer fixture built

The private parent derives from307 with named service-only additions. After the
unchanged real deferredSYSTEM/noThread gate and receiver/helper binding, it
exclusively creates a dedicated disabled never-started QA service pointing to
the pinned helper, applies exact SYSTEM/Admin serviceSD/unrestrictedSID and
checks the native configuration/SD/stoppedPID0 using unchanged product
service_installation.cpp. Original SCM/creator contexts intentionally remain
in the heap Call graph through hostEOS; source contains no start/delete/SCM-close
calls. This is not an initializer borrow substitution or knownclose claim.

Future worker observer owns its separate process-local reference, requested
QUERY_CONFIG|QUERY_STATUS|READ_CONTROL|DELETE only while creator host is live.
Native configuration pointers stay inside the original bounded allocation;
serviceSID/type/status and protected96-byte SYSTEM/Admin descriptor are checked.
SIGINT is deferred with the approved existing runtime ownership critical
section around handle acquisition/mutation/close. Deletion requires explicit
original host and whole-job retirement, same live observer snapshot, one delete,
one service close, bounded native1060 absence and one SCM close. Unknown or
unexpected outputs remain in the full owner without retry/adoption/destructor
cleanup. These actual SCM branches remain unrun.

I-312-1 was found during source/API review before target use: successful
QueryServiceConfig/QueryServiceObjectSecurity do not promise pcbBytesNeeded as
output length. See
[configuration query](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfigw)
and [service security query](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceobjectsecurity).
The v2 observer follows original product policy: bound pointers by supplied
8192-byte allocation and obtain descriptor length from native validity/length
APIs, without using failure-only output on success. Five explicit synthetic
pointer/header/alignment/string refusals cover the added parser boundary.
All116 frozen v1 source/build/capture files and its receipt remain unchanged;
v1 was never connected to a target or treated as actual SCM acceptance.

Initial f93n_h7e native build stopped on W4/WX C4324 for explicit SID alignment.
Its source/logs remain preserved. Naturally aligned eightDWORD storage keeps
the complete SID32 and avoids padding suppression; no warning level changed.
Fresh v2 stage dloi43we passes eleven pinned MSVC14.36/SDK22621/C++20/staticCRT/
W4WX build/check commands, native format/Ruff,74 frozen wire negatives and
34 descriptor/19 service-snapshot/4 premature-delete/5 pointer refusals.
These are fixture-only policy checks, not actual native SCM observations.

Actual local DLL zero-session calls each return1603/error6, with no file/child/
service request or creator output; originalDLL free once succeeds. Original
helper16944 exits5 and client29568 exits740/outputEOF. No actual service is
created locally. Helper152576/DLL154112/client164352/MSI176128 bytes remain
below262144; package SDK construction66/acceptedinspection50 knowncloses and
two invalid schema variants reject. Fresh compiled run and service identity
are private calling metadata; new receipt does not overwrite v1.

All59 product/SDK/302-311 evidence remains byte-exact. Original five-readcap
ABI2/GENERIC_READ/USER ACK/suspendedhelper/active1-noKill Job, host/process/thread/
EOF/pin retirement and all time/frame/context limits remain unchanged. No target
connection/upload/MSI install/ProgramFiles/store/DPAPI/VPN action occurs.

Next separately gate one actual313 retained-SCM scenario on current305: external
observer opens while original creator blocks on ACK, source creator intentionally
retains references until originalhostEOS, then original client/helper/Jobs/pipe
retire before owned service deletion/knowncloses/absence/full305 restoration.
Actual rundown, deletion timing and current context restoration are unverified.
No State writefault/recovery/caller/fullMB4 acceptance follows from this build.
Same-agent source/build review; all old UNKNOWN remains protected.


## TASK313 partial before MSI execution

The private controller embeds the frozen312v2 process-local service observer
into the proven303 worker. Admission is between five-capability validation and
USER ACK while the original creator host is still live. Same-reference service
snapshot, delete-once, observer close, native1060 absence and SCM close follow
original host/helper/client/whole-Job retirement and precede55 pin closes.
The bootstrap binds this changed worker's own SHA/length; exact12 support paths
and frozen aae63873b13f compiled images remain enforced. No product source changes.

Local four original check processes21296/8224/4548/34336 exit0/outputEOF:
format/Ruff, native PowerShell parsing without execution,74 protocol,19 original
audit,87 context,62 service-policy and35 independent service-event refusals.
The latter reject missing/duplicate/reordered service receipts, premature
deletion or capability retirement, wrong authority/lifetime flags and absent
native1060 evidence. A model initially matched the worker's startup safe flag
instead of its final post-retirement assignment; use the final occurrence.
Initial lint/model logs remain preserved. Synthetic checks are not SCM proof.

Actual original local coordinator21080 starts at12:14:08 UTC. Independent
current305 snapshot and preflight exit0 pass, but the stage command yields no
stdout/stderr and no exit status within its bound; its channel closes. No
calling marker, upload, worker, MSI invocation or service creation is reached.
The subsequent failure-evidence download has no observed completion because
open_sftp/subsystem establishment has no explicit bound. At12:17:37 UTC, after
208 seconds, only the original owned local child object is terminated; its
output streams close and SIGTERM receipt is recorded. This is not a natural
remote command retirement or successful test/cleanup claim.

Independent read-only diagnostic560 exits1/outputEOF: an overly broad whole
response equality included free disk space. The sole differing field is free
space, not a protected digest. Preserve that failed diagnostic. Corrected
diagnostic20368 exits0/outputEOF/empty stderr: guard RPC0/channelclosed3.699s,
all55 protected hashes equal, then current305 RPC0/channelclosed5.463s and the
complete native context/252-service inventory equal both independently accepted
305 snapshots and this attempt's original before snapshot. No service or fixed
protected namespace residue is observed. This does not establish the timed-out
stage command's EOS: its retirement and partial private-directory contents stay
UNKNOWN and protected. No remote kill, name-only cleanup or old scope reuse.

All59 product/SDK/302-312 frozen inputs remain exact. No State/ProgramFiles/
DPAPI/VPN writes occur. TASK313 is partial; retained-SCM rundown/deletion and
REQ267 fault/recovery/caller/fullMB4 remain unverified. Next repair transport
ownership: explicit bounded SFTP channel/subsystem setup and safe failure
diagnostics, with original coordinator receipts and refusal tests. Do not
retry this compiled run/private directory or begin State-write faults. A
fresh separately gated native binding and actual SCM attempt follow only after
the local transport repair. No additional server is needed for that work.


## TASK314 bounded local SFTP batch ownership

The private QA helper isolates the entire pinned285 SSH/SFTP lifecycle in one
original local Python child: connection, subsystem negotiation, complete batch,
and close. It is not a product API or a remote-process cleanup mechanism.
Installed Paramiko5 source shows subsystem _wait_for_event uses an unbounded
event wait; setting the SFTP socket timeout after open_sftp cannot bound that
earlier operation. The official [SFTP API](https://docs.paramiko.org/en/stable/api/sftp.html)
also exposes channel-based setup separately from later socket operations.

The parent retains its original Popen object and three non-daemon pipe-thread
objects. Input writing is included in the20s wall-clock budget, so a child that
never reads a large stdin cannot block the coordinator. Output is drained under
262144/8192-byte caps. On timeout/overflow/IO refusal only the original local
child is terminated, followed by at most5s shared process/thread retirement
observation. A receipt records original exit, EOF, input closure, overflow,
timing and unknown ownership; incomplete owners stay referenced without retries.
No daemon negotiation thread, saved-PID adoption or remote kill is used.

Only the existing authorized host/account/pinned key transport and explicit
local Python are allowed. Credentials pass through ephemeral stdin only, never
arguments or a request file. Exception boundaries emit class names rather than
credential-bearing exception text. Upload requests require the same exact12
deployed paths/compiled12hex run/1MiB batch and exclusive create. Evidence mode
is five fixed read-only paths with original caps. Only native ENOENT is a missing
file; permissions/transport errors remain failures. Worker operations retain
their primary failure separately from once-only close errors. Local retirement
always records remote retirement unverified and grants no remote cleanup.

Final original check coordinators2260/14540/16660 exit0/outputEOF. Ruff/format
pass;30 independent schema/path/base64/size refusals, four invalid deadlines and
receipt-overwrite refusal pass. Six real original local children are observed:
3280 normal0,11780 explicit7,10748 input-blocked and12800 post-input-blocked
terminated at about1s,37480 stdout-cap refused and8332 stderr-cap refused.
Every original process and all three pipe threads retire, with input closed
and both EOFs. The input-blocked case actually writes1MiB to a child that never
reads, not a synthetic socket timeout. Prior exploratory six-child receipts
also remain preserved. No actual SSH connection, service, MSI or native build
occurs in these tests, and no mock SCM result is treated as acceptance.

An initial summary loop accidentally compared the historical native57 map,
which legitimately predates297 CMake changes. Corrected summary verifies
current59 plus the exact frozen88/299-313 historical sets; it does not alter a
source digest or weaken a runtime assertion. All535 unrelated tracked inputs
and old failures/UNKNOWN remain preserved.

This scoped local transport component passes; it is not yet integrated into
a fresh actual controller and does not resolve the remote313 stage-command
retirement UNKNOWN. Next integrate bounded batches, preserve the original
phase exception before evidence acquisition, skip evidence download before
the native calling marker, and use a fresh compiled run/private scope. Review
all projections/models before one separately gated actual SCM attempt.
State-write faults and REQ267 recovery/caller/fullMB4 remain pending.


## TASK315 partial stage timeout with bounded failure result

Fresh pinned stage gqo8tvig/new compiled81d0f3ad0326 passes11 build/check commands
and exact source projection. Native59/SDK/312 parent-observer remain unchanged.
Local DLL three genuine invalidMSI0 calls return1603/error6 with zero service/
child/file requests; original DLL free succeeds once. Original helper17096
exits5 and client13552 exits740/outputEOF. Helper152576/DLL154112/client164352/
MSI176128 bytes remain within original caps. This is local refusal/build proof.

The new controller selects fresh images, retains the exact313 worker, and uses
314 bounded exclusive12-file upload/five capped evidence batches. Original phase
error class/source lines are saved before failure evidence. Native calling
marker absence now skips download entirely. Pretarget32700/36136/18500/26088
all exit0/outputEOF: named builder/controller AST, unchanged worker/PowerShell,
new bootstrap binding/exact inventory/frozen59-314,74 protocol19 audit87 context
62 service-policy35 service-event refusals/Ruff/native PowerShell parse.

Actual original coordinator36172 exits1 naturally/outputEOF in33.799s. Before
snapshot and preflight pass, but stage produces no stdout/stderr or exitstatus
within20s; original channel closes. Primary RuntimeError/stage/source lines are
durably recorded. Failure-post on the same transport cannot open a new channel
within5s; its SSHException is recorded separately and the original phase error
is re-raised. No upload, calling marker, worker, MSI, service creation or bounded
SFTP worker is reached. The bounded SFTP component is not claimed as remotely
exercised, but the pre-calling evidence skip actually prevents the313 hang.

Fresh independent read-only coordinator19768 exits0/outputEOF/empty stderr:
full305 context and252-service inventory equal accepted305 and originalbefore,
then native read-only directory checks find both aae63873b13f and81d0f3ad0326
stage names absent at that observation. Both RPCs exit0/channelclosed. No native
service/fixednamespace residue or protected55 change is observed. This absence
is not proof that either timed-out original stage command has retired; those
command lifetimes remainUNKNOWN and their bindings stay protected/nonreusable.

Initial readonly cmd probe20104 exits1/knownRPC1 because the nested cmd command
syntax was rejected, not a connection diagnosis; preserve its receipts. Explicit
PowerShell probe9144 exits0/outputEOF: three simple read-only commands on one
fresh SSH connection all return0/channelclosed/identical output commitments.
Thus a generic third-channel failure is not established. Large framed input,
stage branch and original transport state still need a targeted read-only
comparison; no newserver or blanket timeout increase follows from this result.

Post-failure source review finds I3151: unchanged285 connect clears its supplied
authentication dict in finally. New315 passed the owner dict directly, so later
bounded transfer would receive an empty dict. That branch was not reached in
the actual run; record this confirmed source defect rather than a runtime
failure. Next pass an explicit ephemeral copy to each consuming connector and
test ownership after connector return with harmless synthetic values. Credentials
remain memory/stdin only. This observation exposes an integration coverage gap;
passing source projections/pure schemas did not prove connect-consumption fit.

All59-314/old failures/UNKNOWN remain exact. TASK315 is partial, with no SCM
rundown/Statefault/DPAPI/VPN or fullREQ267/MB4 acceptance. Next separately scope
read-only framed-input/branch diagnostics and auth-copy integration, before
another fresh native binding. Do not rerun either burned stage or perform
cleanup by name; do not infer a cause from the two stage timeouts alone.


## TASK316 readonly frame and precreation boundary observed

The private probe preserves original315 post-mode script bytes and adds trace
markers around the original285 binary frame reader and script commitment check.
Small post input is21612 bytes; full context_raw post input is37745, compared
with original failed stage37746. A separate stage-readonly projection ends
before the original PrivateNew function boundary: creation/write definitions
and all subsequent ready/write handling are absent. It returns only protected
guard/stage/mutation=false. Remote wrapper restricts exactly the expected
post/stage mode before invoking the hash-bound script. A new diagnostic-only
e772dee6ac09 identity is never compiled or used for native execution.

I3151 is corrected in the inactive QA connect_owned helper: hand a shallow
ephemeral dict copy to the existing pinned consuming connector, retain the
owner only through its operation, then clear it. Independent harmless synthetic
connector success/refusal proves owner survival and preserved exceptions.
All five actual SSH child paths additionally assert the owner still has its
expected fields after the real connector returns. No auth value is printed,
stored or passed in argv. This is QA integration proof, not product authority.

Original local checks25216/21552/31824/34336 exit0/outputEOF: Ruff/format, six
operation refusals/full frame/context commitments/exact post-script projection/
zero stage creation code and native parse of six PowerShell wrapper/script
profiles. A real isolated -I worker rejects an invalid label before connection,
with original child/three pipe threads/input/EOF retired and no stderr. This
also checks the explicit approved private import path used by actual children.

Original coordinator17072 exits0/outputEOF/empty stderr in25.461s. Five original
local children all complete naturally0 with input closure/both EOFs and all
three tracked non-daemon pipe threads retired: before33184/5.642s, same-connection
small+large10748/5.985s, fresh-large8704/3.744s, stage-readonly17284/3.779s and
after31176/5.113s. Every remote RPC returns0/channelclosed. Startup, header-read,
body-read, JSON-read and script-verified markers occur in all four packet
responses; stage-readonly additionally reports before-private-create and
mutation=false. Native PowerShell first-use CLIXML progress is preserved as raw
stderr, not mistaken for a failed phase or normalized acceptance data.

Independent full305 before/after snapshots and252-service inventory are exactly
equal to both accepted305 observations. Original55/privateACL/SID/pinned key/
fixednamespace checks remain intact. No directory, service, nativeMSI, protected
store, DPAPI or VPN operation is executed. Original59-315 sources, builds,
failedbindings and all prior UNKNOWN remain byte-exact.

This narrows the original two silent stage timeouts: large framing, JSON,
script verification, protected guard checks and the branch up to private
creation can work on this host under the original bounds. It does not prove a
specific failing creation/write call or original remote-command EOS, and does
not justify more timeout budget/new server. Next use one fresh owned ordinary
private-directory primitive with per-call traces for security-descriptor
construction, directory Create, ACL verification and manifest Write/Flush,
bounded original-child ownership and explicit original-resource cleanup or
preserved unknown. No nativeMSI rebuild/retry until that result is understood.
SCM lifetime, Statefault/recovery/caller and fullREQ267/MB4 remain open.


## TASK317 ordinary private directory primitive accepted

The private probe derives original315 CheckPrivate/PrivateNew/WriteNew with
trace-only inserts. The inverse preserves every original function byte plus
one explicit joining newline; that separator was corrected in the initial
model expectation before remote use. Exact protected owner/currentSID+SYSTEM
DACL, approved profile/root/ancestors, reparse checks, fresh namespace and
exclusive manifest creation remain unchanged. The .NET
[DirectoryInfo.Create contract](https://learn.microsoft.com/en-us/dotnet/api/system.io.directoryinfo.create?view=netframework-4.8.1)
is source context, not evidence of a target return.

Local17540/33452/35744/5668 checks exit0/outputEOF: Ruff/format, exact primitive
projection,8 invalid namespace identities,66 strict trace refusals and33
partial-prefix diagnoses, two native PowerShell profiles parsed. Initial unused
lint directive and separator-model failure are preserved, with no remote retry.
Actual coordinator23204 exits0/outputEOF/empty stderr in14.936s. Original local
children26052 before,31156 probe and15004 after all exit0 with input closure/
both EOFs and three tracked pipe threads retired. Actual directory RPC0 closes
in1.624s; all33 ordered trace labels occur, including SD allocation/application,
three original DirectoryInfo.Create returns/privateACL checks and original
FileStream create/write/Flush(true)/Dispose/readback.

Fresh t317-dir-c0197502823a contains three private directories and a77-byte
nonsecret manifest, SHA256ba88eb3ff6ed7dac32a9f84441844295d9edb5182d2b1395e992ec3def8e61cc.
These ordinary QA inputs are intentionally preserved like prior staging inputs;
there is no deletion or cleanup/recovery claim. Managed Dispose returned;
native CloseHandle status is not exposed and is explicitly not claimed.
Independent full305 snapshots/252-service inventory/original55 guards are
exact beforeafter. All59-316 sources/builds/failures/UNKNOWN remain frozen.
No MSI, service, ProgramFiles/store/DPAPI/VPN action occurs.

The primitive succeeds but does not reproduce or explain the two original
integrated stage timeouts. No managed API defect is established. Next inspect
the complete original preparation-script path with trace-only instrumentation,
fresh ordinary identity and preserved auth-copy ownership, before another native
build. Keep original315/313 bindings nonreusable and their command EOSUNKNOWN.
SCM lifetime/Statefault/recovery/caller/fullREQ267/MB4 remain open.


## TASK318 genuine MSI retained SCM lifetime accepted

Fresh f3e6f397727d pinned build passes11 commands, genuine local invalidMSI0
refusals/known DLL free, helper19180exit5 and client25020exit740/outputEOF.
Native59/SDK/312 parent-observer and313 worker remain exact. Controller fixes
I3151 by copying owner auth into the consuming connector and retaining the
owner only until final clear. Full preparation gets trace-only inserts with
an exact byte inverse; materialized phase_packet binds the traced script's
own hash instead of the old function's globals. No API/ACL/time/counter limit
changes. Local29480/22004/28144/18016 plus wrapper28528 exit0/outputEOF:
named projections/new hash/auth consumption/fullPS inverse,74 protocol19audit
87context62SCMpolicy35service-event refusals, Ruff and nativePS parse.

Actual original coordinator27324 exits0/outputEOF/empty stderr in25.492s.
Five original preflight/stage/ready/run/post RPCs exit0/channelclosed. Full
staging captures40 ordered guard/directory/ownership-file/manifest call labels,
plus frame startup/header/body/JSON markers. New source changes establish
observability and correct auth ownership; they do not establish the cause of
old313/315 timeouts. All original failures and unknown command lifetimes remain
preserved. Bounded transfer children36352 upload/2.040s and9460 download/1.807s
exit0 with input/both EOF/three pipe-thread retirement; exact12 exclusive
uploads/five evidence caps hold. Their localEOS is not a remoteSFTP EOS claim.

Actual original native client1376 invokes genuine deferredSYSTEM/noThread MSI,
returnsMSI0/one capsule/callbackerror0 and restores UI/callback with known
intent/package closure; product state staysUNKNOWN. Receiver3180 binds original
self birth/runtime identity. Source exclusively creates disabled never-started
MaskProxyMsiReference312 under the real MSI gate and intentionally retains
original creator/SCM refs in its heap graph until the original host exits.
The worker acquires its distinct process-local0x30005 reference while original
host2820 is live, checks pinned helper command/disabledLocalSystem/SIDtype1/
stoppedPID0/actual96-byte protected SYSTEM/AdminSD and full32-byte serviceSID.
Admission event11 precedes ACK12; no SC_HANDLE crosses the capsule or substitutes
for the initializer's original borrowed creator reference.

Original client SDKJob flags0/total2=known2/active0/terminated0/empty membership
retires naturally. Separate helper1916 Job retains strict total1/active1 before
ACK and total1/active0/terminated0/empty8-byte membership after original helper/
thread exits0 and pipeEOF. Original hostH signals naturally/Wait0/error0/exit0
in109ms. Receiver once-closes thread/process then pipe/host/Job; the fivecap
closures precede service cleanup. The same held service snapshot is unchanged
after original host and whole owned Jobs retire. Delete occurs once at event24,
observer close once25, native OpenService absence1060 on first poll26, and
SCM close once27. Original creator contexts were OS-rundown, not application
known CloseServiceHandle; actual absence after the independent observer closes
establishes this test's retained-context prerequisite without name-only adoption.

All55 pins close only after native/service graph retirement.141events/24071bytes
SHA256a8d0437523af668345d4a8b88681864ccc6961c69161e3a5710888316cb8d24e
pass independent capture/event/SD review. Full305 native snapshots/252-service
inventory are exactly equal beforeafter; protected55/privateACL/SID/key/root/
fixednamespace checks hold and the temporary service is absent. Private staging
inputs/evidence intentionally remain. No State/ProgramFiles/store/DPAPI/VPN
mutation occurs, and no shared installer host is killed.

This accepts the scoped real-MSI retained-SCM reference prerequisite. It does
not accept first-State-write uncertainty, failed handoff/cancel, production
initializer caller, recovery/concurrency/crash or fullREQ267/MB4. Next inspect
the original initializer/storage source and311 ownership design, then build
one first-State-write fault fixture with unchanged trueMSI/SYSTEM authority,
original creator borrow, retained write_unknown graph, metadata-only external
cleanup actor and original-host/wholeJob retirement before owned cleanup.
Build/source/model review must precede separately gated actual fault execution.


## TASK319 first State fault seam built, ordinary primitive accepted

Private test TU includes the byte-exact frozen storage_identity.cpp after all
headers. Only two macros apply: WriteFile routes to the one-byte fault, and
existing observe_storage_object calls route to a read-only tap. The tap returns
the actual original observation and restores its exact LastError after copying
original directory/State IDs and bounded actual SDs into a preexisting private
owner. No mutable handle, nonce, plaintext or ciphertext is stored/exported by
the proof API; no new product getter or MSI/token/DPAPI/create/close substitution.
The original directory ID is needed because refused initializer record() is
absent and product children must remain private. IDs/SD commitments are test
observations, not permission to reopen/clean or installation authority.

Arm is once per process, claims its global gate before binding process/thread,
and cannot be rebound by another thread. The first valid same-thread request
uses the same original HANDLE/output pointer for actual WriteFile of exactly
one byte. Only actual TRUE/one-byte success permits injected FALSE/error31.
Malformed/unarmed/reentry/foreign-thread requests make no native write. Failed
metadata or unexpected native results cannot become accepted evidence. There
is no hook-side handle close or destructor cleanup. The later genuine caller
must retain this complete owner through its uncertain product graph lifetime.

Pinned stage5934yqfa passes11 original command coordinators/exit0/outputEOF:
native format/Ruff/Python format,172 independent parser refusals, configure/
MSVC14.36 SDK22621 C++20 staticCRT W4WX build, then five actual local probes.
The167936-byte image SHA256d918f625d6e91aa471b9e1cc2d6fb284bd5d2111fcfcac385113869594c7627f
links the real instrumented StorageIdentity, whose untouched commit returns1247
without write/crypto work. No fake SYSTEM success is used.

| Original ordinary process | Actual result |
| --- | --- |
|18876 unarmed|5023, no file/native write, one known token close|
|2828 one-byte fault|actual byte A/size1, nativeTRUE1 thenFALSE31, four known closes|
|37852 malformed overlap|87, native writes0/file size0, four known closes|
|33392 reentry|first real one-byte write; second1247/native writes still1, four known closes|
|36544 wrong thread|foreign re-arm1247 preserves original binding; write5/native writes0, original thread waits/exits0 and five known closes|

All five original processes exit0/outputEOF/empty stderr. Native share0 writer
and independently opened metadata-only SHARE_ALL reference coexist while live,
with original IDs/actual SD comparisons. Original thread/process context,
LastError preservation and18 actual once-only CloseHandle results are captured
in strict256-byte binary proofs, stdout set binary before execution. Ordinary
inputs intentionally remain; this is not product rollback or recovery.
Four altered opaque SD commitments are allowed separately, not counted among
172 rejected semantic/framing/provenance cases and not claimed as independent
native SD authentication. Parser constraints follow actual object identity
relations rather than inventing a nonzero-volume requirement.

All59 product/SDK/294-318 evidence remains byte-exact. Product data component
positive commit, DPAPI State write, genuine MSI write_unknown and protected
cleanup are unrun. The local native file is ordinary private test data, not
the product's state store; closing its test-owned writer does not demonstrate
that an uncertain InstalledInitializer may close.

Next compose this frozen seam with the genuine deferred MSI initializer,
original fixed image/service creator borrow and metadata-only SYSTEM cleanup
actor. Unlike318's service-only helper command, the initializer requires the
real fixed ProgramFiles image command/digest. Capture original directory/State
ID+SD before fault without public mutable children; after FALSE31 assert
refused/write_unknown/no record/no dependency closes/retry/receipt-release.
Separate actor waits original writer-host EOS before owned ID/SD cleanup;
its own Job retirement and service observer delete/absence precede55 input pins.
Build/source/models must pass before separately gated actual execution.
REQ267 concurrency/crash recovery/productioncaller/fullMB4 remain open.


## TASK320 first State fault evidence contract and native ABI accepted

This is a private test contract, not installation/cleanup authority. A640-byte
versioned envelope contains the unchanged128-byte ABI2 five-readcap capsule,
40 immutable fault facts, four original object IDs/SD commitments, full32-byte
serviceSID and trusted test image binding. Code review uses the previously
reserved24 bytes for the original admitted ProgramFiles parent ID, keeping640
while binding the inherited ancestor explicitly. No product mutable getter,
writer/SCM/MSI handle, DPAPI plaintext/nonce/ciphertext is added to metadata.
The original five target-local kernel capabilities retain their original meaning.

| Owner | Resources and required boundary |
| --- | --- |
|Genuine SYSTEM MSI parent|Original session/action thread, exclusive disabled service creator/SCM, image and uncertain initializer; retain whole graph until original host EOS, not knownclose|
|Ordinary approved worker|Own live-overlap SCM/service reference and five target-local readcaps; real native admission before ACK, full original host/owned Job retirement and service absence before55pins|
|Proposed SYSTEM actor|Only separately opened read-only metadata for ProgramFiles ancestor/ownerdir/State/imagedir/image, original host readH and private binding/proof pipes; no mutable writer/SCM/session transfer|
|Serialized contract|IDs/SIDs/commitments and scalar facts only; never sufficient by itself to reopen/adopt/clean a name|

The actor's future47 ordered40-byte intent/result records describe binding,
original-host wait, host/token read-close and per-object open/ID-SD/disposition/
delete-close/metadata-close/absence, in State/ownerdir/image/imagedir order,
then parent close. Operation results have explicit per-kind meaning; a
validation result is not fabricated as a direct Win32 return. A720-byte terminal
contains original96-byte host proof, exact counts, four IDs, actual protected
112/112-byte store and96/96-byte image descriptors, and hash of the original
640-byte binding. It requires writer retirement/exit0 within5000ms, all metadata
and closes, and zero protected data reads. Actor Job emptiness remains an outer
worker observation after actor exit, never a claim while the actor is deleting.

Total47*40+720=2600 bytes fits a named new4096-byte actor evidence profile;
historical96-byte host profile remains frozen. No8192-frame/16384-stream/
262144-image/1MiB-input/time/4096-event/131072-total/256-event-count limit is
raised. Full actor hex5200 must not become one event: log each40-byte operation
and the720-byte terminal separately. The141-event prior baseline plus47+two
metadata events gives a prospective190 budget, to verify on the future producer.
Strict complete decoding rejects any failed/missing/reordered/extra operation
or terminal. Diagnostic decoding accepts only exact prefixes or a terminal
failure record as incomplete, never as cleanup success.

Local synthetic checks reject56 capsule/452 actor/88 SD/47 partial cases, plus
74 unchanged legacy wire negatives. Two opaque commitment/ancestor variants
are allowed separately, not mislabeled rejected/native-authorized. Initial
ancestor-field fixture expectations were corrected from reserved-byte mutation
to opaque-ID semantics before native use; duplicate/wrong-volume parents fail.
Native stage limps0bo passes7 original commands0/outputEOF: nativeformat/Ruff/
Pythonformat/models/configure/pinnedMSVC14.36-SDK22621-C++20-staticCRT-W4WX build
and original layoutprobe16272exit0/empty stderr/96 rawbytes.24 sizeof/offset
values exactly match the independent Python layout, including parentID616 and
all640/40/720 bounds. Legacy compile-header metadata is synthetic/unexecuted;
this probe calls no SYSTEM/MSI/file/SCM/cleanup API.

All59-319 product/SDK/evidence inputs remain exact. This accepts only the
contract/layout component. No protected State fault, metadata transfer,
disposition, process/thread/Job cleanup or service activity is executed here.
Next build the complete genuine-MSI parent/client/SYSTEM actor with this frozen
contract and319 fault seam, using294 fixedimage/service borrow and318 lifetime/
SCM observer. Carry the binding through a private read-only inherited pipe;
validate inherited metadata rights and IDs/SDs, wait originalwriter-host EOS,
then open owned deletion handles and emit per-call receipts without retry.
Keep all originalfailure/UNKNOWN and build/source/model gates before actualrun.
REQ267 recovery/concurrency/caller/fullMB4 remain open.


## TASK321 isolated fault cleanup actor builds and refuses ordinary callers

This explicitly scopes the next complete genuine-MSI fixture prerequisite to its
cleanup owner first. Five private QA files compile the complete actor, shared
original-handle access query/immutable DTO predicate and independent native
policy probe. Native59 and all319/320/historical product and QA inputs stay exact;
no product caller or installer is activated. Parent/client packaging and actual
SYSTEM State-fault/cleanup remain separate next work, not replaced by this build.

The complete heap owner exists before native outputs. Real no-thread-token and
primary SYSTEM checks precede argument/foreign-handle access; an ordinary caller
closes its known query token and returns5. The proposed parent must supply
exactly eight distinct inheritable handles: original-host query/synchronize,
private input/output pipes and separately acquired metadata-only ProgramFiles
parent/ownerdir/State/imagedir/image references. The actor queries actual granted
access and type, requiring exact masks and no protected-close flag; no mutable
product writer, MSI or SCM context is transferred. The receiver-local five values
inside the original128-byte capsule are validated as opaque DTO values and never
used as actor HANDLEs.

The private pipe must yield exactly640 bytes and original-writer EOF within5000ms;
empty available bytes alone are insufficient. The actor checks the immutable
fault facts, original parent/four object IDs, fixed image digest/size and full
fixed QA service SID from native LookupAccountName while the creator remains
live. Original metadata observations and native GetSecurityInfo descriptors
must match commitments and unchanged product file-security predicates. The
native allocation/result/free-attempt slots remain owned on any uncertainty;
required-buffer output is never interpreted as success descriptor length.

Original host PID/birth must match inherited host HANDLE, and own PID/birth must
match the capsule. Only wait0/host exit0 within5000ms permits deletion. Metadata
IDs/SDs are rechecked after host EOS, State size must be1, and deletion follows
State/ownerdir/image/imagedir. Each fresh DELETE open is relative to the original
held parent, verifies actual ID/SD before disposition, then known-once deletion
and metadata closes precede relative native object-name-not-found2. An unexpected
output is retained, never adopted/closed/retried to make the proof pass.

The frozen32047-record journal/720-byte terminal is produced directly with
per-call intent/result records. Delete-open result1 is an explicitly derived
known-acquisition predicate over NTSTATUS/completion/information/handle, not a
claimed native BOOL; absence MAXDWORD is the normalized sentinel only after
STATUS_OBJECT_NAME_NOT_FOUND/no output/native mapping2, not a claimed raw
NtCreateFile return. Raw status remains in the actor owner on failure.
Disposition and CloseHandle records carry actual BOOL/error. A failed identity
check emits its failed operation, then exits without a success terminal or retry.
Other failures can leave only a strict prefix, which320 diagnoses as incomplete.
Output-close success remains outside terminal authority: worker must observe
actual EOF, original actor thread/process0 and whole owned Job retirement.
Writer host EOS and actor Job emptiness remain different gates. No protected
State content read, service operation, path fallback, repair or termination.

Pinned MSVC14.36/SDK22621 C++20/staticCRT/W4WX, format/Ruff and old320 models pass.
The initial build xz18dpex31420exit1 exposes C4389 signed comparison, preserved
with EOF; explicit DWORD comparison fixes it without warning suppression.
The first good local build clcfo2wz is preserved separately. Review then factors
the exact native access query into the shared header and tests that original
code on ordinary pinned files in final stage qfk3vwtw. Final ten commands all
reach original EOF: nine exit0 and expected ordinary actor32936exit5/empty
stdout-stderr. Three original policy processes36060/36472/6264 exit0; actual
NtQueryObject returns0/56 bytes/granted0x120089, and each original input pin
closes once before output. Ordinary vector files remain local; no State exists.
Microsoft documents [the basic object information and granted-access field](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryobject);
these scoped native observations add platform evidence, not a universal ABI claim.

The independent Python320 decoder and native predicate agree on804 inputs:
420 refusals and384 permitted/control vectors, including opaque metadata changes
and unchanged zero-field controls. They are not804 negative tests and are not
native ownership/SYSTEM authority. Three batches stay below262144 bytes, no
image/frame/stream/event/time/Job cap increases. Actor169472 bytes SHA
e0484d2ba5b291c69f36e8d3cdcde6ef9e5f9bb729f62d2af68f09ba91a12c1b.
Raw local receipts and previous sources/build failures remain private/ignored.

Acceptance covers source/build, actual ordinary refusal/access query and pure
contract comparison only. Actual inherited handle admission, protected SD
matching, host wait, deletion/47 journals/terminal, actor Job/SCM cleanup and
full first-State fault remain unverified until producer integration and a
separately gated genuine-MSI run. Same-agent review, no independent review claim.
Next compose original294 fixed image/original creator/true MSI session,319 fault
seam and this actor through640 binding and318 worker live-SCM ownership. Preserve
all original UNKNOWN; do not demand another machine before observing a blocker.
REQ267 concurrency/recovery/caller and fullMB4 remain open.
