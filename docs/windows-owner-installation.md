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
