# Product application identifier allocation

TASK202 / REQ202 adds `ApplicationIdFromPath(path)` in
`clients/desktop/maskproxy_device/windows_wfp_app_id.py`. It obtains an AppID
from a strict canonical local `.exe` path and returns immutable detached
`ApplicationId(path, data)` only after the original returned allocation is known
freed. It opens no WFP engine and installs or deletes no policy.

This is a source/fixture component, not yet a bounded worker, native Windows
acceptance, installed93, file approval or complete VPN. The latest native
[query evidence](windows-native-udp-query.md) remains historical source92;
the latest installed snapshot remains [dev22 SDK84](desktop-package-dev22.md).
Current unpackaged SDK93/source136 keeps dev22 metadata frozen; a later package
requires its own version/freeze/provenance and installed acceptance.

## Allocation and lifetime

The [Microsoft AppID API](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)
returns a caller-owned allocation and requires `FwpmFreeMemory0` for its release.
The [byte blob](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ns-fwptypes-fwp_byte_blob)
contains a UINT32 size and byte pointer. The component declares the x64 layout
as16 bytes, alignment8, data offset8 and loads only System32 `fwpuclnt.dll`.
Only two native entry points are added: GetAppId and void FreeMemory.

An original output slot is strongly registered before actor/API access. Exact
integer0 with nonnull returned pointer grants ownership; boolean/float aliases,
nonzero status, null success or an exception cannot grant read/free authority.
An unknown returned pointer remains retained and is never guessed safe.

Only a known successful blob is dereferenced. Size must be1..2048 with nonnull
data before `string_at(address, size)` copies bytes. A known malformed blob or
copy failure still permits one original allocation release if original actor
identity remains certain. Free is consumed before its call. Normal void return
permits retiring our own pointer slot; the API is not assumed to zero it.
Unknown/exceptional/nonvoid release is never retried or called by a destructor.

Original process/main-thread and existing process identity are checked before
Get, blob read and free. Identity uncertainty is sticky and blocks subsequent
identity probes, reads and release. These process checks do not establish a
thread impersonation guarantee. First errors, including false-valued exceptions,
and later cleanup errors keep their original references; any failed owner stays
registered and prevents another allocation in that process. There is no public
close, saved pointer/handle adoption or reconstruction. Successful completion
allows a separate fresh one-shot owner; reinitializing an original owner refuses.

## Path and trust boundaries

Path checks are lexical only, before actor/native access: exact string,4..512
characters, canonical drive-rooted local path, `.exe`, valid UTF8 and at most255
UTF16 units per component. Existing lexical checks reject UNC/device paths,
ADS, traversal, reserved names, controls and trailing-dot/space components.
No resolve/stat/ACL repair or file creation grants approval here.

The AppID bytes/path are data, not proof of a pinned approved executable,
physical device, file generation, policy ownership or cleanup authority. A
future parent must hold original approved target files through their actual
child/policy lifetime and derive the AppID for that exact staged path. An AppID
alone must not release live core or runtime pins.

The2048 payload limit bounds our copied result, not native allocation size or
RPC duration. Valid native success pointers are trusted OS outputs; Python
cannot safely validate arbitrary invalid addresses or recover every native
memory fault. A separately approved fixed worker/original Job is still needed.
Private Python fields and registry checks are not a malicious same-process
sandbox. Parent startup/no-ack failure and abrupt core/policy crash ordering
remain unresolved; public Windows connect/recover stays refused.

## Executed checks and provenance

Explicit DLL and actor substitutes exercise actual ctypes buffers/copies and
lexical/owner logic:26 tests,0 skips. Cases cover embedded zeros/binary data,
maximum2048 payload, Unicode/component boundaries, native status/output mismatch,
unknown Get/interrupt, malformed header/data, copy/type/length errors, void-free
uncertainty, actor drift, platform/layout, first-plus-later errors, GC retention,
singleton/reinit/subclass/foreign thread and read-only capability surface.
No actual DLL or native AppID invocation occurs in these tests.

Commands from repository root:

```powershell
build/manager-venv/Scripts/python.exe clients/desktop/test_windows_wfp_app_id.py
build/manager-venv/Scripts/python.exe build/task202-plan/regressions.py
build/manager-venv/Scripts/python.exe build/task202-plan/verify.py
build/manager-venv/Scripts/python.exe -m ruff check --config manager/pyproject.toml clients/desktop/maskproxy_device/windows_wfp_app_id.py clients/desktop/test_windows_wfp_app_id.py
```

Related explicit fixture/source suite324, builder11 and entry5 pass with0 skips;
Ruff/format, PowerShell/Bash syntax and scoped diff checks pass. Native opt-in
Session tests are not selected, rather than reported as passed. Exact source
verification checks136 selected inputs, old92 SDK files unchanged, root test
registration once, current SDK93/package95, frozen SDK84/package86 and historical
archives/inputs unchanged. No package is built or installed by this task.

Local source hashes:

- Product: `4721ae8c556c3bc1a11f3c54958a766b3444f574327f94864bf8d55ef936c2c8`
- Tests: `7ee3891e7cde102b13552b15b9bd32e0c1754276fc40ef05ac5ebf9c16480448`
- Verifier: `4af8e0057eea198df72b80c1ef615aef8508a487d0a275ee3b223ee85a6898b7`

Raw logs, verifier/audit and original executed scripts remain in ignored
`build/task202-plan/`; Git saves source/docs/ledger, not raw evidence. The first
source verifier incorrectly supplied a relative path to the canonical builder;
`verification-path-failure.json` retains the refusal. It was corrected to an
absolute local repository path without weakening the builder. During a second
guarded test update, the draft patch generator appended a second root test
registration. The exact-root verifier refused it; original generator, patch and
failure log are preserved. The generator now derives roots from committed80832d0
and inserts exactly once. Source/native limits and assertions stay unchanged.

Next: fixed AppID worker/capsule, actual native staged-path A/B/A crosscheck,
approved product parent and startup/crash integration. Installed93, retention,
network ownership/recovery/default-route/DNS/device switch/full VPN and MB5
remain open. Failed199/local169 unknown resources and old logs remain protected.
