# Windows native phased Stage retirement

TASK193 / REQ193 verifies the new [RuntimeStage phased API](windows-runtime-stage.md)
using original Windows core, Job, MessagePipe and file handles. Final cohort
task193-stage-702aed2fb7, original coordinator exit0, observed in
build/task193-native-final-1797344399209.log. Thirteen source/fixture QA models
also passed without skips. This remains component acceptance; the policy-close
marker is explicitly synthetic and no real WFP engine or filter is installed.

## Exact context and observations

The approved private dev22 SDK84 installation from TASK188 supplies all original
dependencies and types, pinned by97 outer handles. The one current Stage module
is loaded from fixed SHA d8de41219853bc1dce5866a72878fb6bc5bce82eb429ecaa7dbb2465db0b3db4
and virtual origin task193-fixed-stage.py. It is staged, not installed SDK85.
The approved OpenVPN2.7.10 six-file runtime and immutable TASK184 readonly
AppID executable are checked before use. The C program imports only
FwpmGetAppIdFromFileName0/FwpmFreeMemory0 among WFP APIs.

Both fresh normal and held-suspended-abort cases:

- Affiliate the original suspended CoreChild and MessagePipe to the Stage.
  The normal case resumes exactly once and observes357 output bytes, exit0 and
  EOF. The abort case never resumes, reports exit_code null, no EOF and
  normal false. Forced Job retirement does not become an observed zero exit.
- Invoke retire_windows_child: the original core and channel close exactly once,
  with typed closed/exit_confirmed/job_drained evidence. The same source/target
  approvals remain open and all21 original internal pins retain live handles.
  The readonly retirement property becomes true, all existing live getters
  remain equal, and a second partial call performs no additional native close.
- Observe the original target directory through its already-held pin using the
  original API's52-byte BY_HANDLE_FILE_INFORMATION layout. Record volume DWORD,
  file-index uint64 and creation FILETIME only; require an ordinary directory
  without reparse/device attributes.
- Attempt only an open of the new owned target directory with
  DELETE|FILE_READ_ATTRIBUTES (0x10080), share7, OPEN_EXISTING and
  BACKUP_SEMANTICS|OPEN_REPARSE_POINT (0x02200000). While pins remain held,
  CreateFileW fails with ERROR_SHARING_VIOLATION32, as required.
- Set an explicitly synthetic policy-close ordering marker, then call final
  Stage.close. Before every original internal Pin.close, QA directly observes
  original core/channel retirement. All21 pins close, the Stage registry empties,
  and all five closed properties refuse with the original typed error.
- Repeat the exact owned-directory open after final close: it acquires a handle,
  observes matching volume/index/creation within this cohort and closes the
  original handle once. Raw GetLastError is preserved on success but does not
  determine success; a model explicitly accepts successful acquisition with87.
  Finally all97 outer pins close after original Jobs.

Each case copies7448407 bytes and makes123 real free-space observations.
Minimum free bytes: normal 1944903680, abort 1937162240;
the original256MiB floor and all original bounds are unchanged.
Eight before/after-each/finally protection snapshots exactly match the old
178 Windows92/Linux41 maps. Current source120, SDK85, metadata/root entry points,
frozen dev22 copies86, historical archives and the original readonly C artifact
remain unchanged.

## Handle ownership and evidence strength

The probe registers its owner before CreateFileW and defers worker interruption
across acquisition and ownership update. A failed/invalid handle is never closed.
A valid handle's close attempt is consumed before CloseHandle; uncertain closure
keeps the original handle, owner and first error, and cannot retry. Metadata
failure still attempts the original close once; a simultaneous close failure is
attached without replacing the primary error. These actual generated helpers
have explicit fake-API positive/negative models; the native experiment uses the
real original APIs without replacing their implementations.

QA wraps original CoreChild.close, MessagePipe.close and Pin.close to count or
observe before calling the originals, restoring methods in finally. This
instrumentation is disclosed; it is not independent review or an uninstrumented
product run. The readonly C Job also retires normally before target closure.

The sharing interpretation follows [Microsoft CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew).
The same-target metadata comparison follows
[Microsoft GetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandle).
This is a short-lived observation of one cohort's target, not permanent file
generation proof or recovery/deletion authority. No DeleteFile, disposition,
rename, DELETE_ON_CLOSE, numeric-PID adoption or old-resource cleanup occurs.

## Preserved attempts and implementation review

The initial local run had11 passing tests but the declared12-test guard refused.
Its source is preserved in build/task193-plan/pre-extra-probe-model.py; an actual
metadata-error/known-close model was added. The first original coordinator ran12
passing models then failed before cohort creation or server connection because
the cloned coordinator namespace lacked uuid. Its exact code remains in
build/task193-plan/pre-coordinator-binding-failure.py and its exit1 log in
build/task193-native-1797344258252.log. Explicit imports and a recursive symbol
table check of the actual coordinator's global bindings address that defect.

The next original coordinator passed both native cases and eight guards in
task193-stage-85105c9cd9. A subsequent import-order lint correction changed only QA
bytes, so that accepted audit was retained in its original cohort as
accepted-before-import-sort.json. All executed code, receipts, roots and logs
remain preserved. The final fresh cohort above reran the exact current code and
passed; no earlier failed result was relabeled. Ruff check/format pass.

Same-agent review considered the smaller alternative of promoting the previous
39 fake Stage models; it cannot establish actual sharing or original Job/channel
behavior. Reusing the accepted native lifecycle and readonly C artifact avoids
new product code and native compilation. The thirteen models retain the seven
original strict lifecycle/resource/identity/unknown-close tests, add actual
probe failure/success/metadata/uncertain-close cases, reject partial receipt
types/counts/identity/real-engine claims and check actual coordinator bindings.
No security assertion or resource floor was weakened.

## Provenance and remaining development

Current QA SHA256: df8eee1b50171cc35473a4f343cf4ea539e1d0968268ee90a10072a64234568e.
Audit SHA256: 9ecafea56fce452d8f7586994c1a6593960a0aa569c5db34d6598c705e04aa3d.
Both executed scripts and the executed coordinator are preserved in the final
cohort and checked byte-for-byte against their recorded hashes.

The next work is an actual original-policy close/independent-absence barrier,
bounded fixed filter executor and parent-held target protection across forced
worker termination. Durable journal and Stage are components, not a composed
controller. Installation SDK85, safe retention/capacity, default-route/DNS,
recovery, approved owner/device switches, full VPN acceptance and MB5 protocol
integration remain open. The Windows public connect/recover gate stays closed.
Local TASK169's unknown context, all legacy protection records, foreign host
changes and unrelated services are preserved. No push or publication.
