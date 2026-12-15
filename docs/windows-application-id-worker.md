# Fixed application identifier worker and memory capsule

TASK203 / REQ203 wraps the [original AppID allocation component](windows-application-id.md)
in a dedicated one-shot fixed entry and exact14-source compressed capsule.
Current unpackaged SDK95/source140 is source/fixture accepted. Latest installed
snapshot remains [dev22 SDK84](desktop-package-dev22.md). Actual native AppID,
approved product parent,installed95 and full VPN remain pending; source and
cold-import tests do not establish native allocation cleanup or process fencing.

## Fixed protocol and original lifetime

`windows_wfp_app_id_worker.py` reads one JSON line containing exactly integer
`v:1`, lowercase32-hex `run` and the strict lexical `.exe` `path`. Request maximum
is8192 bytes including newline. Startup deadline is5 seconds,using the existing
NativeReadPipe adapter's maximum4096-byte reads. There are no operation/source/
command/runtime/timeout/handle overrides. Empty fixture EOF returns0 without
creating an owner or claiming any native free. Partial EOF/timeout/malformed
input refuses before allocating AppID. A request is data,not target approval.

State retains the original `ApplicationIdFromPath.__new__` object before its
constructor. Exception-supplied owners are never adopted. Successful output
requires exact original owner type/closed flag, exact immutable AppID/request
path and original `_Output`: attempted/owned/free_attempted/freed must each be
the booleanTrue, with exact c_void_p slot nowNone. Detached data is revalidated.
Only then emit `v`, `stage:observed`, `run`, `path`, lowercase `app_id_hex` and
`allocation_freed:true`. The flag describes that original helper's release,
not another engine/child/file/policy lifetime.

One output attempt, maximum12288 bytes including newline, is consumed before
write. Only exact integer full write and normal flush succeed. Partial write,
write error or flush uncertainty cannot emit a second error record. Before an
attempt, errors use fixed redacted `app_id_uncertain`, exit2 or interrupt130.
No cleanup retry,process/handle adoption,policy install/delete or fallback is
introduced. Failed AppID owner references remain in the helper registry; the
separate child owns no policy and may exit. A future parent must still observe
its original Job retirement and refuse error/exit as native-free proof.

These8192/12288 limits form the new AppID profile. Existing query1024/1024,
policy8192/16384 and capsule196608 limits remain unchanged. An executed512-character
path with502 supplementary Unicode characters and maximum2048-byte AppID proves
the encoded request/output fit these caps. The test also exercises actual
4096/remaining request fragmentation and exact8193 refusal with4096/4096/1 reads.
Payload/IO caps do not bound native OS allocation or RPC duration.

## Exact source capsule

`windows_wfp_app_id_capsule.py` uses old13-source empty-worker closure minus
`windows_wfp_worker.py`,plus `windows_wfp_app_id.py` and its fixed worker:14 files,
119468 raw bytes. Frame length is42948 bytes
including the9-byte prefix; SHA256 `289892802a1b0cc78b3fd59830ff27c208afed8658f583879a036c4e5286dbf9`.
Every source's fixed length/hash is checked before compilation. Exact schema,
canonical base64,zlib EOF/no trailing or multiple streams,per-source decompression
limit and total/inventory checks are unchanged. The memory importer refuses
unapproved package modules and never falls back to installed SDK/files.
AST comparison with committed d8d511c query capsule permits only inventory,
entrypoint,error/origin/title changes; the decoder/importer implementation is
unchanged. Old13/20/22/query14 capsules remain byte-identical.

Cold isolated `-I -B -S` import exercises the actual14-source closure with0 native
DLL/child effects. The two existing optional import edges remain explicit:
private_storage's POSIX TPM path (Windows returns earlier),and key_process's
unused BoundedWorker.start native child path. No broader inventory or fallback
was introduced to make cold import pass.

## Executed checks and remaining scope

18 worker protocol fixtures and16 capsule source tests pass with0 skips.
They cover exact schema/run/path, duplicate/trailing/oversize input,startup and
native adapter bounds,original owner before constructor/exception-owner refusal,
every typed release flag,wrong path/type,one output/partial write/flush/redaction,
full14-source hashes/lengths,frame/decompression bombs/stream mutations and actual
cold import. AppID/pipe/clock are explicit substitutes in protocol tests.

Related358 selected fixture/source tests0skip pass in16.336s; builder11/entry5,
Ruff/format,PowerShell/Bash syntax and scoped diff checks pass. Opt-in native
Session tests are unselected,not claimed passed. Exact source verification
checks140 selected files,currentSDK95/package97,old93SDK/tests unchanged,root
registrations once,frozen84SDK/86inputs and historical archives/inputs exact.

Root commands:

```powershell
build/manager-venv/Scripts/python.exe clients/desktop/test_windows_wfp_app_id_worker.py
build/manager-venv/Scripts/python.exe clients/desktop/test_windows_wfp_app_id_capsule.py
build/manager-venv/Scripts/python.exe build/task203-plan/regressions.py
build/manager-venv/Scripts/python.exe build/task203-plan/verify.py
```

Product worker SHA256 `99334de6b3a2020fecf95cfd4447b46ba5496fa082d482b8093047406d0d650c`.
Capsule SHA256 `ea0432c4a4a70998f8dbe24b184801fda83f917b691c5cea9a2a69767d04b69d`.
Ignored `build/task203-plan/` retains source verifier/audit,frame,original logs,
drafts and earlier18-test fixture before its exact512 boundary refinement.
Initial34 tests passed; refined18 plus unchanged16 also pass in the related suite.
No native test or failed product run occurred here. Plan-check initially required
an explicit hypothesis/verification boundary for output caps; it was supplied
before READY or tracked edits. No separate supervisor/subagent or independent
review was used.

Next: actual Windows approved31411 original Jobs and original runtime/target pins,
staged A/B/A AppID comparison with independent immutable C184 tool,all protected
guards and finite resources. Product parent must then integrate no-ack startup
failure,core/policy/query ordering and abrupt crash behavior. Runtime/AppID data
do not grant file approval,physical device proof or early pin release. Public
Windows connect/recover remains refused. Installation/retention/network ownership/
recovery/default-route/DNS/device switch/fullVPN/MB5 remain open;failed199/local169
unknown resources and old logs remain protected.
