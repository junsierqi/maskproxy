# 桌面设备工具

TASK214 records the inactive [production owner, privilege and recovery architecture](windows-persistent-owner.md). Source/manual review only; service implementation, native isolation and crash recovery remain unverified. Public Windows networking stays unavailable; retained72289/72296 and all UNKNOWN contexts are preserved.

TASK213 native QA-only exact DACL conflict/refusal and owned restoration/positive cleanup passes:4Jobs/115pins/10oldmaps;retained72289/72296 read-only guards pass. Product persistent ownership/global policy/fullVPN remain open. See [security conflict evidence](windows-persistent-policy.md#task213-security-conflict).


TASK212 native QA-only same-key replacement refusal passes:old originalID72294 versus replacement72295,observer zero Delete calls,replacement independently preserved then its original owner removes it;5Jobs/116pins/10oldmaps and retained72289 guards pass. Product persistent ownership/DACL conflict/global policy/fullVPN remain open. See [persistent conflict evidence](windows-persistent-policy.md#task212-same-key-replacement-refusal).


TASK211 native QA-only persistent exact-target lifetime passes normal/force and explicit ID removal/absence:4 original Jobs,115 read pins per case,16 old maps;source142/SDK96/frozen98/history unchanged. First failed fixture ID72289 remains protected/retained,not adopted. Product persistent ownership/global policy/route/DNS/fullVPN remain open. See [persistent policy experiment](windows-persistent-policy.md).


TASK210 actual installed96 original UDP parent/Stage passes normal/activeEOF/pending-noack:20 original Jobs,71 unique product/115 outer pins per case and22 old maps;zero SDK copy. Source142/frozen98/history exact;global policy/crash/route/DNS/fullVPN remain open. See [installed parent evidence](windows-installed-udp-parent.md).


TASK209 actual installed dev23 SDK96 passes Windows18/Linux15;both owned TPM keys retired,old native6+7 pass,8 old guard maps match. New17module/3frame/15negative contract preserves Linux refusal of Windows actor records. Installed UDP parent/global policy/fullVPN remain open. See [dev23 installed evidence](desktop-package-dev23.md#task209-actual-installed-dev23-sdk96-components).


TASK208 freezes distinct dev23 SDK96/package98:actual PEP517 wheel101/sdist106 and5 provenance models pass;selected142 changes only2metadata hashes,all96SDK and old9archive pairs exact. Installed96/global policy/fullVPN remain pending. See [dev23 build provenance](desktop-package-dev23.md).


TASK207 actual scoped source96 parent/Stage graph passes normal, active EOF and pending-history no-ack:20 original Jobs retire,71 product/110 outer pins per case close in order,22 old guard maps match. Product source142/SDK96 unchanged; installed96/crash/global policy/fullVPN remain open. See [native parent evidence](windows-native-udp-parent.md).


TASK206 fixes the scoped parent resume adapter: fresh original ChildIdentity and exact ResumeReceipt/state required;75 models/QA4/related394 pass. SDK96/source142 unchanged; actual native parent/installed96/crash/global VPN policy remain pending. See [resume contract repair](windows-udp-parent-resume.md).


TASK205 source/fixture-only fixed UDP policy parent and Stage fence:70 models/QA4/related389 pass,SDK96/source142; old94/capsules/frozen86/history exact. Native parent/crash/global VPN policy/installed96 remain open. See [original policy parent](windows-udp-policy-parent.md).


TASK204 native AppID component accepted: actual14-source A/B/A matches independent C184;8 original Jobs retire before65context/97outer pins and six old guard maps match. SDK95/source140 unchanged; approved product parent/installed95/fullVPN remain open. See [native AppID evidence](windows-native-application-id.md).


TASK203 adds the fixed AppID worker and exact14-source capsule:18 protocol/16 capsule tests, SDK95/source140; old93/frozen86/history exact. Actual native AppID/approved product parent/installed95 remain pending. See [fixed AppID worker](windows-application-id-worker.md).


TASK202 adds a source/fixture-only original AppID allocation helper:26 models, SDK93/source136, old92/frozen86/history exact. Bounded worker, actual native AppID, installed93 and product parent remain pending. See [application identifier component](windows-application-id.md).


> Latest accepted installed snapshot: dev22 / SDK84, TASK188 Windows17/Linux14 and TASK189 Stage lifecycle.
> Current unpackaged TASK201 SDK92/source134 has actual14-source read-only query/free/Job and22-source policy component acceptance.
> TASK197 writer, TASK199 worker/quarantine and TASK201 live/parked/retired query/C crosschecks pass; installation92 remains pending.
> First failed199 original retirement stays unknown; approved product parent/startup cleanup, parent crash ordering and full VPN/MB-4 remain incomplete.
> Historical notes below retain their original scope.
> See [dev22 installation evidence](desktop-package-dev22.md), [native fixed worker](windows-fixed-udp-worker-native.md) and [native read-only query](windows-native-udp-query.md).

TASK180 / REQ180 工作源码新增纯数据UdpBlockCandidate，固定程序路径/预期哈希/
IPv4 UDP四条件及动态BLOCK，严格4096字节规范重放；17项测试/4项QA/11项构建
模型通过，数据操作审计效果尝试0。工作SDK82尚未打包，旧安装SDK81/冻结83输入
保持；候选没有原生执行、日志或恢复权限。见[契约与源码验收](windows-wfp-udp-intent.md)。

TASK179 / REQ179 已完成固定自有程序路径、UDP及测试远端条件的真实动态WFP
过滤夹具：normal/force两轮各基线3/不同镜像3/关闭后3独立往返，受阻阶段无peer
报文；独立精确键缺失、原始Job先于95读句柄退役、旧92/41一致。实际属性区分
正常0/终止前为空与强制未知码；动态移除不是崩溃后全局kill-switch。生产过滤
执行器、路由/DNS/完整VPN仍未完成。见[规则实测与失败边界](windows-wfp-filter-native.md)。

TASK177 / REQ177 当前开发源码推进dev21/SDK81：正式Windows connect/recover在
Controller构造/状态/锁访问前拒绝，错误windows_network_policy_unavailable，旧
记录保留；注册/状态/帮助与Linux派发保持。新源码固定嵌入的实际Win85检查4CLI+
2SDK拒绝/0原生效果尝试、原Job0先于93读句柄及旧92/41保护通过。旧dev20安装包
仍未包含修复；TASK178已另行完成dev21实际安装验收，见[Windows入口策略检查](windows-controller-policy-gate.md)。

TASK175 / REQ175 已在Windows85/Linux99使用批准OpenVPN2.7.10，通过固定暂存UDP
转接完成dev-null TLS1.3双向证书校验及严格初始化；错误服务器名称实际拒绝且未
初始化，虽核心退出0也不算认证通过。原核心/Job/进程组/运行时退役，94源码加7
核心读句柄最后释放，旧92/41保护一致。只是隔离核心控制通道，不是设备/计费或
完整VPN；失败夹具、固定地址元数据/manual模式和源码边界见
[标准核心TLS实测](windows-openvpn-null-tls.md)。

TASK173 / REQ173 新增尚未激活的 WindowsUdpRelay：本地独占回环 socket 与既有
WindowsUdpTransport 组合，每步每方向至多一个有界报文，固定端点过滤、无重放，
两个原资源关闭各尝试一次且未知结果保留实际对象。34项替身测试、24项传输回归及
11项构建模型通过，无本机原生执行。源阶段SDK81；dev20冻结82输入及已安装SDK80
保持不变。端口匹配不是进程认证，批准核心/安装后真实转接及完整VPN仍待验收。
详见[本地UDP转接组件](windows-udp-relay-component.md)。

TASK174 / REQ174 后续在Windows85实际执行独立固定的TASK173转接源，依赖仍为
dev20安装SDK80，六真实原始socket/两转接对象/九次到Linux99往返及独立peer源端口
序号一致；空收、外来报文丢弃、参数和错误线程拒绝通过，原始Job退出0先于94读句柄
释放，peer退出0EOF，旧92/41保护一致。只是暂存源码组件实测，没有启动OpenVPN或
发布SDK81安装包；首轮QA序号错误失败记录保留。见[真实本地UDP转接](windows-udp-relay-native.md)。

TASK164 / REQ164 accepts new immutable dev18 SDK78/package80 in
`desktop-package-t164-dev18-d38ef6fb94`. Wheel83/sdist88 match accepted
TASK163 SDK sources and reviewed README/metadata; all80inputs stay frozen.
Actual installed cohort task164-71767cf119 passes Windows13/Linux10 modes,
fixed20source durable capsule/typed contract and Windows6empty+7durable native
cases, original coordinator0. Both owned TPM test keys retire; selected92Windows/
41Linux protections and old151/143/136/127 packages remain unchanged. Force
retains SQLactive/codeNone/no close witness; original children/Jobs retire before
root/runtime pins, root write/delete opens refuse32 while held.
Linux29resource checks observe peak62080323bytes, minroot248348672,
tmpfs1189310464 and MemAvailable2500456448, retaining original192MiB reserve
and128MiB observed fixture budget. These are observations, not OS reservations.
QA/executed coordinator SHA256
`eb8ad008979da515b660599b799a0e0c7acf17e9944eb9b999faabeddc4d8975`.
Exact reviewed offline dependencies/vendor37 and original private/runtime/
guard-finally policies hold; no dependency upgrade, mount, reboot or old guard reset.
Frozen package README records the source-freeze state before this installation
acceptance; this external document records the later installed result.
Temporary Linux install, no persistent deployment/publication/fullVPN/controller/
filter activation/physical fault or live vulnerability clearance claim.

Historical TASK151 / REQ152 freezes dev17 SDK77/package79 into exclusive build
`desktop-package-t151-dev17-15d05393b2`; README reviewed before freeze and all
package inputs remain immutable afterward. Wheel has82 members, sdist87; source
bytes match the accepted TASK150 SDK subset/current93 inputs. Historical143/136/
127 archives remain unchanged. New QA adds actual installed Windows13/Linux10
component modes, fixed19source typed durable contract on both, and7original
durable-parent Windows native cases alongside6old supervisor cases. Ten local
QA models pass including changed frozen-source rejection. Final actual installed
cohort task151-9f8310372c passes Windows13/Linux10 modes and both owned TPM-key
retirement checks; Windows6old+7durable native cases pass, original coordinator0.
Actual installed77source origins/frozen archives/current93 and selected92Windows/
41Linux historical protections match. Force stays SQLactive/codeNone/no closure
witness; root write/delete access open refuses32 without mutation.
Linux 29resource checks observe peak62049582bytes, minroot219160576/tmpfs1375879168/MemAvailable2388340736.
Original bounds hold; no kernel quota or persistence inferred. Exact reviewed offline dependencies/private
runtime extraction/protection-finally and original Linux temporary resource
limits remain; no fullVPN, controller/filter activation, persistent Linux install,
physical-powerfault or live vulnerability clearance/publication claim.


TASK150 / REQ151 corrects the confirmed old `EmptyWfpWorker` completion
classification. Normal release now requires successful validation of the entire
terminal protocol (typed records, EOF, no extra/partial bytes, exact observed
status/reason). A known engine close, observed zero and normal original Job remain
independent positive facts after protocol failure. Old21models and unchanged
new31durable models pass; actual-child reader corruption fixture/full native
regression passed in task150-17ce2e0004, original coordinator0.
The actual original child supplies a valid engine-close record and observed0;
explicit reader fixture appends4bytes, close refuses normal release while
preserving known engine/Job facts. Prior native6supervisor/5prepared/6writer/
9framed/7durable parent cases and other91 exact source hashes pass.
Both fixed child capsules and durable parent remain
byte-identical; no network/controller behavior or package/install change.

TASK149 / REQ150 stages `DurableWfpWorker(runtime_root, journal_root)` on the
unchanged finite parent IO/control/wait implementation. Its fixed child uses the
TASK148 exact19 compressed source capsule and TASK147 original durable writer.
Private root preflight precedes target probing; original ancestor/root pins are
registered before initialization and rechecked. Runtime/journal equality or
ancestry overlap is refused before child creation. Original child/Job retirement
must be positively known before root pins and approved runtime are released.
Unknown root-pin close (including partial constructor cleanup) is attempted only
once; original binding, nested security owners and first errors remain retained.
Normal release additionally requires a completely validated terminal protocol;
a valid close record followed by malformed/extra output is refused.
Parent closure, worker resource retirement, engine closure, durable journal
completion, normal Job/observed exit and normal release are distinct witnesses.
Abort cannot synthesize durable completion or clear the active pending journal.
Fixed15s startup/10s terminal phases do not cancel synchronous OS/SQL/file calls.
No filter/controller activation, saved-record force recovery, history rollover,
new package/install or full VPN acceptance. Thirty-one model tests cover these
boundaries. Final task149-c39b1ff18e passed291tests/0skips, prior native groups
and7 actual SDK parent cases on backup Windows30; original coordinator exit0.
Root write/delete access opens refuse32 without mutation, original BFE presence
and exact absence independently checked, SQL closes normally/keeps active on
abort. Vendor37/oldQA34/old91/protected facts/historical packages unchanged.
First290 pass task149-c9888c698f remains historical before terminal-completion fix.
The old empty supervisor completion-classification defect was confirmed by a
separate model; TASK150 now repairs it with distinct native validation. Retained32-row history has
no rotation and refuses capacity/pending operations, not production availability.

TASK143 / REQ144 freezes currentdev11 SDK71/package73 in
`build/desktop-package-t143-dev11-a810ad62ac/artifacts/`; active build record is
`.idea-to-code/continuous-hardening/artifacts/task143-build-final.json`.
WheelSHAd4194b57c934a0bc768707139c08e8b01a56b8995e1ff6f1c5e9a5401e01e836;
sdistSHA10637e91835c63e351c51fd62d5eff696c8180b446452747edb930b88be574e4.
Actual installed11Windows/9Linux modes pass in task143-01b5f4e5be, including
installed metadata/origins/dependency refusal/CLI/cold worker/TPM key/IP/service/
address-route and13-source capsule+typed worker contracts; Windows TAP readonly
status and genuine installed supervisor6cases additionally pass. No checkout/PATH
fallback, each loaded SDK module remains within actual installed prefix.
Windows rootC:/Users/test/mpqa-20261210/t143i-ada4879cdc43; Linux temporary root
/dev/shm/maskproxy-t143-b0f584cffac0/t143i-bb7b2888ce56. Temporary memory install
is not persistent packaging/reboot durability; fullVPN/controller/filter/ownership
recovery and physical-device attestation remain separate unresolved MB4 work.


TASK142 / REQ143 adds inactive fixed SDK supervisor. Public input is explicit
approved runtime root and typed1000/60000ms profile. Internally creates exact
ApprovedWorkerRuntime and NativeWindowsProcess/private stdin/stdout; strong
singleton original resource mapping is installed before each native init. No
caller context/child/source/commands or saved-state adoption API. Fixed13-source
capsule sends512-byte chunks; strict two1024-byte records/2048total validate
v/run/hold/key/terminal types, duplicates, reason and code. Control attempt is
committed before write and uncertain/partial control never replays. close,
disconnect,wait,abort retain distinct normal release/engine-close/Job/exit facts.
Partial/unknown child retirement keeps original runtime pins and blocks another
worker. First failure survives later diagnostics; cleanup retries only original
resources. Confirmed child.closed/exit_confirmed/job_drained precede context.close.
Workingdev11 SDK71/source81, no new SDK archive/installed/controller acceptance.


TASK141 / REQ142 adds inactive ApprovedWorkerRuntime(root): Windows amd64,
main original thread/process, explicit token-profile private root containing
`python-3.14.11-embed-amd64.zip` plus exactly37 vendor files. The bundled archive
SHA52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964 authorizes
only that distribution, not caller file maps. Archive12663205bytes/vendor24545714
bytes; bounded16MiB archive/member,128 flat unique regular entries/64MiB total,
required executable/DLL/standard-library/pth/license and isolated pth paths.
Original ancestor/archive/vendor read pins registered before initialization;
partial/uncertain pins and nested security resources retain a strong owner and
first failure. Reinitialization/foreign process/thread/closing use is refused.
The caller must retire its original child before context close; SDK has no launch,
child adoption, download, extraction or ACL repair. Fixed supervisor remains next.
Workingdev10 SDK70/source79, no new SDK archive/installed distribution acceptance.


TASK140 / REQ141 adds inactive `windows_wfp_capsule`: thirteen fixed source
hashes,110395 original bytes, ASCII v1/base64 payload at most196608bytes preceded
by eight lowercase hexadecimal digits and LF. Exact-length4096maximum reads leave
subsequent worker requests/control unread. Duplicate keys, typed version aliases,
module/path additions, modified hashes and malformed/truncated/oversize frames
refuse before source execution. Memory importer has empty package path and denies
unknown package modules rather than falling through to disk. Fixed empty-worker
entry only; public bootstrap is code, not a generic caller-command facility.
Workingdev9 SDK69/source77 is not built/installed. Explicit interpreter approval,
SDK parent supervisor, controller activation and fullVPN remain incomplete.


TASK139 / REQ140 accepted staged borrowed pipe/fixed empty WFP worker evidence:
final native cohort `task139-091921995e`125 regressions/0skips plus5 original Job
cases, coordinator exit0. Release/peerEOF/timeout exit0 have known engine-close
records; invalid control exits2 with known close and is not a normal Job receipt.
Forced startup exercises empty-output polling until0.2s negative fixture deadline
(ordinary15s startup/10s terminal unchanged), then original Job termination/drain;
it has no observed leader exit code and no engine-close witness. Unknown is never
converted to zero/normal. Every case retires original child/Job before all34
runtime and68 SDK read pins. Source/runtime/old66/five tests/selected old native
installer/guard/protection facts and frozen dev6+dev5 remain unchanged. Initial
`task139-9577f14237` passed prior force-path fixture; f9195a885e failed before SSH
because launcher USERPROFILE was wrong, corrected without hostkey-policy change.
SDK68/source75 workingdev8:10reader12worker models pass; ready/closed maximum2
attempts/2048bytes, startup1024/5s/v1/run32/hold1000or60000ms, no renewal/generic
commands/elevation. Borrowed pipe requires exclusive retained stream; FD snapshots
are not authentication/ABA proof. Source-bootstrap header reads one byte at a time
and accepts only the fixed approved fresh QA namespace, avoiding buffered read-ahead,
cache/extras and private context in argv. Native RPC needs actual parent Job bounds;
worker/transaction timers alone do not provide them. No filters/controller/network
rules/production worker approval/durable recovery/crash-rundown/fullVPN acceptance.
Native executed coordinatorSHAd57b89178dc2a6825a5d874b36e0cb76ca4b3c9f83385273e7446f4b9ef1d842.
After native run, parent terminal validation was strengthened to reject bool/int/
float equality aliases.20 malformed-equality cases reject; all4 recorded actual
closed frames revalidate and forcedNone remains unverified engine closure. Current
QA SHA5db5bed5bd89cf32551b340a97943b05540087d2cfeb925b5f1136e6255d77d2 was not
rerun remotely; actual SDK75 inputs and child bootstrap are byte-identical. This
last change is fixture/source record validation only, not a new native execution
claim. Ruff/format/AST5/builder11/PS+Bash syntax pass; no new dev8 package/install.

TASK138 / REQ139 inactive original dynamic WFP session component accepted:
`task138-8f9b866d7b` actual backup Windows30 passes103cases/0skips, including20
ownership models,2 native no-filter cases (three fresh normal sessions), and old81
readonly cases. Coordinator exit0; source/runtime/old installer/guard/protection
postchecks hold. Original65 SDK/four test bytes/frozen dev6+dev5 remain unchanged.
Independent pinned SDK C confirms FWPM_SESSION0 all8fields/72bytes/align8, GUID/
display layouts and deterministic pointer-free input golden; C calls no WFP API.
Final moduleSHA44aaf5de500a53f5feb827b9ae7393a66546b84de9d990464cf6632fda8ca98d;
coordinatorSHA0953ff91449d299d0a01db080b75a2dce681ab12ea13d9588bdc406ba72c210d.
System32-only typed local WINNT/dynamic engine, BFE-only input fields zero, live
process/calling-thread and nonimpersonation query, strong original registry and
deferred signals; unknown open/token/close blocks replacements and never retries
an uncertain close. No raw-handle adoption or filters/routes/DNS/controller change.
Initial `task138-a7824d384f` normal103passed, then review found repeated error could
replace the exception retaining a nested native reference. First uncertain
resource failure is now retained separately from last diagnostic error. Actual
archived-source weakref/GC counterexample fails before fix and passes after it;
new nested-owner case plus final complete103 were executed. First artifacts remain.
Local20models pass with2 explicit native skips; Ruff/format/AST3/builder11 and
PS/Bash syntax pass. Working versiondev7 has66 SDK inputs/source71; no new dev7
archive/installed acceptance. This is empty engine lifetime, not filter deletion,
crash-rundown/shared-route/physical ownership/fullVPN. Native RPC calls need a
separate bounded original worker before activation; transaction wait is not an
RPC timeout. No old logs/guards or hosts reset, no host networking rules changed.
Primary source: https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0

TASK137 / REQ130 exact olddev5 Linux parity accepted in `task137-360bd8fe09`:
7 isolated installed modes (origin/dependency refusal, boot, worker EOF, native
TPM component, IP/service contracts), original owned key retired and coordinator
exit0. Original SDK63 wheel2bcd071a23cb90ff02e28e8685af7b43a016d0968d4dd3b378f883e337664ed6
and sdist1e77d21cf2e66e3fa81509d052888d9586792c03b0e40fa06d71a88d76deab64
are unchanged, no rebuild/version substitution/Windows repeat or old installed
root/key adoption. Old63/current65 subset and dev6 frozen artifacts remain exact.
Executed QA SHA6e47aa10040d87747aacd8d56a380322cc07264666a851e7db9a128e81cf6a8a
and inherited resource-parent source match current.9 models/Ruff/format/AST pass.
23 resource checks: peak61740458bytes, min root218980352/tmpfs1506459648/
MemAvailable2548912128. Original192MiB root and private temp/resource policy kept,
no mount changes/old cleanup/reboot. Old41/tool/source/selected protections hold,
including failure-finally checks. Temporary installation provides component
parity, not persistent installation/reboot durability/fullVPN/native ownership.
This closes the literal REQ130 component backlog; other MB4 requirements remain.

TASK136 first actual cohort `task136-be78d5bc09` remains failed. New65 installed
Windows origin/dependency/boot/worker/TPM key (owned_key_retired=true), old IP and
service contract modes passed. The new address/route fixture constructed ctypes
buffers under a guard denying all ctypes events; from_buffer_copy was correctly
refused before projection, not a native network effect. Preserve all failed logs/
private directories. Align with existing IP contract: construct owned golden
buffers before installing the unchanged broad projection guard (all open/os/
ctypes/socket/subprocess/registry/sqlite). Actual local projection then passes,
2 malformed data cases and6 forbidden event models refuse. Add selected protected
postchecks in finally for subsequent failures, instead of success-only snapshots.
Fresh final cohort is required; do not reuse failed native keys/proof identities.

TASK136 / REQ138 accepted new immutable dev6 SDK65/package67 and fresh installed
component proofs in `task136-3885c2f75a`: Windows85 has9 modes, Linux99 has8,
original coordinator exit0. Actual current installed origins/metadata/dependency
negative/origin negative/CLI/boot/cold worker/native TPM key retirement/IP/service/
address-route contracts pass; Windows readonly TAP status also passes. Data-only
new contract refuses2 malformed fields and6 forbidden event models; it executes
no native getter/setter. Selected Windows92/Linux historical41/source/tool/olddev5
postchecks hold, including finally checks on failed operations.
Build `build/desktop-package-t136-dev6-cfec80026b`: wheelSHA
79eba2b2f077eb58adc1eb2c71e8aa7cf703517ddb46a4f0c29366793818575f, sdistSHA
7a92c55a8b3c3e2d13712ea07e05b1a21991f0ac23a052acfd721de470edf78e.
Executed QA sourceSHA e6b4363c14a6fc475a544b4f48226cbd8f1b5f066e5623d9dcf7226468cf2e51
matches current. Six models/Ruff/format/AST plus4 invalid root prefix cases and2
failed-operation finally snapshot models pass; initial failure remains historical.
Linux uses `/dev/shm/maskproxy-t136-b075b563d949`, private root700 and original
inode/boot/current approved Python, existing exec tmpfs.25phase checks observe
peak61778326bytes, min root219025408/tmpfs1571454976/MemAvailable2595495936.
Prospective closure+venv budget89652829bytes; original root192MiB retained.
Admission/observed128MiB is not a kernel quota/reservation. All installer temp paths
stay in owned memory root; no mount flags changed, /run noexec rejected. Linux
installation is temporary: no persistent installation/reboot-durability/full VPN
claim. No old files/logs/guards/host reboot/publication. REQ130 explicitly names
olddev5 and was left open at TASK136; TASK137 now records its separate exact-version
Linux proof. Currentdev6 was not substituted for that recorded version requirement.

TASK135 / REQ137 adds an inactive complete readonly native unicast address
observer. Original64 SDK inputs stay byte-identical; working dev6 now has65,
while frozen/installed dev5 remains63. GetUnicastIpAddressEntry is a single typed
System32 getter with a caller-owned80byte row, current GUID/LUID/index checks,
immutable complete12-field semantics, raw IPv6/scope/timestamp data. Query prefix
is not the mutation prefix; only1168 is finite absence,2/unknown/partial/drift
refuse. No setters/table allocation/free/cleanup authority or controller activation.
Independent pinned SDK C confirms all12 offsets/alignment and full golden row;
Actual `task135-59321159c8` approved backup Windows30 passes81cases/0skips:
13 address models+3 native IPv4/IPv6/finite absent, plus old65 readonly cases.
Original coordinator exit0; protected installer/runtime/origin/pending evidence
and all old64 source bytes/immutable dev5 unchanged. Local13models pass with
3 explicit native skips; builder11/Ruff/format/AST3 and PS/Bash syntax pass. Existing QA explicitly enforces backup30,
correcting the planning note mentioning85; no host switching fallback is used.
Timestamps/origin/absence/status never establish ownership, ABA exclusion or zero
usage. Root check commands include the model test; full root checks/installed
dev6/full client acceptance are separate. No OS/driver install or old guard reset.
Primary API/row references:
https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getunicastipaddressentry
https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_unicastipaddress_row

TASK134 / REQ123 readonly WinPE metadata accepted: `task134-8a49f5ee94`, guest
9ca0664b5833, Guardian4310970cc34b. Original Task121 Guest/control/resource/
metadata verifier and1200s/300s/KVM2GiB2CPU/noNIC/no-data-disk/root192MiB bounds
remain unchanged; only obsolete HTTP/cache experiments replaced by verified SSH
source. Actual protected screen19 shows matching BEGIN nonce and source
D:\sources\install.wim; screen20 shows all4 indices/names, successful operation,
DISM_EXIT=0, SOURCE_COUNT=1 and matching END. The original private calling/returned
receipts, owner/source and both frame hashes were checked; unchanged original
console verifier accepted the explicit same-agent manual-inspection witness.
Serial returned0bytes/SERIAL_MODE_EXIT=1; this is not automated text attestation.
DISM10.0.26100.2454 differs from WinPE kernel10.0.26100.32230. Images1/2 are
Standard Evaluation/Core and Desktop Experience;3/4 Datacenter equivalents.
Actual expanded sizes:11314380582/24699866265/11313178689/24713557217bytes.
Desktop variants exceed existing16GiB backing; no disk attachment, installation,
license click, backing growth/reinitialization or host reboot occurred.
Original component normal/returncode0 after1066.114s; guest/cgroup/exporters/pins
terminal precedes Guardian normal release/original Job retirement/source release.
Original coordinator exit0. Old image/FileID/samples/claims, backup protections,
Windows85 protected92/installed63/tooling/local64/dev5 remain unchanged. Two
models/Ruff/AST checks pass. Scope is readonly metadata fixture plus protected
manual inspection, not complete native client/VPN or catastrophic crosshost
recovery. Full proof is in the active ledger artifact cohort; old failures remain.

TASK133新只读源链路 `task133-eb104c53d5` 实际验证签名SSH/NBD、原生Guardian、
64MiB/八个跨大偏移范围/新连接字节及只读标志；客户端拒写、原导出停止后
读失败。Linux原子进程/pin先退役，Guardian后正常释放，协调器exit0；旧92/
安装63/工具/本机64/dev5及介质保持，根盘192MiB保留量不改。5模型/源码检查
通过（2个夹具后加、运行逻辑未变），没有数据盘/VM/DISM/安装；跨主机灾难性
退役次序和实际服务端WRITE未验证，不得外推正式客户端或完整恢复已完成。

TASK132当前是QA持续只读介质pin/原Job生命周期组件，非正式客户端。首轮达到
完整源ready但竞争写验证失败，旧审计无完整退役回执，保留未完成；源数据原生
信息未变。实测SSH继承只读stdin不可修改非阻塞模式（错误5），改为System32
只读Peek，未放宽权限/EOF/超时。`task132-390c67fb51` 新normal/EOF/1秒timeout
实际通过，均有原Job退役/源码pin最后释放回执；持有时写打开32拒绝，释放后可
打开但未Write。每次完整源核对，旧92/安装63/工具/本机64/dev5及介质保持，
原协调器exit0，10模型零跳过/Ruff/格式/六AST通过。没有Linux导出、VM、DISM
或安装；原失败审计不清，未来导出须先退役，再正常释放guardian。

TASK131仅推进介质前置项：新pin完整本机源、原批准Windows85工具/SDK63/
旧92保护、新私有原生空文件和现有文件SFTP；关闭后原ID/ACL/刷盘/只读完整
复读及原Job退役，不控制共享sshd。首轮同步7.5MB/s由原本机进程对象终止，
1084522496字节部分文件只读核对后保留、不采纳删除。新目录改为来源绑定
Paramiko5.0最多32个WRITE/1MiB、每窗口收齐ACK，11模型通过，所有余量/超时
不变。`task131-2c74693d3b98` 完整新传输490.68秒/16.61MB/s，原生刷盘、只读
全hash、原Job正常退役及原本机exit0通过；原ID/私有ACL/8152356864字节与
allocation8152358912，SHA256 `7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51`
一致，旧92/安装SDK63/本机SDK64/dev5保持。11模型零跳过/Ruff/AST通过，尚非
导出/VM/DISM或正式设备工具完成。下次须重新验证/pin。

TASK129本机私有媒体上下文因profile额外写主体/原Miniconda exe硬链接被拒绝，
未修权限或放宽规则，REQ132仍阻塞。TASK130公开ISO暂存只处理无秘密的不受信
QA输入：原Job、独占写句柄、原stdout摘要/FileID、退役后只读pin完整复读；
公开记录不构成私有状态、归属或安装授权。完整公开介质在
`build/task130-media-6916ad4221b7/completed.json` 已观察：8152356864字节、原Job
exit0正常关闭、原stdout/只读pin完整复读SHA256均为
`7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51`，身份/最终
allocation8152358912/SDK64/dev5前后保持。当前十项模型和原native保留夹具通过；
完整下载来自此前八项源码，后续仅加固异常清理，没有第三次下载。以后仍需
重新pin/验证；不代表传入、DISM、正式设备客户端或VPN验收，REQ123/REQ130未关闭。
首轮完整响应后失败且Job已退役，未接受；小型原生夹具复现NTFS写句柄关闭前
额外预留、关闭后精确分配，修正检查时机但保留退役后原严格断言。新目录完整
重试，不采纳旧文件。实际竞争写打开已被共享冲突32拒绝，无Write调用。
第二轮实际关闭前额外预留已记录；NativePins另修复退役不确定时外围提前释放
的错误，实际等待中的原子进程/强持有/写拒绝/原Job退役后释放有回执。Windows85
只读预检原profile/SDK63/保护92条目通过，空闲约17GB，没有创建远端媒体。

TASK128 当前工作SDK64/dev6加入只读原生路由行观察，独立SDK C布局/golden及
`task128-4462b2eb1b` Windows65项/无跳过通过；原63字节不改。Linux源码模型
60通过/5个Windows原生跳过，不等于新安装。新增模块不开放路由写入/删除，
Age、协议或缺失结果都不是归属/计费/恢复授权。dev6尚未构建安装；冻结dev5
SDK63/Windows8证明原样保留，完整客户端/REQ130与REQ123仍待继续。

TASK127 将当前SDK63冻结为独立dev5 wheel/sdist，旧dev4 SDK61归档保持。
`task127-b622b6eb5b` 在Windows85全新私有环境通过8个安装组件证明，包含
新增服务模块的数据契约、来源/依赖拒绝、密钥组件、冷worker及只读状态。
63输入/依赖成员/来源/隔离和旧92选定保护条目检查通过；没有构造服务会话
或拨VPN，也未发布或系统安装。REQ130 Linux当前安装仍因仅约212MiB空闲、
需保留192MiB而待验证；旧安装不能冒称当前dev5。完整设备切换/网络恢复未完成。

TASK126 新独立服务会话协调模块已通过 `task126-8c7f1cea29`89项/无跳过。
它只管理已验证的原始进程/通道生命周期：终止拒绝会话，未确认关闭时保留
原所有者和文件持有，防止新会话接管。日志与进程管理职责分开；SDK现为63
输入，原62字节不改。六个原生夹具回执及旧保护保持，批准元数据仍为显式替身。
尚未构建/安装当前新包，真实OpenVPN请求/原生网络/完整设备切换仍待开发验收。

TASK125 `task125-01dc15c5a3` 原生组合回归76项全通过/无跳过，三份哈希回执
确认正常错误ACK与两类故障路径的原Job退出、排空及child/pipe先于pin释放。
实际验证原生管道、原进程句柄身份和DPAPI，OpenVPN批准信息仍为显式替身；
没有冒充真实核心拨号或网络执行。源码65输入/SDK62、旧保护与批准运行时保持。
故障私有记录与首轮结果保留，完整平台/设备切换/协议路线图尚未完成。

TASK124 新增未激活的服务请求固定拒绝流程：持久calling/report50后才单次
发送错误ACK，成功写完或出现任何异常均终止原通道复用，保留原清理所有者。
本地131项通过/61原生明确跳过；写完成、报告和通道终止都不代表核心收到、
原生执行成功或子进程已经退役。完整Windows执行器/资源归属/恢复仍未完成。

TASK123 在新私有Windows源码阶段 `task123-a2d523b69b` 完成当前版本65例
回归/无跳过，分别为19个模型、9个实际存储/DPAPI/并发/故障夹具及37个
消息格式用例。旧安装器4文件/reported8、批准运行时及源码来源检查通过；
SDK输入数62不变，既有dev4归档保留。尚未验证真实核心发送请求的成功路径，
未执行网络修改/ACK，也没有据此完成Windows客户端、安装或其他协议。

TASK122 / REQ124 在现有服务日志模块接入原始通道的准备记录读取：核对原
运行时持有的进程/通道对象及原进程句柄身份，读取前后均检查；任何消费或
落盘不确定性使该通道终止复用。它仍是未激活组件，适配器字段不是归属证明，
没有网络执行、ACK或恢复授权，尚未接入正式控制器。

TASK121 / REQ123 已按外部依赖受阻关闭本轮执行，尚未验收。官方只读
ISO 的范围读取在既定20秒HTTP、40秒客户端和1200秒控制租约内不稳定；
最终 `task121-81383d409d` 实际引导约7分钟后仍仅约3%，没有 DISM 索引结果。
原客户机退出0、自有cgroup空；原16GiB文件身份/分配/首尾样本和声明回执
后置核对一致。保留所有旧保护、失败与组件证据，未安装 Windows。
当前512KiB块的缩小缓存夹具以10个独立客户端各读1块，最终分配1MiB；
该有限夹具不证明完整缓存负载。SDK62/dev4保持原历史边界。
外部验收保持待续，同时继续 MB-4 可单独推进的工程开发。

详见[验收环境](windows-acceptance-environment.md)。

TASK120已将已证明归属的16GiB宿主文件，通过新的排他原生声明初始化为
48GiB虚拟QCOW2；成熟IO/离线检查、暂停态可写SATA/NBD图及独立Windows/
SFTP样本通过。当前claim/完成状态不能重放，旧零文件验收故意拒绝；
原错误readonly资源意图保留，新生成字段已修正且仅做原生prepare-only，
详见[验收环境](windows-acceptance-environment.md)。旧保护/原133记录/
SDK62保持，尚未执行客户机CPU、安装Windows或完成原生网络执行/归属恢复。
继续独立Windows引导与安装准备，按新操作使用当前已完成镜像。

TASK119已验证QA客户机在降权后保留父进程死亡保护：监督进程真实退出73
或原Popen SIGKILL，两个原暂停QEMU均SIGKILL并经原传递pidfd精确回收，
没有补救信号；正常退出回归和原容量/133记录/旧44保持。此为独立客户机
[生命周期前置组件](windows-acceptance-environment.md)，应用SDK未变，
不是任意线程/宿主断电或完整设备恢复证明。继续新的有界48GiB镜像意图、
Windows启动/安装及原生网络执行/归属恢复，保留所有历史与失败记录。

TASK118 已实测只读暂停态独立客户机的UID/凭据导出器分离、原NBD连接FD、
2GiB/2vCPU KVM/QMP状态、自有cgroup限制和已有对象拒绝接管。原虚拟机/
两个导出器正常退出0，原Windows容量/133份记录/旧保护保持。它仍是
[验收环境组件](windows-acceptance-environment.md)：未执行客户机CPU，
不证明Windows安装、完整驻留负载或产品网络恢复。继续先验证控制器异常
退出的原始子进程边界，再初始化可写48GiB磁盘并启动Windows；不会从
旧成功记录推断可接管、修复或清理权限。

TASK117 已在批准的备用Windows上下文真实准备新的有界16GiB宿主文件，
65个受控原生子进程完成固定分配/EOF和64段初始化后，才关闭104个固定
对象。QA大文件策略独立于应用SDK16MiB状态文件规则；原ID/私有ACL/
精确EOF与分配量、4GiB剩余空间、有限零样本及不确定阶段拒绝重放已验证。
源码/历史保护不变，失败记录保留。此项是独立客户机容量前置组件；
48GiB虚拟盘、客户机与凭据持有进程身份隔离、资源限制、Windows启动、
网络执行与归属恢复仍未验收，后续继续开发。详见
[Windows验收环境](windows-acceptance-environment.md)。

TASK116 已验证固定8MiB容器上的成熟QCOW2格式链路、实际容量拒绝与官方
只读媒体样本；Windows原文件ID/EOF/分配/字节独立核对通过。共用原子UID
占用阻止跨工具竞争和丢返回后的身份复用；原句柄FileAllocationInfo绑定
解决新文件分配超过逻辑EOF的实测拒绝，旧边界/失败文件/保护记录均保留。
该[小型前置验收](windows-acceptance-environment.md)不是大容量或Windows
客户机/TPM/完整设备网络执行完成证明，继续独立客户机与原生集成。

TASK115 的成熟 libnbd/nbdkit SSH 小型链路已实测通过写入/flush/新连接读，
Windows独立私有ACL/原生哈希及SFTP逐字节读取与本地预期相同。只读/越界
由成熟客户端拒绝，原服务器停止后flush真实失败；故障服务器强制退出
与正常退出分别记录。旧44/SDK62/dev4不变。该[存储组件](windows-acceptance-environment.md)
仍未完成大文件/QEMU客户机/Windows/vTPM或产品网络执行及归属恢复。

TASK114 以备用机新私有小文件实测 SFTP fsync 成功状态、重连内容、
原句柄关闭后拒绝和并发独占创建；丢应答为明确后置注入，未重试写入。
原生 ACL/原 token/source/runtime/旧44文件保持，旧 TAP 记录没有采纳或
清理。该[存储前置结果](windows-acceptance-environment.md)仍不等于
NBD/虚拟机或客户端网络功能，接着验收完整 flush 传递链路。

TASK113 的[独立验收工具环境](windows-acceptance-environment.md)已运行暂停
KVM 能力探针，仍无 Windows 客户机、磁盘或网络。它保留旧保护记录和
SDK62，不能补造旧 TAP helper 退役或激活新网络恢复。先验收独立远端存储
的实际持久写入/flush，再推进客户机及驱动/可信通道/网络执行和归属恢复。

TASK112 在原来的三个管道句柄创建调用前登记原对象/类型/待处理上下文，
已知结果先保存别名再允许中断，未知结果保留强持有，拒绝新创建和错误的
关闭完成状态；不猜测、枚举、重试或重置未知句柄。调用参数及原描述符/
关闭/子进程策略不变。task112-33929ac778管道79项、独立
task112-9957565bd9版本查询启动29项均无跳过通过。其他61个输入、dev4/
核心/运行时/旧TAP记录不变。该组件只保证原进程内资源持有，未知不透明
句柄以原进程退出为边界；可信请求处理、完整Windows网络执行/归属恢复
及其他平台/协议仍须开发与验收。

TASK111 补齐消息管道端点/事件的原关闭结果持有：未知结果不重复关闭，
父进程副本也不再重复修改继承标志；已关闭原持有者只清理旧别名，避免
触碰可能复用的数字句柄。未完成IO的缓冲区/事件继续保留，失败通道拒绝
新IO。task111-07667b98ab 在备用机通过71项无跳过管道回归，另一个独立
私有阶段task111-9365ffe67b通过29项原核心版本查询启动回归。旧源码61/
dev4包/核心/运行时/TAP记录均未变。原生创建调用丢返回的取得不确定性、
可信请求日志衔接、完整Windows执行/恢复和其他平台/协议仍须继续开发。

TASK110 修复原消息管道安全描述符的分配/释放持有：转换前登记原输出，
部分失败仍能清理；释放结果未知不再重试同一指针或声称管道已关闭，并
阻止新安全操作。复用现有共享资源持有机制，没有新增SDK模块或改动
协议/子进程/消息IO逻辑。task110-89027a7293 在备用机通过63项无跳过
回归，含28项真实原生测试，旧61个其他输入、dev4包、核心和旧TAP记录
未变。端点/事件句柄关闭不确定性仍须修复，可信通道/日志衔接、完整
Windows拨号、归属恢复及其他平台/协议尚未完成。

TASK109 新增独立的服务请求持久记录，覆盖7类/12种已支持的消息，保留
原始字节、独立操作ID及准备/调用/结果三阶段。重复调用标记、改变内容的
重放及未知结果后的新请求均拒绝；所有记录仍待处理，没有发送ACK、执行
网络写入、认领归属、退役或自动恢复能力。task109-1d97ee4a73 在备用机
私有目录通过51项测试，无跳过；含实际DPAPI、事务失败/提交丢返回、并发、
重开和自有Python崩溃夹具。旧61个SDK输入、dev4包及旧TAP记录保持不变；
源码SDK总数62，尚未将该新增组件固化到安装包。完整Windows执行继续开发。

TASK108 已将当前61个SDK输入固化为独立0.1.0.dev4；没有修改SDK源码。
task108-e12d384d78 在Windows85/Linux99全新私有环境通过7/6类安装路径
检查，包括完整文件来源、错误来源/篡改拒绝及恢复、稳定启动标识、实际
worker EOF退出、新密钥签名/公钥验证/拒绝导出/重开/删除；Windows只读
tap-status仍无授权。两平台IP模式仅运行原SDK C golden行的数据投影与
无外部效果检查，没有运行原生getter。历史dev2/dev3包、旧协调目录与
Linux旧SDK41保持不变。原生执行器、完整配置拨号、恢复、物理防克隆及
其他平台/协议需求仍未完成，不能用本次安装组件结果替代这些验收。

TASK106 新增职责独立的只读 IP 接口模块，复用原 GUID/LUID/index 读取；
所有旧60个SDK输入未改，新总数61。task106-a66a0950e3 的 SDK C ABI
完整35字段/168字节布局及48项无跳过测试通过，备机两个地址族的完整状态
与预期重复一致。原TAP仍是reported8未退役状态，Connected0、MTU1500/
metric25仅为观察值，不授予使用、清理或修改权限。未运行setter、接口启用、
路由或DNS写入；旧记录/运行时未变，未更新历史安装包。完整执行器与恢复
继续开发，不能用相等观察代替原生写入归属、原子快照或共享资源保护。

TASK105 补齐 WindowsSecurity 的 SID、security descriptor、token 原输出
持有与释放检查；明确失败只允许原对象显式重试，结果未知则禁止重试/新操作
并保留强原对象，支持的中断在状态登记后交付。路径/profile/owner/DACL/ACE
判定及 DPAPI 定义不变。task105-b799435260 的80项无跳过通过：安全资源21、
DPAPI15、私有TAP日志15和启动链29，含真实释放返回丢失隔离测试及并发拒绝。
核心/运行时与旧安装记录未改；未知状态只随自有测试helper退出而结束，未清空
旧保护或重启。完整Windows执行器、网络归属、恢复和新包安装仍须继续完成。

TASK104 修复原始子进程 SID 内存释放返回丢失后的重试风险：调用前登记未知，
明确 NULL 成功才退役，明确非NULL失败允许原对象重试；异常后保留原对象且
禁止再次释放和创建新子进程，未确认整个子进程关闭就不释放上层文件句柄。
task104-361247a8ca 在批准的备机上下文通过55项消息/身份/线程测试、3项
原生进程及29项启动日志/生命周期测试，均无跳过；原核心/运行时和旧记录
未变。真实释放后丢返回值的测试只在自有隔离子进程中执行，不进行二次释放。
其他 WindowsSecurity 内存/令牌清理由TASK105另行完成；完整执行器、恢复仍待完成。本次变更
是源码路径证据，历史已安装 dev3包未更新，不作为新代码安装运行证明。

TASK103 在现有消息模块补齐邻居缓存刷新与 WFP 阻断的严格纯数据契约，拒绝
无效接口/填充/别名与未知或组合标志。task103-de9b638a50 的原始头文件
原生 C ABI/6请求/ACK 和37项无跳过纯测试通过。仅接受不可信消息格式，
未执行系统缓存、WFP、接口指标或启用控制器；完整 Windows 执行与归属恢复
仍未完成。本次源码变化未覆盖安装到历史 dev3包，不以旧包证明新代码运行。

TASK102 的 task102-9b54a8a450 已用当前 dev3/60输入的 Linux 私有安装包
重跑文件型及服务型 DNS 的真实正常 VPN 链路：各75秒38/38包、150ms 内
无迟到/重复/非法包，独立方向计费相符，未决/预留/活动租约均为零。
DNS 生效与解析、路由/解析器恢复、原核心正常退出、父进程关闭及外部
宿主状态核对均通过；安装来源/全部成员前后核对通过，无源码客户端回退。
源码运行时34项24通过10跳过，启动日志29项19通过10个Windows原生跳过。
测试临时套接字路径过长的首次失败与修正记录均保留，安全长度限制未变。
这是有夹具准备的有限正常链路样本，不能替代崩溃/重启、Windows完整执行器、
设备切换或物理硬件证明；旧 Windows 保护和恢复策略不变。

开发包现为0.1.0.dev3，冻结当前60个 SDK 输入；历史 dev2/41输入的回执仍是
历史证据。TASK101 的新 wheel/sdist 和安装证据见活动账本及开发说明：
task101-617e94fe23 在 Windows85/Python3.13、Linux99/Python3.12 的全新私有
venv 中通过6/5个模式，核对全部依赖/SDK字节和加载来源，拒绝错误来源及被
改动的依赖，实际冷启动已安装 worker 的 EOF/零退出路径，完成本次新建受保护
密钥的签名、公钥验证、导出拒绝、重开及确切退役。工具解释器路径与新安装
客户端路径区分，未使用 PATH 或旧已安装客户端回退。

Windows 还通过已安装 CLI 的只读 tap-status，返回新安装历史 absent、全部
使用/重试/清理权限 false；这不代表旧会话/网络保护已清除或原 TAP 可认领。
原 Windows 协调条目与 Linux 历史安装源字节未变。现有两台 Windows 的只读
平台调查尚未证明干净虚拟机可运行，未开关功能、重启或改写旧保护。以上是
安装后的组件路径，不能代替完整客户端/GUI/MSI、完整 VPN、网络恢复、真实
设备切换或物理硬件证明；哈希/版本也不是实时漏洞安全结论。

Windows 首次安装的历史状态查询见 [只读 TAP 状态](#read-only-tap-installation-status)。
它只观察本程序记录，不执行恢复、重试或设备清理。

## TASK84：驱动准备调用方中断归属

WindowsDriverStage 现在先保存原 SessionLock、ApprovedTapPackage 和
GuardedProcess 对象，再在现有中断保护内调用初始化。修复的是初始化
成功返回、调用方尚未赋值时收到 SIGINT 的窗口；不是更换资源实现。
原 schema、阶段、pending、重放和串行关闭规则保持，先退役子进程再释放
源 pins/租约。关闭失败仍保留确切 stage owner 和原异常，不能重开数字资源。

请求交付前取消允许关闭已证实退役的自有 Job 并释放输入，prepared0
记录不自动删除或重试。该路径不是正常操作成功，不能生成正常退出0/
预先空 Job 的成功回执；真正驱动调用的 reported/retired 成功条件未改。
模型中对三个返回点实际交付 SIGINT，并注入关闭前故障；真实 Windows
验证仅使用私有锁、批准源文件和发送请求前的无驱动作用辅助进程。

## TASK83：已暂存驱动身份观察

ApprovedStagedDriver 是尚未接入安装/控制器的 Win64 标准库组件。
现有 NativeAdapters.discover_driver 要求已有 TAP 设备、服务和系统驱动映像，
不能用于干净机器的首次安装；原路径保持原有检查。
新组件保留 ApprovedTapPackage 的源文件 pins，使用 TASK82 的 verifier
重新核对共享 OEM/DriverStore 字节，再从私有批准源 INF 读取 Windows
返回的 Net 类 GUID、提供方、DriverVer 和 CatalogFile，并再次核对系统包。
导出的冻结身份只是观察快照，不是已安装服务/映像证明或设备清理权限。

SetupAPI HINF 在继续查询前即归入原对象；所有失败先关 HINF 再释放源 pins，
关闭失败保留 staged_driver_owner 和原 HINF，不重开数字句柄。关闭串行，
关闭/正在关闭的对象拒绝读取身份。SetupCloseInfFile 的官方返回类型是
VOID，不能按 BOOL 或 LastError 推断关闭结果。实际中断/关闭异常模型与
真实原生观察分开记录；首次设备创建和完整 VPN 仍需后续实现验收。
源包对象在调用初始化前登记，并在中断保护内初始化，避免初始化成功后、
调用方赋值前的中断丢失 pins。Windows 实测版本信息接口只返回 DriverVer
的首个日期字段；本组件用原生行/字段接口读取确切两个字段并核对日期一致，
保持完整日期及9.27.0.0版本要求，不把日期当成驱动版本。

## TASK82：显式驱动存储准备组件

WindowsDriverStage 只对已批准的 TAP9.27 三文件执行驱动存储预安装。
System32 SetupCopyOEMInfW 使用 SPOST_PATH 和 SP_COPY_NOOVERWRITE；不安装、
更新或删除设备，不启动驱动服务，不重启。存在匹配 TAP 设备时拒绝这条准备路径。
该组件尚未接入正式 CLI、安装包或网络控制器。

独立私有 DPAPI/SQLite 日志使用 prepared → attached → calling → reported →
retired 五个阶段；绑定当前创建者和实际受控子进程后才交付 EOF 请求。
FULL-sync calling 在原生调用前提交，原样结果在应答前提交，已拥有 Job 关闭后
才提交退役并释放源文件 pins。准备与关闭串行；创建进程仍受既有主线程/
单线程要求约束。缺失报告或不确定写入保持 pending，保留日志和清理 owner，
禁止自动重试。已完成重放只返回历史记录，不查询或终止保存的 PID。

原生 TRUE/error0，或 FALSE/ERROR_FILE_EXISTS80，仍须核对发布 OEM INF、
DriverStore 路径和批准 INF/CAT/SYS 字节；FALSE/error0、183 或未知结果不算
可用。历史结果不是当前使用授权，后续设备操作前必须再次核验。驱动存储是
共享缓存，即使本次新增也不获得独占所有权，不自动卸载或回滚包。
这不完成首次 TAP 设备引导、完整 Windows 恢复或 VPN 验收。

## 当前交付范围

The versioned Windows/Linux Python CLI composes strict import, protected local keys, explicit registration, approved standard OpenVPN management and durable recovery. TASK-56 accepted current-source protected Windows/Linux/Windows switching; TASK-57 repeats those gates from fresh installed SDK-only wheel environments outside the checkout. Build/install commands are in [the package README](../clients/desktop/README.md). TASK-58 accepts a finite source-CLI Windows full IPv4 routing/DNS normal scenario. Windows error/crash/restart recovery proof, actual IPv6 bypass testing, physical reboot, native runtime/driver distribution and remaining REQ-10/11 obligations stay open. Individual import/provider components perform no implicit enrollment or VPN launch.

网页与用户后台默认英文、可切换并记住中文选择、可扩展更多语言，是独立的 MB-6 必做需求；现有中文页面尚未国际化。此组件的错误使用稳定代码和固定英文信息，后续界面依据代码显示译文，不向用户展示底层异常内容。

## 共享配置与可信入口

同一个有效 `.ovpn` 可导入多台机器，正常解绑保留其证书及设置。正式连接仍需本机独立密钥证明，并受已有首绑、代次、票据、断流和地址屏障约束；导入成功不代表占用绑定或获准转发。账号用户在后台自行解绑与主动注销泄露证书是两个操作，见 [设备注册协议](device-registration.md)。

`profiles.parse_profile(bytes)` 只接受现有网页导出的选项及单个内嵌 CA、客户端证书和未加密 PKCS8 P256 私钥。校验 CA 自签名、直接签发关系、用途、有效期、设备 CN 和私钥匹配后重新生成固定安全选项。拒绝未知指令、脚本、插件、外部文件、管理接口、用户密码/缓存票据、额外连接块和重复选项；不会靠删除危险行后继续运行。支持 UTF-8 BOM、CRLF、空行、整行 ASCII 注释和普通空白；不支持任意第三方 OpenVPN 配置。上限为 128 KiB、2048 行、单行 4096 字节、单个 PEM 16 KiB。

VPN 端点保持当前网页支持的 IPv4／ASCII DNS 名和端口；规范化大小写。拒绝含歧义的数字地址、尾点、引号和额外参数。此入口不读取文件、不解析 DNS、不验证公网可达性或证书在线撤销状态。

后台入口必须由用户从可信渠道单独指定，不能从导入配置获取或自动发现。`ControlOrigin.parse()` 接受 HTTPS 来源，HTTP 仅接受数字环回 `127.0.0.1`／`[::1]`；不接受用户名密码、路径（可有单个根斜线）、查询、片段、百分号、反斜线、控制字符、非 ASCII 域名、尾点及非规范端口。国际域名需预先转换为 ASCII A-label。统一域名大小写、IPv6 表示和默认端口。这里只校验来源语法；后续 HTTP 层仍须正常验证 TLS、拒绝重定向和代理环境污染，并限制响应、DNS 及总时间。

导入的 CA 是该 VPN 配置的信任根，不能证明后台来源可信。未来 TPM 方案保证也应限于本机受保护密钥持有，不能宣称远程硬件证明或阻止已授权主机主动代签或转发票据。

## 复现与后续验收

从仓库根目录，在 Python 3.12+ 环境安装 `manager/requirements-dev.txt`（测试复用实际管理 PKI，需 Django）后执行：

```sh
python clients/desktop/test_profiles.py
python clients/desktop/test_profiles.py ProfileTests.test_executable_and_auth_or_management_directives_rejected
python -m ruff check --config manager/pyproject.toml clients/desktop
python -m ruff format --check --config manager/pyproject.toml clients/desktop
```

单独组件运行依赖记录在 `clients/desktop/requirements.txt`。Windows 和 Linux 统一检查都包含上述测试。测试读取实际网页导出器的静态选项及明确列出的动态表达式，使用实际管理 PKI 和真实签名校验；这属于导入组件验收，不是执行浏览器 JavaScript、硬件或拨号验收。

后续正式工具须完成 Windows CNG TPM 和 Linux TPM2 的实际签名及不可导出测试、密钥损坏/缺失拒绝且不自动更换、私有文件权限、单实例锁、有限硬件操作 worker、受信任标准 OpenVPN 二进制、私有管理连接对端身份校验及父进程死亡回收。Windows 应在创建子进程时关联 Job；事后 AssignJob（即使先暂停）仍有孤儿窗口。[微软说明](https://devblogs.microsoft.com/oldnewthing/20230209-00/?p=107812)

获取 Windows 客户端时不得把 MSI `/a` 当作无副作用纯提取：行政执行序列可能包含自定义动作，应先审核实际表或使用纯提取方式，验证官方签名并核对宿主基线。[Windows Installer 文档](https://learn.microsoft.com/en-us/windows/win32/msi/adminexecutesequence-table)

连接期间只针对既有绑定请求短票据，内部重连及 REAUTH 不隐式重新注册。最终必须在两台真实测试机以相同文件执行 A→B→A、原设备离线时拒绝后机、解绑旧连接断流、显式注销全部副本拒绝、重连/硬件超时/进程崩溃及独立账本核对，之后才能接受 REQ-10。macOS／Android／iOS 继续保留在后续清单。


## 受保护设备密钥（TASK-12 / REQ-14）

`keys.ProviderClient` 显式区分 `create(alias)` 和 `open(alias)`。别名限定为固定前缀及64位小写十六进制；未来连接入口将按可信后台来源及配置身份确定别名，当前尚未交付该入口。存在、缺失、损坏、操作超时都不能触发替代密钥。`DeviceKey.sign` 只签设备证明域及有界 ASCII 挑战，核对预期公钥指纹，并以 cryptography 独立验证返回的真实 P256/SHA256 DER 签名。密钥不进入共享 .ovpn。

Windows 仅用当前用户的 Microsoft Platform Crypto Provider，要求本地提供器报告硬件、导出策略为0，实际 ECCPUBLICBLOB 必须为 ECS1、72字节、32字节坐标及有效 P256 点；不依赖该提供器可能返回0的 Length 属性。创建不使用覆盖标志，另以用户 SID 与 SYSTEM 专属 DACL 的Global 命名内核 mutex 跨登录会话串行化同别名操作，避免两个未提交创建同时成功。打开、签名及最终提交使用 SILENT，私钥导出验证只认可明确权限或不支持的拒绝，不能把参数/标志错误或未完成密钥当作安全证明。该测试机私钥导出返回 NTE_BAD_TYPE，含义是该类型无法导出。[CNG 属性](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers)、[导出接口](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptexportkey)

Linux 使用可信系统 OpenSSL3 与 tpm2 提供器，仅在生成时加载 tpm2，后续加载/签名仅用 tpm2/base，拒绝软件私钥回退。文件限定单个 TSS2 PRIVATE KEY 包装、明确结构/OID、空授权、owner 父层级、ECC/SHA256及固定 TPM、固定父级、硬件生成等预期属性；检查包装不等于完成密码学装载，实际操作仍交给 TPM。私钥文件及持久锁文件0600、目录0700，拒绝符号链接及不安全权限，读取固定 nofollow FD；原子发布不覆盖既有文件。创建、读取和删除的整个操作持有同别名 flock，运行期间不能删除锁文件。删除还复核打开 inode。签名先在 Python 计算 SHA256，再交给 TPM，公钥/签名可公开，包装文件仍按私密材料保护。[TPM2 提供器文档](https://github.com/tpm2-software/tpm2-openssl/blob/1.2.0/docs/keys.md)

Windows 受限操作 helper 在完整输入前不执行任何密钥操作。TASK-34 将原先的先启动后关联 Job 路径改为创建时原子关联 KILL_ON_JOB_CLOSE Job，并在返回结果前核对成员及句柄退出；EOF 握手仍保留。VPN 启动器继续使用其独立的严格 GuardedProcess 入口，不因此放开线程或输出捕获契约。Linux helper 与 OpenSSL 子进程设置父亡信号并验证原父 PID；系统 OpenSSL 需为 root 所有、路径不可由其他用户写，且没有 suid/sgid/file capabilities，避免 exec 清除父亡保护。工作进程无硬件调用线程，输入上限8 KiB、输出16 KiB，默认15秒操作期限（包含正常启动耗时，不能强制打断内核自身卡住的进程创建），失败清理最多另等2秒；OpenSSL 子操作12秒、同名锁等待10秒仍受外层期限约束。不转发原始 stderr，超时或结果不可信后客户端置不可用，并在锁内再次检查该状态，禁止并发排队者继续启动新操作。

本地密钥删除不会操作服务端绑定，也不会注销共享证书或重置流量。若创建已提交但响应丢失，保留原密钥，只允许之后明确打开/检查，不能自动重建。测试使用随机自有别名，精确清理这些密钥；不清空 TPM，不驱逐其他持久句柄。软件私钥及伪 TPM 包装附加软件 PEM 的情况均必须拒绝。

### 密钥测试命令

默认测试不调用真实硬件，硬件及 POSIX 分支跳过会明确显示。使用前述开发环境：

```sh
python clients/desktop/test_keys.py
python clients/desktop/test_keys.py ProcessTests.test_queued_caller_rechecks_poison_under_lock
# 有实际 TPM、权限和提供器时必须显式执行，缺失设备视为失败：
python clients/desktop/test_keys.py --hardware
```

Windows 使用系统 Platform Crypto Provider；Linux 需要 TPM2 resource manager 设备及发行版 tpm2-openssl 软件包。QA 实际安装 Ubuntu24.04 的1.2.0-1build2，经已配置受信任 APT 签名索引验证；运行环境不得注入 OpenSSL 配置/模块、TPM owner 授权或动态库。真实验收使用测试账号的 Windows 身份及 Linux root，不将其外推为所有非特权账号/TPM厂商均已验证。

两套统一检查默认增加 portable 密钥测试；实际硬件检查分别是 `powershell -NoProfile -File scripts/check.ps1 -DeviceHardware` 和 `sh scripts/check.sh --device-hardware`。这些命令同时运行原有整套检查；单独硬件命令适合定位本组件。最终测试记录见 [稳定性记录](stability.md)。实际 TPM 签名和标准私钥导出被拒绝不能证明远程硬件身份、TPM完整安全、整机/vTPM克隆或恶意已授权主机不能代签；服务端仍将保护等级视为客户端声明。


## 可信后台传输（TASK-13 / REQ-15）

`transport.ControlClient` 只向显式可信来源发送 `POST /api/v1/device-auth/challenge`、`enroll` 或 `ticket`。可使用系统信任或从可信渠道单独指定的单个 CA（上限16 KiB）；不自动采用 .ovpn 中的 CA 或后台地址。HTTPS 使用标准库正常证书链/主机名验证、最低TLS1.2；HTTP仍仅数字环回。直接使用 http.client，不读取代理环境，不接受重定向或HTTP降级，不传门户Cookie。环境中TLS keylog及提供器/动态库注入变量也不进入工作进程。[Python HTTP](https://docs.python.org/3/library/http.client.html)、[TLS](https://docs.python.org/3/library/ssl.html)

请求体最多8 KiB，worker私有stdin包装（含独立CA）最多32 KiB；共享进程工具允许显式输入上限，但原密钥调用默认仍是8 KiB，输出仍16 KiB。每次请求在独立受控helper内完成DNS、连接、TLS及响应，默认总期限6秒、套接字阶段4秒；清理最多另等2秒，内核进程创建本身不能被承诺强制打断。完整stdin前不执行网络，沿用已验收Job／父亡保护。无自动重放请求；连接中断、超时或无效响应后客户端置不可用，须重新启动并明确检查状态。有效业务拒绝保留真实固定错误码，限流/另机绑定不冒充网络故障；原始服务端message、响应或stderr不进入用户错误。

响应体最多8 KiB，JSON对象有严格UTF-8、重复键、有限数值及16层嵌套检查。Content-Length须单值、正数、有界且实际读到精确长度；与Transfer-Encoding并存、重复/不支持编码或类型均拒绝。关闭定界响应以EOF为HTTP帧结束，这不能证明其业务字段完整；后续设备证明编排还必须验证成功响应schema和上下文。

HTTP/1.1普通chunked受到额外严格校验：最多1024个非零chunk，单行1至4位十六进制大小，每个长度、CRLF、零块及真实终止空行都必须完整，总数据不超过8 KiB。明确不支持chunk extensions或trailers，拒绝HTTP/1.0加TE；不宣称完整通用HTTP客户端兼容。保留标准库处理TLS/状态/头，只针对其宽松body终止行为补有界reader。缺终止空行或错误数据分隔符即使已拼出合法JSON也不能成功。

运行 `python clients/desktop/test_transport.py`，单项例如 `python clients/desktop/test_transport.py TransportTests.test_incomplete_invalid_or_unsupported_chunk_frames_are_rejected`。两套统一检查均纳入。测试用真实TLS/HTTP套接字及受控进程，恶意服务、慢响应、假DNS阻塞helper和业务返回明确为夹具，不是实际管理服务或VPN验收；不以有效JSON替代设备授权成功。下一阶段仍须实现挑战上下文验证、双签名编排、明确首次注册与重连仅申请票据、本机私有配置存储及正式OpenVPN启动。

取消等待也属于结果不确定：传输层标记当前客户端不可复用后原样抛出中断，不吞掉用户取消；其回归是显式worker边界夹具，不冒充真实网络取消或密钥提供器已具备同样状态语义。


## 密钥调用取消后的恢复（TASK-14 / REQ-16）

ProviderClient在已取得锁的调用边界遇到未预期中断（包括KeyboardInterrupt/SystemExit）时，同样先标记当前实例不可复用，再原样抛出原异常；finally释放客户端锁。它不吞掉用户取消，不自动重试、重建或删除密钥，也不注销证书/绑定。原创建或签名可能已经完成，必须在新实例中明确打开/核对既有key；已知missing/exists拒绝仍可接受之后明确的调用。

`python clients/desktop/test_keys.py ProcessTests.test_interrupted_or_unexpected_provider_failure_preserves_error_and_stops_reuse`覆盖15个异常/操作交叉场景，并核原异常对象、锁释放及后续不启动worker；另一个已知错误测试确认没有自动重试。这些是调用边界故障夹具，不能当作实际TPM中断验证。


## 明确注册与连接票据编排（TASK-15 / REQ-17）

authorization.AuthorizationSession 组合已验收的配置、设备签名器和可信后台传输；自身不生成密钥。只有明确调用 enroll() 才登记，ticket() 只为已知绑定申请新票据，不能顺带占用空绑定。缺失绑定、业务拒绝、响应不可信或取消都会结束当前授权会话；之后须由用户明确启动新操作，不在后台重新抢绑。并发调用直接拒绝，不排队执行隐式注册。

签名前严格核对挑战的完整字段、配置设备/证书、设备公钥及指纹、用途、绑定和代次、标签/平台/保护声明、节点实例、nonce 与60秒有效期；限制编码与大小，不接受压缩或额外字段。客户端不持有服务器 HMAC 密钥，不能独立验证 HMAC；来源信任依赖显式可信后台和已验收传输，服务器仍须验证 HMAC 与持久消费记录。本地只保留最近32个 nonce，不能把这个有界缓存当全部历史防重放证明。

设备密钥和共享配置私钥分别对相同证明域签名，先独立验证设备签名，再上传两份签名，私钥不上传。绑定成功响应和票据须匹配当前身份与代次；固定用户名 mpd_<binding-id>，每次新密码，密码不进入 Ticket 的 repr 或持久化。服务器最多允许8张尚未兑换且未过期的票据，第9次拒绝并结束当前会话，不自动重试。registered-key-possession 和 hardware_attestation_verified=false 的保证范围保持不变，保护声明不是远程硬件证明。

默认命令：python clients/desktop/test_authorization.py。使用真实 Waitress、文件 SQLite、管理 PKI 与 HTTP 接口；多数签名器明确为软件测试夹具。节点就绪及解绑策略回执也是明确夹具，不代表实际隧道断开。硬件组合另行运行：python clients/desktop/test_authorization.py --hardware ManagerTests.test_actual_protected_signer_with_real_manager_protocol，缺少提供器不是成功。该目标保存随机自有别名后才创建，任何结果均以新客户端核对原别名并精确清理，不删其他密钥。两套统一检查默认纳入编排测试，硬件开关另纳入该目标。

这一阶段没有本机私有配置存储、正式 CLI、标准 OpenVPN 启动器或用户后台界面；真实双机同文件拨号/断流与 REQ-10/REQ-11 仍待完成。


## 私有配置与恢复状态（TASK-16 / REQ-18）

StateStore 是后续正式工具的本机组件，不是完整客户端。initialize=True 仅在显式初始化时以独占文件创建数据库，普通打开及后续操作不能新建丢失数据库；损坏、未知 schema、错误应用/格式版本、权限或链接异常都拒绝，不自动修复或清空。使用 SQLite FULL 同步、DELETE journal、事务和 revision 比较更新；数据库限制16 MiB、128项配置、每条包装256 KiB，锁竞争等待最多2秒。操作系统/磁盘自身阻塞不因此获得绝对总时限保证。

导入严格重新解析后的共享配置、明确可信后台和独立 CA，规范化来源加配置 device_id 确定稳定 alias，不按证书 serial 或每次运行随机改变。先提交 pending 导入意图，再返回首次 fresh；并发导入只有一个首次结果。存储层从不创建/打开硬件密钥、不发网络请求；后续调用者只有明确新流程才能调用已验收提供器。提交后丢响应或崩溃，重新读取仍是原 pending alias，没有再次创建许可；须明确打开/核对原密钥，缺失不能自动重建。附加公钥后只允许相同指纹，绑定变更以 revision 防止旧快照覆盖；传入快照中的配置内容不能覆盖数据库权威记录。

保存内容包含共享配置私钥、可信来源/CA、受保护设备密钥的公开指纹及绑定，绝不保存设备私钥或连接票据。Windows 使用当前用户 DPAPI（UI_FORBIDDEN，不用 LOCAL_MACHINE）保护整条内容并绑定记录身份；SQLite可见索引仍含散列身份、版本，不能称全文件无元数据。Linux为私有目录0700及文件0600中的明文共享配置，不宣称磁盘加密。DPAPI无法解密、数据被篡改或错移到另一来源记录都会拒绝，不能回退明文。

Windows仅支持实际 USERPROFILE 下的本地无reparse路径，叶目录必须当前用户所有、protected DACL、精确当前用户和SYSTEM两个全控ACE，文件同样只允许这两项访问，拒绝硬链接。文件owner可以是当前用户、SYSTEM或Administrators，因为提升权限进程/SQLite journal可能由默认token owner产生；这不增加DACL访问，管理员/SYSTEM本来在本机权限保证范围之外。逐层检查至用户主目录，祖先所有者须为上述可信主体；外部主体只能有读/遍历权限，不能有写、删除子项、改ACL/owner等权限。祖先 OWNER_RIGHTS ACE 代表已核对的可信所有者，并非新增用户。普通只读capability祖先ACE不误判为写权限；叶目录仍不允许外部读。

不得为了运行测试更改已有用户主目录或临时目录权限。本机存在外部主体写入权限时应明确拒绝并将功能测试标为环境不支持，不能把整类跳过计为功能成功。可在隔离且满足权限约束的Windows账号运行实际功能验收。POSIX沿用可信所有者/祖先不可被其他用户写的校验，允许root所有sticky临时父目录；不支持符号链接、其他用户拥有或宽松权限的存储。当前用户、管理员/root已失陷、磁盘/整机克隆与远程硬件证明不在本组件保证范围。

一手依据：[Windows DPAPI](https://learn.microsoft.com/en-us/windows/desktop/api/dpapi/nf-dpapi-cryptprotectdata)、[对象默认所有者](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object)、[OWNER_RIGHTS](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/security-identifiers)。

测试命令：python clients/desktop/test_state.py。实际文件SQLite、原生DPAPI/ACL和独立子进程；提交后丢响应、提交前os._exit及异常注入分别标注。测试签名公钥是软件生成的公开夹具，不是提供器验收；保护标签只是后续受保护调用者应满足的声明，不产生远程硬件证明。默认统一检查纳入；正式CLI、配置恢复交互、标准OpenVPN启动及真实双机同文件拨号继续属于REQ-10后续工作。

并发SQLite日志可能在检查中由另一事务清理，只有lstat明确FileNotFoundError才视为缺失；权限/IO错误保持拒绝，仍存在的不安全日志不删除或修复，并在这些情况下不打开SQLite。os.path.lexists会把其他OSError也当缺失，因此不能用于这个安全判断。测试把检查边界的真实文件移除与明确stat故障注入分开，不能把故障注入计为实际磁盘故障。


## 标准客户端的受控进程原语（TASK-17 / REQ-19）

GuardedProcess 只解决进程归属及私有stdin传递，不验证可执行文件、OpenVPN参数、管理对端或实际VPN策略，因此不是正式启动器。调用者须先验证实际二进制及依赖目录、禁止脚本/daemon/提权属性等危险参数，且不得把秘密放进argv。模块不调用shell，不搜索PATH，要求绝对exe、有界参数、主线程且进程只有一个Python线程；工作目录固定exe所在目录，使用已验收的最小环境，拒绝父环境proxy/TLS keylog/加载注入。不能把工作目录固定本身当作完整DLL/供应链校验。

Windows用原生STARTUPINFOEX，创建时同时设置PROC_THREAD_ATTRIBUTE_JOB_LIST及HANDLE_LIST，仅继承子stdin和NUL输出两个handle。Job匿名、不可继承、KILL_ON_JOB_CLOSE且不允许breakaway；隐藏窗口，没有先CreateProcess再AssignJob或先暂停后加入的回退。创建失败关闭自有资源。控制进程被强制结束时由系统关闭Job并终止其成员，包括测试中的真实后代；正常leader已退出，close仍关闭Job清理后代。实际成员及job handle非继承标志单独核对。

Linux新建自有进程组，exec前设置PDeath SIGKILL并核对原父PID。父进程SIGKILL保证的是直接子进程，不承诺任意后代树；标准OpenVPN无脚本/外部daemon的后续校验仍必需。SIGCHLD必须SIG_DFL，禁止运行期间改成自动回收、设置SA_NOCLDWAIT或由外部代码wait/reap。本对象poll用waitid WNOWAIT观察而不回收leader，close先确认仍为自己的未回收直接子进程，再kill原组、最后唯一wait；失去归属时拒绝，不向可能复用的PID/组发信号。正常close可回收仍在该组中的后代，不包括自行逃出组的进程。

标准启动取消也需保留归属：Windows在创建关键区暂存SIGINT，记录process后交还原handler；Linux临时阻塞SIGINT/SIGTERM，子进程PDeath后恢复原mask，父进程记录句柄后再恢复。不会将取消吞掉变成功。不可承诺强制打断内核自身进程创建；尚未返回的创建与阻塞内核操作仍属于操作系统边界。

私有stdin一次最多256 KiB、默认5秒（显式最多10秒）、512字节非阻塞写，stdout/stderr丢弃，不收集原始OpenVPN日志。超时/中断/早退关闭当前自有进程，清理另等最多5秒；无法确认退出明确失败，不等于已经彻底退出或隧道全部清理。输入错误使用固定英文类型，父进程崩溃不依赖Python finally实现Windows Job回收。

运行 python clients/desktop/test_vpn_process.py，单项如 ProcessTests.test_controller_death_kills_eager_child_and_windows_job_descendant。使用真实进程、匿名Job、pidfd/watch和管道，程序是明确夹具，不是真实OpenVPN。覆盖不等待stdin就运行的子进程、父亡、取消创建归属、阻塞输入、早退、正常观察leader退出后清理同组/Job后代、最小环境/额外可继承文件不泄漏、Windows属性失败无回退及平台边界。Windows Python venv.exe是会产生第二PID的redirector；夹具使用实际base interpreter保留直接PID断言，不把wrapper当直接VPN二进制。

一手依据：[创建时Job/handle属性](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)、[Job生命周期](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)、[加入Job的竞争窗口](https://devblogs.microsoft.com/oldnewthing/20230209-00/?p=107812/)、[wait/自动回收及WNOWAIT](https://www.man7.org/linux/man-pages/man2/wait.2.html)。

可信OpenVPN包/签名及维护状态、私有管理连接对端PID验证、短票据重协商、本机跨进程连接锁、正式用户入口和真正同文件双机拨号继续属于REQ-10，不能把上述进程测试当成这些已完成。

Linux启动前还实际核对/proc/self/task只有一个OS线程，不能只看threading.active_count；C库pthread可能未登记到Python线程表。真实libc.sleep原生线程反例已证实旧检查会放行，新增检查后拒绝。该前提在整个启动/运行期间仍由可信调用者维持，不能在检查后另起后台原生线程或外部回收。


## 私有管理对端与票据命令（TASK-18 / REQ-20）

ManagementListener 使用标准OpenVPN management-client反向连接。Linux在已核私有目录创建随机Unix socket、0600，接收后核SO_PEERCRED精确自有进程PID/当前UID。Windows只监听127.0.0.1临时端口并使用SO_EXCLUSIVEADDRUSE；GetExtendedTcpTable读取ESTABLISHED IPv4行，精确匹配反向四元组及自有进程PID。仅环回地址不代表身份，进程还须存活；TCP表未知错误/超限拒绝，不退回IP判断。表最多4MiB/3次大小重试，接收最多10秒/拒绝8个连接，核对前连state on也不发送。错误对端收到0字节；不是本机恶意进程无法干扰可用性的保证。

Unix关闭只删除原socket inode，替换文件保留；先保存inode再chmod，初始化失败也按归属清理。只有已验证连接得到内部stream，随后关闭监听。每次读4KiB、缓冲16KiB、单行8KiB、最多64行；部分行2秒未完成、EOF/编码/控制字符/不支持密码请求均终止。原始行和服务端reason不进入错误，取消原样传播，发送不确定不重放。

只允许固定state on、hold release和严格格式的Auth用户名/密码命令。Auth/HOLD各只有一个pending；票据匹配预期Binding的ID/代次、用户名、64位十六进制密码及短有效期，不缓存票据或接受服务器Auth-Token替代。无Binding只能观察，不能发票据或释放HOLD；EXITING终止stream。HOLD不是认证成功，CONNECTED通知也不证明转发、结算或设备切换完成。

默认命令 python clients/desktop/test_vpn_management.py；实际OS/socket/子进程对端与内部raw socketpair/合成TCP表夹具分开。真实接口另用 python clients/desktop/test_vpn_management.py --openvpn /usr/sbin/openvpn PeerTests.test_real_standard_openvpn_hold_uses_verified_management_peer，Windows换实际exe绝对路径。该目标使用真实管理PKI配置经私有stdin传递，dev null、loopback端点、route-noexec/ifconfig-noexec、disable DCO和script-security0，观察模式从不释放HOLD，不建接口/隧道或实际拨号。默认check没有exe时明确跳过真实目标。

Windows2.6.12这里只作管理接口检查，不是正式维护/安全批准；Linux为现有2.6.19。源依据：[OpenVPN管理协议](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/doc/management-notes.txt)、[Windows TCP表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)、[PID行](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid)、[Unix凭据](https://man7.org/linux/man-pages/man7/unix.7.html)。

正式CLI、包/依赖校验、连接锁、实际加密流量、双机同文件拨号和用户后台尚未交付；REQ-10/11与MB-4仍开放。
## Windows 私有目录预检修复（TASK-19 / REQ-22）

私有目录只支持当前进程 token 对应的 Windows 用户配置文件下、固定本地盘上的子目录。信任根来自 GetUserProfileDirectoryW，不能通过修改 USERPROFILE 环境变量改写。网络共享、设备路径、相对路径、父级跳转、ADS、保留设备名和歧义尾部空格/点在目标文件系统探测前拒绝；目录范围也在 resolve/lstat/create 之前核对。逐层从根检查目录，先拒绝 reparse/junction，再访问下一层；用户目录及以下祖先继续验证属主和禁止其他用户写入的 ACL。所有父目录通过后才创建私有叶目录，叶目录仍要求原有受保护 user/SYSTEM 两条 ACL，最后才解析规范路径。无法验证即失败，不修复宿主权限。

这修复的是已确认的调用顺序缺陷：原实现对不支持的 UNC 输入先调用 resolve。修复前证据是受控调用探针，未实际访问 SMB，也未证明发生凭据泄露。真实 Windows 本地 junction、原 DPAPI/SQLite/并发恢复测试和 Linux 回归已执行；结果和跳过项见稳定性记录。当前用户或管理员主动篡改自己的进程/目录不在此本地权限保证内，不能外推为远程硬件证明或完整客户端拨号验收。

系统接口依据：[GetUserProfileDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-getuserprofiledirectoryw)、[GetDriveTypeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew)。

## 已批准的标准客户端运行时组件（TASK-20 / REQ-21）

ApprovedRuntime 只核验显式传入的本地目标，不下载、不搜索 PATH，也不回退到已有旧版客户端。它不负责安装、驱动、正式 CLI 或连接。调用方必须先关闭 GuardedProcess，再退出运行时 context。

Windows x64 只接受私有 token-profile 子目录及内置 openvpn-windows-amd64.json 列出的六个扁平文件：OpenVPN 2.7.10、四个 DLL 和原 license.txt，大小和 SHA256 全部匹配且没有额外项目。核验目录权限后，用 CreateFileW 的 OPEN_REPARSE_POINT 和共享只读句柄核真实类型、单链接数、大小及流式哈希；context 持有目录/文件句柄，拒绝已有写句柄，也阻止后来的覆盖、删除及改名。运行时不执行网络签名查询；内置批准清单是受信任代码的一部分，不能用用户提交的 manifest 替代。Windows GuardedProcess 单独固定 OPENSSL_CONF=NUL，设备密钥提供器环境没有改变。

Linux 当前验收目标为 x86_64 ELF，显式路径及所有父目录由 root 控制且不允许 group/other 写，程序无 SUID/SGID/file capabilities、无链接替身，文件大小至多 32MiB。持有 nofollow FD 并计算哈希，经 GuardedProcess 读取 --version，要求精确 2.7.10/OpenSSL 头，最多 16KiB/5秒且 EOF 与正常退出0同时满足。新增捕获仅 Linux 版本探针可用；普通 VPN 默认仍丢弃输出，Windows capture 在创建前拒绝。持有 Linux FD 不等于按 FD 执行，也不防受信任 root 并发替换 pathname 或系统库；这与 Windows 共享拒写句柄保证不同。

Linux 在 open 前先 lstat 拒绝非普通文件，并以 O_NONBLOCK 防止检查间被换成 FIFO 后阻塞，再核 FD 的 dev/inode。close 一经开始，运行时不可再进入或取得 executable；清理会尝试全部资源并保留原失败。失败 Windows pin 可显式清理重试；native CloseHandle 与所有权更新间延迟主线程 SIGINT。Linux 关闭 FD 的临界区屏蔽 SIGINT/SIGTERM，发生 close 错误也不重试原数字，避免释放后的 FD 已被其他文件复用；这不把真实磁盘错误说成已经实测。

获取资源也有所有权临界区：Linux open 与登记 FD 之间屏蔽 SIGINT/SIGTERM；Windows CreateFile→登记 handle，以及每个完成 pin→加入 runtime 清理列表之间使用可嵌套 SIGINT 延迟。恢复原 handler 后再递送取消，已有资源由原异常清理路径释放。该保护不改变普通 VPN 的认证、计费或密钥提供器；后续正式控制器仍须统一管理顶层生命周期与取消。

厂商材料从 [官方 releases](https://build.openvpn.net/downloads/releases/) 取得，MSI 与源码 detached GPG 签名已实际验证，完整 primary/signing 指纹及归档 SHA 记录在公开 manifest；指纹来源：[官方验签说明](https://openvpn.net/community-docs/sig/)。MSI 和提取的五个 EXE/DLL 的 Authenticode 验证通过（OpenVPN Inc，VC runtime 为 Microsoft）。license.txt 随核心保留。MSI 使用纯提取，无安装/custom action，未改宿主服务/驱动。Linux 在自有前缀从已验签源码构建，依赖系统 OpenSSL，Windows 核心包含厂商 OpenSSL 3.6.5；这些不代表全部依赖/CVE 已审结，MB-9 仍开放。

集成测试实际在同一 context 内验证批准运行时→受控子进程→OS 身份核验的管理接口，始终保持 HOLD，dev null、不创建隧道或拨号。OpenVPN 2.7 源码构建默认 DNS updown 开启；后续真实拨号必须隔离或显式管理 DNS，网络 namespace 本身不能隔离宿主 resolver/DBus。源码支持 --dns-updown disable，仅可用于明确隔离验收，不能据此宣称正式 DNS/防泄漏功能完成。正式包装/连接锁、硬件双机 A→B→A/流量结算与用户后台仍待后续任务。
## 桌面会话互斥组件（TASK-21 / REQ-23）

SessionLock 供正式控制器在同一个共享私有协调目录内、按 StateStore identity_for(origin, device_id) 的64位小写哈希互斥；不使用证书 serial，因此正常续证不另开本地名额。不同身份可并行，同一身份已有持锁者时立即返回 session_busy，不排队等待或自动接管。它不注册、不生成密钥，也不启动 VPN。

锁文件为 identity.session.lock，内容必须为空，生产代码不截断、不删除。Linux 验证 owner/0600/普通单链接文件，以 NOFOLLOW/NONBLOCK/CLOEXEC 打开后使用 flock EX|NB；Windows 用非继承 no-reparse handle，share READ|WRITE 但不 share DELETE，核真实 disk/普通文件/单链接/零长度/既有私有 ACL，再用 LockFileEx EXCLUSIVE|FAIL_IMMEDIATELY 锁 byte0（零长度文件之外的锁区合法）。获取/登记/关闭沿用信号临界区，关闭一开始对象即不能再进入；Linux close 失败不重试可能已复用的数字 FD，Windows 未确认关闭保留所有权供显式清理。错误不修 ACL、不重建不明文件。

这只保证同协调目录下遵守该协议的进程互斥。正式 CLI 仍须使用唯一的用户级规范协调根，不能让复制的状态目录各锁各的；持久连接 intent、旧进程身份核验与断流屏障仍待控制器实现。进程死亡释放本地锁不等于旧 OpenVPN/路由已清理，也不能据此直接重连或抢设备绑定。当前用户/管理员绕开客户端协议不由本地锁防御，真正授权和严格共享额度仍由服务端强制。

源依据：[LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex)、[OVERLAPPED](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-overlapped)、[flock](https://man7.org/linux/man-pages/man2/flock.2.html)。实际双机测试和平台跳过见稳定性记录，不外推至网络文件系统或未验平台。

## 换绑所有者批准（TASK-22 / REQ-24）

后续重绑由服务端强制要求账号所有者确认目标指纹，详见[设备协议](device-registration.md)。AuthorizationSession 的签名挑战校验同步支持 approval_revision，拒绝非法数值及 ticket 携带非零批准版本；device_owner_approval_required 为固定终止错误，不能后台重试登记、回退共享配置认证或自动调用所有者接口。正式 CLI 仍需展示本地公钥指纹，用户后台仍需实现明确目标确认；当前软件/HTTP 集成夹具通过所有者会话显式批准，不是已交付的用户界面或物理双机验收。

TASK-23 / REQ-25 随后接入用户后台显式目标确认、解绑和独立证书注销（执行验收状态见主账本/稳定性记录），不替代正式CLI：工具仍须安全展示同一公开指纹，并在服务器拒绝批准时停止当前流程。页面不能替设备生成或重置密钥；界面30秒刷新上限也不改变服务端撤权/授权期限。真实硬件、同文件双机拨号和本机恢复仍为REQ-10/11剩余项。


## Process cleanup ownership and runtime dependencies (TASK-25 / REQ-27)

GuardedProcess.closing prevents polling, input, output and context re-entry. closed requires confirmed owned child exit and retired owned pipes/handles. A failed close retains precise ownership for an explicit close retry. Windows checks Job/process/auxiliary CloseHandle results and preserves handles on failure; cancellation is deferred across ownership retirement. Linux verifies an unreaped direct child before signaling its original group and masks cancellation through kill/wait/pipe retirement. External reaping destroys that ownership: subsequent close refuses to signal a possibly reused numeric PID and preserves uncertainty for investigation.

Existing low-level errors retain fixed ClientError mapping; business exceptions and KeyboardInterrupt keep their original identity. Incomplete constructor/operation/context cleanup carries cleanup_owner, the exact GuardedProcess requiring explicit cleanup. Context cleanup does not replace the original business error. ApprovedRuntime adopts a pending child from that error and retains Windows pins/Linux FD until child cleanup completes; runtime_owner exposes the retained runtime, and its close also closes the child first. Callers must retain these owners rather than discard the error and reconnect. Normal callers must still close the child before leaving the runtime context. There is no automatic reconnect or cleanup loop.

This component repair does not prove arbitrary descendant escape prevention, complete CLI recovery, actual VPN forwarding or hardware binding. Approved-core HOLD fault/recovery and platform skips are recorded in stability.md.

## Source CLI and durable recovery (TASK-26 / REQ-28)

Current source entry: `python clients/desktop/maskproxy_device --help` from repository root, using the documented Python environment and desktop requirements. This scoped source controller does not close physical same-profile switching, forwarding/accounting, packaging/driver/DNS or later-platform acceptance. Earlier TASK sections retain their historical delivery boundaries.

```sh
# Explicit first import and one fresh protected key; portal supplied separately.
python clients/desktop/maskproxy_device init --profile - --origin https://portal.example.com < /private/shared.ovpn
python clients/desktop/maskproxy_device status PUBLIC_IDENTITY
# Interrupted import/key response: open the original alias, never regenerate.
python clients/desktop/maskproxy_device open-key PUBLIC_IDENTITY
python clients/desktop/maskproxy_device enroll PUBLIC_IDENTITY --label Desktop
python clients/desktop/maskproxy_device connect PUBLIC_IDENTITY --runtime /absolute/approved/prefix/sbin/openvpn
python clients/desktop/maskproxy_device recover PUBLIC_IDENTITY
```

init returns public identity/fingerprint, never imported private configuration. Repeated init returns saved state without creating another key. Missing/corrupt/uncertain keys stop the flow; open-key only opens the existing stable alias. CNG uses the current-user provider with no directory parameter; Linux passes its private TPM wrapper directory. status does no network/hardware work and its saved binding is not online authorization. Software keys and provider metadata in default tests remain fixtures, not TPM evidence.

`--state-dir` before the subcommand selects a private profile store; all copies still use one canonical user coordination root. The root is `.maskproxy-device` under the Windows token profile or Linux pwd account home, never USERPROFILE/HOME trust. Coordination holds distinct sessions.sqlite3 and persistent per-identity locks. Existing state.sqlite3 schema/application ID/DPAPI context remain unchanged; strict private SQLite machinery is reused internally. Never delete lock files to take over a connection. Current-user/admin tampering and VM cloning are outside local ownership guarantees.

Direct profile and separately trusted portal-CA files must be absolute private local regular single-link files under verified private ancestors. Windows unsupported paths/reparse ancestry fail before file open. `--profile -` reads bounded stdin (128KiB) without a filename probe, useful for piping a downloaded ASCII profile. Windows may use `Get-Content -Raw -LiteralPath ... | python ... init --profile - --origin ...`. User-selected shell input is separate from client file validation. Optional `--portal-ca` remains a private file, at most16KiB; VPN CA never determines portal trust.

connect opens the saved protected key/binding and explicit approved runtime, uses fixed safe arguments and stdin configuration, and verifies the reverse management peer before commands/tickets. Every Auth request obtains a new ticket for that binding. Reconnect/reauth never enrolls or invokes owner actions. CONNECTED without fresh authentication is terminal. Initial/reconnect establishment has a30second deadline; repeated unsuccessful RECONNECTING/HOLD events do not renew it. Foreground cancellation closes the child before releasing runtime protection. Fixed public JSON status/errors contain no keys/passwords/tickets. No background service or automatic redial exists.

A durable intent commits before core spawn; exact child identity attaches before configuration input. Cleanup completes the matching intent only after owned child closure. Lost commit replies/CAS failures retain records. A released local lock is not child-death proof. Explicit recover pins the original Windows process handle (creation FILETIME/image/SID) or Linux pidfd (boot/start ticks/uid/image), refuses a live original controller and never signals a replacement PID. Known leaf recovery confirms termination before clearing its record. Same-boot startup without a child record stays ambiguous; TASK-32 helper-capable interrupted Windows sessions also retain intent after leader death because the original unnamed Job proof is unavailable. Only verified different boot identity clears those unknown cases; no automatic reboot exists, and boot-change tests are explicit fixtures. Linux poll errors/invalid descriptors are not exit proof. Do not delete sessions.sqlite3 or substitute a caller stopped flag.

Windows BootIdentifier uses native query class90 with strict status/size checks and no fallback. This is a tested compatibility boundary, not a stable public API promise. References: [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes), [native API compatibility warning](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation), [System Informer definitions](https://github.com/winsiderss/systeminformer/blob/master/phnt/include/ntexapi.h), [pidfd_open](https://man7.org/linux/man-pages/man2/pidfd_open.2.html), [proc start time](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html). System tun/route permissions and installed drivers remain operator prerequisites. A source CLI or HOLD test does not prove routing, DNS, driver safety or kill-switch behavior.

TASK-27 adds a separate explicit native command, `sudo build/manager-venv/bin/python tests/desktop_vpn_test.py --runtime /absolute/approved/prefix/sbin/openvpn -v`, for real Linux TPM, production controller Auth/reauth, unique encrypted echo, owner unbind/refused reclaim and independent event/escrow accounting. Execution status is in the active ledger/stability record; adding the test is not a pass. It uses the established private namespace harness with bounded test control bridges, no substituted connection loop or synthetic disconnect proof. Complete Windows/Linux physical same-file A-B-A, packaging, drivers, DNS and external HTTPS remain separate obligations.

OpenVPN2.7.10 source preserves an initial authentication/transition guard before incoming soft reset; the protected test respects it with a70second test-server rekey and90second observation. Source references: [guard and deferred window](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/src/openvpn/ssl.c), [default handshake/renegotiation options](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/src/openvpn/options.c). The old25second observation of a10second2.6-style fixture is retained as a failed compatibility setup, not a reason to lower client security or reuse tickets.

TASK-28 prepares ticket proofs ahead of Auth in one owned worker, started only after approved core spawn, committed child identity and verified management peer. It keeps at most one usable ticket and one in-flight proof, all in memory. Delivery atomically consumes that ticket; unused results refresh after30seconds or within10seconds of server expiry. Delivery requires more than5seconds remaining, a monotonic cache age below30seconds and no observed wall-clock rollback. A reconnect invalidates both cached and in-flight result context. No enrollment, uncertain-operation replay, auth-token bypass or server expiry increase is introduced.

The sole management writer polls readiness instead of doing TPM/HTTP work while OpenVPN waits for credentials. Actual pending Auth and successful fresh delivery still precede CONNECTED. Initial establishment and pending reauth remain bounded; repeated reconnect cannot extend an unestablished30second deadline. Preparation errors stop use even if an older unused ticket exists. Server binding/generation/node/revocation and single-use redemption remain authoritative for every prepared ticket.

Shutdown first closes the exact core, then stops and joins the owned worker before releasing runtime pins and completing intent. A35second join bound is a cleanup deadline, not a forwarding permit. Failed join retains ticket_owner/runtime_owner and pending intent for explicit retry; uncertain helper errors retain intent. Known server business denial is distinguished from unknown helper retirement. The lower-level helper fault candidate remains separately unverified; successful worker-thread exit is not a new guarantee about every helper failure. This change adds periodic proof/HTTP work; measured CPU and limited packet samples belong in stability.md, without a universal latency guarantee.

## Owned Windows TAP component (TASK-29)

WindowsAdapter provides an explicitly owned interface GUID; close confirms retirement, and recover refuses a live previous controller and uses exact recorded helper/device identities. TASK-30 composes it into the Windows source controller below. Windows physical same-profile A-B-A, routed cleanup, DNS and packaging remain separate acceptance work. Direct component callers must supply one canonical private coordination root across state copies; choosing different roots is not a global identity lock guarantee.

Before any registration or installation, adapters.sqlite3 commits a random full ROOT/MASKPROXYTAP device instance ID. The helper process identity and immutable operation nonce commit before it receives the complete stdin request. Private result metadata is bounded and accepted only after verified helper exit and matching context. The journal has its own strict schema/application ID, Windows DPAPI, CAS and128-row bound. A missing worker field or caller stopped flag cannot complete it: final retirement requires the actual closed removal helper and its verified absence result.

The native wrapper uses System32 SetupAPI/newdev and reuses an exact currently installed TAP9.27.0.0 INF/version/provider and file hashes. Discovery currently requires a present TAP with one unambiguous supported package, even if disconnected; it does not bootstrap an absent driver. It never downloads, updates or removes a driver package and never selects an existing adapter as its owned device. The approved OpenVPN core manifest is unchanged. Windows/kernel/current-user code and installed driver-store trust are distinct from core integrity and are not a live vulnerability clearance.

The device instance ID is known before a GUID or friendly name exists. Removal checks that exact ID, Net class, TAP hardware/service and recorded GUID when available. Unknown errors, changed identity, reboot requirement or unconfirmed helper exit retain owners and intent. Only the documented DWORD absence code is accepted, including its signed ctypes representation. No automatic reboot, name/delta-based ownership, broad route/DNS reset or foreign adapter deletion exists. The ID proves ownership of an OS resource, not physical-device authentication.

Provisioning occurs before background proof preparation; controller composition stops its VPN core and preparation worker before removing the adapter. This component itself stops only its own setup/removal helpers. Each helper has a45second deadline plus owned cleanup; that deadline grants no traffic permission. Failed cleanup carries adapter_owner and, where needed, cleanup_owner. Tests exercise actual Windows creation/removal, pre-install and full-create owner death, remove refusal/retry and wrong-GUID refusal; synthetic boot changes/default native doubles remain explicitly fixtures. Evidence and outstanding active-tunnel acceptance are in stability.md.

## Windows controller composition (TASK-30)

The Windows source CLI now validates the explicit approved runtime, provisions one new owned TAP, then passes its canonical GUID as --dev-node before creating the core. The existing --disable-dco remains; there is no automatic foreign adapter selection or driver download. It uses the same canonical per-user coordination directory even with --state-dir or copied profile state. Adapter journal initialization shares the component's namespaced database lock. Linux does not provision a Windows adapter or receive --dev-node.

init, open-key, enroll and connect require both resource journals clear. Status reports combined recovery_required and additive adapter_recovery_required booleans. Explicit recover first proves the recorded core stopped through SessionJournal, then recovers the exact adapter. An adapter-only pending record is independently visible and recoverable; unknown core spawn still requires the existing verified restart rule. A successful core recovery followed by failed adapter recovery leaves the adapter record blocking reuse.

Cleanup preserves the original error and closes the core, stops/joins ticket preparation, closes private channels, removes the owned adapter and releases runtime pins in that order. Unknown core/worker retirement prevents adapter removal. Failed adapter retirement retains adapter_owner, runtime pins and session intent when present. A setup helper cleanup_owner is never classified as the VPN core. Do not delete either journal or its private context to bypass recovery.

The explicit protected CLI/HOLD target now checks a real owned Windows adapter exists while HOLD is observed and checks both journals and an independent selected host snapshot after cleanup. HOLD does not open the data-plane driver or process pushed routes/DNS. In particular, hard core termination and owned TAP deletion do not establish cleanup of a remote bypass route on a physical interface. Active tunnel shutdown/crash cleanup and physical Windows/Linux A-B-A remain separate pending acceptance. OpenVPN primary sources: [exact dev-node selection and driver matching](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/src/openvpn/tun.c), [disable-dco and deprecated windows-driver behavior](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/src/openvpn/options.c).

TASK-31 adds explicit physical-path test fixtures, not another product transport or changed server policy. They connect the protected Windows CLI and owned TAP to the actual isolated Linux Agent/kernel/manager through source-limited bounded UDP and separately trusted HTTPS. A test-only exact echo /32 push preserves host default routes and DNS; consequently even a successful test cannot establish full default-route/DNS/crash cleanup or physical A-B-A. Actual execution results remain in stability.md and the active ledger, distinct from the already accepted HOLD/component evidence. A production defect found by this test must receive its own repair gate before changing controller behavior.

## Trusted Windows built-ins and helper retirement (TASK-32)

The Windows controller now selects upstream script-security1 for required built-in network tools; Linux keeps0. Imported user scripts/plugins/security overrides remain rejected, and levels2/3 are never supplied. Native process creation replaces every incoming SystemRoot/WINDIR case variant with GetSystemWindowsDirectoryW output. It uses the shared OS directory, including on Terminal Services, with strict length/local absolute path checks and no environment or PATH fallback. System binaries/kernel/administrators remain trusted; the approved OpenVPN core manifest is unchanged.

Each contained unnamed Job receives a private completion port before core creation. Normal poll/close drains bounded creation notifications and pins wait-only child handles; those handles never terminate a numerically reused PID. Cleanup terminates the exact Job, reconciles total process history, requires zero active processes and actual signaled root/child handles, then closes Job/port/handles before adapter and runtime release. Accounting zero alone failed an actual Windows assertion and is insufficient. Ordinary completion notifications are not guaranteed: missing creation evidence, unknown API/event/wait results or five-second closure timeout retain owners and intent. Pending tracking is bounded to64handles and128notifications per pump, without a new worker thread.

Session payload v2 stores helper_descendants before Windows core spawn. Legacy v1 records remain readable; Windows legacy records are conservatively helper-capable. A surviving original controller still blocks recovery. After abrupt controller death, recovery stops the exact known core but keeps a same-boot helper-capable intent/adapter pending with an actionable restart error; leader exit cannot attest unknown children. Normal verified closure clears the intent as before. A verified real boot change can clear unknown old-kernel processes. Same-boot no-reboot recovery with a durable named Job remains separate work; no real reboot is claimed from a patched boot-identity test.

TASK-32 execution status is in stability.md. Actual contained-process proof does not cover arbitrary escaped descendants or external Windows services; full default-route/DNS/crash and physical A-B-A obligations remain open. Primary sources: [upstream execution levels](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/src/openvpn/run_command.h), [shared native Windows directory](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemwindowsdirectoryw), [Job notification limitations](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_associate_completion_port).

TASK-33 separately verifies the same fixed profile on Windows and Linux and return to the original Windows key. The test keeps profile bytes, portal origin, account and quota constant; keys are local and distinct, and the return does not call init or replace the first key. Offline registration still occupies the binding. Owner unbind and exact target approval are separate steps; neither an old key nor a stale locally saved binding authorizes automatic reclaim. Per-binding consumed CID/KID metadata belongs only to the isolated test fixture, not a new public API. Actual results and remaining boundaries are recorded in stability.md.

TASK-34 replaces the separate unchecked helper Job with the existing native atomic Job/member tracking and optional captured stdout. The public VPN GuardedProcess still rejects Windows output capture and retains its single-threaded contract; bounded EOF workers use their own owner for preparation-thread calls. Helper output is returned only after verified closure. Unknown kill/wait/pipe/handle results retain the precise retryable cleanup_owner; HTTP safe errors preserve it, and a joined ticket thread with a pending helper cannot release the adapter/runtime/session intent. Operation/input/output limits are unchanged; cleanup separately permits the existing native five-second Job drain or a two-second POSIX leader wait. Actual source/QA status is in stability.md. No complete arbitrary POSIX descendant enumeration or durable no-reboot helper recovery is claimed.

TASK-36 separates prepared-ticket renewal at20seconds from the unchanged hard30second consumption cutoff. One cached ticket stays available while its one owned worker prepares a replacement, provided it still meets that cutoff, the existing5second expiry margin and all binding/generation/clock checks. Wall-expiry renewal at10seconds, server45second ticket life, once-only consumption and terminal error/epoch handling are unchanged. The earlier work removes the confirmed age-boundary scheduling gap; it does not authorize an older ticket. A proof taking longer than the ten-second lead can still exhaust valid readiness safely. Steady unused proof cadence can increase up to1.5x; actual counts/cardinality and protected reauth acceptance remain in stability.md, distinct from a universal latency guarantee.



## TASK-37：先请求正常退出，再退役精确进程所有权

控制器通过已验证归属的私有管理通道只发送固定 `signal SIGTERM`，禁止后续票据、HOLD 或其他命令。发送沿用两秒上限，随后最多等待五秒观察同一个受控子进程退出；无论正常退出、超时、发送失败或取消，都调用原有精确 Job/进程组清理，再处理票据工作线程、适配器、运行时引用与持久 intent。原始业务异常或取消保留，未证实关闭的所有权继续保留。正常 leader 退出也不能跳过整个 Windows Job 退役。

该组件为成熟引擎提供正常清理机会；发送成功、EXITING 和进程退出都不是路由或 DNS 恢复证明。致命或已关闭通道直接进入既有精确强制清理。完整默认路由、DNS、崩溃和冲突恢复仍待独立设计与隔离实测。当前验证状态见稳定性记录。


## TASK-38：Linux DNS 验收隔离夹具

批准的2.7.10默认 DNS hook 可能访问 resolver 服务与文件；network namespace 不隔离宿主 filesystem/DBus。新增 tests/desktop_dns_sandbox.py 为测试组件：在独立受控 worker 中验证 mount/net 身份改变，递归 private 并核对 mountinfo 后才绑定自有最小 etc/run/管理工具视图，执行显式 root 控制且 SHA256 相符的 DNS fallback helper。它用私有 loopback DNS 查询与原始文件字节独立验证 up/down，保留自有测试文件和未知 owner；不写回或修复宿主 resolver。

本夹具不实现生产 DNS 适配，不证明 systemd-resolved、resolvconf、Windows DNS、VPN 完整推送或 crash 恢复。真实执行须显式选择 helper/hash 和 Linux root；默认套件只测安全边界并明确跳过 native。详见开发说明和稳定性记录。


## TASK-39：完整 Linux 推送诊断目标

新增显式 native 目标保留原生产 CLI、TPM、批准 core、Agent 完整路由/DNS/IPv6推送和严格150ms/账本断言。在记录归属后才向 GuardedProcess bootstrap 提交私有环境/输入；持久记录 namespace inode 和进程 birth，精确组退役后才删除无残留进程的自有 namespace。完整客户端使用自有 client netns 与独立 private mount 视图，父测试固定 namespace FD，以便会话结束后核对该视图的路由、resolver 和正常 exit0-before-close。

数字 UDP 探针与 DNS 探针分开：真实 DNS 目标独立记录成功 UDP/IP 字节，计费核对加上固定唯一 echo 的IP字节；既有 IPv6 underlay在连接前可达、连接后须拒绝。当前 Linux script-security0 与默认 DNS builtin 调用的交互是源码支持的待实测问题，不在夹具中修改生产权限或移除DNS。任何失败保留并单独修复，不把本目标加入源码说成真实验收已通过。
## TASK-40: terminal management shutdown observation

The controller now preserves a failed fixed stop request, closes its owned terminal management stream and still observes actual engine exit for the existing five-second interval before exact whole-Job/group retirement. A channel-close or observation failure adds only a safe secondary note; it cannot replace the original error or bypass hard cleanup. Unknown whole-owner closure still retains the owner and approved runtime pins through the existing controller cleanup ordering. No-stream startup and already-exited paths remain immediate exact retirement.

This repairs the deterministic closed-channel wait omission identified after TASK-39. Both approved cores now show actual HOLD exit0 before forced close, and one protected full Linux run confirms normal exit plus exact isolated route/resolver restoration. The full target remains failed for the separate DNS invocation defect. The original connected Linux failure and durable network retirement receipt/crash/conflict gap remain recorded. Exit0 alone does not establish universal route/DNS restoration; actual results and the Windows old-fixture regression failure are retained in stability.md.

## TASK-41: approved Linux DNS companion

Actual Linux connections now require the approved runtime's default DNS companion before adapter/listener/session intent creation. Supported layout is `<prefix>/bin/openvpn` or `<prefix>/sbin/openvpn`, with `<prefix>/libexec/openvpn/dns-updown`. The helper must be a single-link root-owned regular executable, free of group/other writes, setuid/setgid and file capabilities, below nonsymlink root-controlled directories. Only exact approved2.7.10 systemd helper bytes (6761bytes, SHA256 `f0771401108d0bff08841c65a99bad4ac5499096fcae6a710e34524031dbe335`) are supported. Missing, changed, unsafe or unsupported layouts refuse before network launch; inactive runtime/HOLD components still have their separately documented scope.

Linux uses builtin execution level1 plus fixed `--dns-updown force`, selecting the compiled default without a user-script pathname; imported profiles still reject custom scripts/plugins. The retained ELF must contain the expected NUL-delimited absolute helper path. This is a conservative layout consistency check under the existing trusted-root executable policy; it is not control-flow attestation or immutable FD execution. Windows retains its existing approved runtime and builtin1 path without Linux DNS flags. Real DNS/backends, normal cleanup, crash/network receipts and packaging require separate measured evidence in stability.md.

TASK-41 actual protected full Linux verification now passes real pushed DNS using this helper's private file fallback: one unique query plus strict traffic/reauth/IPv6 denial and independently exact DNS-plus-echo billing. Normal exit precedes forced owner closure, with exact isolated route/resolver restoration and host comparison. This finite healthy-path evidence leaves service-backend failure/application receipts, durable network cleanup/crash and full Windows pushed-network acceptance open. Full measurements and original failures remain in stability.md.

TASK-42 adds a separate explicit private DNS write-denial test mode to examine the open DNS-application receipt gap. It does not change the desktop product. Real private namespace/backing/readonly/EROFS proof must precede original source CLI startup; original full assertions remain unchanged. A diagnostic demonstrating forwarding without applied DNS remains a failed full target and requires a separately gated product repair. Normal TASK41 fallback acceptance and open service/crash/network-retirement obligations stay distinct.

TASK-42 now confirms the fault gap on actual protected source: proven private EROFS prevented DNS application, yet public connected state and38echoes/reauth continued. Its original full DNS assertion fails. Product repair is pending; the normal healthy fallback acceptance does not cover this failure. Independent cleanup/host and exact accounting still passed; see stability.md for measured scope.

## TASK-43: Linux reported DNS-result gate

The Linux controller now subscribes to fixed realtime management notifications on the verified peer before ticket preparation/HOLD release. The bounded parser discards unrelated log payloads immediately and retains only authorization/DNS readiness flags. A current authorized successful DNS-up helper result is required before emitting CONNECTED; missing/nonzero results produce fixed `vpn_dns_failed` and existing bounded normal/exact owner cleanup. HOLD/reconnect/down/terminal transitions clear readiness; ordinary reauthentication preserves existing DNS readiness. Windows and observation-only/HOLD components do not opt into the Linux requirement.

This checks the approved helper's reported result. It does not prove every OS/service backend applied the intended configuration, prevent every packet before the controller observes a failure, or establish durable network retirement after crash. Those remain separate active obligations. The explicit denied-backend negative case is distinct from the unchanged healthy full test; actual new-source validation/results are recorded in stability.md.

TASK-43 acceptance is partial: protocol result gating and component negatives pass, but the actual private file-denial rejection still fails because the approved upstream helper can report success after sed failure. Its original healthy run passes; the failed negative and subsequent auth_pending correction are retained separately. A checked companion file-error correction/new explicit runtime and actual rerun are required before claiming this fault is fixed.

## TASK-44 active Linux companion approval

TASK41's exact upstream companion approval is historical. Active Linux source now requires the checked6785byte helper SHA256 `d51e18a2c06f27a7247a0aa976f1660308672433a356040d36677296c2ff9e12`, derived only from the original approved6761/f077 bytes by two explicit sed file-error guards. All header/other bytes remain intact; the default compiled helper invocation and strict root/layout/file trust checks stay unchanged. Original unguarded helper is refused before network resources. Windows and inactive runtime contexts retain their prior scope.

Use the exclusive preparation tool/new explicitly built prefix documented in development.md, preserving the original runtime. This addresses actual file-operation false-success when paired with TASK43's private reported-result gate. Actual healthy and EROFS rejection acceptance must run on the new context. It does not establish service backend correctness, universal OS application, zero pre-receipt exposure, durable crash/network retirement, packaging or live vulnerability clearance.


## Isolated native test-parent continuation (TASK-45)

TASK44 retains its complete healthy failure from foreign shared-host route/mount changes and the blocked-before-start rejection. TASK45 adds only a fixed-action fixture around the entire Linux native test parent. Product/controller/management/financial source and original native healthy/rejection oracles remain unchanged. The selected checked core/companion must actually be supplied, and the fixture's new root self-test must precede native acceptance. Independent original-host observations remain distinct from strict state comparisons inside the owned parent; a fixture pass cannot establish global system DNS/service acceptance or crash retirement.

Commands and exact ownership/isolation limits are in [development](development.md); raw private contexts remain outside repository documentation. Verification is pending until recorded in the active ledger and [stability](stability.md).

TASK45 scoped verification now passed: both40-case safe suites (Linux4/Windows5explicit skips), real Linux-root parent self-test, unchanged original full healthy target (38strict echoes/DNS1/real reauth/IPv6/normal routes-resolver/independent6012up6028down) and distinct actual EROFS rejection (`vpn_dns_failed`, only starting/no connected, zero-probe accounting0). Exact outer/inner retirement and both host audits passed; prior168 source files were unchanged. These results close only reported file-error/checked-companion and normal trusted fixture scope. The preceding pending text describes the initial plan; detailed source/runtime hashes, finite windows, retained failures and remaining limits are recorded in [stability](stability.md). Global host/service/crash/full Windows/package guarantees remain open.

## TASK-46 active Linux core-crash diagnostic (implementation; actual result pending)

Controller intent completion/recovery currently proves process ownership/closure, not an independent route/resolver retirement receipt. This is an evidence gap until actual active-core failure is measured; TASK45 healthy and reported file-error acceptance stay historical. New `tests/desktop_crash_test.py` reuses the original native full healthy target without source/assertion changes and injects one exact journal-bound pidfd SIGKILL only at its existing post75second stop point, after live controller/core/private mount/network identities and applied DNS/strict38echo proof. A durable private intent precedes the signal. Only the original exact source-exit1-versus-normal130 assertion failure may qualify the diagnostic; unrelated native failures/errors remain failures. Diagnostic success is not a production repair or healthy native pass.

Safe cross-platform tests: `python tests/test_desktop_crash.py -v`. Explicit Linux-root actual command, after a fresh parent self-test: `python tests/desktop_parent_isolation.py --directory /absolute/new-root-private-directory --runtime /absolute/approved-prefix/sbin/openvpn --action crash-diagnostic`. Only exact checked cc3/d51 context is used for this scoped acceptance; fixed original fixture dependencies apply. Each non-self-test action now captures native stdout/stderr in an exclusive0600 private `native.log` with256KiB output limit; unknown output/child/cleanup state remains failure with exact outer owner/pins retained, not automatic recovery. No private core logs/keys are exported.

After original cleanup, independent route/resolver/canonical recovery/account and lease checks determine whether process closure has falsely cleared pending network state; only the exact new fixture TPM key can be deleted after known retirement. All owned parent/inner namespace/process/host checks and separate outside observations remain strict. Initial local safe fixture tests failed3positive cases because Windows path semantics were applied to synthetic Linux records; explicit PurePosixPath model corrected the fixture, while production identity checks stayed unchanged. No actual fault had started then. Root checks include the safe suite; product/server/financial and original native files remain unchanged. Actual observed result and any confirmed defect must be added below/in active ledger before a separately scoped production repair.

TASK46 diagnostic now confirms a defect on unchanged product source: after one exact owned active-core SIGKILL following38strict echoes/applied DNS, routes and resolver were not restored while canonical `recovery_required` was already false. Original native1case91.487s failed its unchanged normal exit130 assertion (actual1); dedicated diagnostic records this exact failure, not a healthy pass or product fix. Independent actual OpenVpnLease/account/events/owned cleanup checks pass; both47safe suites have explicit Linux4/Windows5skips. Full hashes, retained initial fixture/QA query mistakes, stage/ownership proof and limitations are in [stability](stability.md). Durable before-network state and independent post-cleanup network verification require separate production scope; no global reset or journal bypass is implemented.

## TASK-47 read-only Linux regular-file network baseline (component, verification pending)

`maskproxy_device.network_state` adds a standalone strict bounded validator, capture and fresh verifier for future durable retirement integration. Capture requires Linux root and a single-threaded caller, a root-controlled nonsymlink regular single-link resolver (1..16384bytes, safe mode/owner), and no `/sbin/resolvconf` entry. The exact checked helper's systemd-symlink and resolvconf backends are intentionally unsupported by this component. All IPv4/IPv6 route JSON fields, duplicates and expiry observations are retained; exact mount/network identities and DNS SHA256/mode/group are compared. Routes use only root-trusted fixed `/usr/bin/ip` through the existing bounded EOF/exit/cleanup owner,3seconds/16KiB per family/256rows, baseline total49152bytes. Unknown capability/path/file/JSON/ownership state refuses; no PATH fallback, DNS contents in receipts or product OS writes exist.

Regular resolver reads use nofollow/nonblock FD, metadata identity/mode/size/time checks before/after and repeated DNS observation around route capture; namespace identities must remain stable. This is a conservative bounded observation, not an atomic whole-OS snapshot or protection from malicious root/kernel/dynamic libraries. Trusted root pathname execution remains the same explicit trust boundary. Dynamic expiry and legitimate unrelated route changes can cause safe refusal; they are not silently ignored. A clean engine exit or reboot is not accepted as restoration evidence.

Safe command: `python clients/desktop/test_network_state.py -v` (native cases skip). Actual owned component command: after a fresh approved private parent self-test, `python tests/desktop_parent_isolation.py --directory /absolute/new-root-private-directory --runtime /absolute/approved-prefix/sbin/openvpn --action network-self-test`. Only this component action masks admin tools in its private view; other original native actions retain required server tools. Native cases require exact live parent birth/acknowledged namespace and private etc/run view proof before changing only owned resolver/route/backend fixture resources, and restore those exact resources before strict parent/namespace retirement. Do not invoke mutation cases with a fabricated context or on a live host view.

This component is not yet wired into Controller or SessionJournal. TASK46's confirmed crash/journal-clear defect remains open until separately gated durable before-input storage, post-owned-cleanup and explicit recovery checks are implemented and verified. Service backends/full Windows/cross-boot policy/automatic restoration and production-wide guarantees remain separate. Actual results will be recorded below/in active ledger; successful source checks are not crash acceptance.

TASK47 standalone component now passed: both final18safe suites14pass4native skips, unchanged48-case safe evidence preserved, and fresh explicit private Linux18cases0.368s all passed with no skips. Actual private DNS/route/backend changes are refused, exact fixture restoration and parent/process/namespace/source audits pass. Final174-source529f15 changes only new component/test and parent/test pair versus prior172; Controller/SessionJournal and original native sources remain unchanged. Pre-serialization Python-shape bounds were strengthened after review and retested, first source/results retained. Exact counts/provenance and limits are in [stability](stability.md). This closes REQ49 component scope; the confirmed TASK46 recovery defect still needs durable integration.

## TASK-51 private resolved fixture (scoped evidence)

Scoped actual guardian/normal/domains-denied cases passed on the approved Linux test host. Normal applied DNS, answered one unique local query and restored configured service/stub state; denial returned1 after proved DNS-only partial change, without alternate backend, and explicit owned revert restored state. Exact pinned-init exit and namespace-empty checks precede pin release. Success also enforces existing strict host route/DNS and exact link/namespace/mount preservation; raw mount observations are retained. Final20 safe cases passed on Linux and Windows. Historical startup, timing, outside-route and mount-hash failures remain failures with retained evidence; see [stability](stability.md). Product service support, durable service receipts, approved runtime integration and full VPN/platform acceptance remain open.

New test-only `tests/desktop_resolved_sandbox.py` stages a private system bus/resolved instance under a root PID1 guardian in changed mount/network/PID namespaces. Exact host-side parent/init birth and namespace FD/token acknowledgment precede private etc/run/tmp/var views, private proc/read-only sysfs and any service/link effects. Only synthetic account/machine-id/config and local DNS traffic are used. Fixed root-controlled installed tools and exact inactive7198/2bf8 helper are required; the fixture cannot enable the product service backend or update runtime approval.

Safe command: `python tests/test_desktop_resolved_sandbox.py -v`. Explicit actual Linux-root actions use `python tests/desktop_resolved_sandbox.py --directory /absolute/new-root-private-directory --helper /absolute/prepared-inactive-dns-updown --mode guardian-self-test`, then separate new empty0700 directories for `--mode normal` and `--mode deny-domains` only after the same-source guardian self-test passes. The latter uses private-bus domain-setter denial to test a proved partial change and exact owned revert. The source CLI fixture is not portable service approval; its installed-tool hashes identify the explicitly inspected context. Kernel PID1 retirement must actually prove dropped-UID/new-session child closure; ordinary exit/group/PDEATH assumptions do not substitute. Resource/time/output bounds, original failures and actual results belong in [stability](stability.md); current service support and parent/full VPN requirements remain open.

## TASK-50 inactive checked service companion

A separate deterministic preparation component now produces a7198-byte companion SHA256 `2bf8c9fe32e61d804ba10dfae6862546b2097bf83f63e6b9adb9a52971f75036` from the exact original authenticated6761-byte f077 source. It retains the upstream header/license and two checked file guards, adds fourteen explicit resolved operation/function error guards and replaces the final fallback chain with selected-backend dispatch. A selected systemd failure is terminal; resolvconf remains explicitly unapproved, and the file backend retains its checked errors. No `set -e` assumption is used.

This derivative is inactive: current runtime approval still requires d51, the original runtime is preserved and current product source still refuses service backends. The new preparation command writes only an absent root-controlled output; the shared writer checks exact original input and expected derived type/size/hash before creating it. Unknown storage/permission/capability state refuses, failed fsync retains a0600 nonexecuting file and subsequent preparation cannot overwrite it. Linux actual preparation/negative tests and Windows safe/actual-source checks passed; a real impossible-interface negative now exits1 without fallback while22-link/global configured observations remain unchanged. This does not prove valid-link DNS application, durable service retirement, new-runtime approval or full VPN acceptance. Commands and exact finite evidence are in [development](development.md) and [stability](stability.md).

## TASK-49 service-backend readiness diagnostic

Current guarded Linux source still refuses systemd-resolved/resolvconf environments before core configuration; accepted regular-file evidence does not establish service-backend support. The approved Linux test host uses a systemd stub resolver. Official [Manager/Link D-Bus interfaces](https://www.freedesktop.org/software/systemd/man/256/org.freedesktop.resolve1.html) expose configured DNS, domains, default-route and security settings; file contents alone are insufficient evidence for those service settings.

A bounded task-evidence-only negative on exact checked companion d51 and real resolver CLI confirmed a service error-reporting gap: a fixed27-byte impossible kernel-interface name makes resolvectl exit1 while the companion exits0. The selected service branch unconditionally returns success after unchecked commands. Exact original bytes, fixed clean command environment and impossible target prevent applying configuration to a valid interface; before/after strict known configured Manager/Link observations, inventory and stub metadata/hash matched for22links. No real service configuration was changed. This is fixture-only actual companion/CLI evidence, not a current forwarded-traffic vulnerability or service VPN acceptance, because the product guard still rejects the backend. Detailed provenance, initial diagnostic failures and next scoped work are in [stability](stability.md). A truthful selected-backend error path without alternate-backend fallthrough, isolated service mutation/fault tests and durable service-state integration remain required before enabling support.

## TASK-48 durable Linux network guard (scoped regular-file acceptance)

Linux source connect/recover now serializes network operations in the canonical per-user coordination root before taking the profile lock. Any guarded or legacy pending network record blocks another Linux profile from adopting stale state as a new baseline. Status adds `network_recovery_required`; it is false on Windows, where existing adapter/process ownership behavior remains separately scoped and does not imply network restoration. Existing account/provider/auth/financial/server semantics and original native assertions remain unchanged.

New session payload v3 stores the accepted regular-file DNS/full-route/namespace baseline before spawning, commits exact child identity, and commits an armed flag **before** configuration EOF. Linux capture requires root/single-threaded operation, trusted regular nonsymlink resolver and no resolvconf entry; service-backed or uncertain environments reject before core input instead of falling back. Cleanup still retires exact core, ticket worker and adapter first. Journal deletion additionally requires fresh observed baseline equality under current CAS. Explicit recover keeps old controller/child/descendant proof and verifies saved network state before deletion. The original error and any separate verifier cleanup owner remain retained; unknown/changed state leaves the row and blocks reuse. The product does not restore routes/DNS automatically.

Linux v1/v2 records have no trustworthy baseline and cannot be silently migrated, attached/upgraded or automatically cleared, including after reboot. Retain them and their private context for an explicitly designed migration; never delete journals or invent a clean baseline. New v3 startup-without-input remains distinct from armed networking. A verified changed OS boot permits only namespace identity replacement during recovery: persistent DNS hash/mode/group and complete routes still must match. Physical reboot behavior is not yet accepted; modeled policy branches are labeled tests. Full-route/dynamic/unrelated changes conservatively refuse, and the verifier is a bounded observation rather than atomic whole-OS protection from trusted root/kernel changes.

Scoped integration acceptance now has actual healthy, reported DNS rejection and exact SIGKILL pending/wrong-context/dirty/verified-recovery evidence, with independent read-only OpenVpnLease/account/event/ownership audits. Current-source controller50 also passed with equal bounded raw mount snapshots; the earlier mountinfo-only failure remains unexplained historical evidence. Both changed crash-fixture suites pass10/10. Only the recovery fixture restores its exact private resolver and independently proved single `192.0.2.1` eth0 host-route delta; product code has no OS reset or journal bypass. The old failed private pending record is retained. Detailed chronology, exact source and finite platform/boot/service limits are in the TASK-48 resume sections of [stability](stability.md).

The explicit Linux test parent now overlays an owned private coordination directory at the same **existing trusted canonical pathname** after checking the outside journal is clear and establishing PRIVATE propagation. All source child namespaces and copied state directories still share that canonical backend and actual network lock. Outside and owned journals are audited separately; failed private records remain evidence rather than contaminating unrelated root sessions. This test command requires the pre-existing approved private coordinator; it never shadows a live pending context or modifies its data. `--action controller-self-test` exercises actual protected CLI/HOLD in the acknowledged private regular-file/admin-mask context; `--action crash-recovery` requires retained pending state and real read-only recovery refusal before fixture-only restoration permits actual recovery. Default healthy/rejection assertions stay byte-identical. Native output is bounded/private and streamed promptly for diagnosis. These explicit namespaces do not establish cross-mount global coordination, full host/service DNS, physical reboot, Windows crash or distribution acceptance.


## TASK-52 typed resolved configured view (scoped evidence)

New `maskproxy_device.resolved_contract` is a pure, bounded, exact-schema codec. It validates all19 Manager/13 Link variants including the five explicitly volatile counter/current-server fields before excluding those fields from configured equality. It preserves uint64 precision, boolean/integer distinctions, list order, duplicate list values and Unicode; duplicate JSON keys, unknown/missing properties, invalid types/limits and unsafe stub metadata refuse with a fixed error. The versioned view carries no process identity or journal/cleanup authority. Current product service-backend refusal/runtime approval remain unchanged.

The private actual service fixture consumes this strict reader and retains each bounded original busctl JSON response in0600 owned evidence plus its object-path index, independently of normalized values. Root checks register `python clients/desktop/test_resolved_contract.py`. Final11 contract and20 existing fixture tests pass on both approved hosts without skips. Same-source actual guardian/normal/denial pass, including host preservation, one186-byte normal DNS query/down and denied-domains partial failure/owned revert. An independent calculation using the retained TASK51 reader and original raw responses verified7responses/109fields per service case, preserving every nonvolatile variant exactly. All existing actual DNS/error/revert/namespace/outside assertions remain required. This component is followed by trusted service observation, durable baseline/CAS/recovery and native/runtime integration, then remaining MB4 platform/owner/package acceptance.

User protocol expansion is recorded in existing MB5: reference/reuse mature Xray/V2Ray/other maintained cores, independently explore VMess, VLESS TCP/TLS/REALITY, Trojan, Shadowsocks and common QUIC candidates. Candidate coverage is not implemented support. Core adapters/lifecycle, manager/accounting contracts, subscription encoders and web presentation have distinct responsibilities; directories follow actual dependencies and no cryptographic wire protocol is invented here. Unified hard allowance, durable idempotent settlement and actual revocation are prerequisites. Starting references: [Xray](https://github.com/XTLS/Xray-core), [V2Ray](https://github.com/v2fly/v2ray-core), [sing-box inbound list](https://sing-box.sagernet.org/configuration/inbound/). No protocol source is changed by TASK52.


## TASK-53 in-flight private service calls (finite diagnostic evidence)

Before product service recovery integration, a bounded `pending-request` mode tests whether one accepted private SetLinkDNS can have a late effect after its exact caller and bus name have retired. It uses the already acknowledged root PID1/mount/net fixture, private bus JSON monitor and read-only GetId readiness marker; only its own unreaped resolved child can receive fixed STOP/CONT signals, with an actual stopped-state witness. Full typed setter payload and bus-reported caller PID must match before caller closure/name-absence and service resume. The resulting configured observation is finite evidence, followed by explicit known owned revert and all original namespace/outside/raw-mount barriers. No arbitrary delay is a queue-drain proof.

Safe26 fixture and11 contract cases passed on both approved hosts without skips. One same-source actual guardian/pending-request sequence passed;7ordered witnesses prove marker readiness, private service stopped, fixed method observed, exact caller retired/name absent, resume, unchanged finite configured observation and owned revert. No late effect was observed in this specific ordering; this does not prove a general queue-drain or cancellation rule. current product backend/runtime/helper/native/finance are unchanged and service support remains refused. No host service is paused or restarted. Failed or unknown ordering/cleanup remains explicit. See the active TASK53 ledger for exact scope and subsequent recovery-design implication.


## TASK-54 trusted complete service observations (scoped evidence)

`resolved_observer.observe()` is a Linux-root/single-thread read-only component. It uses fixed root-controlled executable/socket/stub/local-passwd checks, a read-only pidfd before cross-UID process identity, pinned service net/mount identities, exact unique bus owner and bus generation. Service network must match caller; a separately stable systemd private mount is permitted. Canonical service link inventory must cover the complete bounded OS interface list. Two typed configured sweeps plus final generation/process/socket/layout/namespace checks run under one10second observation budget. Fixed local account-file parsing avoids NSS network lookup.

This module has no signal, setter, repair, runtime activation or journal-deletion path. Root/kernel/pathname execution and dynamic libraries remain trusted; schema/layout/size limits are finite, and equal sweeps are not atomicity or queue-drain proof. Bounded workers preserve their original cleanup owner; read handles close exactly once in reverse order, and cleanup errors do not replace the first business failure. The private fixture compares full observations with independently retained original properties and stores them in root-private evidence. Safe11contract/13observer/26fixture cases passed both approved hosts without skips. Same-source actual guardian/normal/denial all passed; each normal/denial phase retained3complete observations matching10independent original raw responses/148fields. One separate read-only host observation covered22interfaces, verified same service network with a distinct private service mount, and retained4FDs before/after. This did not change host configuration. Current product backend/controller/journal/runtime is unchanged; next integration combines durable baseline/CAS, final completion receipts, conservative interrupted recovery and explicitly prepared runtime/native tests.


## TASK-55 integrated Linux lifecycle (scoped acceptance)

The source controller now selects service DNS only when the explicitly supplied approved runtime has the exact checked7198-byte companion SHA256 `2bf8c9fe32e61d804ba10dfae6862546b2097bf83f63e6b9adb9a52971f75036`. The older checked6785-byte companion remains file-only. There is no runtime/PATH substitution. Fixed Linux systemd255 configured-property/layout support is bounded and conservative; this is not broad distribution compatibility or completed desktop delivery.

Network baseline v2 stores PID/mount/network namespaces; service data includes the complete trusted observed generation and a canonical configured JSON string so DBus uint64 values do not pass through the signed64 outer journal decoder. Journal payload v4 adds the PID scope and nullable durable retirement receipt without changing the SQLite schema. Legacy payloads remain strict readers; Linux sameboot recovery with unknown PID scope refuses before opening any saved process. All new sameboot recovery checks recorded network context before process operations. A verified OS boot change skips old process access and still compares persistent routes/configuration; model tests are not physical reboot evidence.

The creating controller retires child, ticket preparer and adapter resources before committing a retirement receipt. Checked regular-file helpers require the recorded trusted core session/group at attach and read-only `killpg(pgid, 0)` absence after closure; an existing/recycled/permission-unknown group remains pending and is never terminated by numeric group recovery. This relies on the fixed trusted core/noninteractive helper utilities staying in their inherited session/group. Service IPC additionally requires every observed DNS helper result successful, final down, actual complete management EOF and observed normal core exit0. These receipts authorize no financial refund. Equality alone never proves outstanding IPC retired. An unacknowledged service crash stays pending on the same boot even when a configured view looks restored.

Management cancellation is deferred only through one bounded service receive/read/adoption operation. It is replayed before returning control; synchronous protocol/I/O errors still invalidate the channel and preserve the first failure. Shutdown is terminal and read-only apart from the single fixed stop request: it never answers Auth or releases HOLD, never retains raw logs, and bounds lines, bytes and time. Held-before-network evidence is sticky before any release write and depends on trusted upstream first HOLD preceding initialization. A second interruption or incomplete/failed terminal read cannot manufacture final EOF.

The explicit test-only resolver worker joins pinned client mount/net while the production CLI and private bus keep their original PID scope. A root PID1 supervisor guards service descendants across UID/session changes, retaining the inherited proc view deliberately so bus PIDs are interpreted correctly. This is owned-resource lifetime isolation, not a hostile-program sandbox. The worker outlives controller crashes until observations finish; its exact init and private bus retire before pins are released. No host service or original runtime is replaced/restarted. Current TASK55 runtime results and failures are recorded in stability; full MB4, physical/platform/package acceptance and expanded protocol MB5 remain open.


TASK55 actual host comparison found systemd socket activation: kernel listener creator PID1 differs from actual dbus-daemon PID, and its process runs as the local messagebus account. The source now correlates a single own socket's kernel peer inode with an accepted FD in the pidfd-pinned, trusted bus image/process, requires matching PID namespace and checks fixed local UID mapping without NSS. A fresh read-only host observation covered22interfaces, the existing separate service mount and4FDs before/after; its configured/context bytes matched the retained TASK54 observation. No host service/configuration changed. Final native and independent audit remain required before this task is accepted.


TASK55 scoped acceptance: final source188/5edd9 passed applicable client/fixture suites on Linux and Windows, direct private PID guardian/normal/denial, and all six real routed VPN service/file healthy/denial/crash cases. Independent original raw-property, packet sequence, account/event/escrow, exact owner/context and outside-state audits passed. Unknown service denial/crash remains pending1 on the same boot; normal service/file and explicitly verified owned file recovery clear to0. Physical reboot was not run. This delivers the scoped Linux lifecycle, not remaining Windows active routed/DNS recovery, physical current-source A-B-A, packaging or broad platform/security acceptance. Existing user-owner UI components remain historical accepted work and must not be reopened merely because their parent requirement is still open.


## TASK-56 current-source physical switch acceptance (in progress)

REQ-58 continues MB-4 with the existing protected Windows CNG/TPM and Linux TPM2 CLI, exact shared profile bytes, original private HTTPS/UDP server, owner approval/withdrawal and independent accounting. A test-only Linux keeper creates a private mount view and joins the exact owned client network, checks the outside canonical coordinator is clear before overlaying that same pathname, and outlives every client/probe. Fixed reverse TLS/UDP sockets are created in the original network before joining the pinned keeper; no profile URL rewrite, host routing/NAT/DNS reset, generic forwarding destination or product signer substitution. Bounds are128 TCP sockets/eight workers/eight UDP peers/2048datagrams/32MiB/900seconds. Exact owned references and final namespace/host/raw-mount observations gate retirement; unknown ownership preserves evidence and the first failure.

New project-native tests cover wrong/stale contexts, partial joins and exact handle closure, socket creation before joining, fixed endpoints, resource caps, partial owner requests, real bounded opaque streams and uncertain cleanup. Local applicable fixture checks are preliminary evidence only. Current-source three-phase physical A-B-A and both approved hosts are not accepted yet; retain the original75second/38packet/150ms, CID/reauth, stale/offline/copy refusal, same-key and account/event/escrow assertions. Windows remains the existing owned echo /32 split-route fixture. Full Windows default-route/DNS/crash/restart, distribution and physical hardware attestation stay separate. No host Sandbox/VM installation, feature restart, foreign service or adapter change is authorized by this test.


TASK56 retained failed attempts: source190/0720 refused before the owner entry because the QA wrapper omitted its explicit mode argument; independent first-retirement audit confirmed no owned process/namespace and preserved host. Source190/af82 passed the first actual Windows75second/38packet/150ms/reauth phase and5928bytes per direction, but Linux force-DNS correctly refused the fixture which removed all DNS pushes. All second-run owners, private journals/keys and foreign Windows state retired per the original checks; this partial run is not complete A-B-A acceptance. Source helper inspection confirms no compatible server profile exits1; production Agent normally pushes DNS, so no product defect or proof relaxation is inferred.

Scoped repair uses the [documented live client-config-dir mechanism](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) in the private server. Its fixed DEFAULT file enables only DNS198.18.0.2 for the isolated Linux phase, then is removed before Windows. Changes occur before target approval and require the actual no-active-binding/no-live-session/no-reserved-or-uncertain-usage/active-certificate fence. Unknown file/symlink/drift/partial-write or disk failure refuses without acknowledgment. This is serialized fixture policy, not a production platform/authentication decision; actual manager/Agent admissions and accounting stay unchanged. No management send/event interception or self-reported platform authority. New safe cases test the fence/idempotent exact file/retained partial failure, and actual Linux configured observation plus final exact baseline is required. Complete repaired source190/55295 three-phase execution remains in progress.


## TASK-56 scoped physical A-B-A accepted

Final immutable public source190/da67d7a0c7640d073dbcdd0320e9a584ca0042510e0181b28a8e25a20faa7a41 passed on Linux task56-0cd2b3f16776 and Windows task56-a83a41df2f01. Both hosts passed13new isolation/CCD models plus15existing bridge cases without skips, using trusted private temporary roots. Original Windows -> isolated Linux -> original Windows phases each ran75seconds/38unique128-byte UDP echoes with no missing/late/duplicate/invalid packet and at least two real KIDs on one CID per binding. Independent raw trace maxima are3.6568/2.691864/3.4625ms against unchanged150ms. Three fresh binding generations share the original A fingerprint on return; shared profile SHA25664a9cb70967ba4ddf44dd0c1a2a2b62c7e84efbcc08ed7606579211887655e26 is unchanged across hosts. Offline occupancy, old connect refusals, owner target approval, actual withdrawal and no auto-reclaim passed.

Independent read-only SQLite recomputation found account/event totals17784upload and17784download IP bytes, uncertain0/reserved0/active escrow0, quota65536 and the original certificate active. Every old server session and binding is retired. Actual Linux configured DNS application differs from its original private baseline; final full route/DNS/namespace baseline equals the original. Owner raw mount snapshots are byte-identical32817bytes. Owned processes/namespaces and canonical/private pending journals are0; Windows owned TAP count0, adapter/session journals0 and the original foreign adapter/route/DNS/driver snapshot cfd1241f... is preserved. Exact approved Linuxc671/checked helper2bf and Windows45c1 runtimes remain unchanged.

Evidence is under active artifacts/task56-56b1609c14: three original traces, independent-trace-audit.json, corrected independent-linux-audit and independent-windows-audit, source-static-audit and coordinator-template-parity. The first SQL audit used an incorrect certificate column id; it failed before completion, was corrected to the actual serial primary key, and all original assertions passed. Preserve both logs. Safe models are fixture-only; protected CLI/actual manager/Agent/kernel switch is real-product-path with explicitly test-only split pushes/CCD/transports. Six Python files pass scoped Ruff check/format, AST and18embedded template AST parity; PowerShell parse and actual Linux LF bash syntax pass. Root CI as a whole was not run. After execution the evidence coordinator was formatted, unused imports/dead state removed and startup exception chaining clarified; the executed coordinator is retained and all18remote-code ASTs match. No remote archived source input or product behavior changed.

Retained third failure source190/55295: Linux connected and applied DNS, but joining the mount namespace reset the caller working directory to /; a relative probe path failed before sending. The final coordinator uses an absolute approved script plus explicit cwd and executes a joined --help preflight. The same failed run detected added Docker overlay/network mounts outside fixture ownership, so strict host-preservation assertions correctly failed. Independent third-retirement audit proves all owned process/namespace and canonical/private journal counts0 and private baseline restored, while host_unchanged remains false. The Docker resources were preserved; no reset or relaxed assertion. Final repeat starts from the then-current host baseline and passes the unchanged strict checks. Agent timing metadata hit its4096entry cap and dropped55diagnostic entries; raw packet traces and independent durable accounting are complete, but the optional call timeline is finite/incomplete.

This closes REQ-58/TASK-56 only, with same-agent implementation/validation/review and independently computed read-only oracles, not an independent reviewer. Two OS hosts/protected providers do not establish remote hardware attestation or complete clone/relay resistance. Windows full default-route/DNS/crash/restart, actual reboot, packaging/distribution and remaining MB4 remain open; mature protocol expansion stays MB5, locales MB6, mobile/macOS MB7, measured policy costs MB8 and maintained-core compatibility MB9. Historical owner UI TASK23 remains implemented/accepted. No commit, push, deployment, host reboot or foreign service change was performed.


## TASK-57 installed CLI package (in progress)

REQ-59 adds standard PEP517/setuptools metadata in clients/desktop, a separate pinned build environment (build1.6.1/setuptools84.2.1), a SDK-only retained staging builder and strict wheel/sdist validation. Runtime dependency cryptography51.0.1 and all38SDK source/resource bytes stay unchanged. The console entry is maskproxy-device; workers and approved Windows JSON remain beside installed modules. Existing source commands remain available. The wheel is separate from approved OpenVPN/driver/system TPM preparation. Native installers, publication and full Windows/reboot remain separate.

From repository root: create build/desktop-build-venv, install clients/desktop/requirements-build.txt using that environment, then run its Python with scripts/build_desktop.py --output build/desktop-package-0.1.0.dev0 (new output only). Linux uses bin/python; Windows uses Scripts/python.exe. No system Python modification or automatic backend download occurs in the builder. It retains its source tree/build log, validates frozen bytes/worker and JSON presence/standard metadata/entrypoint/dependency/RECORD, refuses archive links/duplicates/traversal/size/unknown members and existing/reparse output, and emits manifest.json with artifact/input hashes. Standard PyPA/setuptools formats are used; timestamps/build environments are not claimed universally reproducible.

The first actual build passed with wheel43members/38SDK inputs SHA25637d973533a3159693b76c6a7d898d5c7d8bbceacb9943fbf1e2ad2246a33ee9d and sdist48files SHA256a5b256a8915332246c383f486b237339c66e26b8af7cf8137d0634ffe526d79e. Eleven meaningful ZIP/TAR/source/metadata/record/path/output/failure tests pass locally; the first Linux run also passed11. Root checks register python scripts/build_desktop_test.py. Malformed archive tests are explicit fixture models, not installed product acceptance.

First private setup stopped before installation because the Linux direct dependency download failed its SHA256 check (expected cryptography51.0.1 wheel17805e0f..., received5045cec9...). Preserve artifacts/task57-6950b48e81 and task57-first-download-diagnosis.log; cause remains unverified and no failed bytes were installed. The coordinator now prefetches for the observed exact CPython/OS/architecture on the workstation, pins cryptography51.0.1/cffi2.1.1/pycparser3.12, checks each complete binary wheel against official version JSON/size/SHA, transfers the frozen catalog and rechecks every file before offline install/pip check. No hash/TLS relaxation or source fallback. This supplies separate verified test wheelhouses, not a dependency vulnerability clearance.

Actual installed acceptance is in progress in fresh private sibling venvs outside the source checkout, with no Django. Every target runs -I, validates all38installed SDK bytes/resource origins before effects and checks loaded origins afterward. Linux source-fixture bootstrap joins the pinned view, passes at most4096private bytes through an anonymous pipe and execs a fresh installed interpreter, so source imports do not survive. Windows uses a short private code-file entry rather than an oversized encoded CMD argument. These are explicit QA bootstraps, not signer/authorization substitutes. The original protected Windows-Linux-Windows, strict75second/38packet/150ms/reauth/owner/independent accounting/host/retirement gates are required before REQ59 acceptance.

## TASK-57 installed CLI package accepted

The 0.1.0.dev0 wheel and sdist are accepted only for the Python CLI distribution and the documented protected Windows/Linux/Windows path. Fresh isolated sibling environments contain no Django. All38SDK source/resource files and204installed members across four reviewed wheels match their original archive bytes on each host. Fourteen Linux and eighteen Windows positive process receipts prove completed post-operation origin checks; one injected-origin negative per host cannot produce an accepted completion receipt. Init/status/enrollment/refused connection, actual connection/reauth, probe, runtime inspection and owned key deletion use the installed SDK.

The final run retains exact original75second/38unique-packet/150ms gates per phase, explicit account-owner approval/withdrawal, offline/copy refusal and original A key reuse. Independent account/event totals are17784bytes per direction, uncertain/reserved/live escrow0; all owned resources and journals retire. Whole-host and private Linux network baselines and the foreign Windows snapshot match. See [full evidence and retained failures](stability.md#task-57-installed-cli-package-accepted). This is same-agent review with independently computed oracles, not an independent security assessment or hardware-attestation claim.

## TASK-58 Windows full-network diagnosis (in progress)

TASK-58 now prepares one explicit actual Windows full IPv4 routing/DNS/normal-withdrawal diagnostic. Existing protected/source/installed A-B-A evidence remains accepted; full-mode is not accepted until real OS DNS/default routes, reauth/strict echoes, independent DNS/IP/account totals and original before/after host/journal proofs pass. Crash/reboot/durable Windows network guard and native distribution remain separate.

## TASK-58 scoped Windows normal full-network acceptance

Final source198/eaf27a3fa15a35f91b651f1ac219d85acec2d57485b0a779a5feaebbab789306 passes the protected source CLI with actual owned TAP, both pushed IPv4 /1 routes, DNS198.18.0.2 and a fresh real OS resolver answer203.0.113.77. The DNS test target remains alive throughout the original75second/38unique128-byte/150ms phase; all38echoes return, max3.836ms, oneCID with two actual KIDs. Explicit owner withdrawal retires permissions and all owned client resources. Independent per-packet DNS/echo and durable event/account computations agree on7603upload/7619download IP bytes, uncertain/reserved/live escrow0 and original quota/certificate unchanged. Original Windows selected view/foreign driver snapshot and Linux IPv4+IPv6 configured routes/DNS are preserved under the documented expiry rules. Both hosts pass8network+22physical/policy+15bridge safe cases without skips.

This accepts scoped normal source-CLI behavior, not a complete Windows recovery product. Earlier real error exits left the exact server bypass /32 while both journals had cleared; that confirmed dirty-state-detection/restoration gap remains the next SDK repair. Precise test-only cleanup restored the original host and never changes those failed results. The selected Windows test view has no product recovery authority or global DNS/NRPT guarantee. Reboot/crash, active IPv6 bypass, native installer/runtime distribution and remote hardware attestation remain separate. See [chronology and independent evidence](stability.md#task-58-scoped-normal-windows-acceptance).


## TASK-59 inactive Windows configured DNS prerequisite

`maskproxy_device.windows_dns_observer` is a read-only source component; the controller and SessionJournal do not call it. It does not fix the TASK-58 early-error route/journal defect or authorize clearing any intent. Route/IP-interface configuration observation, durable before-network storage, exact writer retirement and recovery CAS remain required work.

Supported observation is Windows64, native default compartment1, with the fixed Windows installation PowerShell and absolute NetTCPIP/NetAdapter/DnsClient module paths. Empty stdin must reach EOF before any query. Each query uses existing `run_bounded` (30seconds, 16384 output bytes, exact owned Job closure before return); there are two equal complete samples, native boot/default-compartment checks before/after, and a canonical saved observation limit of16384bytes. Up to64 rows per inventory/client/server/DoH table, at most4 additional kernel-proven loopback rows, at most16 entries per ordered string array and1024 characters per string. Limit/shape/type/policy/observed drift failures refuse; shared worker limits are unchanged. Uncertain worker ownership stays attached to the original error for explicit retirement.

The selected configuration includes full hidden NetAdapter GUID/index/name/description inventory; DNS client hostname, connection suffix and ordered suffix list, registration flags and alias/index; both address families and ordered per-interface server addresses; global parent/primary suffix flags, ordered suffix arrays, devolution level and switches; three NRPT-global settings; and DoH provider address/template/upgrade/fallback settings. Null, Boolean, integer, string and empty-array values are not interchangeable. Unordered rows are canonicalized; resolver and suffix order is preserved. Both DNS families and an exact inventory/alias match are required for each DNS client.

Native software loopback is absent from NetAdapter but present in DnsClient on Windows85. Missing DNS interfaces are resolved with `ConvertInterfaceIndexToLuid`, `ConvertInterfaceLuidToGuid` and `ConvertInterfaceLuidToAlias`; only kernel interface type24 is accepted, with exact GUID/LUID/index/alias retained. No fixed numeric index1 exception and no arbitrary foreign interface fallback. Snapshot identity is finite observation, not a pinned interface object or immunity to index reuse.

Local NRPT rules and effective NRPT policy must both be empty. Missing cmdlets/properties, extra compartments or nonempty policy are unsupported, never silently empty. This is a selected configured DNS view, not all registry/group policy/native DNS_INTERFACE_SETTINGS3 fields, DNS cache, hosts, proxy, LLMNR/WFP, active packet leakage or a machine-wide snapshot. Two equal observations do not prove atomicity, service queue drain or writer retirement. No setters or automatic restoration are provided. Linux observers are unchanged; historical TASK-57 wheels and TASK-58 frozen archive do not contain this new component. Current-source primitive verification is separate from future installed package parity.

API basis: [DNS global settings](https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientglobalsetting?view=windowsserver2025-ps), [effective NRPT policy](https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientnrptpolicy?view=windowsserver2025-ps), [DoH configuration](https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientdohserveraddress?view=windowsserver2025-ps), [index/LUID conversion](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertinterfaceindextoluid) and [NET_LUID interface type](https://learn.microsoft.com/en-us/windows/win32/api/ifdef/ns-ifdef-net_luid_lh). These define API semantics, not execution or vulnerability clearance.


## TASK-61 inactive Windows exposed network-state facade

`maskproxy_device.windows_network_state` combines the existing checked DNS single-sweep primitive with complete known `MSFT_NetRoute` and `MSFT_NetIPInterface` CIM property tables from ActiveStore/default compartment1. The fixed schema contains22 route and69 IP-interface properties, including inherited nullable fields, finite preferred/valid route lifetimes, interface advertised lifetime, operational values and the UInt64 LowestIfNetLuid. It does not use PowerShell display aliases or discard an inconvenient changing field. Added/missing/wrongly typed provider properties refuse until an explicit compatibility change; this is the measured provider schema, not a claim that all Windows versions have it.

Column names/types appear once with packed row values. Null stays null, native Boolean and bounded UInt widths stay typed, ordered arrays stay ordered. UInt64 values use canonical unsigned decimal strings; TimeSpan and DateTime carry exact signed64-positive tick strings and distinct tags, with DateTime Kind retained and its actual tick range checked. Inherited nullable fields are explicitly declared, not defaults for missing properties. Every route and interface is joined by address family/index/alias/default compartment to the existing DNS native-proven inventory and corresponding interface row. No fixed loopback index or arbitrary foreign interface fallback is added.

One full sweep contains one DNS query and two separate route/interface queries; two whole sweeps must be exactly equal with native boot/default-context checks before/after. Each existing owned worker remains30seconds/16384 output bytes and confirms exact child/Job closure before return. Each table has at most256 rows, known schema below128 columns, arrays at most16 elements and strings at most1024 characters; complete canonical baseline is at most65536bytes. Separate tables avoid the measured single-output15620byte near-limit case without raising shared limits. Startup cost is explicit (six workers per full capture, each operation30seconds plus existing separately bounded cleanup); no latency/overhead optimization acceptance is inferred.

Rows are unordered and canonicalized; all property values and ordered arrays remain exact. A lifetime or operational change refuses. This read-only component is inactive: no controller/journal integration, setter, automatic reset, durable baseline storage, writer receipt, recovery, installer or installed wheel behavior is claimed. Same-boot stable exposed tables are finite observations, not an atomic whole-OS snapshot, a pinned interface object, all registry/group policy/WFP/DNS internals or service queue drain. Future lifecycle integration must retain uncertain intent and prove exact mutator retirement before completion.

API basis: [NetRoute CIM properties](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/hh872448%28v%3Dvs.85%29), [Get-NetIPInterface](https://learn.microsoft.com/powershell/module/nettcpip/get-netipinterface?view=windowsserver2025-ps) and [exact approved OpenVPN2.7.10 route implementation](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.10/src/openvpn/route.c). OpenVPN logs a failed Windows deletion; process exit alone therefore cannot replace an OS-state check. No vendor GPL implementation is copied into the SDK.
# Windows first/last network intent (TASK-62, scoped source verified)

The source controller adds an encrypted private Windows network journal with
immutable session/adapter affiliations. The baseline precedes the first TAP/core
effect; the final marker outlives resource journals until fresh verification.
Normal retirement requires actual core exit0, an empty owned Job observed before
forced Job termination, complete closure, and sticky successful adapter-worker
receipts. Equal OS snapshots cannot replace writer retirement proof.

Global pending checks and the per-user network lock block cooperating current
controllers across profile identities. Legacy records without a saved baseline
refuse recovery before mutation. Unknown same-boot writers remain pending; an
actual boot change permits only boot metadata normalization, never configured or
operational field omissions. Recovery records its owner before new mutations;
loss of that recovery receipt requires another actual boot. Cross-user clients,
old mixed versions, hidden OS queues and physical reboot are not proven here.

# Current dev1 installed parity (TASK-63, in progress)

The current Python distribution advances to0.1.0.dev1 to distinguish the new
Windows observers and durable guard from the historical38-input dev0 package.
Current build includes41SDK Python/resource inputs. Fresh isolated installed
Windows full-network/owned-drift and Linux protected key/runtime component
verification is separate from the accepted source TASK-62. All loaded SDK and
worker paths must originate in the installed prefix, with completed postchecks;
source OS-observation fixtures do not authorize source fallback for client
operations. Physical restart/native installer and updated Linux full A-B-A
remain separate.

# Actual boot dependency (TASK-64, in progress)

TASK63 installed fault retains an unknown-writer guard and session intent.
TASK64 prepares one authorized Windows85 OS restart, independently verifies
native boot GUID and WMI boot time, and invokes unchanged installed recovery.
Every exposed network field still matches or the final guard remains pending.
This is a bounded actual restart diagnostic; it does not close REQ-65 or prove
the original missing receipt's cause, complete crash matrix or native installer.

TASK64 outcome: exactly one nonforced OS restart was requested. Kernel event12
and independently changed WMI boot time prove a real restart, but the SDK's
NtQuerySystemInformation90 GUID stayed equal to the current BCD entry GUID.
It is not a usable per-kernel-boot epoch. Installed recovery was therefore not
invoked after restart; network/session intents and the TPM key remain retained.
The owned TAP is absent and the reserved test route count is zero. Full network
tables also differ across this restart; no baseline replacement or automatic
foreign network repair is authorized by this observation. REQ65/66 remain open.

## TASK65 source epoch correction (verification in progress)

Current source uses `win-system-v1:<System PID4 creation FILETIME>` rather than
the BCD entry GUID. The native limited-query handle must close successfully;
unsupported access has no alternate provider. New records use this format.
Legacy32-character boot values remain readable for diagnosis, but Windows
recovery/termination refuses them before opening saved numeric PIDs or changing
recovery records. Equal legacy IDs and mixed old/new formats are both unknown.
This intentionally blocks automatic recovery of an old installation's pending
state. Keep its private state and key; deleting/rebasing it is not migration.
A safe durable transition and later actual reboot require separate work.
The frozen dev1 wheel still contains its historical implementation; source
changes do not establish new installed behavior or physical reboot acceptance.

The scoped source correction passed affected8-suite Windows/Linux runs plus
final session/process reruns after the cancellation refinement. Native identity
checks execute on Windows85; unsupported local System4 query context remains a
refusal, with no access-rights escalation or alternative epoch provider.

## TASK66 legacy observation barrier (source verification in progress)

Source recovery of an old BCD-format outer guard can persist the current trusted
epoch and return `windows_legacy_restart_required`. This first call retires
nothing. Repeating it in the same boot neither replaces the observation nor
deletes the old session. Only a later trusted new epoch permits typed recovery
of the exact related Windows v4 session. Pending adapters, older/foreign session
shapes and missing outer baselines remain unsupported. The original complete
baseline is retained and still gates final guard deletion after retirement.

The protected outer payload advances to strict v2; v1 remains readable. Old
v1-only client code must refuse v2 state, and mixed older clients are not an
upgrade mechanism. New-format current sessions have no legacy observation.
Actual retained-host observation/restart, native installation and new package
parity remain separate; this source task does not touch the retained host state.

Scoped source guard/session/controller suites passed on Windows85 and Linux99.
Tests distinguish a legacy recovery owner predating the observation from a new
owner claimed afterwards: only the latter needs another epoch following a
crash. Normal/afterboot saved receipts still require the migration barrier and
fresh full verification; no receipt is treated as baseline restoration proof.

## TASK67 actual migration diagnostic (in progress)

The next host exercise uses the final frozen TASK66 source SDK41 and fixed
manager Python in isolated mode. Source bytes, trusted roots and module origins
are checked before/after; the historical installed dev1 payload is checked for
unchanged bytes and is not executed as the new client. The retained original
baseline gets a private DPAPI-protected diagnostic copy, not a new product
baseline. Observation and sameboot refusal precede one distinct later restart.
System4 epoch, independent WMI time and matching fresh Kernel event12 must
corroborate that restart before source recovery. Key/claim remain owned while
the guard or full view differs. Source exercise is not installed parity.

Actual TASK67 persisted the observation and performed one later restart, but
called no postboot recovery. The QA oracle incorrectly demanded exact equality
between WMI's reported restart timestamp and the recorded kernel start value;
they differed within the same prior boot. Readonly postboot evidence confirms a
new System4 epoch and kernel event, while both product records and key remain.
The oracle correction is separate from the unchanged strict network comparison.

## TASK68 recovery-only proof correction (in progress)

A separate coordinator preserves TASK67 and evaluates its already completed
restart. Changed native System4 lifetime and a later recorded kernel startup
are required on the exact host/user/source/interpreter context. WMI values stay
validated and recorded; their equality or ordering does not authorize recovery.
Sameboot WMI drift is an explicit negative case. This coordinator has no
restart/request path and uses unchanged source Controller.recover. The original
full baseline, key and claim remain authoritative; network drift still retains
the final guard. This is source evidence, not new installed behavior.

Actual source recovery and sameboot replay passed the lifetime boundary: old
session is absent, adapter store is empty and `after-boot` retirement is durable
at guard revision5. The full view differs, so the final marker remains with
`windows_network_changed`, unchanged key/claim and no reconnect authority.
Raw network differences still require classification; no comparison field has
been dropped or current state adopted as a new baseline.

## TASK69 readonly difference classification

The retained full views are examined by exact common GUID inventory and
independent native index/LUID/GUID/alias conversions. A unique same-full-LUID
software-loopback correspondence may be reported as a diagnostic candidate.
Only complete bijective coverage allows counterfactual index/scope remapping
on a deep copy. Every other raw field and every residual remains; candidate
equality always has `accepted_as_restoration=false`. This is not a new product
comparison or physical-device proof, and the original guard remains unchanged.

Actual evidence `task69-e511ebc7a3` contains105 raw differences,13 interfaces
per view and11 exact common GUIDs. Six common inventory indexes changed; five
have IP rows. The native loopback GUID/LUID is unchanged. All13 current native
index/LUID/GUID/alias conversions agree with the captured inventory. Two old
GUIDs disappear and two new ones appear: one pair participates in both IP
families, eight routes, one DNS client and two DNS-server rows (three addresses);
the other pair is inventory-only. Matching names/descriptions do not establish
identity. Their provider and cause remain unassigned, so global remapping is
unavailable. This is not evidence that all changes are harmless renumbering.

Within exact common identities the diagnostic reports75 field differences:
40 index coordinates, five IP-interface Name values,20 route InstanceID values,
eight ReachableTime values and one each PreferredLifetime/ValidLifetime.
Every residual remains visible; these counts use per-GUID row pairing and are
not a partition of the105 raw index-keyed differences. Global DNS, NRPT and DoH
views are equal. The encrypted current snapshot is retained without replacing
the original baseline. The complete revision5 guard, key, claim and inventories
are unchanged; final product recovery and installed acceptance remain open.

## TASK70 interface origin and metadata evidence

Actual readonly `task70-c3eb19e761` matches all12 NetAdapter identities including
hidden rows (plus the separately checked native loopback). Both newly observed
GUIDs are Virtual=true/HardwareInterface=false. The active old31/new25 inventory
labels hash exactly to the fixed public strings `vEthernet (Default Switch)`
and `Hyper-V Virtual Ethernet Adapter`. This locates the changed resource but
does not establish old/new identity or why its GUID changed. The active current
adapter reports null DriverProvider/DriverDescription/PnPDeviceID; its registry
Connection exists but has no PnpInstanceID or matching driver-class row. The
old two GUIDs have neither selected Connection nor driver-class records. Missing
history cannot be reconstructed by matching names. The hidden new9 interface
has Microsoft provider and consistent selected current registry/PnP hashes.

Five common IP-interface Name values change; none of the eight paired Name
values is simply its decimal interface index. Twenty route InstanceID values
change. One paired IPv4 route (Protocol=3 in both views) has both lifetime
TimeSpan values863980000000 to863920000000 ticks. These are observations, not
an inferred naming codec, lease cause or safe field waiver. All original fields
remain checked. Full revision5 guard, source origins, key, claim and original
baseline remain unchanged. Full legacy restoration and installed migration
remain unaccepted; further blind restart/reset cannot supply missing history.

## TASK71 current installed distribution

Unpublished0.1.0.dev2 carries the accepted source System4 boot identity and
protected legacy observation transition. Its wheel/sdist freeze the same41 SDK
inputs as the accepted source catalog; version/README metadata is new. Fresh
Windows/Linux offline installation, exact41 SDK files/all207 installed members,
CLI entry, native boot and protected-key components now pass. Wrong-origin and
owned dependency-tamper cases refuse, with exact byte restoration and no child
operation receipt. These checks do not execute VPN,
recover the retained Windows case, prove another reboot or supply a native
installer/runtime/driver distribution. Historical owner UI TASK23 remains
accepted; it is not reopened by this packaging task.

Actual prefixes are `t71i-7b7f6b21ea67` on Windows and `t71i-277cba1d24ba` on
Linux, both outside checkouts. Windows21 boot reads agree and three legacy epoch
pairs refuse; Linux's existing epoch format is unchanged. New component keys
sign, reject export, reopen with the same fingerprint and retire exactly on
both providers. Original Windows recovery guard/key/claim/baseline and source
context match across16 selected preservation fields. This accepts REQ73's
installed component slice, not REQ65/66's pending full fault/reboot restoration.

## TASK72 installed Linux full normal target

The test-only installed entry now seals an explicit Linux private install root,
current SDK/reference version, all dependency archive/member bytes and loaded
module origins before native effects and afterward. The actual client uses its
isolated installed Python/SDK; source manager and initial profile preparation
remain identified fixtures. Missing, foreign or unsupported contexts refuse;
there is no fallback to source. Existing source mode remains unchanged.

Normal file/service targets retain the original75second38packet150ms, actual
DNS, IPv6 bypass rejection, reauthentication, independent ledger and exact
parent/outside preservation gates. Each backend names its separately approved
runtime/companion; neither is a fallback. The original Windows revision5 case
and pending recovery-policy decision are independent. Actual full installed
file normal outcome passes all original assertions; the initial service
attempt refused before connecting because the private service hit ordinary
disk ENOSPC. Its receipt remains unaccepted. After verified owned cache cleanup,
the unchanged source service control and installed service rerun both pass.
The saved aggregate validates both normal backends against the same206-entry
source snapshot, SDK41/all207 installed members and original strict gates.
Both deliver38/38 without late packets and restore the exact parent/outside
view after native exit0. This accepts scoped REQ74. No crash/reboot/native
installer claim follows, and MB4 remains open.

## TASK73 installed Linux core-death parity

The explicit test entry now supports a separately sealed recover-only worker.
Both wrong-context refusal and in-context recovery use the installed SDK;
source setup/observation and exact owned file restoration stay labeled fixtures.
Fault injection retains exact pidfd/namespace identity and the original strict
normal-exit assertion as its sole expected failure. An injected client exit1
has a completed provenance postcheck but is never an accepted normal receipt.
A recovery operation receipt records the actual outcome; a pending/refused
outcome does not claim restoration. Actual file/service fault matrix now passes
its original strict diagnostic and independent packet/event/escrow/host audit.
Five installed recovery actions prove two wrong-context refusals, dirty-file
refusal then final file recovery, and service uncertain-writer refusal. Final
file pending count is0; service stays1 until the owned fixture is retired.
That is intended conservative behavior, not completed service restoration.
Source setup/observation/exact owned file restoration remain explicit fixtures;
reboot/native installer and retained Windows recovery remain separate.

## Prospective Windows owned-change recovery (user option1; TASK74)

The user selected provable-owned cleanup with external changes preserved.
Future operation intent/result and writer/resource evidence replace whole-host
equality only for new explicitly versioned sessions after integration acceptance.
Old v1/v2 records, including the retained revision5 case, keep their strict
checks and cannot be automatically upgraded, rebased or cleared.

TASK74 adds only an inactive route request/acknowledgement contract for the
[OpenVPN2.7.10 Windows-amd64 service interface](https://github.com/OpenVPN/openvpn/blob/v2.7.10/include/openvpn-msg.h).
It has no IPC, OS setter, journal or controller caller. An interface index or
successful acknowledgement is data, not ownership. A later authenticated broker
must bind exact native identities, durably record each intent/result and refuse
unknown/shared/conflicting effects. DNS/address/MTU/WFP and direct core effects
remain to be audited and integrated; route messages alone are insufficient.
The new inactive source module is not in the historical dev2 SDK41 wheel.

## TASK75 historical Codex upgrade pause

User selected prospective provably-owned recovery; this decision is settled.
The inactive `windows_network_operations.py` and its safe/source storage tests
are written. The transcript uses a separate private database, immutable context
and full selected-route observations, CAS/exact report replay, creator-only
append and persistent unknown/pending state. It has no native execution,
cleanup, reconciliation or controller caller. Five local schema cases pass;
ten real storage cases skip because this local Windows context fails existing
private-ancestor checks. Actual Linux/Windows85 storage/DPAPI/concurrency/child
cut tests, QA coordinator, root wiring and acceptance remain pending. Old
revision5 and existing controller behavior remain unchanged. Resume TASK75;
do not restart the completed TASK74 or ask for the policy choice again.

The pause was resumed on 2026-12-13 UTC. TASK75 source component validation now
passes all 15 cases on each of Linux99 and Windows85, with zero skips, in
`artifacts/task75-6bd16ce20d` of the active bundle. The safe suite is registered
in both root check scripts. Windows exercised actual DPAPI/private SQLite,
concurrent exact/conflicting reports and child commit/exit/reopen; native core,
driver and route observations in these tests remain synthetic data. All 16
retained guard/key/baseline context fields matched across the Windows interval.
Every transcript remains pending, even with successful reports. This component
has no controller caller, native setter, IPC, retirement or cleanup authority.
Full mutation audit, authenticated executor/IPC, versioned controller integration
and source/installed lifecycle acceptance remain required before activation.

TASK76 records the fixed-core mutation and execution design in
[Windows execution contract](windows-network-execution.md). The approved release
defaults to dynamic DHCP; a message channel alone does not intercept direct TAP
IOCTLs or all optional helper paths. All 21 message values have explicit future
dispositions, including default refusal of unsupported global DNS/DHCP/WINS and
adapter creation. Shared underlay route ownership and same-key replacement
remain activation blockers. The next implementation prerequisite is readonly
native interface/process identity binding, before a trusted IPC/native executor.
TASK76 performs no remote writes, launches, cleanup or old guard transition.

TASK77 adds inactive readonly `windows_interface_ids.py`. It validates a
canonical GUID before DLL access, uses only four documented System32 IP Helper
conversion exports and requires two complete matching bidirectional samples.
Optional expected IDs are comparisons, not executable capabilities. The frozen
result has no compartment/driver/core/ownership field and cannot authorize
cleanup. Matching observations do not pin an interface or exclude ABA.

`artifacts/task77-6447202a7b` verified 12 existing Windows85 interfaces against
independent CIM GUID/index/LUID values and three actual mismatch/absent-GUID
negatives. All 13 model tests passed locally and remotely, no skips; the old
guard interval matched all 16 fields. No new adapter, core, route, DNS or guard
transition ran. Native owned-TAP/driver/process/compartment and IPC/controller
integration remain separate work. The historical dev2 wheel still contains its
old SDK41; this new source component has not been installed.

TASK78 accepted a separate backup-host source QA environment, not a device
installation or VPN: `task78-819d02313d/result-69bb1912.json`. The private
app-local Python 3.13.17 runtime runs isolated with its original embedded path
configuration. All 34 runtime and 45 source inputs were checked before/after;
13 models, 13 existing interface mappings, three native negatives, native
profile/boot and DPAPI round-trip/wrong-entropy checks passed. No device key,
enrollment, TAP, OpenVPN core or canonical coordination root was created.
OS DPAPI may initialize/cache its own protection state; this is not an
application device identity. Full native context and installed acceptance remain
pending; this environment does not change Windows85's legacy guard.

TASK79 accepted the backup source SDK's actual approved OpenVPN runtime pin and
Job component (task79-bb2fc0dbc1). All six approved public files were staged
privately with a separate immutable ownership receipt. Native sharing refused
an existing writer before approval and subsequent write/delete-access handles
while pinned. Missing, changed and extra-entry copies refused. After the
contained harmless --version exited zero, normal Job/child closure was checked
before releasing file pins; later access succeeded without writing/deleting and
all hashes still matched. Output was discarded. This is an exact approved core
component, not a tunnel, device enrollment, driver install, network ownership,
supported complete compartment context or installed package acceptance.

TASK80 adds inactive ApprovedTapPackage for explicit private TAP9.27 amd64
sources. Its compiled three-file approval cannot be supplied by a request.
Original directory/file handles are registered before initialization; failed
constructor or context cleanup retains driver_package_owner for explicit retry.
Close calls serialize across threads, and closed/closing contexts refuse INF
access. Native pins deny replacement/write/delete access and require exact
catalogue, sizes, hashes, single links and non-reparse files under existing
private-path rules. This prepares trusted inputs; it does not install/select
a driver, create an adapter, authenticate a device or activate recovery.

The current installed-driver discovery still requires a present TAP9.27
adapter and service/image. First-use staging/bootstrap is remaining engineering
work. Actual backup source evidence task80-74b93bd2dd passed12 tests/no skips,
including six native cases and six lifecycle/platform/concurrency models.
Original backup13 outside fields and legacy Windows85 protection are preserved.
The historical installed dev2 package does not contain this new source module.

TASK81 corrects the existing Windows ApprovedRuntime pin-constructor boundary.
Previously append-after-construction could omit a pin that acquired a handle
but could not close it during failed initialization. Runtime now registers
the original object before initialization, inside the existing interrupt guard.
Native PinnedPath also preserves the original constructor error/interrupt and
exposes pin_owner if its own cleanup fails. Runtime cleanup retains runtime_owner
until those original pins retire; it never reopens a saved numeric handle.
These are in-process exception owners, not persisted HANDLEs or restart/device
recovery receipts. Linux checks, approved bytes and child-before-pin rules stay.

task81-3311d8ae21 verified23 current-source cases/no skips:11 runtime owner and12
shared TAP package cases. Actual root/file handles remained valid during injected
false-close outcomes, then became invalid after retry; real SIGINT retirement,
writer/malformed-input refusal and harmless core normal Job closure passed.
No genuine kernel CloseHandle failure was observed. This fix is not yet in the
historical dev2 wheel and does not complete driver staging or VPN recovery.

## Read-only TAP installation status

TASK87 adds a source command for inspecting the fixed current-token Windows
installer state without initializing a client or changing the installation.
From the repository root, use the explicitly prepared Python environment:

    .\build\manager-venv\Scripts\python.exe clients/desktop/maskproxy_device tap-status

The stdlib-only source entry is also available:

    .\build\manager-venv\Scripts\python.exe clients/desktop/maskproxy_device/windows_tap_status.py

The unified CLI rejects --state-dir for this command and dispatches before
constructing Controller, so it never creates .maskproxy-device/coordination.
The standalone entry rejects arbitrary root/path options. Unsupported platforms,
unsafe profiles, permission errors and invalid records fail without a fallback.

JSON state distinguishes absent, marker_only, empty, pending,
historical_complete and historical_failed. History contains public sequence,
revision, phase and reason, with the expected public PnP instance identifier.
It does not expose source paths, controller/worker PID or SID, or an authentication
credential. Historical success is not a fresh device check:
current_device_verified, may_use_device, may_retry_installation and may_cleanup
are always false. A completed negative result is historical_failed, distinct
from an unretired writer. No status authorizes automatic replay or removal.
Absent/empty describe this program's records, not the presence of system TAP devices.

The new reader opens SQLite mode=ro with a private cache and query_only, checks
the bounded rollback-format header before connecting, then validates exact
schema/application/version/pages/integrity and existing DPAPI/history rules.
It rejects journal/WAL/SHM files, creates no lock files, performs no transaction
recovery and does not instantiate the ordinary read-write store. It never uses
immutable or nolock to bypass SQLite's normal read locking. SIGINT/SIGTERM allocation
windows and cleanup retain the original connection on close failure.
See SQLite's [URI mode documentation](https://www.sqlite.org/uri.html) and
[PRAGMA reference](https://www.sqlite.org/pragma.html).

task87-606a61fcdc passed19 model/private-storage cases without skips and queried
the original reported8 record through the real contained standalone source CLI. Original
database/directory hashes and row stayed unchanged, no lock/sidecar appeared,
and the actual CLI Job retired normally. Local controller regression ran54
cases,27 passed/27 explicit platform/private/hardware skips. This verifies the
new source command, not an installed package, original installation retirement
or full Windows VPN/network acceptance. Historical TASK85 remains partial.

## Retained first-install evidence (TASK85, partial)

Additional strict store audit task85-9a226bd20e/task85-9a4d388e76 failed:
historical OEM/PNF inventory acquired an oem6.PNF file, size9060,
SHAdc92aed41ed417143637a83859d0352f35617ee82782e2c061302a225f262e03.
The immutable preparation database and exact store report were verified before
that comparison. No pre-existing OEM/PNF file changed, but the new cache's
exclusive writer/ownership was not established; it is retained and never
treated as cleanup authority. Do not describe this as full OEM/PNF invariance
or loosen the original assertion. TASK85 stays partial; new source tests do
not supply the missing original helper retirement.

Current status is partial. task85-f9f20262d7 actually registered/installed one
TAP9.27 with exact hashes/native success/error0/reboot0/started metadata, but its
helper caught its own SystemExit(0) and exited1. The original reported8 row stays
unretired/not ready/not retryable; no saved PID or later test may synthesize its
retirement. Retain ROOT\MASKPROXYTAP\554665C1D97C8E110D7C6C83EBA80B01, interface24.
The source now exits outside the broad exception handler. Actual EOF/invalid
input tests check exit0/1 and original Job retirement. A real private-marker
test covers private_file's no-return contract; the validated path is used.
task85-d3daed9ad7 passed36 current cases with actual installation skipped, fresh
source64 and explicitly approved unchanged runtime34. Original pending DB SHA
dda71b0407c80c3f2268453b68423894b24f11af6526bf8730f8a49dd56f22b3 and selected host
observations stayed identical. Corrected source is not the earlier installed
helper. Safe resolution of that operation and complete native acceptance remain open.

The separate stdlib installer component uses the token profile's fixed
.maskproxy-tap-installer directory, private ownership marker and cooperating
lease. It refuses an existing .maskproxy-device root, any present or phantom
TAP/program device, and an existing TAP service/image. It does not activate the
current CLI or change session ownership, enrollment or forwarding.

The bounded immutable journal binds controller, actual helper, exact approved
source/store, SDK fingerprint and generated instance. Intent and calling are
durable before registration/installation; unknown outcomes remain pending.
Only a normally retired, context-closed, proven pre-registration failure permits
a separately requested new operation; previous records remain. A completed
receipt is historical data and grants no current-device or removal authority.
Native creation uses one exact quiet INF candidate and an explicit selected
driver pointer; reboot-needed/partial/uncertain results are not ready.

Preflight task85-177b878321 executed34 cases on the approved backup context:
schema/native models, real private DPAPI/SQLite, concurrency and explicit helper
fixtures. The real installation class was deliberately skipped. The first run
retained a fixture database connection and failed Windows file cleanup; explicit
connection close fixed it without changing product assertions. Win64 SDK C17
compilation confirms device32/params584/driver1568/detail1584/hardware-offset1576.
Actual installation and independent before/after host acceptance remain open.

## TASK145 / REQ146 staged empty dynamic WFP sublayer

Workingdev12 SDK72 adds DynamicWfpSublayer(), with no arguments: original dynamic
engine and one fixed empty nonpersistent sublayer. It offers observation key and
close only; no filter, caller handle/key, adoption or delete-by-key operation.
Strong original engine mapping precedes initialization and retains first nested
resource errors. Cleanup closes only that engine, never repeats uncertain add;
known-close interruption remains retired, unknown close blocks replacement.

Use only with a separately approved bounded original worker context. This API
is not connected to the fixed empty worker or VPN controller. Eighteen models
and independent complete SDK ABI/golden pass; native BFE object-presence/rundown
fixture proof passed in task145-737d7f04ca. Existing dev11 installed acceptance does not cover dev12.
Empty sublayer lifecycle is not packet blocking, route/DNS recovery, device
switch acceptance or complete Windows/Linux client delivery.

TASK145 native preflight found BFE assigns an available sublayer weight: request0
returned11 in preserved diagnostic cohortfc7523dde1. The request/golden remains0;
returned weight is observed separately, never treated as ownership or guaranteed
filter priority. Primary reference: https://learn.microsoft.com/en-us/windows/win32/fwp/installing-a-provider
Fifteen returned-observation models cover assigned0/11 and13 bad type/state cases.
The native fixture fsyncs exact-key/process/engine intent before Add; the staged
SDK component has no integrated durable product executor and must remain inactive.

TASK145 final native cohort `task145-737d7f04ca`:191 tests/0skips plus6 prior
original supervisor scenarios and4 new dynamic sublayer cases, original coordinator
exit0. All four had independently observed presence and exact0x80320007/NULL
absence on first post-retirement query. This is not a measured maximum kernel
rundown latency. Normal q/EOF/hold observed0/engine-close/normalJob; forced abort
had no engine-close record or observed leader code, despite independent absence.
Requested weight0/assigned11 stored separately; four fsynced pre-write fixture
intents retained. Original child before runtime37/source pins; old81 sources,
old34 runtime and selected protection facts unchanged, old package archives exact.
New coordinator SHA07f6bc2f5ea02dbcd2fdbf6fe725e164a5a7590bde42a2135f4cb3f0fe074855;
executed LF checker SHA94a106d8b4f251808a926e43eca0a98157e37c9ceb7c8dc7b6ffa9198e6c2141.
Stored Windows text artifact uses CRLF; normalize text to reproduce executed LF
hash. Post-verified coordinator copy equals recorded SHA. Three failed cohorts
3a3a462d33/8a12902f6c/fc7523dde1 and compile/injection failures remain historical.
No currentdev12 package/installed acceptance, product durable intent executor,
fixed-worker integration, filters, packet policy, full controller or fullVPN claim.

## TASK146 / REQ147 prepared WFP intent before explicit Add (native fixture accepted)

Workingdev13/SDK72 intentionally refines the staged, unpublished sublayer API:
DynamicWfpSublayer() only prepares a fixed key/canonical immutable intent and
original process/thread binding. Construction/key/intent/unused close make no
WFP call. Explicit add() consumes that original operation once, allocates/stores
its own WfpSession before init, reconstructs the fixed row from its frozen
binding and never accepts caller key/engine/intent/callback authority. First
nested uncertainty and original-engine close semantics remain. Unused close
cannot manufacture engine_close_confirmed.

This enables the integrating writer to persist exact intent before effects;
intent bytes do not themselves establish durability, recovery/adoption authority
or a production executor. Existing FULL SQLite journals are route/TAP/core-
specific and were not repurposed. No old store migration or guard reset.
Twenty-six ownership/no-effects/partial/identity/cancellation models pass; direct
SDK native five-case fixture passed in task146-5b40dd1eda, including failed
exclusive intent commit before Add. The fixture removes native API interception. Old TASK145 dev12 native
proof remains historical, no installeddev13/filter/controller/fullVPN claim.
Root command remains python clients/desktop/test_windows_wfp_sublayer.py;
opt-in QA is .idea-to-code/continuous-hardening/artifacts/qa_task146_wfp_preparation.py,
using explicit approved private context only via stdin.

TASK146 final actual `task146-5b40dd1eda`:199 regressions/0skips plus prior6
supervisor and direct5 prepared-SDK native cases, original coordinator exit0.
No native API interception: normal q/EOF/hold/forced have independently observed
presence then exact0x80320007/NULL absence; forced retains unknown leader code
and no engine-close witness. Intent-collision case has absence both before and
after, observed0/normalJob but engine_close_record false and no assigned weight;
unused object is not an engine-close receipt. All first post-retirement queries
absent, not a maximum kernel cleanup latency claim. Old81 inputs/old34 runtime/
selected protection facts and dev11/dev6/dev5 archives preserved. Native children
retire before approved37 runtime/source pins; exact same72 SDK/83current inputs.
Source helper SHAc60f6429c8c7b374d323ba42be743fb97673c80bf8faa4c28633375b3aa52189;
executed LF checker SHA222154e88dc620d6f0de2ac409c3d8fa4f9334708d0a4d91e32bd86fec0f7021.
Windows artifact text normalizes CRLF for that executed checker hash; postverified
coordinator copy equals recorded SHA. Complete SDK ABI/golden,26local ownership
models/15returned observation cases, Ruff/format/AST3/PS+Bash/builder11 pass.
This proves a composable preparation boundary; integrated durable executor,
product worker, filters, new immutable package/installeddev13 and fullVPN remain
unimplemented. No old state reset or external resource cleanup.

## TASK147 / REQ148 dedicated durable WFP writer (native fixture accepted)

Workingdev14 adds WfpJournal and DurableWfpSublayer(private_root), SDK74 with87
source/test inputs. The dedicated wfp-mutations.sqlite3/applicationID0x4D505746
reuses private-store FULL/DELETE/BEGIN IMMEDIATE/DPAPI/lock safeguards. Canonical
payloads are capped16384bytes and32 retained operations; strict actor/CAS/state
and exact data replay apply. Calling/active/closing/closed preserve unknown Add
versus known0, and original-resource retirement versus committed completion.
Readonly inspection refuses sidecars and bounds header/schema/rows, never
initializes, performs hot recovery or grants native adoption/deletion authority.

The fixed writer stores the original prepared object before init, commits exact
intent before a single Add and known report before ready. Close attempts durable
closing intent, still retires only its original dynamic context if storage fails,
and commits closure only with positive original facts. Later explicit close may
replay cached immutable data on that same original owner; no Add or uncertain
native Close replay. First nested errors remain strongly retained. Constructor
failure remains failure even if subsequent original cleanup succeeds.

Current local evidence:9 strict-data cases and12 mock storage/native writer fault
models pass;10 actual-storage cases are skipped because this machine's temp ACL
fails existing policy. No ACL repair/override. Approved Windows private-root QA
passed all19 journal/12 writer cases plus native lifecycle/SQL faults/forced
pending refusal with independent BFE queries in task147-e5e2d52f65.
No traffic filters, route/DNS/adapter/controller or historical guard/store changes.
SDK74 has no new immutable package/install acceptance; dev11 evidence historical.

SQLite FULL requests OS synchronization, not a physical power-failure guarantee:
https://www.sqlite.org/pragma.html#pragma_synchronous
Transaction semantics: https://www.sqlite.org/lang_transaction.html
Synchronous SQL/native calls are not canceled by pipe deadlines; the new300second
coordinator allowance covers added tests only, no product timeout/accounting
limit change. Physical power faults remain unverified.

IDEA-WFP-HISTORY-ROTATION:32rows is a deliberate fail-closed staging limit;
automatic retained-history rollover/maintenance is not implemented. Do not clear
or compact old evidence to bypass capacity, and do not call this continuous
production availability. A saved pending row remains blocking even if an
independent query reports absence. Full product worker/recovery/filter activation
and complete MB4/VPN acceptance remain separate unfinished work.

TASK147 final actual cohort `task147-e5e2d52f65`:230 regressions/0skips, including
19journal (10actual private storage) and12mock writer cases; prior6supervisor/
5prepared native scenarios plus6genuine durable writer scenarios, coordinator0.
Normal q/EOF/hold have observed0/known engine-close/closed durable history. Forced
Job retirement has no observed leader or engine-close witness; independent BFE
absence still leaves active durable history, and a fresh process refuses pending
without changing that row. Before-intent failure is observed absent before/after,
no Add report or engine-close fiction; report-commit-lost acknowledgement has
observed presence then known close/closed history, but construction still fails.
Original children/probe precede approved37 runtime and74source pins; old83 input
bytes/old34 runtime/selected protections and historical dev11/dev6/dev5 archives
remain exact. All cases query exact0x80320007/NULL after retirement; first-query
absence is not a kernel cleanup latency bound or whole host-state comparison.
Final helper SHA0702ae6f90a8b4caef041b8b56a085537ebb5e4faeedf273d0f9264609711f3b;
executed LF checker SHA980277680e66a8d7ae9f8d8d1dbbf1f4ad497ccd84d5c92e350f7109e71b62c9.

Stored Windows text normalizes CRLF to reproduce that hash; postverified
coordinator copy matches. First cohort0469987b60/228 retained; test-only Windows
temp preflight corrected to policy-before-resolve/no environment discovery and2
intercept regressions use no real UNC access; SDK74 code unchanged between runs.
Source-only Ruff/format/AST5/PS+Bash/builder11 and immutable archive checks pass.
No currentdev14 package/installed approval, bounded product worker, filter/traffic
policy, fullVPN/security clearance, physical power-fault or complete MB4 claim.

## TASK148 / REQ149 fixed compressed durable worker (native fixture accepted)

Workingdev15 SDK76/source91 adds a separate fixed source capsule and standalone
durable worker; original empty capsule/worker and old87 sources unchanged.
Candidate19 source budget153378raw/205029base64 exceeded196608; per-file deflate
candidate55889 fit. Actual new19 corpus154767raw/payload56277 uses fixed SHA256
and exact lengths, unchanged196608 payload/9byte lowerhex+LF/4096read bound.
Parent copies only expected_size+1 then verifies size/hash; child decompresses
at most expected_size+1 per file, requires exact size/eof/no unused or unconsumed
tail/SHA and total before any compile/Memory loader. No unbounded flush, extraction,
caller manifest/entry/code, old installed client or disk package fallback.

Worker startup is exactly v1/run32/root<=512chars/hold1000or60000int,1024bytes/5s;
lexical Windows root validation precedes target probing. Ready requires committed
active original operation. Release/EOF/hold/invalid close requires positive
original resources/engine/durable completion before terminal; unknown constructor
or close emits static bounded error, no private details. At most2output attempts/
2048bytes/1024line, quiet cold EOF creates no writer/journal/engine. Source frame
has no intrinsic read deadline, and worker phase timers do not cancel SQL/RPC;
actual approved original Job/runtime parent is still required. Source integrity
is not runtime approval or live vulnerability clearance.

Fourteen source and16protocol models pass, including bounded million-byte bomb,
truncated/appended/multiple streams, exact hashes/sizes, no early compile, no read-
ahead, invalid root/type/control and unknown close. New original Job/native BFE/
private SQL/in-memory19 closure evidence passed in task148-b353725612. Audit bootstrap instrumentation
is fixture-only, not a product output change. No SDK parent supervisor/filter/
controller activation or new package/install acceptance. The32row history limit
and IDEA-WFP-HISTORY-ROTATION remain explicit unfinished production work.
Primary bounded decompression contract: https://docs.python.org/3.14/library/zlib.html

TASK148 actual `task148-b353725612`:260 regressions/0skips,14capsule/16worker
models plus old230, prior6supervisor/5prepared/6writer and9new framed cases,
original coordinator0. Actual fixed19 modules all have memory origins and empty
package path,154767raw/56277payload/196608unchanged cap. q/EOF/hold have known
engine/resources/durable closed receipts and observed0; only q is normal release.
Invalid control has known close/closed history but observed2/notnormal. Live abort
has independent object absence but no close receipt/leader witness and active
history retained. Cold EOF0/bad compressed bomb2/withheld0.2forced create no journal,
no engine-close fiction. Closure audit instruments only bootstrap post-return;
actual approved19 SDK source bytes and product2record/2048 limits remain unchanged.
Runtime is explicitly approved3.14.11/vendor37, actual loaded19 match fixed map;
original child before runtime/source pins and old87/old34/selected protections/
dev11/dev6/dev5 archives exact. Source frame SHA
a6ed6230de2a711e281bb1bf3fafeebf54492c58b19173f6027dab919a057966.
Helper SHA83a49cc959a74c0fe365b31bdaae8916aa42cdbe8ed11d9ec8f0027265dae6a8;
executedLFchecker SHAc341ca51ececa5bb55c52c18b6b7d0bc7218f12ba90cc815aec683f21b44df53.
Windows text artifact normalizes CRLF to reproduce that executed hash; postverified
coordinator copy retained. Source-only Ruff/format/AST5/PS+Bash/builder11 pass.
No source extraction/disk fallback or larger bound, no SDK durable parent
supervisor/new immutable package/installeddev15/filter/controller/fullVPN or live
vulnerability clearance. History32row rollover remains unfinished.
### TASK157 disposable guest route experiment

[Route expiry guest fixture](windows-route-expiry-guest.md) reuses the original
TASK134 readonly ISO/KVM/noNIC/noDataDisk/control/resource/retirement chain, adds
only exact hashed C oracle/nonce/batch to fresh readonly FAT and route-specific
protected console interpretation. Local C build/refusal77 and8models pass;
native guest expiry remains pending. Whole guest kernel ownership is fixture
authority, not host thread proof, first-use installation or full device/VPN
acceptance. SDK/current93/frozen79, old guards/backing/claims remain unchanged.


### TASK157 final isolated finite route expiry

Final task157-ff4d304f12 accepts actual WinPE guest Create finite/control0,
duplicate5010, initial valid5/preferred4/Immortal0, decreasing to0 and exact1168
absence after4953ms/25samples while infinite control remains. Actual protected
screen04/source/run/calling-return/frame and same-agent manual observation pass;
serial0 is not automated proof. Original guest/cgroup/exporter/pins retire before
Guardian normal release, original coordinator0. Current93/frozen79/old backing/
claims/host-media protections and accepted134 source closure match.8models/local
build/refusal77/source checks pass. [Evidence and limits](windows-route-expiry-guest.md).
Initial pending notes are historical; no host mutation context, same-key foreign
preservation, route continuity, installed client or fullVPN completion follows.
### TASK158 isolated later-writer route fixture

[The guest fixture](windows-route-foreign-guest.md) tests actual same-key Set and
delete/recreate by a distinct original process, with a Create-only owner and
fixed readonly actor binaries. Local8models/builds/refusal77 paths pass; native
guest cases are pending. Original resource/readonly media/terminal chain and
SDK/current93/frozen79/old protections remain. No host executor or fullVPN claim.



### TASK158 final separate-writer guest acceptance

Final task158-a6be45fc65 accepts actual same-key Set and delete/recreate by
separate original children: changed metric/lifetime survives6032/6031ms, then
exact1168 at12016/13078ms (58samples each); both infinite controls survive,
child/native exits0. Actual protected screen05/source/run/boot/calling-return/
frame and same-agent manual observation pass; serial0 is not automated proof.
Original guest/cgroup/exporter/pins retire before Guardian normal release;
original coordinator0 and all protected before/after facts/current93/frozen79/
accepted157/historical inputs match. Eight models, pinned builds/import surfaces,
local refusal77 and source checks pass. First task158-309388bc2f coordinator1
(hashlib binding omitted in generated checker) remains failed; the repair adds
explicit binding and checks generated globals in both functions. Fresh complete
acceptance is separate. [Evidence, hashes and limits](windows-route-foreign-guest.md).
Earlier pending notes are historical. Host scope, arbitrary persistent foreign
changes, traffic continuity/rotation/address/DNS/controller/fullVPN remain open.


### TASK159 bounded route-group selection experiment

[The owned guest fixture](windows-route-rotation-guest.md) stages distinct finite
A32pair/B31/recreatedA32 groups, actual two-destination best-route samples and a
separate duplicateCreate5010/no-advance/no-renew expiry case. Eight local models,
pinned native build/import and host refusal77 pass; native acceptance pending.
Whole owned noNIC/noDataDisk/readonly media/original retirement/resource limits
and accepted157/158/current93/frozen79/host protections remain. Sampled route
selection is not packet continuity, host context, address/DNS/controller/fullVPN.


TASK159 diagnostic native counterexample rejects original A32/B31: the same-key
.201/32 query returns LOCAL2/infinite after bridge creation, strict check refuses.
Both original failed sources/builds/frames/retirement records remain historical.
[Current isolated candidate](windows-route-rotation-guest.md) uses A30pair/B29,
interior201205 and explicit derived203207 lifecycle/final absence. Eight models,
static build/local77 and16supplemental mock-only C helper checks pass; actual
native result remains pending. Matcher/time/resources unchanged; no host/VPN claim.


### TASK160 causal read-only route-failure survey

TASK159 all three native attempts remain failed; the third derived-bridge
predicate failure does not identify which key changed or establish a final leak.
[New bounded survey](windows-route-failure-survey.md) includes exact frozen159
source and observes all fixed keys for20seconds after its actual failure, with
no subsequent native mutation. Eight models/static build/local77/Ruff pass;
actual survey pending. Survey completion/classification is distinct from
candidate/cleanup/host/traffic/fullVPN acceptance; REQ160 remains unresolved.
Original source/builds/guards/resources/whole-owned retirement remain protected.


### TASK160 final actual route-failure survey

Final task160-4c001dd20b completes observation (original coordinator0), not the
failed TASK159 route candidate. Baseline4984ms: A30pair absent, B29 present,
derived203/207 both LOCAL2/infinite. Last finite B disappears5000ms after
baseline; final20156ms/98samples/1change both derived remain present/infinite,
loopback1/autoconfigure1/Immortal0, control alive. Persistence observed at least
15156ms after last finite absence; indefinite retention/universal mechanism not
proved. Protected actual screen04/source/run/boot/calling-return/frame/manual
witness and original guest/cgroup/exporter/pins-before-Guardian normal retirement
pass; all old/frozen/failed-source/build/host protections unchanged. Eight models,
source/build/local77/Ruff/format/AST/doc links pass. [Exact evidence and limits](windows-route-failure-survey.md).
On-link finite primary routes do not establish complete cleanup; REQ160/MB4
remain incomplete. Investigate actual next-hop/LUID/upstream design before host
execution; no cleanup/traffic/host/fullVPN acceptance follows from survey0.


### TASK161 fixed nonzero gateway feasibility

[New isolated gateway profiles](windows-route-gateway-guest.md) distinguish
TASK160 on-link derived residue from an actual nonzero NextHop. Exact signed
upstream service/route source audit confirms gateway propagation and saved-row
deletion, which is not our foreign-preservation authority. Two fixed loopback/
TEST-NET gateway profiles have strict known refusal+selected absence or full
finite-expiry/control/post-window/no-derived observations. Eight local models,
pinned static build/import/local77/Ruff pass; actual native result pending.
Original sources/guards/resources/current/frozen/host protections unchanged;
no host activation, real gateway/traffic/rotation/fullVPN acceptance implied.


### TASK161 final actual nonzero gateway observations

Final task161-5a3908dfa1, original coordinator0, distinguishes two fixed profiles:
127.0.0.2/inputLoopback1 refused87 with selected keys1168;192.0.2.1/nonlocal0
creates actual NetMgmt route, duplicate5010/countdown0/expiry4782ms, then at9797ms
(48samples) finite/derived1168/control0/FFFFFFFF/Immortal1.5015ms post-expiry
selected-key absence observed. Protected actual frame/source/run/boot/calling-
return/nonce/manual verification and original VM/cgroup/exporter/pins-before-
Guardian normal retirement pass; all original host/backing/media/current/frozen/
failed159/accepted160/signed-source/build records preserved. Eight models/source/
build/local77/Ruff/format/AST and18caller-memory C matcher cases pass. Initial
preCPU filename mismatch stays failed, repair adds producer/consumer parity.
[Exact evidence and limits](windows-route-gateway-guest.md). Only testnet fixture
is supported; real gateway reachability/packet/rotation/host/fullVPN unverified.
Next: bounded nonzero-gateway group-selection/collision experiment, preserve
onlink counterexamples and unresolvedREQ160/MB4 rather than extrapolate to host.


### TASK162 supported-gateway group candidate

[The new fixed-gateway fixture](windows-route-gateway-group.md) corrects existing
REQ160 candidate class using actual161 supported192.0.2.1, preserving failed159
onlink sources and160residue observations. A30pair/B29/recreatedA uses original
TTL/timing/key/gateway rules and actual two-target best-route phase witnesses;
both onlink-derived keys must remain absent throughout. Separate actual
owned duplicate collision cannot advance/renew. Eight models/helper/nameparity/
pinned static build/import/local77/Ruff pass; actual native result pending.
Original resources/whole-owned retirement/source/current/frozen/host protections
unchanged; no host/actualgateway/traffic/controller/fullVPN acceptance implied.


### TASK162 original utility preparation repair

The first native group sample passes its fixed assertions (69pairs/70samples,
four phases, all finite keys expire, selected derived keys absent, collision
5010/no-renew), but its complete coordinator remains rejected by15external
APT-index metadata differences from historical tool markers. Old markers,
indexes, logs, source and guards remain unchanged. New original private signed
utility generation b7c2a4916e30 has exactly the old3package records/runtime bytes
and qemu-img/qemu-io8.2.2 Ubuntu1.20 version outputs. Its own original immutable
global_before is checked in full before run, before CPU and by the original
final verifier. No assertion is ignored or old record reset. Ten group models
and two preparation negatives/Ruff/format pass; a fresh complete cohort is
pending. [Exact preparation, failed evidence and scope](windows-route-gateway-group.md).
No actual gateway/host/traffic/controller/fullVPN acceptance follows.


### TASK162 final isolated gateway-group acceptance

Final task162-ddf785ba72 original coordinator0: four A-B-A phase witnesses,
70pairs/71samples/max gap235ms; bridge2062/oldA absent5203/recreate6672/
B absent10172/all finite absent14516ms, selected derived keys always1168 and
control alive. Duplicate5010/noadvance expires5156ms/26samples/min0/control0.
Protected actual screen05/source/run/boot/calling-return/nonce verification and
strict new utility complete preCPU/final global checks pass. Original quit0,
guest normal0/341.9138257000013s/cgroup/exporter/pins before Guardian normal
release and original coordinator0. Old markers/indexes/guards/host/backing/
media/current93/frozen79 and failed sources remain; all three earlier cohorts
stay failed. Eleven group/two preparation models/source/build/local77/Ruff pass.
[Exact evidence and scope](windows-route-gateway-group.md). Only corrected
isolated REQ160 is covered; TASK159 remains failed, actual gateway/host/traffic/
address/DNS/controller/fullVPN and MB4 remain incomplete.


### TASK163 retained WFP history v2 component accepted

Working dev18 adds an explicit same-file v2 store and fixed worker opt-in,
keeping legacy v1 refusal and its32row behavior. The new store archives only
closed ciphertext in the same FULL transaction as next intent; hot32/cold4096,
existing16MiB/4096page/payload16KiB and192KiB/15s10s worker bounds remain.
Existing v1/unknown/pending/corrupt records are retained and refused, with no
migration, fallback root or native adoption. Linux private SQL133tests/0skips
and final Windows312tests/0skips pass in task163-98a84720ea, coordinator0.
Actual33normal original workers preserve32archived ciphertexts exactly;
forced unknown remains active and fresh original worker refuses without mutation.
Synthetic4096closed history plus one genuine worker measures5633.29ms startup,
414.99ms terminal and36745216byte peak working set, within original15s/10s
and observed128MiB fixture budget. Original source/runtime/protected facts match.
At the TASK163 checkpoint latest installed17 evidence was historical; TASK164
separately establishes installed18 component acceptance above.
[Contract and validation scope](windows-wfp-history.md). Full client/filters/VPN,
physical faults and retention beyond finite capacity remain unverified.

### TASK165 isolated address lifetime candidate accepted

The readonly address observer and accepted route group do not establish address
expiry/derived cleanup. New task-evidence-only C/QA targets finite127.0.0.2/32
versus infinite127.0.0.3 in a wholly owned noNIC/noDataDisk WinPE kernel; no host
setter, Set/Delete/Flush or controller activation. Exact duplicate/no-refresh,
preferred/countdown/address absence and selected derived post-window must be
observed with protected manual frame and original all-resource retirement.
Old162 tools refused a changed dpkg status;18exact package-version changes were
located, without evidence of network change or update actor. New original
f92a50c47db1 tools pin only that transition and preserve all4old markers/runtime
bytes, retaining complete new global equality and original resource limits.
Current95/frozen80/SDK78 is explicit; old17/source/package/README guards stay
historical and unchanged. Five tool/nine schema/context models and actual strict
build/ordinary-host77 refusal pass. Actual task165-0e2822f94b original
coordinator0 accepts WinPE10.0.26100.32230 loopback127.0.0.2/32 finite5/4:
duplicate5010 at2093ms/no refresh, address and selected host-route1168 at4984ms,
through10156ms/50samples/gap219/infinite control0. Actual protected screen05/
source/run/boot/calling-return/hash/nonce was inspected and independently
verified, not serial inference. Original quit0/guest normal0/528.1326250210404s,
cgroup/exporter/source retirement precedes Guardian normal released/Job/pins.
Complete tools preCPU/final/postflight globals match, all old records/package/
backing/media/current95/frozen80 remain unchanged. Loopback selected-key
feasibility only; host/TAP/IPv6/foreign-address/DNS/controller/traffic/fullVPN open.
[Candidate, provenance and limits](windows-address-expiry-guest.md).

### TASK166 isolated foreign address writers accepted within guest scope

Final task166-4e23b27e28 passes actual Set/recreate12/10 survival beyond old5s,
natural expiry/selected derived absence over5s/infinite controls and16 rapid
same-key Delete/1168/Create cycles. Rapid observes3 complete13field equal pairs;
equal rows/timestamps do not establish generation identity or cleanup authority.
Detached atomicJob original actors retire normally, active0/total1 and original
5000ms hold. Three protected manual frames/independent calling-return archives
and exact replay pass; original guest0/419.223888s/Guardian normal retirement,
coordinator0 and complete tools preCPU/final/postflight globals match. Current95/
frozen80/README/oldpackages/guards/backing/media remain unchanged. Eleven models,
strict build/six actual ordinary-host77 refusals and Ruff pass. Earlier failed
cohorts and fixes remain preserved. This is loopback fixture evidence only;
host/TAP/IPv6/renewal/executor/DNS/controller/traffic/fullVPN remain unfinished.
[Profiles, actual receipts and limits](windows-address-foreign-guest.md).

### TASK167 pure finite IPv4 candidate accepted within data/memory scope

Working source stages one new inactive SDK module (79inputs); installed frozen
dev18 remains78inputs and its80source snapshot/README remain unchanged.
FiniteIpv4Address validates canonical unicast IPv4, existing interface selector
data, fixed32/manual1+1/SkipAsSourceTRUE and positive bounded lifetimes atmost60.
Its atmost1024byte exact canonical JSON encode/decode grants no native operation,
renewal/delete or ownership authority. Pure10/JSON8/interface32/address13 models
pass;3 address native opt-in queries skip explicitly. Three real local initializer
models plus independent pinned C/ctypes raw80/default/layout comparison pass in
task167-address-init-uwms3aq3, original boundedchild0. StaticCRT/W4WX, initializer-only
imports and executable141824/original262144cap hold. Existing95/frozen80/package/
README/archive inputs remain exact. No SDK native/file/process/storage calls,
controller/capsule/package activation or host/TAP/IPv6/traffic/fullVPN acceptance.
[Contract, actual provenance and limits](windows-finite-address-intent.md).

### TASK168 immutable dev19 installed component acceptance passed

Final task168-db87e30adb passes Windows14/Linux11 installed modes/proofs,
original coordinator0, SDK79/package81 frozen in
desktop-package-t168-dev19-0f428a2781 (wheel84/sdist89). All81inputs/README,
selected97sources and historical164/151/143/136/127 copies/archives stay exact.
New installed pure finite candidate canonical/noeffect/7malformed/7blocked-event
contract passes on both; no native operation/ownership permit. Windows6empty+
7durable native cases and approved37file runtime hold original child/Job before
root/runtime pins, rootopens32, normal BFE absence and forceSQLactive/codeNone.
Both owned TPMfixture keys retire, old92Windows/41Linux protection maps match.
Linux31fixed file-backed /data context checks observe peak62096157bytes,
minroot231366656/scratch2074890240/MemAvailable2598776832; original192MiBroot/
1GiBadmission/768MiBscratch512MiBmemoryongoing/128MiBobserved limits hold.
No old cache/data/log/guard cleanup, mount or permission changes. Scratch storage
physically persists; no reboot-durability or production deployment is established.
QA/executed SHA9a59c0b3f2ba203b6f4a66554d02b456a9f14f11e60d63a9d29d740bc9750d9a.
Fifteen QA/11builder models pass. First tmpfs-admission failure remains historical;
fullVPN/host Windows networking/controller/DNS/traffic and later platforms open.
[Exact package, failure history and installed evidence](desktop-package-dev19.md).


TASK169 / REQ169 Windows85 原生自有 UDP socket 验证通过：双栈各9次往返，接口设置/读取、兄弟隔离/复位及原始 Job 先于文件句柄退役；旧92保护不变，dev19冻结81/选定97源保持一致。仅回环组件夹具，不是物理出口、OpenVPN或完整VPN验收。本地失败原生进程 exit1但句柄终态仍未确认，保留现场，不重启或清理；具体结果、失败和边界见[Windows socket 接口验证](windows-socket-interface.md)。


TASK170 / REQ170 已在Windows85与Linux99完成自有UDP接口选择的跨机器夹具：未设置/显式接口/复位各3往返，独立peer确认全部9序号及两个原始源端口，Windows原始Job先于文件句柄退役，Linux原始socket与SSH进程正常关闭，旧92/41保护保持一致。仅跨机器组件证据，未接入OpenVPN或完整客户端；dev19冻结输入不变，旧169本地失败退役仍未确认。见[Windows到Linux UDP传输验证](windows-socket-transport.md)。


TASK171 / REQ171 新增未激活WindowsUdpTransport组件及24个明确替身测试、5个源码审计模型，原始socket一次关闭/未知保留、线程与重入、端点/接口/数据报拒绝通过，真实native尝试0。工作源码SDK80/选定99，旧dev19的SDK79/81冻结输入及归档保持原字节；尚无新版安装或组件原生验收，须继续TASK172后再接入控制器/OpenVPN。见[Windows UDP组件源码阶段](windows-udp-transport-component.md)。


TASK172 / REQ172 新不可变dev20 SDK80/82输入及选定99源完成Windows15/Linux12安装组件验收；独立原生队列实际执行新Python UDP组件，两原始socket、九往返与Linux独立序号/源端口一致，错误输入/载荷/跨线程拒绝及Job先于93个读句柄退役通过。原有WFP6空/7持久案例和强制未知状态语义保持，旧92/41保护一致。仅组件，不是完整VPN/核心接入；失败队列及代码祖先角色修正、资源和全部边界见[dev20安装与UDP组件验收](desktop-package-dev20.md)。


## TASK280 current installed Linux normal preflight remains partial

Current SDK96/dev23 has installed component acceptance, while historical full
normal72/73 used SDK41. This scope prepared current-version file/service normal
parity without reopening resolved DNS implementation defects or changing product
code. Exactly256 source inputs include all96 SDK files: accepted72 baseline206
plus55 newer SDK inputs, minus five unused standalone Windows test/fixture files.
The three Linux safe suites/native closure and every original native assertion
remain. Original256/1MiB-file/16MiB-app/64MiB-total limits are unchanged. Backend15,
dependencies6, manager/node inputs, selected142/package98/native54 remain exact.
Source256 manifest a0bb09a8983f55c50f2d462042dd43cf1b774528673936ba0e19e31c08a4bf24;
archive49895100ef34154f664bbd6e96cbef72a4bd21bba1854fb875f121ba7039ae7f.
Eight source methods/37 negatives and AST equivalence of original72 native
assertions pass. Existing96/262/version/catalog and SDK-origin constraints are
explicit; source models do not establish an actual normal result.

One attempted cohort348b9d8aaa7c stopped in SETUP, exit1/channelclosed/local
coordinator1/closed. The preamble rejects tooling Python fingerprint before
creating a stage, uploading source, safe suites or VPN/native parent execution.
Separate original read-only SFTP diagnosis0/closed confirms the proposed /data
stage absent. No native/namespace/packet/accounting/full-host preservation result
exists; no full-normal audit was written, and no rerun/cleanup was performed.
The failure is a QA tooling-context fingerprint mismatch, not a product DNS,
network or installed96 defect. Preserve exact executed source/context/logs.

Installed96's regular private Python remains8025024 bytes/SHA256
6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410.
The manager environment's existing alias resolves to root-owned /usr/bin/python3.12,
8014048 bytes/SHA256
665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a.
They are distinct current roles; the new preamble incorrectly reused the
installed-client fingerprint for the tooling alias. No cause for historical
system-file change is inferred. Read-only local package metadata reports
python3.12-minimal 3.12.3-1ubuntu0.19 amd64/install-ok; its local file MD5 matches.
That is correspondence with trusted-host metadata, not package authentication
or vulnerability clearance. Explicit root-controlled ancestors are not group/
other writable. Product Python, approved OpenVPN cores/companions and all old
package/runtime contexts remain unchanged. Linux pathname execution is not an
immutable FD execution guarantee.

Next scope must explicitly distinguish and verify QA-tooling and product
interpreters, establish a fresh tooling reference rather than skip the mismatch,
and then plan a new isolated attempt with all original75s/38packet/150ms/DNS/
IPv6/reauth/escrow/normalcore0/graph/host/installed-origin assertions intact.
No production SDK upgrade, PATH/old-install fallback or global environment change
is authorized by this failed preflight. First local source precheck also caught
that historical origin-negative intentionally has postcheckfalse; it now requires
that exact negative mode plus fourteen positive postchecks, never blanket success.
A newline-sensitive template insertion assertion stopped before editing; CRLF
was handled explicitly without changing accepted old72 bytes. Ruff/format/source
checks pass; same-agent review only.

The user reaffirmed primary Windows, backup Windows and Linux server roles and
asked whether they are usable/need more Windows servers. Both Windows logins and
original read-only metadata channels0/closed pass. Primary has stopped historical
256/217 services and fixed MaskProxy image directory; backup has stopped278 and
both fixed image/data directories. Stopped/PID0 metadata is not original whole-Job
retirement proof. Both remain useful for nonconflicting work; this does not require
blanket replacement servers or authorize deleting old UNKNOWN. Clean isolation for
the specific fixed-path test must be assessed on existing resources first. Presence
of a VM cmdlet or hypervisor flag alone does not establish an available clean VM.
Raw host/SID/context inventories remain private; no host service, VM, directory or
old protection was modified. All older Windows UNKNOWN remains preserved.


## TASK281 current installed Linux normal parity accepted

REQ265 now has current dev23/SDK96 full installed Linux **normal-path** evidence,
separate from historical72/73 dev2/SDK41 and209's component-only acceptance.
Fresh QA281 fixes the evidenced tool/app role confusion without editing executed
280, product SDK, package, approved cores, system environment or runtime policy.
Readonly qualification precedes stage creation and repeats before SETUP/RUN:
root-owned canonical /usr/bin/python3.12, exact3.12.3/x86_64/64bit,8014048 bytes/
665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a,
canonical manager prefix and root-controlled ancestors; independent installed
regular product Python remains8025024 bytes/6aadb2fd. Local package metadata/
MD5 correspondence is not authentication or vulnerability clearance. Linux
pathname execution and trusted root/stdlib are not immutable-FD execution.
Exact typed qualification rejects role/value/key/type confusion;10 source-model
methods/70 negatives, original source256/all96 closure/caps/native statement AST,
frozen98/142/54/280 and Ruff/format pass. These models alone prove no VPN behavior.

Actual cohort ee2c2e694cc5: original qualification/SETUP/RUN all0/channelclosed;
RUN218.641seconds; original local coordinator0/closed/stderr empty. Fresh exclusive
stage retains historical t280 prefix in its public context; unique token/path was
absent before exclusive creation, no old280 stage or executed input was reused.
Archive SHA25626940444907bca8a356a2a3dacfa2a413c046759a86f404b3e989d9e111d0431;
source256 digest remains a0bb09a8983f55c50f2d462042dd43cf1b774528673936ba0e19e31c08a4bf24.
Both original healthy/file-DNS and resolved-healthy/service-DNS parents pass,
each75seconds/38sent/38received, no lost/late/duplicate/invalid packets at150ms.
Independent raw sequence timestamps give maximum RTT2.091931/1.578850ms.
Native DNS actually resolves/applies, preexisting IPv6 bypass is rejected,
one clientID/multiple keyIDs reauthenticate, original core exits0 before forced
close, route/resolver and source profile checks pass. Exact independent SQLite
account/event totals are file6012upload/6028download, service6023/6039, equal to
38*156 plus respective raw DNS84/100 and95/111 bytes. Unconfirmed/reserved bytes,
active lease count and amount are zero; both copied databases integrity-checkOK.

Both original parent owners closed, namespace emptiness/pin-release order and
inner/outer host/parent preservation checks pass. Retained process identity files
record running-time identities, not final close receipts; retirement evidence is
the original owner/namespace scan/parent result and native cleanup, never saved-PID
adoption. Required private native packet/DNS/host/process/namespace/SQLite files
were independently read back with hashes; original DB sidecars were absent.
Both new installed-origin proofs accepted/postchecktrue/result130,96 SDK/262
members/dev23 and exact SDK/catalog/Python/prefix; final package verification and
all source142/98/native54 snapshots still match. Raw sources/receipts remain
ignored/private, referenced by hashes, not bundled into Git or exposed credentials.
Same-agent review rechecks raw SQL/packets and original native assertions; no
independent reviewer or arbitrary-network zero-loss guarantee is claimed.

TASK280's stopped-before-stage failure stays historical. This closes only current
Linux normal parity: current96 crash/recovery/reboot, physical A→B→A and complete
device/VPN/MB4 acceptance remain open. Windows old UNKNOWN stays protected; no
additional Windows server is currently established as necessary. Existing WinPE
noNIC/noDataDisk route fixtures do not establish full installed Windows service
capability. Assess clean isolation on existing resources before asking for new
hardware; do not reset/reboot/delete or overwrite protected old contexts.

Evidence: private audit SHA256 92ca752b800b8bd57bde402f5be46f531f1560e4b6c6b6dafd5151630b09a8da; coordinator a0a90aa0023e7024d234545def516c8178f36e4bbb08f756c97b12f4b8bb5141; RUN e9c6a7de37f0bd337b60e4edca0f4bfa86de5d9daa021cb9033b2a1b0b9b0af4. Safe suite counts {"test_desktop_installed_client": 15, "test_desktop_parent_isolation": 17, "test_desktop_routed_vpn": 18}.


## TASK282 current installed Linux core-death recovery parity accepted

REQ266 closes only the current dev23/SDK96 installed exact-owned core-death and
negative recovery parity gap. Historical73 SDK41 stays historical;281 normal
acceptance is distinct. Two new private QA files reuse unchanged73 fault and55
independent audit assertions, updating only provenance41→96/207→262/dev2→dev23,
selected actions/stage/manifest and explicit approved runtime-parent path for the
new /data stage. No product, source256, SDK96, package98, selected142, native54,
core/helper, accounting limit, cleanup rule or old evidence changed.

Source-only15 methods/139 negatives, full old fault/audit AST projections, original
281 role/closure/cap/origin regressions, Ruff and format pass. Initial local wrapper
mistook the frozen281 CRLF boundary for LF; it stopped before remote execution.
Fresh282 explicitly matches CRLF without changing281 or weakening native assertions;
initial lint findings also corrected before actual execution. These source models
are labeled projections of old observed receipts, never current native acceptance.
Readonly exact root-controlled665 tool qualification is separate from product6aad;
original qualification/capacity/SETUP RPCs0/closed precede native effects. Capacity
keeps the256MiB floor on actual owned /data scratch, not unrelated historical /opt
stage storage; no cache/global environment/package/service update or cleanup ran.
Local package MD5 correspondence is not authentication/vulnerability clearance,
and root-controlled Linux pathname execution is not immutable-FD execution.

Actual cohort09c9ed19efbf completes both original file crash-recovery and service
resolved-crash targets: each75seconds/38sent/38received under150ms, followed by
original identity-checked core termination. Each original normal suite has only
the expected exit1-versus130 assertion; injected exit1 is never accepted as normal.
Both installed client provenance receipts have postchecktrue, acceptedfalse/result1;
five installed recovery receipts have current96 SDK/262 members/dev23 exact
Python/prefix/catalog/origin postchecks. Two wrong-context refusals preserve pending
state; dirty-file recovery refuses, then source-fixture restoration of its exact
owned state permits explicit file recovery. Service uncertain-writer recovery
refuses with session_dns_retirement_uncertain and retains pending1, not restoration.
File restoration remains source-fixture behavior, not a product OS reset feature.

Retained original55 read-only audit independently checks source bytes,38 unique
raw timestamps per case, SQL account/events/escrow, original parent/namespace
emptiness and pin retirement, raw equal21525-byte mount snapshots, inner/outside
host preservation, resolver owner/PID namespace/bus retirement, source-stage
process absence, clear canonical journal and unchanged core/helper hashes. File
private pending count0 and service1 are the exact expected conservative outcomes;
the service private view retires with its original owned parent, no global or old
pending record is cleared. All original coordinators including local process0/
closed, remote RUN0/channelclosed; stderr empty. Required original logs, raw
packet/DNS/host/identity/namespace/SQLite/parent results were read back with hashes.
Running-time identity files are provenance, not final retirement receipts; original
owner/namespace scans and native cleanup supply retirement, without saved-PID adoption.

Separate local raw recomputation matches accounts/events file6012upload/6028download,
service6023/6039, exactly38*156 plus respective observed DNS bytes. Unconfirmed,
reserved and active lease count/amount are zero; database integrity checks pass.
Raw timestamp maximum RTT is1.756546ms/file and1.900339ms/service. Final installed
and source snapshots remain exact. This is finite same-agent reviewed evidence,
not arbitrary-network continuity, independent reviewer or production security proof.
All prior280 failure,281 acceptance and Windows UNKNOWN remain untouched.

The user asked why work stopped and reported a platform content-unavailable notice.
Ending the prior turn after a side question was an execution mistake, not a user
pause or completed requirement. Work resumed without new authorization. The
reported platform notice does not establish a product/test failure or policy
violation; internal cause remains unverified. Official guidance was checked, no
Daybreak approval claimed or safeguards bypassed. At that question's arrival,
local preflight had passed and no remote test had started; this single actual
cohort was launched only after its original preflight exit0 was collected.

Current96 Linux normal and scoped fault parity now have separate receipts.
Full Windows trusted caller/installer/IPC/network recovery, physical switch/
reboot, native distribution and fullMB4 remain open; MB5..9 remain pending.
Continue one scoped item at a time after commit/push. Existing Windows fullOS
clean isolation depends on available host/template/storage information; primary
has running HyperV/empty inventory but limited disk space, no default requirement
for another physical server and no oldUNKNOWN cleanup/reset/reboot authorization.

Private evidence fingerprints: {"audit_sha256": "0077c90e8c90e2690c6490e556c4170e02d2f8826045f4a66d69dc161082f587", "coordinator_sha256": "baea046bca903aaf1e2f11d70676dba235353d387453aa14a4805d0dc4dae208", "independent_original_audit_sha256": "451189de9859234e7c5ed922c645c84b365fb60d41f123aff2eb90a94998d39f", "independent_review_sha256": "7b6ee1b42359077f54b6248876433e4abdcb0f8341ba6b13faaa98a5cae17e30", "run_seconds": 209.40833900001599, "run_sha256": "56ea4defd3c8e5419948cdffb2c25cb1b795880df745db1201ece5a242c55792", "safe_suites": {"test_desktop_crash": 13, "test_desktop_installed_client": 15, "test_desktop_parent_isolation": 17, "test_desktop_routed_vpn": 18}}.


TASK293 adds inactive create-only `InstalledInitializer` under existing MB4/
REQ235 (REQ267). Actual native MSI context precedes SCM/image/root access;
private original resources, actual SD-before-data, durable live binding and
ordered once-only retirement are composed without service activation, host/
runtime linkage or public init authority. Caller package/service/image ownership
is still independently required. Current native57/original53 non-CMake unchanged;
pinned all19 CTests pass including nine local refusal/lifecycle cases, with
historical reparse1314 skips. This is a partial source checkpoint: real scheduled
MSI positive/fault/collision and production caller/activation/recovery/fullMB4
remain pending. Two snapshots and the second coordinator's bounded summary-name
collision are retained; no test remains running. See [initializer scope and
evidence](windows-owner-installation.md#task293-inactive-fresh-install-composition-source-checkpoint).
