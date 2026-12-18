# Windows 持久所有者、权限与恢复架构

TASK234 accepts a fresh [SYSTEM state/installation-receipt independent-reader fixture](windows-owner-state.md#task234-system-installation-receipt-and-independent-reader-fixture): four objects,two-file private nonce proof,whole Job/SCM cleanup,117 pins and6 old snapshots. Native26 unchanged;installer/runtime composition,fault/restart/recovery remain pending. Old UNKNOWN is preserved.

TASK233 adds an inactive [protected installation-receipt file](windows-owner-state.md#task233-protected-installation-receipt-file-component): verified-state context,current-user DPAPI/one-write-flush-readback,27 local refusals and9 related CTests. New native context26;SYSTEM/installer/fault/recovery integration remains pending. Old UNKNOWN and raw evidence are preserved.

TASK232 adds an inactive [canonical installation-receipt data codec](windows-owner-state.md#task232-canonical-installation-receipt-data-codec): fixed184 bytes,independent SHA256 vector,427 refusals and8 related CTests. New native context23;no persistent receipt,DPAPI or installer/recovery admission. Historical evidence and UNKNOWN remain preserved.

TASK231 adds inactive [fixed owner-directory acquisition](windows-owner-state.md#task231-fixed-owner-directory-acquisition-component): separate create-only/existing-only calls,20 actual local cases and7 related CTests. New native context20; historical19-source SYSTEM evidence remains frozen. Production root admission,installer receipt and recovery remain pending;old UNKNOWN stays protected.

TASK230 accepts a [fresh independent SYSTEM reader fixture](windows-owner-state.md#task230-independent-system-reader-fixture-accepted): exact private nonce proof, whole original Job empty, SCM/object cleanup,117 pins and6 old snapshots. REQ-227 independent-reader evidence is complete in this new scope; old227/217 UNKNOWN remains protected. Production owner,installer,restart and recovery remain pending.

TASK229 completes [primary ordinary Job-accounting observations](windows-owner-state.md#task229-primary-ordinary-job-observations-complete) with immutable228 image reuse, a transient second member, known native/outer Job closure,114 pins and6 old snapshots. REQ-227 SYSTEM reader/recovery remains pending; all old UNKNOWN scopes are preserved.

TASK228 has [actual local Job-accounting observations](windows-owner-state.md#task228-local-job-observations-primary-run-still-pending), including a transient second member and known final resource closure. The primary coordinator failed before RPC; REQ-228 and independent-reader acceptance remain pending. Old UNKNOWN scopes stay protected.

TASK227 is [partial: independent reader experiment](windows-owner-state.md#task227-independent-reader-experiment-remains-partial). Remote Job-accounting failure has no complete child/SCM retirement or nonce proof; retain the new service/cohort/117 protections as UNKNOWN. TASK226 remains separate accepted fixture evidence; no production activation or restart acceptance.

TASK226 records [combined SYSTEM root and identity-file evidence](windows-owner-state.md#task226-combined-system-root-and-identity-file-fixture): actual protected native file/DPAPI/new-object read, restricted access and original resource retirement. Production service, separate-process/restart and recovery acceptance remain pending; historical UNKNOWN is preserved.

TASK225 adds an inactive [native protected identity file](windows-owner-state.md#task225-native-protected-installation-identity-file): fixed exclusive-create/existing-only handles, current-user DPAPI and strict context validation, actual local disk/negative tests. SYSTEM/root integration, restart and recovery acceptance remain pending; old UNKNOWN records are preserved.

TASK224 adds inactive [original OS ancestor admission](windows-owner-state.md): fixedProgramFiles candidate,conservative native SD policy/originalNtHANDLE chain/explicit retirement,40SD+34lexical and actual local tests. No product root/state creation or SYSTEM bootstrap/recovery acceptance;old UNKNOWN preserved.

TASK223 records [production owner-state integration](windows-owner-state.md): native held-HANDLE single writer,installer/runtime distinction and DPAPI/content/durability boundaries. Design/source review only;no store/root/DPAPI/recovery implementation or new runtime acceptance.

TASK222 [actual SYSTEM handle-relative state creation](windows-service-storage.md) passes in a fresh dedicated fixture: exact committed221primitive/218SD/219IDs,8restricted deny5,original service/files/process/thread/SCM/3Jobs before117pins. Host and production persistence/IPC/recovery remain unimplemented;all old UNKNOWN preserved.

TASK221 adds inactive [handle-relative exclusive state creation](windows-service-storage.md): actual renamed-directory/replacement trap,collision and concurrency fixtures pass16cases. Caller root/ACL admission and durable storage/recovery remain open;host unlinked,217 UNKNOWN and219 reparse skip preserved.

TASK220 [actual SYSTEM/service-SID storage components](windows-service-storage.md) pass in a dedicated native fixture:3protected objects,8restricted access denials,original service/process/thread/files/SCM cleanup,3Jobs before117pins and6oldmaps. Product host/schema/IPC/crash/fullVPN remain unverified;217 UNKNOWN and219 reparse skip remain.

TASK219 adds inactive [original-handle storage object observations](windows-service-storage.md): actual file/directory/hardlink/pending-delete/pipe fixtures pass;reparse fixture explicitly skipped1314. No filesystem ownership/ACL/recovery authority;host unlinked and217 UNKNOWN preserved.

TASK218 adds an inactive [native service-storage security predicate](windows-service-storage.md): strict SYSTEM/service-SID descriptor semantics and native Win32 structure fixtures only. Not linked into the service host;real filesystem isolation,storage/DPAPI/IPC and217 original lifetime remain unverified.

TASK217 [native SCM admission](windows-native-service-admission.md) is partial: enabled/missing SID cases complete with50/5; extra-argument case has only later readonly STOPPED/87, not original retirement. Retain UNKNOWN service and117 unreleased protection references; no full acceptance, production isolation or recovery authority.

TASK216 accepts a separate [post-restart readonly context](windows-service-context.md): both retained policies/SD observed,original query Job before114 pins,six old protection maps match. Old UNKNOWN stays protected;actual SCM/token/service isolation and full VPN remain unverified.

TASK215 stages a separate native [fixed service entry](windows-service-entry.md): strict source build and eight lifecycle fixtures pass; original console refusals87/1063 pass. Actual SCM/token/ACL and persistent execution remain unverified; no service was installed.

TASK-214 / REQ-214 / MB-4。本文是待实现的架构决定，验收类型为
**source-only / manual-inspection**，不授予安装、恢复或网络激活能力。
Windows 公开 `connect/recover` 继续由
[入口策略](windows-controller-policy-gate.md)固定拒绝。
TASK211–213 的[持久规则实验](windows-persistent-policy.md)保持 fixture-only；
遗留 72289、72296、旧根目录、日志和 UNKNOWN 状态不迁移、不认领、不清理。

## 依据与选择

当前 [UdpPolicyParent](../clients/desktop/maskproxy_device/windows_wfp_udp_parent.py)
持有原始 Stage、核心、动态策略 worker 和只读查询的资源图。
正常关闭先退役核心，策略退役及独立缺失确认后才释放固定句柄。
但父进程死亡可能先使动态会话策略消失；现有顺序不能解决此情况。
TASK211 已在限定原生夹具观察到持久过滤器在创建者正常/强制退出后存留；
TASK212/213 则证明同键重建和已知 DACL 冲突应拒绝，而非补认归属。
这些事实不证明产品已具备持久恢复。

选择一个独立进程 Windows 服务作为新的特权资源所有者；普通 CLI/界面仅是请求端。
服务自身持有批准运行时、原核心 Job、策略执行及新日志。界面退出不触发放行或
释放保护。不再加一个仅凭心跳猜测退役的 Guardian 服务，也不先引入新驱动。
已有原始句柄、单次调用、未知保留组件尽量复用，但必须在服务上下文重新验收。

现有 `single_threaded()` 要求 Python 主线程且只有一个 Python 线程；不能把
`UdpPolicyParent` 直接放进 SCM 回调线程，或删除断言来迁就服务框架。
服务控制回调只投递固定停止/状态事件；资源操作保持单一执行上下文。
若原生 SCM 宿主与单线程执行器分进程，则宿主须持有执行器原 Job/管道，并将
这条新资源边也纳入崩溃/退役验收；不能把多一个 worker 当作第二套所有权真相。
具体宿主方案在第一切片按实际线程和 token 证据确定。

用户态持久 worker 加可写用户日志不能隔离同账号进程；保存 PID/ID、相同路径、
GUID、tag 或 SD 也不能补足归属。该方案被拒绝。内核驱动暂不采用：目前没有
证据证明必须通过新驱动才能完成下一项权限准入，且它会增加安装与故障面。

## 主体及权限边界

| 主体 | 计划允许 | 明确边界 |
| --- | --- | --- |
| 普通账户的 CLI/界面 | 读取脱敏状态；请求自己的固定连接、断开、恢复流程 | 无 WFP 写入、服务配置、运行时/日志写权限；不能传入任意命令、原生 ID、SD 或清理路径 |
| 独立服务进程 | 验证账户/本机授权；创建并持有原核心和策略；序列化新日志及已验证清理 | 每次请求均按已认证主体核对归属，不将“可以连接本地管道”等同于可以控制所有账户 |
| 安装/升级程序 | 安装受保护服务镜像、配置、状态根及专用 WFP 命名空间 | 不接管同名已有资源；升级须先完成旧代次交接或保持待恢复，不能覆盖活动镜像/日志 |
| 管理员、其他 SYSTEM 代码、内核 | 属于特权威胁边界之外 | 不承诺对它们防篡改；观察到冲突仍必须拒绝，不能借此假定外部变更不存在 |

初始准入候选为独立进程 LocalSystem 服务，启用专用 service SID。
这不是最小权限已经成立的结论。service SID 用于区别服务身份，不能单独赋予
WFP 容器添加、层/子层关联或事务权限，也不能隔离其他 SYSTEM 代码。
首个实现节点必须读取真实服务 token、SID 属性、权限与对象访问结果。
未经测试不能把本机登录用户、服务名字符串或子进程继承当作服务身份。

`SERVICE_SID_TYPE_RESTRICTED` 会增加受限 SID 检查；不能假定旧管理员权限仍能
通过 WFP 容器检查。先以不改共享 Engine/容器/内置层 DACL 的方式测试准入；
不够权限时回到设计，不自动给 Everyone、Users 或本地账号扩权。
权限缩减是后续实测决定，不以“运行在 SYSTEM”或配置里写了 restricted 作为验收。
参见 [service SID 契约](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)
及 [WFP 权限表](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control)。

服务镜像、依赖、配置与状态根需要安装级保护；普通用户不能写、替换或通过父目录
重命名。服务自身的 SCM 配置/启动/停止/删除权限也须检查。当前
[private_storage](../clients/desktop/maskproxy_device/private_storage.py)
按当前用户和 SYSTEM 校验两项 ACE，
[UDP 日志](../clients/desktop/maskproxy_device/windows_udp_filter_journal.py)
绑定原用户 actor/DPAPI；它们不能原样冒充新的服务存储边界。新服务存储使用独立
版本、安装身份和根目录，保持旧 schema 和拒绝规则；不添加兼容放宽或自动迁移。
DPAPI 的服务身份、重启后解密、备份/密钥丢失行为需实际验证。

## 固定本地通道与核心启动

客户端和服务都验证对端。服务创建受限的本地 IPC 端点，拒绝远程访问和端点抢占；
每条新连接从实际 token 核对 SID、会话及账户授权，绑定单次随机挑战和请求代次。
客户端也须确认服务端真实身份，不能向一个同名假管道提交凭据。
不能只凭客户端自报的 SID/PID、管道名或秘密常量授权。
普通用户在同一 Windows 账号下的恶意进程不能被假称可与合法界面绝对区分；
该账号允许的操作仍由服务端账号/配置归属和必要的明确批准约束。

协议仅接受固定类型和有界字段，拥有大小、总时间、并发、队列和速率上限；具体
数值在通道实现任务中根据现有协议与测试确定，不在本架构中杜撰吞吐承诺。
请求 ID 和不可变负载用于精确重放；同 ID 不同负载拒绝。丢应答后读取已提交状态，
不能再发一次原生写入。未经提交的网络副作用不能用“请求失败”掩盖。
服务不得在客户端模拟身份期间执行自身文件/日志/原生资源操作。

运行时来源由安装与代码批准决定，客户端不能指定可执行路径、DLL、插件或脚本。
服务对配置重新解析和约束，拒绝脚本/插件/管理端点注入；不能将用户给出的原始
OpenVPN 命令行直接以 SYSTEM 执行。现有
[完整写入范围审计](windows-network-execution.md)仍是前置条件。
服务建立原始挂起核心、私有管理通道和原始 Job，确认保护与持久记录后才 resume。
AppID 按路径匹配，不等于只有该原进程能够命中规则；受保护目标目录和执行权限
必须独立验收。标准 OpenVPN 与设备证明、账号授权、计量继续分层。

## WFP 命名空间与持久生命周期

未来采用专用 provider、持久 sublayer 及固定策略类型；不继续把 QA 使用的
universal 子层作为生产所有权。先持久记录新安装代次和新对象身份，再创建资源；
已有同名/GUID 对象一律冲突，不“存在即成功”。逐项核对 owner、保护 DACL、
provider 关联、层、完整条件/动作/标志及创建回执。
子对象先删除，最后才允许移除本程序 provider/sublayer；安装器不能顺便删除外部对象。

持久 BLOCK 不因进程退出自动删除，但其持续分类、启动期覆盖、优先级及与外部
防火墙的组合需要另测。现有四条件 UDP BLOCK 会阻止指定核心发往指定端点，
它不是全局 VPN 防泄漏策略，不能翻转一个 flag 就用于所有 TCP/UDP/IPv4/IPv6、
隧道内/外流量。DNS、默认路由、接口以及正常连通路径必须各自有完整方案1证据。

官方[对象生命周期](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
区分持久与启动期过滤，并说明 provider 的服务关联影响 BFE 启动装载。
[FWPM_PROVIDER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_provider0)
对无 `serviceName` 的 DISABLED 描述与前页存在措辞差异。
不能凭选择其中一页承诺关闭服务后仍有保护；该字段、自动启动/禁用与 BFE/启动期
必须在全自有隔离系统验证。当前不重启 BFE、宿主或修改旧规则来推断结果。

WFP 安全描述符 Set 不允许在显式事务内执行。正常路径在创建时给出最终 SD，
不设计“读到相同再按键恢复 SD”的伪 CAS。外部 SD 漂移保持冲突。运行时 filter ID
不能作为跨 BFE 的唯一代次标识；SDK96 动态日志中的 engine-close 终态也不能
改名复用于持久过滤器删除。新协议分别记录策略缺失、原生引擎退役、资源退役和
持久终态，任何一个都不能代替另一个。

## 状态、恢复与失败处理

服务是单一串行写入者；新会话在安装/恢复准入完成之前不得开始。
写入前提交完整且不可变的意图和调用标记，后续独立提交实际回执；磁盘失败不
授权原生操作。日志要有限容量并拒绝超限，不自动压缩掉 UNKNOWN 或活动历史。
记录请求主体、安装/运行代次、目标全量意图、原始执行者身份、操作结果和每项
退役依据；不在日志/进程参数中存凭据。

| 事件/状态 | 计划行为与必要证据 | 禁止推论 |
| --- | --- | --- |
| 意图未提交或容量不足 | 拒绝新增写入/核心 resume；保留已存在保护 | “尚未收到成功”不证明原生没有执行 |
| calling 已提交、Add/commit 应答丢失 | 停止新增操作，进入对账；记录每次已消耗调用 | 不能以相同键重新 Add 或假填 filter ID |
| 保护已确认，核心仍挂起 | 核对原始核心/Job、完整策略及持久回执后才 resume | 单有日志或单次属性查询不是放行依据 |
| 界面退出、管道 EOF、用户取消 | 服务保留所有权；按规定先停原核心，再对账和清理 | EOF/超时不能自动移除保护 |
| 正常 disconnect | 原核心及所有可能写入者退役；核对确切对象后单次清理、提交、独立缺失；最后释放 pins | 引擎关闭、终止请求成功或已过固定时长不等于策略缺失 |
| 服务崩溃/强制终止 | 持久保护保留；新实例只做准入和对账，不直接接管旧 actor | SCM 重启、锁可得、旧 PID 不存在都不足以证明所有旧子进程退役 |
| 无原始句柄的服务重开 | 必须另行验收服务创建通道、受保护可恢复 Job/写入者清单、排他所有权和实际退役依据；不足则 UNKNOWN/拒绝新会话 | 不从保存 PID 重建能力，不用心跳或 SessionLock 冒充原 Job 证明 |
| BFE 重启/系统重启 | 重新确认实际启动代次、旧写入者不能存活、命名空间及策略；跨代次清理另有强证据后才允许 | 不假定旧 ID 不可复用；boot 字符串不单独构成恢复能力 |
| ID/键/完整策略/SD 冲突 | 保留对象、保护记录与诊断，拒绝变更及新会话 | 不修改外国对象、不重置 SD、不采纳当前基线 |
| 删除/commit 结果未知，或日志末次提交失败 | 不重复原生调用；数据重放仅限确切原负载，缺失与日志终态分别核对 | 后续成功样本不能抹去前次 UNKNOWN |
| 升级、卸载、密钥/日志损坏 | 先验证旧资源安全退役；无法证明时中止并保留保护及可读诊断 | 不以卸载需求、重新安装或恢复旧备份清空保护/活动状态 |

跨服务崩溃恢复是必做能力，当前尚未实现。受保护的命名 Job/命名空间可作为下一步
候选，但“打开某同名 Job 成功”仍不是原创建回执；须证明初始独占创建、DACL、
进程创建归属、句柄继承/复制约束及最后句柄关闭语义。不能靠本表给旧匿名 Job
补造证明。系统重启后的恢复也不自动解决 BFE 运行中重启，二者分别验收。
在证据链实现之前维持不可用是中间状态，不能据此宣布生产恢复完成。

## 实施顺序与验收门槛

以下是 MB-4 / REQ-214 的后续切片顺序，不替代 MB/REQ/TASK 主账本；
每个切片开始前注册具体任务、文件和可观察验收，完成后独立本地检查点。

1. **服务身份与权限准入**：先实现固定、无网络写入的服务宿主/探针；在明确批准的
   自有测试上下文验证原 SCM 服务句柄、token/service SID、SCM/镜像/状态权限。
   覆盖普通用户/同账号伪服务/错误 SID/镜像漂移拒绝，停止后原进程/子 Job/句柄及
   自有服务条目退役；构造/启动失败和未知删除保留诊断。不得调整共享 WFP ACL。
2. **服务存储与本地协议**：新独立 schema、真实保护 ACL/服务 DPAPI、双向对端身份、
   越权/抢占/重放/限流/并发/磁盘失败验收。旧日志及旧 SDK 保持，不能只有解析器测试。
3. **限定产品持久执行**：专用 provider/sublayer 和全量意图先提交；真实新服务写入，
   Add/commit 前后故障、替换/SD 冲突、同/跨代次及清理失效。原 worker/核心顺序与
   独立缺失核对，不沿用“动态会话已关闭即过滤器已移除”的终态。
4. **服务崩溃与重开**：先证明可恢复资源的排他归属和旧写入者退役；在自有隔离系统
   测试服务/核心/worker 分别被杀、丢响应、磁盘损坏、BFE/系统重启。所有测试监控到
   原协调器和全部自有资源退出或有界 UNKNOWN 诊断；保留第一次失败。
5. **完整网络与设备闭环**：设计并实测全局保护与正常转发，覆盖双栈/TCP/UDP/DNS、
   路由/地址外部变化的方案1恢复、实际标准 OpenVPN、断流及 A→B→A。
   新不可变安装包/CLI 与 Windows/Linux 各自验收之后，才能另审公开入口激活。

这些门槛不替代账户硬额度、幂等结算、设备所有者批准、订阅/认证分离或后续协议和
平台。MB-1/2/3 的既有有限范围结果保持历史；MB-4 仍在进行，MB-5 等仍待推进。
不把用户所说“第一第二阶段”重新解释成两个新完成清单。

## 本节点验证

本节点只比较现有源码、文档和 Microsoft 契约，审核权限/状态/反例并检查文档链接、
旧文档正文及源码字节保留。未安装服务、未调用 WFP、未跑新流量或重启测试。
采用同一代理实施和审核，没有独立审核或生产安全通过的声明。
原始检查记录在被忽略的 `build/task214-plan/`，结果由活动账本追踪。

TASK235 defines the source/design-only [installer and runtime admission contract](windows-owner-installation.md): separate trusted fresh initialization and existing-only runtime, legacy namespace exclusion, and explicit unverified MSI/start/failure gates. No product source or host activation.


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
