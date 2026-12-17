# Windows 持久所有者：状态存储接线决定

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

TASK-223 / REQ-223 / MB-4，source-only / manual-inspection。
这是对[持久所有者架构](windows-persistent-owner.md)第二切片的代码接线决定，
不是已经实现或验收的状态库。服务宿主仍未调用存储，也未开放网络/恢复功能。
TASK217 UNKNOWN、旧72289/72296、旧日志和所有原始失败材料保持原样。

## 现有代码为什么不能直接接入

| 现有代码/证据 | 已有能力 | 接线时必须保留的区别 |
| --- | --- | --- |
| [private_store](../clients/desktop/maskproxy_device/private_store.py) | 有限 SQLite、事务、FULL 同步、mode=rw | 仍按文件路径重新打开，并检查 journal/wal/shm；不是原始 HANDLE 存储 |
| [private_storage](../clients/desktop/maskproxy_device/private_storage.py) | 用户目录/ACL、当前用户 DPAPI、原生输出强持有及一次释放 | 目录限制在实际用户 profile；当前用户两项 ACE 不等于 SYSTEM/服务 SID 策略 |
| [UDP 日志](../clients/desktop/maskproxy_device/windows_udp_filter_journal.py) | 动态 UDP 意图/回执/关闭历史、精确负载和有限容量 | schema 与动态 engine-close 终态不能改名用于持久资源；旧记录不能自动迁移 |
| [218 SD](../clients/desktop/windows_service/storage_security.cpp) / [219 对象](../clients/desktop/windows_service/storage_object.cpp) | 明确 SYSTEM/服务 SID 策略、原始对象元数据观察 | 不是安装祖先、安装代次、原始写入者退役或重开授权 |
| [221 创建](../clients/desktop/windows_service/storage_create.cpp) / [222 实测](windows-service-storage.md#task222实际-system-原目录句柄创建验收) | 相对原 NtCreateFile 目录句柄、固定名称排他创建；实际 SYSTEM 输出 ACL/ID 验证 | 不打开旧文件、不写持久 schema；原生异常组合仅源码审核；测试父目录不是生产根 |

221 返回的文件排他共享，服务保持原始句柄；把其路径交给 SQLite 重新连接既无法
直接复用该句柄，又重新引入路径解析和侧文件。不能通过放宽共享、修改旧安全检查
或复制一个 SQLite 外壳来掩盖差距。现阶段也不增加通用 SQLite VFS 或新的存储框架。

## 选择：一个原生写入者和独立状态

固定原生服务负责保有根/状态原始句柄、有限格式读写、提交与故障闭锁。
Python 执行器只通过后续固定协议申请已定义操作；代码/协议不授予它状态写能力，
也不继承、复制状态写句柄。普通界面不能指定目录、SQL、原生 ID、SD 或任意记录。

这不是对其他 SYSTEM 进程的 OS 隔离承诺。若实际动作 worker 同样运行在 SYSTEM，
它属于可信特权代码边界；“不给它写句柄”不能阻止被攻陷的 SYSTEM 代码另行行使权限。
后续缩减 worker token 需要独立权限和真实行为证据，不能把设计措辞当成已经降权。
现有单线程 SDK 约束继续成立，不在 SCM 回调线程放入 Python 执行器或删除线程断言。

新状态独立于用户数据库和旧动态日志；版本、域、安装代次和准入规则均独立。
不添加旧 schema 兼容分支，不按旧文件名搜寻迁移，不把旧活动记录写成新终态。
状态数据用于核对意图和回执，不能反过来授予文件/进程/WFP 清理能力。

## 安装初始化和服务重开分开

安装初始化只接受明确的新安装上下文。候选位置由系统 known-folder API 提供，
采用固定产品子目录；环境变量、客户端路径和当前工作目录不决定生产信任根。
known-folder 返回值只提供候选名称，不能证明它在本地固定盘或拥有安全 ACL。
先做词法/卷类型检查，再逐层检查原始对象、非 reparse、完整安全描述符及可能允许
删除/替换子项的权限，保持原始目录句柄，随后才访问其子项。不能假定 ProgramData
默认权限必然符合新策略，也不套用用户 profile 范围来回退到用户可写父目录。

安装器排他创建新根/状态，218策略及219对象检查前后核对，并持久写入独立安装收据：
新安装代次、确切服务身份/格式域、原始根和状态对象身份、初始提交结果。
收据由受保护的新存储写入；具体编码和有界布局在实现任务中冻结。
不能把任意已有对象、客户端自报代次或单独匹配的文件 ID 当成初始创建证明。
已有同名对象冲突时停止，不接管、修复 ACL、覆盖或先删后建。

运行期没有初始化权限。重开只允许原根句柄下的固定既有对象，另行实现 create-only
以外的严格 existing-only 入口；核对真实 SD/类型/链接/代次及完整受保护安装收据。
缺文件、解析失败、安装收据不完整或对象身份漂移均保持不可用，不能进入创建分支。
文件 ID 仍是不透明观察值；完整安装准入、实际对象和写入者证据须共同成立。
重开成功不证明旧服务子进程/Job 已退役，日志也不能授权按保存 PID 重开进程。

## DPAPI、内容校验和特权边界

采用 Windows 原生 DPAPI 当前用户模式、CRYPTPROTECT_UI_FORBIDDEN，实际调用身份须为
已核对的服务 SYSTEM token，且没有客户端 impersonation。不设置
CRYPTPROTECT_LOCAL_MACHINE，不采用交互提示，不把普通用户保护的 blob 当成服务数据。
所有输出在调用前已有强持有位置，检查原生结果及长度后消费一次释放；未知释放须
保留资源和诊断，不用析构器静默吞掉。敏感明文/密钥不进入日志或 argv。

[CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
通常绑定相同用户凭据和机器，漫游配置等存在例外；LOCAL_MACHINE 允许同机其他用户
解密，故不用于本设计。服务 SID 不把同为 SYSTEM 的进程分成不同 DPAPI 用户。
可选 entropy 用于域/安装上下文绑定，同样字节须在解密时提供；它不是秘密授权码，
也不能靠把公开 SID 当 entropy 来实现服务间权限隔离。

[CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata)
明确说明损坏可能产生不同错误，甚至返回成功但输出损坏，不能只检查 BOOL 或指定
错误码。新格式解密后必须核对完整长度、格式/版本域、确定编码、内层 SHA256 摘要、
安装/服务/对象上下文以及业务状态/序号约束，拒绝多余字段、尾随内容和不完整记录。
摘要用于额外发现内容损坏，**不是独立认证或防回滚机制**；不能据此认领对象。
文件权限和可信原始写入者仍是必要边界。

本阶段不再叠加第二套 AEAD/密钥/nonce 管理：它不能隔离其他 SYSTEM 代码，也不能
证明旧写入者已死，反而增加状态和失败面。仍用成熟的 OS DPAPI 和既有 SHA256 实现，
不发明密码算法。如后续出现额外威胁/兼容需求，先登记证据并重新评估。
DPAPI key 丢失、配置恢复或环境不符时拒绝解密，不生成替代 key 或清空历史。

## 提交、精确重放和失败闭锁

所有写入通过保有的同一个原始文件句柄串行执行，不经路径重开/临时替换文件回退。
记录必须有限长、总容量有限，版本和状态转移明确。具体布局、数量和保留上限须在
实现任务根据真实数据/开销确定，并明确历史轮换不足的可用性限制；不随便复制旧32项
限制，更不能超限后删除 UNKNOWN、活动行或未结算历史来保持运行。

提交顺序为：完整不可变意图和调用标记写入、确认实际写入长度、FlushFileBuffers、
原句柄读回核对；只有完整提交得到确认，才允许后续网络副作用或核心 resume。
调用后另行提交真实结果，日志终态不得早于资源/策略及原写入者的确切退役证据。
同请求 ID 不同负载拒绝；丢应答只读已提交结果，不再发一次原生调用。

[FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers)
是规定的刷新操作，不能用 WriteFile 成功或关闭文件代替。普通读回可能来自缓存，
不能证明断电或所有硬件缓存行为；[文件缓冲文档](https://learn.microsoft.com/en-us/windows/win32/fileio/file-buffering)
也明确区分系统缓冲与硬件缓存。当前不为推断持久性而刷新整卷、启用权限、重启宿主
或创建未对齐的无缓冲 I/O。具体持久化策略仍须原生故障/恢复证据。

| 情况 | 必须执行 | 不允许推论 |
| --- | --- | --- |
| 写前容量/格式检查失败 | 不发起对应网络写入，保留已有状态和保护 | 自动扩大上限或删历史 |
| Write/Flush/读回失败、部分写、提交结果未知 | 闭锁该实例新增状态/副作用，保留完整原始结果 | 截断尾部、重试相同写入、回填成功或自动重建 |
| calling 后原生应答丢失 | 按不可变意图对账，分别核对实际对象和原执行者 | 重新 Add、凭失败提示推断无副作用 |
| 加密/解密失败或内容不符 | 拒绝使用，不覆盖源文件、不替换密钥 | BOOL成功或可解析就算完整可信 |
| 文件/安装代次缺失、冲突、旧备份 | 停止新会话，保留旧保护；另行完整恢复准入 | 有效密文/摘要等于最新状态或允许重新初始化 |
| 状态完整但旧写入者退役未知 | 保持 UNKNOWN 和保护 | 锁可得、SCM重启或同名Job可打开就算退役 |
| 资源已缺失但终态写入失败 | 分别保留资源观察与持久提交未知 | 直接退款、重放删除或先释放 pins |

合法旧备份同样可能过时。摘要、DPAPI 和文件 ID 均不提供单调代次；恢复必须结合
实际专用资源命名空间、外部授权代次和原写入者边界，对缺失/多余/不一致状态保持
拒绝，不能采纳当前状态为新基线。具体恢复证据链另行实现验收。

## 接下来的实现与验收顺序

1. 先实现原始祖先/根准入和新安装状态 bootstrap：实际 SD/卷/对象/替换/碰撞拒绝，
   排他创建与明确持久初始化；服务运行入口仍不激活。不能用用户拥有的 QA 父目录
   验收代替生产安装祖先。
2. 实现固定格式、原句柄写/flush/读回和 existing-only 重开、实际服务 DPAPI；冻结
   有证据支持的字节/容量/状态边界。用真实新进程和 SYSTEM 身份验证持久读取，
   覆盖错身份/上下文、密钥丢失、每段截断/损坏/超长、已有文件和并发第二写者拒绝。
3. 在受控自有上下文验收创建/写/flush/提交前后崩溃、磁盘故障、丢应答和精确重放，
   区分真实原生测试和故障注入。所有原协调器/子进程/Job/保护/清理结果监控到终点；
   进程崩溃通过不外推成系统重启/断电通过，不为本项擅自重启。
4. 再接固定 IPC、执行器与网络资源所有权/恢复。生产激活仍受214全部门槛约束，
   特别是原写入者退役、方案1完整网络写入范围、计费和设备切换屏障。

本任务只完成代码/API对照和同一代理设计审核。没有启动新测试、安装服务、创建
生产目录或验证 DPAPI/持久恢复；以上是后续必须实现的任务，不能作为已通过证据。

## TASK224：原始系统祖先句柄准入组件

TASK-224 / REQ-224 / MB-4，source-only / fixture-only。
[storage_root](../clients/desktop/windows_service/storage_root.cpp) 新增未接线的原生父目录
能力组件。它不创建产品目录/状态、不改变权限、不安装服务，也不认领或删除既有
系统目录。固定服务宿主仍未链接该库；SYSTEM bootstrap、安装收据、状态、DPAPI、
IPC 和恢复尚未实现。后续创建私有状态子目录须保持与批准镜像/运行时文件职责分开。

### 根位置的依据与选择

在主 Windows 机的只读观察 `inspection-1877d41af1` 中，原协调器28648退出0、日志
关闭。SHGetKnownFolderPath 使用 DONT_VERIFY 获取两个候选，做本地固定盘/词法检查
后仅查询 `C:\`、`C:\Program Files` 和 `C:\ProgramData` 的属性/SDDL；没有创建目录、
服务、Job 或写入状态。两项 CoTaskMemFree正常返回、原安全资源 registry为空，六份
旧 Windows92项/Linux41项保护图一致。原始 reader SHA256：
`32f316bea29c3c3f77dbe1f4cfb2f09533ddcea024f3a517ee00e3dd877469e3`。

该样本中卷根的 Authenticated Users 有创建子目录权限；Program Files 的普通主体
有效 ACE 只有读取/遍历等权限；ProgramData 的 Users 另有0x116，包含添加文件/目录、
写 EA/属性。当前保守策略拒绝后者，不以目录名字或 Windows 默认值当安全证明，
不修改 OS ACL，也不添加 ProgramData/用户 profile/任意目录回退。
**选定后续新私有状态子目录的父候选为固定 FOLDERID_ProgramFiles**，仍须逐机准入；
这三份主机路径快照只是只读观察和后续描述符夹具，不是实际 SYSTEM 原句柄链验收。

### 组件实际边界

- 仅使用固定 OS known-folder，DONT_VERIFY、无 CREATE/default-path 重试；其输出先有
  强持有槽，按合约成功或失败均在明确关闭阶段 CoTaskMemFree。拒绝线程 token，
  避免客户端模拟身份进入文件操作。调用方仍须独立完成 SYSTEM/服务身份认证；
  bootstrap_parent 只是请求最后父目录 ADD_SUBDIRECTORY 权限，不是安装授权。
- 在目标文件系统操作前检查支持的盘符绝对路径、组件和本地固定盘类型；拒绝 UNC、
  设备路径、相对路径、点/双点、空组件、保留名、尾随点/空格、控制字符和超长。
  当前明确支持上限为1023 UTF16 code units、16个目录槽（含卷根）、每组件255。
- 从盘根开始，每个单组件相对前一个原始 NtCreateFile HANDLE，以 FILE_OPEN、
  OPEN_REPARSE_POINT、同步方式打开；不使用有文档选项冲突的 DIRECTORY_FILE组合，
  随后以219实际元数据确认普通目录。无 delete sharing；每层通过真实 GetSecurityInfo
  和下述策略后才访问子项，末尾另查原句柄 ID 一致且链中各对象不同。
- GetDriveType 的 fixed 类型不单独证明起点是物理卷根。新增只读
  inspect_storage_volume_root，要求同一个原始起点 HANDLE 的规范化卷内最终名称为
  `\`，防止从逻辑盘映射的子目录起步而漏查物理祖先。使用
  [GetFinalPathNameByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew)
  的 VOLUME_NAME_NONE，固定4字符缓冲；普通子目录、过长/失败结果均拒绝，不重开路径。
  没有创建 SUBST/驱动器映射或执行完整映射攻击测试，不能称其攻击场景已实测。
- 原始 HANDLE、SD 输出、查询 token 和 known-folder 输出在调用前均有固定持有位置。
  只接收明确 FILE_OPENED/双成功状态/有效句柄；异常原生输出保持 UNKNOWN，不猜测关闭。
  对象不可复制，无析构器隐式清理；调用方必须保有整个对象，调用显式 close 并检查
  结果。按子 SD/句柄到父目录逆序消费一次释放，未知时停下并保留父句柄；重复关闭
  已完成对象不再调用原生释放，失败/已关闭对象不能再次 open。

### 祖先描述符策略

只接受完整稳定的可信原生 SD/SID 分配。祖先须为有效 self-relative SD、非 defaulted
的 SYSTEM / Administrators / 确切 TrustedInstaller owner，以及存在、非 NULL、非
defaulted 的有效 DACL。TrustedInstaller 由固定 `NT SERVICE\TrustedInstaller` 原生
查名取得，核对 SID 类型、实际长度和结构；不能以任意 service SID 前缀代替身份。

只支持1–32项普通 allow ACE，核对完整 SID 边界和标志；deny/object/未知 ACE/未知标志
均拒绝，不因为它可能更严格就跳过。inherit-only 项在完整验证后不计作当前对象权限；
inherited 项仍按实际有效权限核对。MapGenericMask 使用文件/目录 mapping。
除三个可信特权主体外，只允许 read/list/traverse/read-EA/read-attributes、READ_CONTROL、
synchronize 和 ADD_SUBDIRECTORY（总掩码0x1200AD）。拒绝 add-file、write-EA/attributes、
delete/delete-child、write-DACL/owner、generic write/all等额外有效权限。

允许在祖先创建新子目录不授予对已有子项的所有权；后续新产品子目录必须排他创建并
采用218的显式受保护策略，不能继承开放权限或接管先占名称。祖先 DACL 本身不强制
protected，因为整条父链逐层检查；新产品根的218精确 protected 约束不放宽。
这些是原句柄上的有界观察，不是权限 CAS，也不防其他 SYSTEM/管理员/TrustedInstaller。
不支持的路径/ACL 子集明确拒绝，不能为通过测试自动调整系统权限或提高上限。

### 实际验证与失败保留

本机 MSVC19.36.32548 / SDK10.0.26100.0，C++20 /W4 /WX /utf-8 /permissive-、静态CRT。
最终格式化、格式检查、构建、CTest原协调器均退出0；Release CTest 5/5。
新增40个真实 Win32 描述符/SID 场景、34个纯词法场景，包括原始主机三份 SDDL 夹具：
卷根和 Program Files 通过，ProgramData拒绝。普通 allow/generic/inherited/inherit-only、
错误 owner/SID、缺失/NULL/defaulted DACL、非 self-relative、未知标志、真实 object ACE、
32/33项边界等均核对；40个测试原生分配全部取得 LocalFree 成功观察。

实际本机 known-folder 为 `C:\Program Files`，保有卷根和目标两层原始 NtCreateFile
句柄，真实元数据/安全策略及独立128位 ID 比较通过。起点卷根通过最终名称检查，
普通目标目录和无效句柄不能冒充卷根。两句柄、两 SD 和 known-folder 分配明确释放，
二次打开/关闭没有原生重试。当前本机构建测试上下文申请 bootstrap 父目录额外写权限
返回5/STATUS_ACCESS_DENIED，所有已取得原始父引用退役；不是 SYSTEM bootstrap通过。

原生 ImpersonateSelf 后，组件在 known-folder/路径访问之前拒绝；原查询 token句柄
关闭，再消费一次 RevertToSelf，独立观察 ERROR_NO_TOKEN。没有启用权限。
原8个生命周期、28个 SD、12个对象、16个创建场景回归通过；继承的 reparse创建仍
SKIP1314，未用备用机或调整权限补算。没有为文档范围重跑无关项目测试。

首次失败是夹具把无 GUID 的 OA 当作真实 object ACE。
[转换 API 文档](https://learn.microsoft.com/en-us/windows/win32/api/sddl/nf-sddl-convertstringsecuritydescriptortosecuritydescriptorw)
明确它会规范化为普通 allow；测试现在直接核对返回 ACE 类型，并以带 GUID 的原生
object ACE验证拒绝，产品限制未改。第二次失败揭示新代码错误要求查名成功后的 cbSid
等于32；实际 cbSid仍为传入容量68，SID实际32字节、SidTypeWellKnownGroup。
[LookupAccountNameW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupaccountnamew)
未保证成功时 cbSid变成实际长度。已改核对 GetLengthSid/类型/结构，固定身份要求不变。
两次均在目标祖先打开之前失败，原引用和分配已退役。首次/第二次失败、首次通过及
审核中间版本的源码、镜像、日志和诊断保存在 build/task224-plan/，未覆盖。

新增 Root模块及测试扩展后原生输入为16项，库额外链接 shell32/ole32/uuid；根 CMake、
Python 单包/冻结 SDK 和原宿主不变。旧215/222上下文继续按原冻结约束拒绝不匹配的
当前输入；新 SYSTEM 验收必须登记独立上下文，不能复用或修改旧回执补算通过。

```powershell
cmake -S clients/desktop/windows_service -B build/windows-owner-task224 -G "Visual Studio 17 2022" -A x64
cmake --build build/windows-owner-task224 --config Release -- /nr:false /m:1
ctest --test-dir build/windows-owner-task224 -C Release --output-on-failure -V
```

同一代理实施、验证、审核，无独立安全认证。未注入异常原生返回/释放组合，也未
验证主测试机 SYSTEM 原始祖先链、产品 bootstrap 或跨服务崩溃恢复。下一项须在新
独立原生上下文用真实 SYSTEM/服务身份接入此父能力和新受保护状态初始化；旧217
UNKNOWN、72289/72296和原日志均继续保留。完整产品及第1/2阶段仍未完成。


## TASK225: native protected installation identity file

`storage_identity.hpp/.cpp` implements an inactive data component in the isolated Windows storage library. It is not linked into `maskproxy-owner`. Existing Python state, SQLite schemas, frozen acceptance sources and installed clients are unchanged. This is one bounded step in the TASK223 architecture, not installer, recovery, IPC or product acceptance.

### Acquisition and caller policy

`create(original_directory, native_SD, expected_service_SID)` uses unchanged TASK221 exclusive `FILE_CREATE` for the fixed `state` leaf. `open_existing(original_directory, expected_service_SID)` uses a single handle-relative `NtCreateFile(FILE_OPEN)` with no reparse following, synchronous non-directory access and exclusive sharing. It never initializes a missing or invalid runtime file. Both methods acquire only: the caller must inspect the actual file security descriptor through the borrowed `file()` before calling `commit()` or `verify()`. TASK218 policy, TASK224 original ancestor admission and fixed service authentication remain caller responsibilities. The SID structure check here is a context-format check, not authentication.

The noncopy object retains its original file, native output slots and any thread-query handle. The caller retains the original directory and the whole object until explicit `close()` succeeds. There is no automatic destructor cleanup or retry. Native results with uncertain ownership remain `native_unknown`; closing known resources does not establish recovery authority. Thread impersonation is rejected at acquisition and again before either data operation.

### Version 1 bytes and native crypto

All integers are little endian; no C++ structure is serialized. The 16-byte plaintext/entropy domain is ASCII `MPOWNERSTATE`, followed by version byte 1 and four zero bytes. The distinct file domain is ASCII `MPOWNERFILE`, version byte 1 and five zero bytes.

| Record | Layout |
| --- | --- |
| Plaintext, exactly 160 bytes | Domain/version 16; OS random nonce 32; expected service SID 32; original directory volume 8 and file ID 16; original state-file volume 8 and file ID 16; SHA256 of the preceding 128 bytes, 32 |
| Optional entropy, exactly 96 bytes | Plaintext domain 16; expected SID 32; original directory identity 24; original file identity 24 |
| Disk envelope | File domain 16; ciphertext length 4; reserved zero 4; exactly that many opaque DPAPI bytes, no tail |

Ciphertext support is bounded to 1..16384 bytes, reusing the existing bounded-record size after a native 160-byte plaintext/96-byte entropy sample produced 390 ciphertext bytes. **390 is an observation, not a format requirement or OS guarantee.** Tests use the actual native length. Larger outputs are refused. OS internal allocations are not bounded solely by this input limit.

Nonce generation uses `BCryptGenRandom` with the system-preferred RNG; SHA256 uses `CryptHashCertificate2`. DPAPI uses current-user protection and `CRYPTPROTECT_UI_FORBIDDEN`, without machine-wide protection, prompts or a second cipher. Successful decryption is followed by exact length, domain/version/reserved, original identity/SID context and inner digest validation; write readback additionally compares the newly generated nonce. DPAPI documentation allows corrupted output even after a successful API return, so its BOOL alone is insufficient. See [CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata).

The context, digest and nonce are not authorization, freshness, rollback prevention or proof that a prior writer retired. Other SYSTEM processes share the SYSTEM DPAPI identity even with different service SIDs; optional entropy is public context, not a secret or service isolation boundary.

### Data outcomes and acceptance boundary

`commit()` permits one attempt on a newly created empty original file: protect, one complete write, flush and strict readback through that same handle. A partial write, failed flush or invalid readback latches `write_unknown`; there is no overwrite, truncate, delete or retry path. `verify()` permits one existing-file read. A refused read leaves its bytes unchanged. Both recheck original TASK219 metadata before using the context. `valid_record()` and `nonce()` are available only after successful write/read verification and before close; they do not authorize installation or recovery.

TASK225 local Windows evidence: strict MSVC C++20 `/W4 /WX` build and all six isolated CTests pass. The new test uses actual disk files, native DPAPI/RNG/hash, full write/flush/readback and a new object reopening the same file. It checks exclusive-create and live-reader refusals, missing-file noncreation, invalid inputs, copied context and actual self-impersonation introduced after acquisition for both commit and verify. All 24 damaged inputs are retained as encrypted synthetic evidence: truncation/header/length/tail/ciphertext cases and eight independently DPAPI-protected but semantically invalid plaintexts. Refused inputs remain byte-exact; fixture-only restoration of the original controlled object is not a product repair path.

Final observed results: 32 refusals; 33 fixture native allocations and nine fixture crypto outputs freed; 82 original fixture handles closed; four owned directories absent. Product output/file/query-token retirement is separately asserted. The original test process exited 0 and its logs closed. An intermediate review build failed on mixed DWORD initializer-list deduction; its logs and the first passing source/image snapshot are preserved before the explicit typed-array correction. Existing reparse fixture skip 1314 remains a skip.

This proves current-user/new-object behavior only. Actual SYSTEM/service identity, combined original-root/protected-file admission, separate process/restart, disk/flush/release fault injection, installer receipts, operation journal and replay, IPC and activation remain pending. Flush/readback does not prove physical power-loss durability. Old TASK217 UNKNOWN, WFP 72289/72296 and all historical protection records remain untouched. Raw evidence stays in ignored `build/task225-plan` and `build/windows-owner-task225`; Git alone cannot restore it.


## TASK226: combined SYSTEM root and identity-file fixture

TASK226 / REQ-226 executes the unchanged TASK218/219/221/224/225 native components together in the new dedicated `MaskProxyStorageProbe226` service. The production service remains inactive. This is **fixture-only SYSTEM evidence**, not a production installer, separate-process reader, service restart, IPC or recovery acceptance.

The new frozen context binds all 19 tracked native inputs, ten storage component source/header files, five private QA inputs, pinned compiler/linker/SDK, generated scripts and exact native images. Old TASK215/220/222 sources, images and acceptance records remain byte-exact. Their old source guards still refuse the new context; they were not relaxed. The QA-only host subset requires the admitted Program Files candidate to be `C:\Program Files` with two original ancestor handles. That explicit fixture condition is not a product path fallback or a portability claim.

The SYSTEM service proves its native LocalSystem user, enabled exact service SID and absence of a thread token. It obtains the TASK224 original ancestor capability with bootstrap-parent access, then creates a fresh protected `MaskProxyQA226-<cohort>` directory under the original parent and a `store` child. Existing-name collision is refused, never adopted. TASK218 actual SD admission and TASK219 identity observation precede use. The TASK225 fixed `state` file is acquired, its actual SD checked, then committed using real SYSTEM current-user DPAPI, OS randomness, SHA256, one write, flush and original-handle readback.

A metadata-only original file handle is opened before the writer closes: read attributes/control and synchronize, sharing read/write/delete, without data or DELETE access. It pins the original object while a new `StorageIdentity` object opens the existing file, passes actual SD admission and verifies the same nonce. This is a new object **in the same SYSTEM process**. The original directory handles and metadata pin remain live; no saved identifier or nonce becomes recovery authority.

The restricted actor checks eight rights against the fresh protected store/state paths, all returning access denied 5, rather than sharing violation 32. These are path access denials; they do not independently identify which ancestor or leaf ACE caused refusal. Actual native SD checks separately validate the protected objects. QA control/proof files remain in an explicitly owned user cohort, so this does not prove a hostile same-account installer/control-channel boundary.

| Observed native boundary | Final result |
| --- | --- |
| Original OS ancestor chain | Depth 2; 2 handles and 2 SD allocations retired; CoTaskMemFree returned normally |
| Identity data | Written 1, read 1, nonce equality 1; actual ciphertext 390 bytes within the supported bound |
| Identity resources | 3 native crypto calls, 3 outputs freed, 2 original data handles closed |
| Protected object SDs | 7 successful actual SD checks with matching native allocation frees |
| Original metadata / deletion | One metadata pin opened and closed; one new DELETE handle opened relative to the still-held original store, compared with the original pin before its consumed deletion/close |
| Owned objects | Three created, removed and independently observed absent; original directory handles retired before the parent capability |
| Service orchestration | Original SCM process and start thread naturally retired, exit 50; duplicate create rejected 1073; one DeleteService; specific service absence 1060; owned references closed |
| Workers / old protection | Three Jobs empty/drained/closed before 117 file pins; six unchanged snapshots, two hosts at before/after/finally |

The DELETE handle is acquired only after the data reader retires. The fixture retains original creation provenance, private directory handles and the metadata pin; it checks the current SD/object and consumes deletion once, closes the DELETE handle then original metadata pin and checks absence. This is controlled cleanup of newly created fixture objects, not existing-root admission or an implementation of recovery. Uncertain native/SCM outcomes must retain evidence and cannot grant cleanup authority.

The actual cohort is `task226-storage-c9ffa377e0`; original local coordinator 30056 exited 0 and its log descriptor closed. Raw native RPC log is 2353 bytes. Eight parser/model tests passed before remote execution; the post-run audit rejected 111 mutations of the actual receipt, including root/data/resource counters, wrong ciphertext bounds/lifecycle, old boot, live process/thread/Job, missing pins, false absence and access results. This is parser evidence alongside the native experiment, not additional native fault injection. No unchanged production regression suite is claimed as newly run in TASK226; TASK225's six passing CTests remain its own evidence.

Strict `/W4 /WX` C11/C++20 static-runtime builds and lint/format checks passed. The first build/image/source records were archived before review corrections: preserve component-returned Win32 errors instead of consulting stale GetLastError, and replace an inherited historical rebuild-reason label with an accurate pre-native review description. No failed remote attempt, reboot or native retry occurred in TASK226. All original build variants remain in `build/task226-native-*`; private QA sources, raw receipts and coordinator logs remain under the active bundle artifacts and `build/task226-plan`, excluded from Git. Preserve the whole workspace: this checkpoint alone cannot restore them.

DPAPI uses the SYSTEM user identity, shared by other SYSTEM processes with different service SIDs; entropy and the public digest do not isolate services, authorize recovery, prevent rollback or establish freshness. OS-managed DPAPI profile/master-key/cache effects are not treated as fixture-owned files and are not deleted. Physical power-loss, separate-process reading, service crash/restart, disk/flush/release failures, trusted installation receipts, operation journal/replay, IPC and production activation remain pending. TASK217 UNKNOWN, rules 72289/72296 and all older protections remain unchanged.


## TASK227: independent reader experiment remains partial

TASK227 / REQ-227 is **partial**, not independent-process acceptance. The production native inputs remain unchanged. The new fixture splits its child reader into a separate QA module, creates the same-image child suspended with exactly two inherited handles and an atomic Job-list attribute, and checks its original process token, image, creation time, thread and Job membership before resume. The inherited store handle is a reduced-rights duplicate of the original Nt directory; the other handle is an anonymous pipe writer. This limits the intended data path, not the SYSTEM token or access of other SYSTEM processes. The fixed child role is not a public product IPC or generic raw-handle authorization API.

Source/model evidence: the final pinned SDK `10.0.22621.0` C11/C++20 `/W4 /WX` build, format/lint, nine parser/model tests and seven actual local malformed-role refusals (87, no output) pass. Two earlier failures remain archived: explicit byte-array alignment triggered C4324 under `/WX`; a native-width array preserves the 8192-byte bound/alignment without suppressing warnings. Namespace copying accidentally changed the requested SDK to `10.0.22721.0`; CMake selected `10.0.26100.0` and the fixed-SDK check correctly refused acceptance. The correct pinned version and unchanged fixed hashes were restored before the only remote attempt. Failed source/images/compiler logs remain byte-exact.

The [handle-list and Job-list contracts](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) require explicit supported attributes and inheritable listed handles. The fixture uses a bounded inline attribute buffer, one owned Job with active-process limit 1 / kill-on-close, original CreateProcess handles, three-second waits and explicit cleanup. Native handle owners never auto-close on uncertainty; a small guard wipes only fixed message memory. Data validity and resource retirement are separate: a known nonzero child exit or bad private message can retire known completed child resources while still refusing the data result. Uncertain waits/Job/close outcomes stop before filesystem cleanup.

### Observed failure and protected scope

The only remote cohort is `task227-storage-bf02900904`. Original local coordinator 28556 exited 1, with its log closed. The native worker received an all-zero ready/done frame and correctly rejected it. Its original diagnosis records service absence false, 0/117 pins released and an empty pin-release trace. The before-reader Job completed with exit 0 and known emptiness; the actor Job's original record has exit code null and `job_empty_before_close=false`. SCM process/start thread, actor retirement, native child Job/handles and protections remain **UNKNOWN**. Four old guard snapshots, two hosts at before/finally, match; there was no successful after stage and no six-snapshot claim.

Preserve the new service `MaskProxyStorageProbe227`, user cohort `C:/Users/test/mpqa-20261210/t227-store-600ded15afb0` and protected QA directory `C:/Program Files/MaskProxyQA227-600ded15afb0` as unresolved evidence. Do not reopen saved PIDs or handles, delete or rerun this fixed service, adopt its files, release its old protections or infer retirement from later path/status observations. TASK217 UNKNOWN and WFP 72289/72296 are unchanged. Keep all accepted TASK226 evidence separate.

A separate read-only SFTP diagnostic (original coordinator 30348, exit 0, logs/channels closed) later copied the bounded 272-byte `failed.bin`; ready/done/checked were absent. This is a **later file sample**, not original lifetime or cleanup authority. It records:

| Failed-file field | Sample |
| --- | --- |
| Phase / error / retained stage | 3 / 13 / 42 |
| New objects / removal | Two directories and one file; removed 0 |
| Identity writer | Written 1, ciphertext 390 bytes; two parent crypto outputs freed and one parent data handle closed |
| Child metadata | PID 1580; token/image/initial Job membership verified; process exit 0 and thread completion recorded |
| Child retirement boundary | Job-empty/Job-closed/process-handle-closed/thread-handle-closed all 0; three parent handles closed, attributes deleted 1 |
| Data proof | Private receipt bytes 0; read 0; nonce equality 0 |

Immutable source places the error after the recorded child process/thread wait and before `job_empty`: either the basic Job-accounting query failed with error 13, or its `TotalProcesses == 1` assertion failed. The query error and actual accounting counters were not recorded, so the precise cause is **unconfirmed**. The 96-byte pipe proof was not consumed; a reported child exit alone is insufficient to accept the independent reader. No restart, recovery, installer, journal, IPC or full product claim follows.

The first preflight matcher also incorrectly prohibited the actor's established fresh-SCM process capture; it was narrowed to prohibit saved-PID opens in the new child helper, while retaining the unchanged actor's original service/token/image binding. A Windows separator mismatch in archive verification was corrected to compare archived bytes. These were review-helper defects, not weakened native acceptance. All test and diagnostic coordinators have observed exits; original remote uncertainties have this bounded recorded diagnosis, not a false cleanup receipt.

Next: a separate small Job-accounting experiment, without creating an SCM service or protected directory, must record query status and actual counters before drawing a conclusion. Strengthen new test failure observation so malformed business data does not preempt collection of original worker/lifetime facts. REQ-227 remains pending until fresh, complete evidence; do not rebind or retry this cohort. Private QA inputs, source/image variants, raw logs and failure receipts stay ignored in the bundle artifacts and `build/task227-plan`; preserve the complete workspace.


## TASK228: local Job observations, primary run still pending

TASK228 / REQ-228 is partial. It adds a small ordinary-process experiment using one native image, a signaled event and anonymous pipe, with no SCM service, protected directory, DPAPI, WFP or data-file operation. Product code and all 19 native inputs remain unchanged. REQ-227 independent-reader acceptance is still pending; TASK227/217 UNKNOWN and old 72289/72296 protections are untouched.

The probe captures the Boolean, error, return length and raw 48-byte basic accounting result before interpreting it. An independent PID-list query is captured at each stage. False queries have null raw/counter fields, not successful zeros. The original process/thread are waited before closing their handles, then the still-held original Job is sampled again. Complete resource evidence requires a successful final empty PID list, fixed pipe proof/EOF and explicit closes. No saved PID is opened.

[Microsoft's basic accounting contract](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information) says cumulative TotalProcesses includes failed limit associations and describes ActiveProcesses reference/termination timing. This is not a unique-writer or ownership counter. The experiment records values; it does not weaken TASK227's frozen assertion or authorize recovery.

The strict pinned SDK10.0.22621.0/MSVC C++20 /W4 /WX build, format/lint, seven parser tests, a complete outer-receipt model and 15 outer-receipt corruptions pass. The actual local coordinator exited 0. Its parent was already in a Job. All five accounting queries succeeded with error0:

| Local phase | Total | Active | Limit-terminated | Assigned / listed |
| --- | --- | --- | --- | --- |
| initial | 0 | 0 | 0 | 0 / 0 |
| created | 1 | 1 | 0 | 1 / 1 |
| attributes-deleted | 1 | 1 | 0 | 1 / 1 |
| exit-held | 2 | 1 | 0 | 1 / 1 |
| handles-closed | 2 | 1 | 0 | 1 / 1 |

The original child PID was 18472. After it exited, PID-list samples showed another transient member, 8344; no original handle or executable identity was acquired for that member, so its program and reason are unconfirmed. These observations show an additional member, not merely a guessed counter error. Active-process limit1 constrains simultaneous membership, not lifetime cumulative membership. The final PID-list query reported assigned/listed0 after 2 polls; the original Job and six owned parent handles were closed, pipe proof/EOF observed, and process/thread exits were0. Do not use the recorded PIDs for later operations. This ordinary event/pipe workload is not SYSTEM DPAPI evidence and cannot retroactively complete TASK227.

The intended primary run did not reach its first RPC. Original coordinator14680 exited1 with its log closed. It called the nonexistent transport.run_rpc; the previously successful coordinator uses transport.rpc. The Windows SSH client close returned in the finally path, and guards.json is empty. There was no remote native process, uploaded image, probe directory, service or protected root created, and no new remote native UNKNOWN protection scope. Zero guard snapshots is not a six-snapshot pass. The generated scripts and failing coordinator/log remain in task228-job-9acd5f4589.

The new worker design collects original stdout EOF, process exit and owned outer-Job retirement before strict business-data parsing. Source/model evidence checks that order, but it has not yet run on the primary host. The fixed waiting frame uses typed JSON equality, allowing normal CRLF whitespace while rejecting wrong types/fields. Before any native run, original build/source variants were retained when review added explicit immutable dependency binding and this framing test. Lint-only failures and their fixes are separate from native execution; the narrowly annotated exec in the parser test loads two immutable local function definitions, never received data.

Preserve the immutable TASK228 image/build/local audit and this failed coordinator. Next use a new versioned coordinator with the correct callable RPC binding and explicit original-builder/current-driver provenance, reusing the unchanged native image. Do not monkeypatch old transport modules, rewrite old observations, rerun TASK227 or relax its source guards. Primary observations and original worker/pin closure are still required before completing REQ-228. Raw QA sources, build variants and receipts stay ignored; preserve the complete workspace.


## TASK229: primary ordinary Job observations complete

TASK229 / REQ-229 completes the primary-observation part of REQ-228. TASK228's original partial entry and failed-before-RPC artifacts remain historical, unchanged. REQ-227 independent SYSTEM reader acceptance is still pending. No production native source, installer, service, storage schema or client activation changed.

The new coordinator checks the actual legacy transport.connect and transport.rpc callables and binds their signatures before any connection. It hashes the actual module/function source. It imports unchanged TASK228 native/create_source/run_source/validate_remote contracts as an immutable library and never calls the erroneous old remote method. Original build/C++/CMake/image/local/partial evidence hashes and current TASK229 coordinator hash are recorded separately; no old module is monkeypatched, source guard weakened or binary recompiled.

The fresh evidence cohort is task229-job-bb3133f73b. The runtime user directory uses the original approved t228-job prefix with a fresh UUID because that is the byte-exact old script/schema contract. Reported data/paths are not transformed into a new prefix. This is a new invocation, not a replay of the failed TASK228 directory or any TASK227 resource.

Original coordinator3900 exited0 and its log descriptor closed. The approved primary native worker's original identity, image, creation time, stdout EOF, exit0 and owned outer Job were observed before strict result parsing. All 114 interpreter/SDK/image/directory pins then closed with an exact reverse-order trace. Six old snapshots, Windows/Linux at before/after/finally, match. The original raw native RPC log is 1592 bytes. Three coordinator/API/source models and the complete typed outer-receipt model pass; 15 model corruptions and 48 mutations of the actual primary receipt are rejected. Actual counter values agree with raw48-byte native samples.

Primary results reproduce the local count sequence. The parent was already in a Job. Every accounting query succeeded with error0:

| Primary phase | Total | Active | Limit-terminated | Assigned / listed |
| --- | --- | --- | --- | --- |
| initial | 0 | 0 | 0 | 0 / 0 |
| created | 1 | 1 | 0 | 1 / 1 |
| attributes-deleted | 1 | 1 | 0 | 1 / 1 |
| exit-held | 2 | 1 | 0 | 1 / 1 |
| handles-closed | 2 | 1 | 0 | 1 / 1 |

The original child PID was 7272; later PID-list samples showed a different transient member, 2224. Its image and origin remain unconfirmed because no original handle was acquired and no saved-PID process was opened. The final successful PID-list query reported assigned/listed0 after 2 polls. Pipe proof/EOF, original child process/thread exits0, six owned native parent-handle closes and the original native Job close were observed. There are two relevant Jobs here: the probe's native child Job and the approved worker wrapper's outer Job; both reached their recorded result before pins were released.

This supports replacing an unsupported lifetime-singleton assumption with documented group-lifetime checks in a **fresh, separately scoped** reader experiment. Active-process limit1 constrains concurrent membership; the observed different transient member and cumulative total2 do not make the original child exit a complete Job-retirement receipt. Wait the whole original Job, keep object/image pins until known completion, and preserve actual query status/counts. [Microsoft's accounting contract](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information) also includes failed limit associations in cumulative totals; these samples alone do not identify a helper or prove why the original SYSTEM run failed.

These are ordinary event/pipe observations, not SYSTEM DPAPI, same-file nonce equality, a restart, rollback prevention or recovery authority. TASK227's precise accounting value was not recorded. Its service/cohort/PF root/117 protections remain UNKNOWN, with TASK217 UNKNOWN and WFP72289/72296 unchanged. No new experiment may reclaim or clear them by name, PID or later status.

Commands from the repository root: the private versioned coordinator exposes --self-test and --remote at .idea-to-code/continuous-hardening/artifacts/qa_task229_job_primary.py. Remote credentials are supplied only through the approved supervised stdin context, never command arguments or a committed example. The native image and its build entry remain owned by TASK228; no local native run was repeated in TASK229. Preserve both private QA sources, all image/source variants, raw receipts and coordinator logs under the active bundle and build directories; Git checkpoints alone cannot restore them.

Next: design the fresh SYSTEM reader's whole-Job retirement and failure-observation path using this evidence before executing it. Original process/thread completion, current Job membership and business-data validity must remain separate. Add the missing accounting/error evidence before assertions. No independent-reader or full product acceptance is implied by this diagnostic milestone.


## TASK230: independent SYSTEM reader fixture accepted

TASK230 / REQ-230 completes the independent-reader evidence required by REQ-227 in a **new** dedicated fixture. TASK227's failed service/cohort, protected root and 117 protections remain UNKNOWN; this successful run does not retire, adopt or clean them. TASK217 UNKNOWN and WFP72289/72296 are also unchanged. All 19 production native inputs remain byte-exact. This milestone changes QA and documentation only; production owner activation, installer, restart and recovery are still pending.

The new fixture uses MaskProxyStorageProbe230 and a fresh QA230 root under the admitted Program Files capability. It reuses the unchanged native ancestor, descriptor, object, create and identity primitives. The parent SYSTEM writer writes, flushes and validates its exclusive identity file, then retires its data handle while retaining original root/store handles and the original file metadata pin. A separately created suspended child is atomically assigned to the owned Job and inherits only the reduced original store handle and private pipe writer. Before resume, the original process handle establishes SYSTEM identity, enabled exact service SID, image, creation time and initial Job membership. The child opens the existing state only, checks its actual descriptor before current-user DPAPI verification, and returns the expected private nonce through the fixed 96-byte pipe proof. No nonce is included in public logs or outer receipts.

After observing original process/thread completion and exits, the parent closes those original references. It then samples the original Job's accounting and current PID list, capturing success, errors and counters before assertions. Both queries must succeed; ActiveProcesses and assigned/listed membership must all be zero before the private proof and pipe EOF are consumed. The active-process limit remains1, with no breakaway, saved-PID opens, skipped query or forced-empty fallback. TotalProcesses and limit-terminated counts are diagnostics rather than invented lifetime-singleton conditions. Unknown queries, timeouts or uncertain closes preserve the unresolved scope and do not authorize filesystem cleanup.

The fixed private proof is now320 bytes with62 DWORDs and three opaque24-byte identities. Twelve new DWORDs preserve latest accounting/membership results, query attempt counts and whether a different transient member was observed. Query failure is explicit, never zero-usage/empty-Job evidence. The wire parser requires successful final queries and empty membership while permitting legitimate diagnostic totals; the old227 wire and source remain frozen.

The worker also collects bounded original actor output through EOF, waits its original exit and closes its original wrapper Job before strict storage/business parsing. Raw actor bytes are preserved in the new owned user cohort as actor-output.bin. Strict SDK Job closure checks, output/image/RPC caps, approved interpreter/SDK and private ACL/read-pin boundaries are unchanged. Three explicit parser-order fixtures cover malformed JSON, a failed business result and positive collection; they verify the collection order, not native fault recovery.

Actual primary evidence: task230-storage-34648682f7, original coordinator29116 exit0 with its log descriptor closed. The native reader was PID1848 and exited0. Its latest accounting and member-list queries both succeeded with error0 after2 attempts; cumulative total2, active0, limit-terminated0, assigned/listed0. A different transient member was observed; its image/origin remain unconfirmed, and no PID was opened to identify it. Original child process/thread references, four parent-side inherited/pipe references, two child inherited references and the native Job closed; exact96-byte proof, nonce equality and EOF passed before original metadata/root pins were released.

| Actual acceptance | Observed result |
| --- | --- |
| Original root / identity | Two admitted ancestor handles, three distinct newly created objects; written/read/nonce-equal1; ciphertext390 bytes |
| Actual descriptor / data resources | Seven successful native SD checks; three crypto calls and three native frees; two data handles closed |
| Owned object retirement | Three removed and independently absent; original metadata pin/relative DELETE handle consumed once; ancestor handles/SDs/folder allocation retired |
| Original SCM lifecycle | PID1660, natural50 and original start thread0; duplicate1073, one DeleteService, specific absence1060; original references closed |
| Jobs / pins / protections | Three worker Jobs plus one native reader Job complete;117 pins close in exact reverse order; six old Windows/Linux snapshots match |
| Negative evidence | Nine existing models,11 additional query refusals,4 permitted diagnostic-value cases,3 collection-order fixtures; seven actual local role-grammar refusals87;132 mutations of the actual receipt rejected |

The raw native RPC log is2413 bytes. Strict C11/C++20 /W4 /WX static-runtime builds used MSVC14.36.32532 and SDK10.0.22621.0. Lint, automatic formatting and parse checks passed. Before the actual run, a source-only preflight incorrectly assumed that two historical audit records shared one schema; the resulting KeyError occurred before any connection. The correction follows their actual distinct fields. Earlier compiled variants and formatting failures remain archived; no early variant was executed against the service. A generated-script preflight also detected a local text-mode newline transformation; that copy is preserved separately from the byte-exact LF source actually supplied to RPC. These are execution/checking mistakes, not successful native tests or reasons to weaken frozen-source checks.

This is separate-process evidence in one live SYSTEM service run. Current-user DPAPI does not isolate another SYSTEM process by service SID; service SID purpose binding and public entropy do not create that boundary. The experiment does not establish restart/power-loss durability, rollback prevention, hostile same-account isolation, production installation ownership, existing-root admission, operational journal/IPC or safe VPN activation. It does not identify the precise unrecorded accounting result of TASK227 or resolve any old UNKNOWN state.

Reproduction uses the private .idea-to-code/continuous-hardening/artifacts/qa_task230_service_identity.py --self-test and its pinned standalone CMake inputs. The one already-executed --remote context must not be retried or rebound; future experiments need their own scoped source and fresh context. Credentials are supervised stdin only. Preserve all private QA inputs, build variants, source hashes, raw receipts and original coordinator logs in the workspace; the Git checkpoint contains sanitized documentation and ledger, not the ignored acceptance corpus.

Next: inspect the remaining production store integration requirements before selecting the next bounded component. Installer-only fresh bootstrap, existing-only runtime admission, durable operation ownership, IPC, revocation/abnormal-exit recovery and full client acceptance remain work under MB-4. Keep public Windows networking unavailable until its full safety prerequisites are actually verified.


## TASK231: fixed owner-directory acquisition component

TASK231 / REQ-231 adds inactive create-only and existing-only directory acquisition to the existing native storage_root module. The internal fixed leaf is MaskProxyOwner, matching the service name and separating owner data from application binaries. This is an implementation namespace choice, not a new user-facing requirement. The standalone native context now contains20 files; the historical19-source SYSTEM QA/build inputs remain frozen and must not be rerun against changed working sources. The service host and public Windows network gate are unchanged.

create_storage_owner_directory(original_parent, trusted_native_SD) performs one handle-relative NtCreateFile with FILE_CREATE. open_storage_owner_directory(original_parent) performs one FILE_OPEN with no security descriptor. Neither accepts a path/name argument, falls back to FILE_OPEN_IF, adopts a collision, repairs permissions or deletes/retries anything. The original parent must have been acquired with NtCreateFile and remain held. Parent object observation precedes acquisition; create also requires a valid complete native descriptor with a present, non-null, non-defaulted DACL. This mechanical check does not replace the exact SYSTEM/service-SID policy.

The [native API contract](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile) defines relative RootDirectory lookup, failure on existing FILE_CREATE names and failure on missing FILE_OPEN names. The component requests directory/synchronous/no-reparse processing, READ_CONTROL/read-attributes/traverse/synchronize, and read/write sharing without delete sharing. Create additionally requests ADD_FILE for later fixed state-file initialization; open-existing omits it. This smaller mask does not isolate other APIs run by the same principal or itself prohibit every possible creation path. Runtime non-initialization still requires the explicit existing-only control flow and full admission.

StorageDirectoryResult retains the handle, raw status, completion status/information and validation error. Outputs exist before the native call. Only exact success, expected FILE_CREATED/FILE_OPENED and a valid output handle classify as created/opened. Negative native status with no handle is refused; unexpected combinations remain uncertain. No automatic cleanup occurs. The caller must retain the complete result, admit the **actual acquired** object and descriptor with the existing219/218 checks before any child I/O, and retire known references explicitly. Native acquisition alone does not prove reparse/type/ACL admission, installation ownership, a valid receipt or prior-writer retirement.

Actual local tests use a fresh private build-directory fixture with an explicit current-user descriptor, deliberately not the production SYSTEM policy:

| Verification | Actual result |
| --- | --- |
| Parent / descriptor guards | Null/invalid/file parent; null, absent, null-DACL and defaulted-DACL descriptors refuse before acquisition |
| Existing-only / collisions | Missing directory is not initialized; existing directory create refuses; same-name file stays byte-exact KEEP after both operations refuse |
| Original object / sharing | Existing-only open observes the same opaque identity; live directory pins reject a DELETE open with sharing violation32 |
| Concurrent creation | Two original native threads released by one event; exactly one creator, one refusal; both original thread exits0 observed and joined |
| Original parent / pathname trap | Parent renamed and its old name replaced before creation; the product child is created only under the original renamed parent and matches an independent metadata observation |
| Fixture retirement |20 cases pass;15 original handles closed, descriptor freed,11 newly owned files/directories removed and independently absent |

Pinned MSVC14.36.32532 / compiler19.36.32548.0 and SDK10.0.22621.0 built C++20 /W4 /WX static-runtime targets. Automatic formatting/check, configure and build all exited0. The original native coordinator was observed through exit0; seven related CTests passed in0.84 seconds, including service entry, descriptor policy, object, fixed-state create, ancestor, new directory and identity tests. The existing object reparse fixture again explicitly skipped with privilege error1314; no privilege enabling or fallback occurred. The new directory test does not establish a reparse-attack fixture or SYSTEM/ProgramFiles admission. The existing identity test remains current-user/new-instance evidence. Encrypted fixture corpus and full logs remain in the new build tree; this is not installer, restart or power-loss acceptance.

Reproduce from the repository root on the documented Windows toolchain:

```powershell
cmake -S clients/desktop/windows_service -B build/windows-owner-task231 -G "Visual Studio 17 2022" -A x64 -T "v143,version=14.36.32532,host=x64" -DCMAKE_SYSTEM_VERSION=10.0.22621.0
cmake --build build/windows-owner-task231 --config Release -- /nr:false /m:1
ctest --test-dir build/windows-owner-task231 -C Release --output-on-failure
ctest --test-dir build/windows-owner-task231 -C Release -R "^storage_directory$" --output-on-failure -V
```

The four changed native/CMake paths belong to this standalone Windows component; root CMake and Python/Web/desktop package ownership are unchanged. Existing ancestor and identity algorithms were not refactored. No SCM service or actual production directory was created, and no remote test was started. TASK230 remains accepted historical independent-SYSTEM evidence for its exact19-source snapshot. TASK217/227 UNKNOWN,117 old protections, WFP72289/72296 and all raw failure evidence are preserved.

Next: compose actual ancestor admission, exact protected directory/file descriptors and strict installation identity/receipt handling in a fresh bounded scope. New installation and existing-only runtime admission remain separate, with missing/corrupt/conflicting state unavailable rather than initialized or repaired. The installer receipt, operational journal, authenticated IPC, crash/restart recovery and full client behavior are not implemented by this component.


## TASK232: canonical installation-receipt data codec

TASK232 / REQ-232 implements the separate installation-receipt encoding planned in TASK223. It is an inactive, fixed-purpose data codec, not a persistent receipt or installation admission. Existing identity160 and directory/ancestor algorithms are unchanged. The standalone native context is now23 files; historical20-source TASK231 and19-source SYSTEM QA remain separate frozen evidence. No service host or public Windows networking entry was linked or activated.

InstallationReceiptData contains an opaque nonce, canonical service-SID bytes and three distinct same-volume object identities: installation directory, state file and receipt file. The fixed184-byte encoding is:

| Offset | Size | Canonical field |
| --- | --- | --- |
|0|14|ASCII MPOWNERINSTALL purpose |
|14|1|Version1 |
|15|1|Initial-completion data claim1 |
|16|32|Opaque installation nonce |
|48|32|SID revision1/count6/NT authority5/first RID80, remaining service SID bytes |
|80|24|Directory: little-endian64 volume plus opaque16-byte file ID |
|104|24|State file identity in the same encoding |
|128|24|Receipt file identity in the same encoding |
|152|32|SHA256 of exactly the preceding152 bytes |

The size is the exact sum of these fields, not a journal capacity choice. The completed-claim tag describes record data; it does not establish that an initializer actually completed. SID syntax does not authenticate the fixed service. IDs are opaque observations, not cleanup handles or provenance. Zero-valued nonce, volume or file bytes are permitted when the three IDs remain distinct; no invented all-nonzero security rule is imposed.

encode_installation_receipt and decode_installation_receipt return an error without publishing partial caller output. Decode accepts exactly184 bytes and checks purpose/version/claim, native SHA256, canonical SID format and object domains before publishing. IDs are read/written explicitly in little endian; incoming bytes are never cast to SID or native ID structures. The implementation uses existing CryptHashCertificate2/SHA256 and stack values, with no explicit heap, file, handle, DPAPI or permission operation and no custom cryptographic algorithm. The native digest failure branch is source-reviewed; it was not fault-injected.

Actual pinned local evidence: MSVC14.36.32532 / compiler19.36.32548.0, SDK10.0.22621.0, C++20 /W4 /WX static runtime; format/check/configure/build0 and all8 related CTests pass in0.87 seconds. The original coordinator24330 reached observed exit0 and every command log is closed. The codec's5 positive cases,406 decode refusals and21 encode refusals passed. This includes all184 truncated lengths, one extra byte, one low-bit mutation at every encoded byte,37 semantically invalid records with recomputed valid checksums and unchanged caller outputs on rejection. Positive cases include unaligned received bytes and opaque zeros. The independent Python hashlib/struct vector matches the actual native encoder byte-for-byte; its digest is abfb2f774e77a13999b087faf5702c09bd7032a0ffe32059c6d210bf32bdbf26.

One positive counterexample deliberately changes the nonce and recomputes the public checksum; decoding succeeds. This demonstrates that a correct digest is not authentication, trusted initialization, monotonicity, rollback prevention or writer retirement. It must not authorize opening, reclaiming or cleaning objects. No mock crypto, persistent receipt, DPAPI integration or native fault/restart acceptance is claimed by these data tests. Existing native filesystem/identity regressions also passed; the old object reparse fixture still explicitly skips with privilege error1314, without enabling privileges.

Build and related regression commands follow TASK231 with build/windows-owner-task232 as the separate build directory. For the individual new test:

```powershell
ctest --test-dir build/windows-owner-task232 -C Release -R "^storage_receipt$" --output-on-failure -V
```

The independent public fixture and full build/test evidence are preserved in build/task232-plan and build/windows-owner-task232. New source belongs only to the existing standalone Windows storage library/test entry; root CMake, Python/Web/package ownership and existing identity format remain unchanged. TASK217/227 UNKNOWN,117 old protections, WFP72289/72296 and all previous raw failures are retained. No remote test or production directory was created.

Next: implement the dedicated protected receipt-file lifecycle and current-user SYSTEM DPAPI binding, then compose it with actual ancestor/directory/state admission. Bootstrap must create exclusively, commit state before publishing a completed receipt and preserve unknown writes; runtime must open existing only and reject missing/corrupt/mismatched state or receipt. Actual object/SD/service/initializer evidence, writes/flush/readback, partial/crash/retry/replay tests and original writer/Job retirement remain required before any operational journal, recovery or client activation. A parsed184-byte claim alone is insufficient.


## TASK233: protected installation-receipt file component

TASK233 / REQ-233 adds inactive StorageInstallation for the fixed installation receipt file. It uses the unchanged184-byte codec and the existing225 native output/write/flush/readback ownership pattern. StorageIdentity gains only verified_directory() and receipt_data(original_receipt) accessors; its160-byte format, existing DPAPI behavior and original methods are unchanged. The standalone native context is now26 files. Historical23/20/19-source inputs, SYSTEM evidence and all UNKNOWN remain separate and preserved. The production service host/public Windows gate is unchanged.

The file API accepts a live StorageIdentity reference, not arbitrary copyable receipt data. create() requires written_verified identity; open_existing() requires a verified live identity and never initializes a missing receipt. The directory getter reobserves the original directory/state context. receipt_data() additionally observes the original receipt file, rejects state/directory aliases, and derives nonce, SID and three distinct same-volume identities from the verified record/current handles. These are context observations, not service authentication or installer/cleanup authority. The caller must retain the identity and its original directory until receipt close and must separately admit original ancestors/service/initializer and actual218 descriptors.

create/open_existing acquire only. **Before commit/verify the caller must inspect the actual receipt file SD through file()**, matching the existing identity component's admission boundary. The create descriptor must be a complete trusted native allocation with a present non-null/non-defaulted DACL. The class does not accept serialized security descriptors, policy booleans or callbacks. Native file operations use one fixed-leaf FILE_CREATE or FILE_OPEN, synchronous/non-directory/no-reparse processing and exclusive data sharing; no pathname argument, OPEN_IF, truncation, delete or retry exists in the product class.

The protected envelope is distinct from state160:

| Field | Fixed representation |
| --- | --- |
| Plaintext | Canonical184-byte installation receipt |
| DPAPI entropy |120 bytes:16-byte MPOWNERRECEIPT/version1/reserved0 domain,32 SID bytes and three24-byte identities |
| File prefix |16 bytes: MPRECEIPTFILE/version1/two reserved zeros |
| File header | Prefix plus little-endian32 ciphertext length and reserved32 zero,24 bytes total |
| Ciphertext | Actual current-user DPAPI result,1..16384 bytes, exact file EOF |

No new installation nonce or key is generated: the receipt binds the verified identity's nonce. DPAPI uses current-user/UI-forbidden mode, with no LOCAL_MACHINE/prompt or manual OS-key management. Complete native output slots precede calls; success/pointer/allocation and supported lengths are checked separately. Plaintext must decode exactly and equal the current verified identity/object context; BOOL success alone never admits it. Public entropy/digest/SID syntax do not isolate other SYSTEM processes, authenticate a service, establish freshness or prevent rollback.

commit permits one complete write, FlushFileBuffers and strict original-handle readback/unprotect. Partial writes, failed flush/readback and uncertain results retain write_unknown rather than retrying or replacing data. verify reads existing only. Actual thread impersonation is rejected at acquisition and before write/decrypt. Context is rechecked before I/O and before publishing read data; a closed identity cannot supply receipt context. close explicitly frees known native outputs, closes owned file/query-token handles once and wipes owned buffers; unknown outputs/releases stop retirement. It never closes the borrowed identity/directory. A successful resource close does not turn an unknown business commit into success or authorize cleanup/recovery.

Actual local fixture evidence uses a fresh current-user protected directory/SD and real DPAPI, **not** the production SYSTEM/service-SID policy or ProgramFiles installer:

| Verification | Observed result |
| --- | --- |
| Positive I/O | Real exclusive create, full write/flush/readback, new-object reopen and coupled existing-only runtime identity/receipt read |
| Refusals |27: unverified/read-only/closed state, missing receipt, collision/live sharing, malformed envelopes, cross-context copy, repeated data calls and actual acquire/write/read impersonation |
| Native-valid bad plaintext |6 actual successful DPAPI decryptions rejected for wrong nonce/root/SID, bad codec digest and183/185-byte plaintext; each native allocation freed |
| Actual SD checks |28 successful current-user fixture owner/protected-DACL/exact-ACE checks before data operations |
| Receipt resources |14 native crypto calls;12 outputs allocated/freed;26 original receipt/query-token handles closed |
| State resources |9 native crypto calls and9 output frees; original state owners retired explicitly |
| Fixture retirement |37 auxiliary handles and4 original directory handles closed;32 native metadata allocations and6 fixture crypto outputs freed;13 owned objects independently absent |
| Preserved inputs |18 encrypted corpus files; actual baseline ciphertext406 bytes, not a format assumption |

The14 crypto calls include two rejected decryptions that produced no allocation; the12 frees are not evidence of two leaked outputs. Native valid-plaintext refusal cases explicitly require a successful allocated output and its known free. Corpus files and original metadata IDs remain independently checked through controlled corruptions. Tests may replace only their newly owned fixture bytes and preserve each encrypted variant; this is not a product repair/recovery operation.

Pinned MSVC14.36.32532/compiler19.36.32548.0/SDK10.0.22621.0 C++20 /W4 /WX static-runtime build, format/check and all9 related CTests pass. First coordinator29243 exited0 with22 refusals; its inputs, test executable/library, logs and16-input corpus were preserved before review. Review strengthened a read-only-state test so an existing-name collision could not hide a missing pre-native guard, and added repeated-operation/read-impersonation/183-185-byte decrypted-length cases. Reviewed coordinator7799 exited0;9 CTests passed in1.24 seconds with27 refusals. All command/log results are observed/closed. The old object reparse fixture still explicitly skips1314 without privilege enabling. Native write/flush/release failures, key loss and process/system crashes were not injected; no physical durability, SYSTEM reader or production installer acceptance is claimed.

Reproduce with the same pinned standalone configure/build commands using build/windows-owner-task233, then:

```powershell
ctest --test-dir build/windows-owner-task233 -C Release --output-on-failure
ctest --test-dir build/windows-owner-task233 -C Release -R "^storage_installation$" --output-on-failure -V
```

Raw evidence, both corpora and earlier compiled inputs remain under build/task233-plan and build/windows-owner-task233. Root CMake, Python/Web/package ownership, installed source142/SDK96/frozen98 and other protocol/accounting code are unchanged. TASK217/227 UNKNOWN,117 old protections and WFP72289/72296 are not adopted, retried or cleaned. No remote service or production directory was created in this component test.

Next: a fresh versioned actual SYSTEM fixture must combine admitted OS ancestors, protected fixed directory/state/receipt and an independent reader, with original process/thread/whole-Job/SCM lifetime and metadata pins observed through cleanup. Then implement the trusted installer/runtime composition and native faults/replay before journal/IPC/full-client activation. The receipt class alone does not authenticate installation intent, prove original writer death, recover old UNKNOWN or make the product complete.


## TASK234: SYSTEM installation receipt and independent reader fixture

TASK234 / REQ-234 verifies the unchanged current26-source native components together in a **fresh dedicated SYSTEM fixture**. It extends the historical19-source TASK230 evidence; neither old QA nor its accepted records are rebound. No product source or installed package changed. This is controlled component evidence, not a production installer, service restart, operational journal/IPC, hostile same-account isolation or full-client acceptance. TASK217/227 UNKNOWN and their117 old protections, WFP72289/72296 and every earlier failure remain untouched.

The new MaskProxyStorageProbe234 service obtains the actual224 original OS ancestor capability: the physical volume root and C:/Program Files, including native descriptor/object admission. It exclusively creates a fresh MaskProxyQA234 UUID anchor and validates its actual218 descriptor/219 object. The unchanged231 primitive then creates fixed MaskProxyOwner under that protected anchor. This extra isolated QA level is explicit; it does not establish production fixed-root installation authorization. Both directories are SYSTEM-owned with protected exact SYSTEM/service-SID full-access DACLs, not user-profile fallback.

Within the held original store directory, the parent creates state with225, admits its actual descriptor, commits real SYSTEM current-user DPAPI/write/flush/readback, then creates the233 installation file from the verified live identity. Its actual descriptor is admitted **before** commit. The184-byte receipt binds the verified state nonce/SID and current directory/state/receipt identities. No public claim or SID prefix is used as authentication, and the nonce is never logged. The parent retains separate original metadata opens for store/state/receipt, closes the receipt data owner before its borrowed identity, and keeps original root/metadata pins throughout the independent read.

The independently created suspended child is atomically assigned to the original owned Job and inherits only a reduced original store handle and private pipe writer. Original process/token/image/birth/initial PID-list evidence precedes resume. It proves actual SYSTEM and enabled exact service SID, opens state and receipt existing-only, admits both actual218 descriptors before verify, checks both DPAPI records/current contexts and matching nonce, then explicitly closes receipt before identity, native outputs, directory and self-token. The fixed96-byte private message version2 carries the nonce only through the private pipe, plus both ciphertext lengths and two-file resource facts.

The parent observes original process/thread exits, closes their references, then samples the original whole Job with query success/errors/counts recorded before assertions. Accounting active0 and successful assigned/listed0 are both required before reading the exact private proof/EOF. Latest results used2 accounting and2 membership queries, all final success/error0: cumulative total2, active0, limit-terminated0, assigned/listed0. A different transient member was observed; its image/origin remains unconfirmed and no saved PID was opened. Original child PID1916 exited0; its process/thread, four parent inherited/pipe references, two child inherited references and owned Job retired.

Cleanup respects the231 directory handle's lack of DELETE access and delete sharing. A SYSTEM DELETE open while the original directory pin is live actually refused with sharing violation32. The separately opened store metadata pin permits all sharing and remains live while the original no-delete-share open is closed **only after** child/whole-Job/proof completion and both data files are removed. A new DELETE handle is acquired relative to the still-held original private anchor, checked against the live original metadata and current exact SD/object, and consumed once. This combines original exclusive creation, trusted parent capability, retained original metadata, current descriptor/identity and known writer retirement; neither a name nor a saved file ID alone authorizes deletion. Controlled cleanup removes only the four newly created fixture objects, never a historical or foreign root.

Actual primary evidence is task234-storage-8b1407a9d6. Original coordinator22488 exited0 and its log descriptor closed; raw native RPC log is2461 bytes.

| Actual acceptance | Observed result |
| --- | --- |
| Native data | State written/read1 and receipt written/read1; private nonce/context equality1; receipt plaintext184; actual ciphertexts state390 / receipt406 bytes |
| DPAPI resources | Six actual protect/unprotect calls and six allocated-output frees across parent/child; four data handles closed; receipt contributes three calls/frees and two data handles |
| Object descriptors | Nine parent protected-object SD checks and two child checks; two actual OS-ancestor SD admissions/frees recorded separately |
| Ownership / metadata | Two new directories and two files; three original metadata pins closed; three DELETE handles consumed/closed; four objects independently absent; no-delete original store open retired after writer/proof completion |
| Restricted actor |12 actual path access attempts, four each against store/state/installation, all denied5; token/revert/owned-handle checks pass |
| Original service | PID1488 naturally exits50, original start thread0, duplicate create1073, one DeleteService and specific absence1060; original references closed |
| Coordinator boundary | Three worker Jobs plus one native reader Job complete before117 reverse-order pins; six Windows/Linux before/after/finally snapshots match |
| Negative proof | Nine models,20 additional query/cipher/phase negatives, five permitted diagnostic variants, seven actual local malformed-role refusals87;166 mutations of the actual primary receipt rejected |

The12 access denials are path denials; they do not independently identify which ancestor/leaf ACE refused access. Exact actual native SD checks separately establish the descriptor policy. The public400-byte proof version2 contains76 DWORDs and four opaque24-byte identities at offset304, including receipt counters and store-pin transition facts. Strict models and actual-receipt mutations require complete known cleanup/Job/pin/context evidence; query failure never means zero/empty, cumulative process total is diagnostic, and actual ciphertext lengths are bounded observations rather than fixed390/406 format assumptions.

Strict pinned MSVC14.36.32532/SDK10.0.22621.0 C11/C++20 static-runtime /W4 /WX build, automatic format, lint and source parsing pass. The first pre-native compilation failed on generated path escaping and an explicit SID-alignment padding warning; the source/image fragments and logs remain in their original build directory. Fixed raw string literals and naturally aligned SID unions resolve those errors without warning suppression or changed bounds. A model initially banned the word MaskProxyOwner everywhere and thus rejected the intended fixed directory name; it now binds the constant new service name and every SCM name argument, with negative old-name fixtures. An exact initializer-text preflight check was corrected to match the already static zero-initialized Owner; no ownership code was weakened. All failed build/model inputs and later successful variants are retained. No remote attempt was retried or source guard relaxed.

The seven new QA/controller inputs and all current26 product inputs are frozen by the accepted build/audit hashes; original142/SDK96/frozen98/history, approved interpreter/private ACL/read handles, RPC/output/image caps and256MiB reserve remain unchanged. No SDK copy, reboot, backup-host bypass, ordinary PATH/old-runtime fallback, production root or network activation occurred. SYSTEM DPAPI is shared across SYSTEM processes; service SID entropy is public context binding, not separate-user isolation or rollback protection. Flush/readback and separate-process reading do not prove service crash/restart, key loss, physical power loss or durable recovery authority.

The private .idea-to-code/continuous-hardening/artifacts/qa_task234_service_installation.py exposes --self-test and its standalone pinned native build. Its already executed --remote context cannot be retried/rebound; future native activity requires a new scoped context. Remote credentials are supervised stdin only. Preserve the complete bundle/build workspace, including all source variants, raw receipts, original logs and earlier encrypted corpora; Git checkpoints alone do not restore ignored evidence.

Next: implement the trusted production installer/runtime store composition, including explicit fresh initialization authorization, existing-only admission and failure/unknown boundaries. Then verify commit/flush/release faults, crash/replay/old-writer retirement, authenticated IPC and operational journal before full networking/device/client activation. This successful fixture does not close the complete product requirements or clear old UNKNOWN.

TASK235 defines the source/design-only [installer and runtime admission contract](windows-owner-installation.md): separate trusted fresh initialization and existing-only runtime, legacy namespace exclusion, and explicit unverified MSI/start/failure gates. No product source or host activation.

TASK236 adds inactive [existing-only coupled runtime admission](windows-owner-installation.md#task236-inactive-existing-only-runtime-reader): private state/receipt owners and actual descriptor-before-data checks,12 local native refusals and10 related CTests pass. Native29;positive SYSTEM fixture and production service/installer remain pending. Historical inputs/UNKNOWN unchanged.

TASK237 accepts a fresh [SYSTEM existing-only runtime reader fixture](windows-owner-installation.md#task237-system-existing-only-reader-fixture): actual private3SD/2decrypt proof,original wholeJob/SCM/metadata cleanup/117pins/6guards,170actual receipt corruptions refused. Native29 with preserved8192SD bound;installer/crash/production/fullclient remain pending,old234/UNKNOWN retained.

TASK238 accepts a test-only [actual read-only MSI session context](windows-owner-installation.md#task238-actual-read-only-msi-session-context): three actual SYSTEM immediate/deferred/commit receipts, original client resources closed, unchanged store/Job/SCM cleanup,118pins/6guards and234 actual receipt mutations refused. Product29 unchanged; shared MSI hosts unowned. This does not authorize initialization or establish production installer/rollback/crash recovery. Full backlog and old UNKNOWN remain.

TASK239 adds an inactive [native deferred-session prerequisite](windows-owner-installation.md#task239-native-deferred-session-prerequisite): actual borrowed MSI query and SYSTEM/no-impersonation checks with explicit token lifetime; separate from host/storage and initialization authority. All 11 native CTests pass, including actual invalid/non-session handle refusals. Positive SYSTEM integration and trusted package/service/image/root composition remain pending; old contexts and UNKNOWN preserved.

TASK240 accepts the [actual SYSTEM deferred-session component](windows-owner-installation.md#task240-actual-system-deferred-session-component): exact product guard admits deferred and closes one token, refuses immediate/commit with the same marker and no token; original graph/118pins/6guards pass,258 actual receipt mutations refuse. Product32 unchanged. Trusted initialization authority, production service/image/root and recovery remain pending; old UNKNOWN preserved.

TASK241 adds [read-only original service inspection](windows-owner-installation.md#task241-read-only-original-service-inspection): bounded actual SCM query ordering, disabled LocalSystem configuration and service-specific DACL policy;29 config/21 native SD cases/3 actual invalid or non-service query refusals,12 CTests pass. No service creation or borrowed-handle close. Actual fresh-service positive and trusted initializer composition remain pending; native35 with old32 archived,UNKNOWN preserved.

TASK242 is [partial before remote activity](windows-owner-installation.md#task242-partial-coordinator-failed-before-remote-activity): original30904 exits1/logclosed on missing frozen transport at entry line9, before connection/RPC/cohort/native actions. Local strictbuild/7models/90generated negatives/7argv refusals pass; product35 unchanged. Actual service/SD positive remains unexecuted,zero guards is not six-map acceptance. Preserve failed driver/build/partial receipt; next use a new versioned driver with exact preparation preflight.

TASK243 is [partial with native failure body unavailable](windows-owner-installation.md#task243-partial-native-failure-body-was-not-preserved): preparation repaired/11 models pass; actual26176 exits1/logclosed,native1712 exits1/136 bytes omitted before normal-exit gate,forced Job drained/closed but SCM receipts unknown,0of114 pin closes/four guards match. Separate readonly17516 sees current1060 and closes2 own refs; it does not clear historical UNKNOWN. Preserve fixed service242/context; next validate failure capture with no SCM activity,strict SDK predicate unchanged.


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

TASK245 accepts the [fixed failure observer](windows-owner-installation.md#task245-actual-fixed-failure-observer-accepted): original coordinator29460exit0, three original Jobs/logs preserve success0/failure1/malformed0 before interpretation;114 pins/six guards and85 actual receipt mutations pass. SDK/product35 unchanged. This is fixture-only failure capture, not external cleanup or recovery authority; REQ242 service acceptance and production work remain open, all old UNKNOWN preserved.

TASK246 is [partial: strict query positives but retirement probe refusal](windows-owner-installation.md#task246-partial-strict-query-positives-retirement-probe-refused): actual eight SD/query/conflict observations complete, original Delete/service close recorded, phase6/183 cannot distinguish named-reference close from explicit conflict. All3671 raw bytes retained; original coordinator29368exit1/logclosed, forced Kernel Job closed,0of114 pins/four maps. Preserve new246 UNKNOWN and all old protection; REQ242 full lifetime acceptance and production work remain open.

TASK247 is [partial: native service retired, generated validator import missing](windows-owner-installation.md#task247-partial-native-service-retired-generated-validator-lacked-import): all8 strict queries/conflicts and original Delete/service/manager/2SD/query-reference/1060 lifetime pass; native0/normalJob/log closed. Missing struct import then fails outer worker:0of114pins/four guards, original coordinator10644exit1/logclosed. Preserve new outer-root UNKNOWN and old246service UNKNOWN; REQ242 end-to-end and production work remain open.

TASK248 accepts the [whole original service inspection fixture](windows-owner-installation.md#task248-whole-original-service-inspection-fixture-accepted): four local models/actual-import-only oldfailure-newpass/123 negatives; original coordinator7056exit0/logclosed, exact8SD-query-conflict results/SCM1060+all original closes/normalJob-log before114pins/sixguards,159 actual receipt mutations refuse. Native bytes/product35 unchanged. Production authority/composition/recovery/fullclients remain open; all old UNKNOWN preserved.

TASK249 adds the [inactive original image reader](windows-owner-installation.md#task249-inactive-original-installation-image-reader): fixed existing leaf/original read HANDLE, bounded SHA256/IDs/explicit close; strict39-source build/13CTest and18 actual file cases pass, actual built-host CMake hash agrees. New reparse1314 is explicitly skipped, old219 skip remains. Old35 inputs archived/other34 unchanged/source142-SDK96-package98 exact. Parent/actualSD/package authority and production composition/recovery/fullclients remain open; host unlinked and old UNKNOWN untouched.

TASK250 adds the [file-aware image object security gate](windows-owner-installation.md#task250-file-aware-image-object-security-gate): actual directory/file SD checks precede image open/hash; explicit native descriptor owners preserve inherited markers and once-only release. Strict42-source build/14CTest,71 SD models/two actual query pairs/nine refusals/four query frees/four fixture HANDLE closes pass; actual10928-byte descriptor refuses. Four failures preserved and1314 skips remain explicit. SYSTEM positive, full ancestors/package/initializer authority and recovery/fullclients remain open; host/old UNKNOWN unchanged.

TASK251 accepts the [actual SYSTEM image-object fixture](windows-owner-installation.md#task251-actual-system-protected-image-object-gate): eight exact249250 cases,14 restricted denials including two held-parent relative image attempts,12 descriptor frees/5 image closes/24 QA HANDLE closes/16 removals,original SCM/Job before117pins/six old maps. Strict build/local12 tests/172 actual receipt negatives and raw3481-byte exact download pass; original3412exit0/log closed. Import-only31052failure and local failures preserved. Native42/142/SDK96/pkg98 unchanged; production ancestor/release/package/initializer composition and fault/crash/fullclients remain open.

TASK252 adds the [original OS image ancestor capability](windows-owner-installation.md#task252-original-os-image-ancestor-capability): inspect-only OS chain/fixedMaskProxy image/SD-before-content/original-name-bound command and child-before-parent close. Strict45/15CTest,37format+2native refusals,13QA and actualSYSTEM4root+8image/14deny/252actualreceipt negatives pass. Fixedfresh file/dir original-ID cleanup+absence2 before117pins/six old maps; original11096exit0/log closed/raw4121bytes3writes exact. Old42 snapshot41unchanged/142SDK96pkg98/UNKNOWN preserved. Release/package/service fresh-state authority/fault/crash/IPC/fullclients remain open.

TASK252 workflow chronology correction (F-252-2): D2523 design clarification advanced plan1232 to1233, but the task gate was not refreshed before subsequent QA/docs edits. Closeout correctly rejected the stale role record. Original gates, tests, sources and logs remain timestamped as executed; no retrospective gate approval is claimed. Current Planner/READY/display/lease/pre-edit are now refreshed at revision1233. Same-agent source/receipt review reconfirms the unchanged native45 and original actual11096 evidence; this correction adds documentation only and does not rerun or rebind the native cohort. See the ledger for both the gap and corrected closeout.

TASK253 adds the [canonical release-binding data codec](windows-owner-installation.md#task253-canonical-installation-release-binding): separate352-byte payload embeds unchanged184receipt plus original release/image IDs/hash/size; no persistence/authentication. Independent Python vector,7 positives/763decode refusals (57valid-rehashed semantics)/24encode refusals/unaligned unchanged outputs and strict48/16CTest pass. Old45archive44unchanged/142SDK96pkg98/UNKNOWN preserved. ProtectedSYSTEMfile, trustedinitializer/runtime binding and fault/crash/fullclients remain pending.

TASK254 stages the [protected release-file component/local checkpoint](windows-owner-installation.md#task254-protected-release-file-local-component-checkpoint): live typed writer/reader parents, actualSYSTEM/noThread and strictSD-beforeIO, fixed exclusivecreate/existingread/SystemDPAPI/224entropy352payload/oncewrite-flush-readback, separate business/nativeclose facts. Strict51/17CTest and4actuallocalguard cases/3product+1controltokensclosed/restore/zero file-crypto pass. ActualSYSTEMpersistence/corruption/concurrency/reopen/faults remain unverified255. First failed/second passing/third final contexts retained; old48archive47unchanged/142SDK96pkg98/UNKNOWN unchanged. No host/initializer activation.

TASK255 accepts [actual SYSTEM protected release write/read](windows-owner-installation.md#task255-actual-system-protected-release-write-and-read) for frozen51: live-parent create/commit/flush/readback, existing reader/full image match, held183/32 collisions, closed-parent13 and independent original child. Original coordinator2864exit0/logclosed,4729 raw bytes/3writes,318actual-receipt mutations rejected,117pins/6old maps and own release/image absence verified. Two oversized QA builds preserved; third245760bytes/O1QA-only retains original caps. This is component acceptance only; corruption/strictSD/release-isolation/threaded/fault/rollback/crash/initializer/fullclients remain256+. OldUNKNOWN and source142/SDK96/pkg98 unchanged.

TASK256 is [partial: native release damage and resume boundary](windows-owner-installation.md#task256-partial-native-release-damage-experiment-and-resume-boundary). Local13models/437negative checks/strict251904-byte QA build pass; actual15inputs/14completed, case14product5-knownclose-unchanged then SDrestore verification fails13 without enough per-SD evidence. OS23184exit1/logclosed; readonly10848exit0/logclosed downloadsfailed1704,ready/doneabsent. Zero117pins closed; new service/root/fixedProgramFilesMaskProxy UNKNOWN retained. Fullraw7289=waiting20+collector7269, no lostbytes; oldbefore-finallyguards and frozen51/142SDK96pkg98/history255 exact. User requests pause after current partial checkpoint; next session must read ledger and failure-review, preserve all raw evidence/UNKNOWN, diagnose SD evidence gap before controlledrepair. Backup10.20.30.10 has historicalTASK78/79/153 evidence to audit before current reuse; no rebind/adopt/cleanup. No fullpersistence/product acceptance.
