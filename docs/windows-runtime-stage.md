# 创建式批准运行时暂存组件

> TASK192 extends current SDK85 with phased child retirement; native acceptance is pending.
> TASK185/186/189 historical source/native results below retain their original scope.


TASK185 / REQ185 新增 windows_runtime_stage.RuntimeStage(source_root,parent_root)。
工作SDK84/source111，最新已验收安装仍为[dev21 SDK81](desktop-package-dev21.md)；
没有修改旧包83输入或重新打包。此前[真实私有副本实验](windows-owned-runtime-paths.md)
证明复制方案可行，本次26项产品测试和3项QA模型是新组件的源码验收，原生组件
normal/abort及新版安装仍待执行，不能将旧QA实测冒充本组件已原生通过。

## 固定创建范围

只支持Windows64、原始精确类和主线程/单Python线程。两个输入必须是原始str，
规范本地Windows绝对路径、有效Unicode、最多512字符及每组件最多255 UTF16单位；
源与专用暂存父目录不得相同或互为祖先。词法检查在目标探测前，不接受调用者
manifest、目标名、命令、句柄或清理回调。线程检查不证明不存在任意原生线程，
唯一私有路径也不是恶意同账号/管理员沙箱。

两个路径还必须严格位于实际token profile下且不能等于profile根。先登记原始
WindowsSecurity(with_profile=True)对象并核对两个范围，之后才允许目标路径探测或
源祖先/父目录打开；没有调用者传入的profile。测试明确替换这个原生profile对象。

一个进程强引用注册表在资源初始化前保存原对象；活动或未知对象存在时拒绝新建。
父目录必须已存在且私有，固定原始源祖先/父目录读句柄；有界枚举32个条目，
已有32项即拒绝，包括外部条目，绝不删除它们。内部生成随机名称，原子创建
全新私有目录并固定其原始读句柄，然后才写文件；冲突/创建不确定不换名重试。

源由原ApprovedRuntime和代码批准的六文件清单校验。每个目标只用xb创建，
原读写对象在中断延迟区登记，65536字节分块，核对精确长度/SHA256/完整写入、
flush/fsync及私有文件检查；不硬链接、重命名、覆盖或回退旧目录。总量最多64MiB，
起始空闲至少256MiB加预计字节，每次读取仍核对256MiB空闲。这是观察而非内核
预留；同步文件/Win32调用没有通用强制取消时限，也没有目录崩溃持久性保证。
最终副本再次由原ApprovedRuntime批准并保留原读句柄。

## 原始资源与关闭

活对象只提供root/executable/version/sha256观察和retain_windows_child原始关联。
关联复用既有严格ApprovedRuntime检查，先存原始挂起child/channel，再通过原始
进程句柄核对其确切暂存可执行路径；身份核对失败仍保留原关联供关闭，观察入口
转为拒绝。没有通用启动器或过滤API，路径观察不授予任意执行/恢复权限。

关闭顺序为原扫描/读写流、目标Approval（内部先关闭已关联child/channel再关闭
目标文件读句柄）、源Approval、目标根及祖先/父目录读句柄。对象均在初始化前
登记；部分构造失败也保持原引用。关闭操作必须取得明确结果；未知流/上下文/
句柄关闭使本对象终态拒绝，保留原owner和首个错误，不再次尝试原句柄。已明确
closed的整体close幂等。首次失败与清理失败分别保留，固定英文错误不回显路径。

构造失败还通过既有_security_ready纯进程资源注册表检查嵌套安全分配状态。
若未知，原stage/首错及全部依赖保持，拒绝关闭/再次创建，不重试其他安全对象，
也不把组件标作closed；既有安全资源注册表继续保留原分配者。

没有delete/recover/adopt接口，失败或退役文件继续保留。专用父目录32项容量用尽
会拒绝新增，不能声称无限重连或生产清理已实现。未来清理须有新的持久归属/
原始写入者退役和确切文件对象证据，不能凭目录名、路径或以前的AppID认领。
Windows正式connect/recover仍受[原策略检查](windows-controller-policy-gate.md)约束。

## 实际执行的源码检查

仓库Python3.13运行：

- python clients/desktop/test_windows_runtime_stage.py：26项，无跳过。
- python .idea-to-code/continuous-hardening/artifacts/qa_task185_runtime_stage.py：
  再实际执行产品26项加QA3项，29项/无跳过，来源保持。
- python scripts/check_entry_test.py：5项。
- python scripts/build_desktop_test.py：11项。

产品测试明确替换原生Approval/ACL/Pin/身份和正例文件路径环境，使用新自有微型
文件实测复制/hash/短写/同步失败/容量/空间及关闭流程。真实Windows词法另用
PureWindowsPath独立正反例测试；夹具允许在POSIX使用本机路径，产品仍只支持
Windows。WinDLL/Popen陷阱每项结束断言调用0；不把构造器捕获陷阱后返回错误当作
零效果。当前实际运行主机是Windows；没有据此宣称Linux执行已通过。

覆盖错误平台/类型/子类/相对/UNC/Unicode/超长/重叠路径、31/32容量、已有目标
保留、原始资源先登记、源短长/错误哈希、磁盘初始/中途拒绝、短写/fsync失败、
写流/扫描器/Pin/Approval关闭未知且不重试、强引用阻止GC/后续创建、构造和复制
中取消、首错与清理错并存、正常和身份失败的原child关联/先关闭顺序。模型中的
未知流底层仅是自有微型文件，测试清理只释放其真实后端，不重试产品close。

QA还检查固定API没有清理/通用执行能力、两根脚本各一次精确调用和重复/额外
调用拒绝，以及source111/工作SDK84/旧包83/历史构建副本及归档原字节。根PS保持
CRLF，check.sh保持LF；Ruff检查/格式和PS/Bash语法通过。没有完整根套件、CI、
新组件原生验收、包安装、过滤、TPM/设备/计费或完整VPN验收。

最初测试夹具只适配Windows；复核根Linux入口后，把纯Windows词法检查和主机
文件夹具分开，并补真正词法正反例。没有放开产品平台检查、旧冻结模块或门禁。

## 审核修正和初版保留

初版23项模型通过后，源码复核发现源祖先Pin可能早于源token-profile范围拒绝，
因此刷新REQ185/设计/READY，将两路径真实账号范围检查提前，并补嵌套安全未知
保留及原profile对象先登记反例。新组件当时没有真实原生运行，这不是测试机权限
事故。最终为26项产品/3项QA；没有修改旧SDK或放松权限。
初版task185-runtime-stage-audit.json SHA256
3a40b9fc6d61ffa89eababd602f178c149a18c57af02fc188e9eb0c70b0bccf8，
build/task185-stage-models-0xrs7jbf及复制源码保持原字节，属于profile修正前的初版，
不是最终验收。新v2来源检查仅允许新模块/测试相对初版111发生改变，根调用不变。

## 来源和后续

artifacts前缀为.idea-to-code/continuous-hardening/artifacts/，原始材料被忽略，
本地Git不是其异地备份：

- 模块SHA256 a753e5adb34b2cf6478593a1ca8e72525970aae03d31993f328d66145d8fdc3a。
- 测试SHA256 214a979b289fd8c096f4edb314c1c2e9f3bb1536e2045cf3ea2d2305b554c01f。
- qa_task185_runtime_stage.py SHA256
  0761dbcab6d0e37b7445b76568e38c5d949a95d8e574cd86e0b2bdefbb56bd90。
- task185-runtime-stage-audit-v2.json SHA256
  a20a7dcfb6f063e57c038de16639f607ecbf2fd882dc6df738aaba000f0c694d。
- build/task185-stage-models-jz1dewnj保存原始测试输出及实际QA/模块/测试副本；
  最终复核入口build/task185-final-check.py。

继续实际Windows新组件正常/挂起中止、原始身份/child/channel及句柄释放验收，
随后持久目标归属、过滤执行器/日志和控制器生命周期。正式网络、崩溃/重启、
地址/路由/DNS与设备切换仍未完成；版本/批准哈希不是实时漏洞清查。

## TASK192: phased original-child retirement

Working SDK85/source120 now extends RuntimeStage with retire_windows_child() and
readonly windows_child_retired. This changes the current Stage module and its
test only; installed dev22/SDK84 and copied package86 remain historical and exact.
The native TASK186/189 results above cover the earlier API. Native acceptance of
the new phase is a separate next task.

The existing close path combines core/channel retirement and runtime pin release.
A future filter owner needs the order original core -> original policy closure/
independent absence -> private target pins. Removing policy while a core still
forwards, or releasing path pins while a filter may still match, is unsafe.
This extension expresses the first phase; it does not implement the policy barrier.

The Stage captures the exact original child/channel pair immediately after
ApprovedRuntime affiliation and before image observation. It accepts one
affiliation only. retire_windows_child has no caller parameters, callbacks,
handles, saved records or boolean permissions. It checks exact resource types,
original Approval pending aliases, child approval owner/message pipe and channel
owner. A preexisting uncertain child/channel close is not retried.

The attempt is consumed before native uncertainty. The original child is closed
once unless already positively closed; closed/exit_confirmed/job_drained must
each be typed true before the original channel is closed. The channel must be
typed closed. Only then are the Approval pending aliases cleared. The Stage
keeps strong references to the originals, while source/target Approval contexts
and all ancestor/runtime pins stay open. Root/executable/version/hash observations
remain available after a successful phase; no new child can be affiliated.

| Stage state | Partial retirement | Final close |
| --- | --- | --- |
| No affiliated pair | Refuses before consuming attempt | Ordinary cleanup allowed |
| Original pair live | One original child then channel attempt; pins held | Existing ordinary path remains available |
| Pair known retired | Idempotent after exact state recheck | Rechecks original state before any pin release |
| Partial attempt uncertain | Refuses, retains first error/pair/pins/registry | Refuses without retrying original resources |
| Stage closed | Observations refuse | Idempotent known close |

windows_child_retired is data, never evidence that a WFP engine closed or that a
policy can be removed. The future integrating owner must keep the Stage private,
confirm its original policy closure/absence, then perform final Stage.close.
This component has no policy callback, native filtering API, cleanup-by-PID/key,
recovery authority or public Windows connect/recover bypass.

39 product tests and3 source models pass with no skips. All26 existing test
methods/assertions are AST-identical; the copy/path/space/constructor rules and
unrelated Stage methods remain unchanged. New cases cover child/channel ordering,
an explicit synthetic policy marker before final pins, already closed originals,
idempotence, no reaffiliation, missing pair, exact subclass refusal, uncertain
child/channel close, typed drained refusal, prior uncertain close, interruption,
first-error retention, strong GC retention and known-state drift before pins.
Native Approval/ACL/pins/child/channel are explicit fakes with real owned tiny
file copies; WinDLL/Popen effects remain0. This is not native lifecycle acceptance.

The original coordinator and owned product process return0, with executed code/
base sources/log in the stage recorded by task192-stage-retirement-audit.json.
Builder11/entry5 and Ruff check/format pass. Other83 old SDK files, the new UDP
journal, root scripts and metadata are unchanged; copied86 and all historical
archives remain exact. Source120 keeps its key/count boundary with two explicit
new hashes. Old current-root guards intentionally refuse the advance and are
not rewritten. All roles use same-agent evidence.

Native phased Stage verification, original policy/worker integration, installed85,
retention/target cleanup/recovery, controller/routes/DNS/device switching and full
VPN remain pending. No actual WFP, local169 native execution, reboot, old cleanup
or publication occurs in this task.

Immutable provenance:

- qa_task192_stage_retirement.py: SHA256 5a18831f82cfebf41fa33447cb32e15c9011908b53f13e9d12632682d28d62a4
- task192-stage-retirement-audit.json: SHA256 a62a2d7bfc33d58bbd78a3d6b0e8c92afc8436142eeaeb66a53732f36fd98258
- Stage module: SHA256 d8de41219853bc1dce5866a72878fb6bc5bce82eb429ecaa7dbb2465db0b3db4
- Stage tests: SHA256 b8d843818afc76e0411c9825dc8f7108501cebf6a31cb3267b6f7b4a6573903f
