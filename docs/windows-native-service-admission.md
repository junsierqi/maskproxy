# Windows 原生服务入口验收：部分结果与未知状态

TASK-217 / REQ-217 / MB-4，fixture-only / source-only，**本项未通过完整验收**。
使用 TASK216 的独立重启后上下文，实际执行未修改的
[TASK215 服务宿主](windows-service-entry.md)。没有产品网络执行、WFP 写入、
持久恢复或公开 Windows CLI 激活。其余产品需求继续以主账本为准。

## 实际结果

原协调器12588退出1，日志已关闭；队列 task217-service-c31603a407 保留原执行源码、
RPC 字符串、诊断和保护文件观察。三项按顺序执行，父监督核对每项完整清理回执后
才发下一项确认，不允许失败后自动继续创建服务。

| 场景 | 实际观察 | 验收结论 |
| --- | --- | --- |
| LocalSystem，启用固定服务 SID | 启动成功；原进程退出50；SCM 1066/50；从未 RUNNING | 本场景通过 |
| LocalSystem，不配置服务 SID | 启动成功；原进程退出5；SCM 1066/5；从未 RUNNING | 本场景通过 |
| 启用 SID，额外 ServiceMain 参数 | 未取得完整原生回执；后续只读观察 STOPPED、1066/87、PID 提示0 | UNKNOWN，不能按退出码87补算通过 |

前两项都通过独占 CreateService 原句柄创建临时 demand-start OWN_PROCESS 服务，
只修改本次新对象的服务 SID 配置。重复 CreateService 均返回1073，原配置未变。
独立核对启动期间活进程原 HANDLE 的固定镜像、创建时间范围、LocalSystem TokenUser、
服务 SID 分组及启用状态，随后在同一句柄上等待退出，原启动线程退出0。
删除前再次核对配置、SID 和完整 owner/group/DACL 字节相等；各消费一次原 DeleteService、
关闭原 SC_HANDLE，并直接观察该确切服务名返回1060。没有通过名称重新接管服务。
前两项各自的进程、线程、SCM 和查询句柄关闭回执完整，未强制终止服务进程。

这些是受控 LocalSystem 夹具中的原始句柄证据，不是抵抗其他 SYSTEM、管理员或内核
的安全证明。测试没有验证普通用户权限隔离、服务镜像目录 ACL、IPC 或恢复能力。

## 第三项失败和保留边界

第三项在15秒父帧期限内没有返回完整回执。原 actor 的活进程捕获也使用15秒期限；
两个期限重合，父监督可能在 actor 输出有界失败之前结束等待。这是本轮协调器设计
缺口，不能断言第三项内部具体失败位置，也不能把后续 STOPPED 观察当作原进程退役。
短生命周期进程可能错过活句柄捕获；不能为通过实验而让宿主虚报 RUNNING、延长
产品寿命、降低身份断言或从保存的 PID 恢复权限。

原 finally 已取得前置只读观察器 Job 退出0、关闭、排空和关闭前为空的回执。
actor 原 Job 已终止、排空、关闭，但关闭前非空，原自然退出码未知。由 SCM 创建的
服务进程不属于该 actor Job；终止 actor 不能证明服务进程、其启动线程或全部服务
句柄已安全退役。第三项未取得 DeleteService/具体名称缺失回执，**服务保留 UNKNOWN**。
117个保护引用在原监督中未显式关闭，关闭记录为空；监督进程结束不能补造安全释放
回执。没有完成后置完整旧策略/SD 观察，因此整轮生命周期不通过。

独立只读诊断协调器27236退出0、日志已关闭，新打开的两个只读 SCM 查询句柄均一次
关闭。观察到服务仍存在、SID 类型1、LocalSystem、demand-start、镜像为本次私有路径，
SCM 状态 STOPPED、服务专用错误87、PID 提示0。该查询不打开服务进程、不停止或删除
服务，不赋予旧对象清理权；没有按名称、旧 PID 或当前配置重新认领。
备用机没有被用于绕过该失败或重新执行相同验收。

本轮前置/异常 finally 的 Windows92项和 Linux41项保护文件共4张图匹配旧基线；
只读诊断后再取得两张相同图，共6次观察。前置原生观察器完整核对72289/72296
原策略及保护安全描述符，engine-closed、EOF、原进程退出0；无 Add/Delete/Set。
旧规则、旧日志和全部历史 UNKNOWN 保留，既不重新认领也不清理。

## 可复核来源与检查

原始材料位于被忽略的 .idea-to-code/continuous-hardening/artifacts/：

- task217-service-actor.c：固定三个场景的有界原生测试程序。
- task217-service-build.json：固定编译器/SDK、完整构建命令、导入和冻结来源。
- qa_task217_native_service.py：严格回执和顺序监督；不是安装器或生产控制器。
- task217-service-audit.json：accepted=false 的部分结果，包含原失败及独立只读诊断。
- task217-service-c31603a407/：实际执行副本与输出，不能仅靠 Git 恢复。

服务宿主105984字节，SHA256
e3a7a151bb373ce8b1a232aedd2acac0c98835e5688803bb1b42b747a516c239。
原生测试程序161280字节，SHA256
d2b8838ad2ca9641c167077596aa324ddbfcbfa8a714ef961d837bd1b0f5ecbf。
C 来源 SHA256 6bc403f1fa1579366473bab7e3e954293191403a79b4139e9eafda66125e77d9。
实际执行协调器 SHA256 065fd199969d66b9c1c280afc7a823e0acff135f0b46ee6aa5257490b61e314c。
运行结束后仅修正本地 lint 写法，当前协调器 SHA256
f711189f4c7bea5ba7c8be47783a442783d0d9111297153a4cc136ace111a0bc；
原执行副本保持，不把后续本地检查宣称为远端重新执行。

MSVC C11 /W4 /WX /MT 构建通过；第一次构建因 FILETIME 可能未初始化触发 C4701，
已显式初始化并保留失败构建目录/日志，没有关闭警告。实际导入不含 WFP、停止服务、
修改服务安全描述符或启用权限的 API。6项本地模型通过；基于前两项实际完整回执的
30次损坏输入均拒绝。Ruff 和格式检查通过不证明原生验收完成。

复核本地模型（仓库根目录，依赖沿用既有 QA 环境）：

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task217_native_service.py --self-test
```

不要直接重跑 --remote：旧审计存在即拒绝，且主机上的 UNKNOWN 服务必须保留。
不覆盖旧日志或扩大资源权限来重跑。固定215四项产品源码、216上下文/C/QA、142项来源、
SDK96、冻结98及历史9组未变。本项同一代理实施、验证和审核，没有独立安全认证。
后续先解决可信持久生命周期、权限和新存储/本地协议，仍须单独完成服务原生验收，
再推进限定执行、崩溃恢复与完整网络/设备闭环。
