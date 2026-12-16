# Windows 固定服务入口：源码阶段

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

TASK-215 / REQ-215 / MB-4，接续[持久所有者架构](windows-persistent-owner.md)。
新增独立 C++20 服务入口和生命周期回归；**没有安装服务，没有执行正向 SCM/token
分支，也没有验证服务权限隔离**。新入口没有网络执行器，公开 Windows CLI 策略
不变。SDK96、dev23 冻结98输入、142项原来源及历史包不纳入这个新原生构建。

## 实现边界

[服务宿主](../clients/desktop/windows_service/service_host.cpp)固定名为
`MaskProxyOwner`，没有安装/删除/调试参数或普通控制台回退。`wmain` 拒绝额外参数，
其余只进入 `StartServiceCtrlDispatcherW`。它不读取用户配置、凭据、环境指定的
运行时或待恢复 ID，没有创建核心、策略、文件、网络或其他子进程的产品代码。

SCM 回调先注册状态句柄，再报告 `START_PENDING`，不接受控制码，不用后台线程
虚报进度。OWN_PROCESS 的 dispatch table 名称会被系统忽略，因此另行要求实际
`ServiceMain` 只有确切服务名一个参数，拒绝外部给出的服务参数。
参见[dispatcher 契约](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicectrldispatcherw)。

身份代码拒绝线程模拟，只查询当前进程的原始 token，要求 TokenUser 是
LocalSystem，再查找固定 `NT SERVICE\MaskProxyOwner` SID 并要求有效启用成员关系。
使用有界调用方缓冲区，核对实际返回长度和完整 SID 范围，错误或 token 关闭不确定
均拒绝，不重试关闭。即便身份通过，仍以服务专用错误50 (`ERROR_NOT_SUPPORTED`)
进入 `STOPPED`，从不报告 `SERVICE_RUNNING`。实际失败返回原生错误；参数错误87。
原 token 关闭发生在最终状态报告前；状态句柄属于 SCM，不用 `CloseHandle` 处理。
`STOPPED` 只报告一次，其后不再查询身份、清理资源或重试状态。
遵循[最终状态契约](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-setservicestatus)。

这是待原生验收的固定身份检查，并非已证明的服务身份安全边界。
没有检验 SCM 配置、镜像/依赖/父目录/状态根 DACL、WFP 容器权限或 IPC 对端。
LocalSystem/service SID 不能证明这些权限，也不防管理员、其他 SYSTEM 或内核。
现有 Python parent 没有被搬入 SCM 回调或放宽单线程检查。

## 独立构建与测试

从仓库根目录运行，依赖 CMake >=3.25、C++20 编译器。
原生服务目标仅支持 Windows 64位；下面命令使用 Visual Studio 2022 C++ 工具和
Windows SDK。只有便携生命周期测试可在其他平台构建，不能冒称服务已经移植。
没有新增下载依赖或修改根 CMake。选择新的输出目录，保留旧构建/证据。

```powershell
cmake -S clients/desktop/windows_service -B build/windows-owner-task215 -G "Visual Studio 17 2022" -A x64
cmake --build build/windows-owner-task215 --config Release -- /nr:false /m:1
ctest --test-dir build/windows-owner-task215 -C Release --output-on-failure -V
# 单独运行该项测试：
ctest --test-dir build/windows-owner-task215 -C Release -R '^service_entry$' --output-on-failure
```

该组件没有安装命令。不要为试运行而注册生产服务名，也不要用手工 `sc create`
跳过后续自有资源/原始句柄/权限与清理验收。
它位于 Python 单包目录之外，`scripts/build_desktop.py` 仍只捕获显式 SDK 和
既有 metadata/README；没有新增 wheel/sdist 内容、版本或入口。

## 本轮结果与限制

- **source-only**：实际 MSVC 19.36.32548、SDK10.0.26100.0、CMake VS2022 x64
  Release 构建通过。C++20、`/W4 /WX /utf-8 /permissive-`、静态 CRT。
  二进制只有 ADVAPI32/KERNEL32 两个直接 DLL 依赖，11项固定服务/token API 导入；
  无 WFP/Winsock DLL 或创建子进程导入。静态 CRT 仍带有文件等系统导入，
  因此不以导入表宣称整个镜像不会访问任何文件。11项既有桌面包构建回归通过
  （4.575秒）；134个本地文档链接、原142/SDK96/冻结98/历史9组及旧文档正文保持。
- **fixture-only**：CTest 1/1 通过（0.04秒），测试执行
  [真实生命周期逻辑](../clients/desktop/windows_service/service_entry.hpp)，
  Win32 适配器为明确替身。8个案例覆盖身份成功仍不可用、错误启动不查询身份、
  注册/开始报告失败不再调用、拒绝/损坏/超限/权限错误保留，不在 Release 中移除断言。
  没有把替身的成功身份当作真实 token 证明。
- **real-product-path，仅控制台拒绝**：新编译镜像以 `--install` 参数启动返回87；
  普通控制台无参数启动返回1063 (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`)。
  两个原始 `Popen` 对象均有限等待到退出，stdout/stderr 为0字节，日志句柄已关闭。
  此路径没有创建服务或执行 token 分支，不能替代正向 SCM 测试。

最初发现 PATH 中 `clang-format.bat` 只适用于 Chromium checkout，返回1；
改用现有 VS LLVM 格式器处理这三个新 C++ 文件，没有安装工具或格式化旧源码。
原始本地检查、控制台回执在被忽略的 `build/task215-plan/`；CTest 日志保留在
`build/windows-owner-task215/Testing/`。账本记录最终来源、差异与本地提交。

下一项须在明确批准的自有上下文验证实际 SCM 调用、真实 token/service SID、
错误 SID/名字/启动参数、SCM和镜像/状态权限，以及原始服务进程/句柄和自有条目
的退役证据。之后才做服务存储、IPC及持久执行，不能因本源码入口通过就激活网络。
跨服务崩溃恢复、BFE/系统重启、全局策略、路由/DNS、完整 VPN 和设备切换仍未完成。
遗留72289/72296、旧 UNKNOWN、原始日志和无关 `local` 均保持。
