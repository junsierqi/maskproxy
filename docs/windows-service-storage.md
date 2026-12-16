# Windows 服务存储安全描述符组件

TASK220 [actual SYSTEM/service-SID storage components](windows-service-storage.md) pass in a dedicated native fixture:3protected objects,8restricted access denials,original service/process/thread/files/SCM cleanup,3Jobs before117pins and6oldmaps. Product host/schema/IPC/crash/fullVPN remain unverified;217 UNKNOWN and219 reparse skip remain.

TASK219 adds inactive [original-handle storage object observations](windows-service-storage.md): actual file/directory/hardlink/pending-delete/pipe fixtures pass;reparse fixture explicitly skipped1314. No filesystem ownership/ACL/recovery authority;host unlinked and217 UNKNOWN preserved.

TASK-218 / REQ-218 / MB-4，source-only / fixture-only。
实现[持久所有者架构](windows-persistent-owner.md)中的新存储权限校验组件；
**没有实现存储、安装器或实际文件权限隔离**。服务宿主未调用或链接该组件，
Windows 公开连接/恢复入口不变。TASK217 的[部分验收和 UNKNOWN](windows-native-service-admission.md)
保留，不能因本项通过而补算原服务退役。

## 输入和职责

[storage_security_matches](../clients/desktop/windows_service/storage_security.cpp)
只接受可信 Win32 调用返回的完整、稳定、仍存活的安全描述符与 SID 内存。
这不是有长度边界的外部二进制解析器；不能传入网络数据、损坏日志、用户指针，
或在另一个线程改变同一块内存。它不分配、不修改对象、不修复 ACL，也不持有句柄。

调用方以后必须通过固定服务身份路径独立核对预期 SID。参数 service_sid 是内部
可信输入；检查 NT SERVICE SID 的结构前缀不证明它属于 MaskProxyOwner，不能把
客户端自报的 SID 传进来作为授权。当前尚无该调用方接线或新服务存储根。

完整准入要求：

- 安全描述符为受保护、DACL 存在的 self-relative 形式；拒绝其他控制标志。
- owner/group 均为非 defaulted 的 LocalSystem。
- 显式 DACL 恰有两个普通 allow ACE：SYSTEM 和预期服务 SID 各一项，
  FILE_ALL_ACCESS、无继承或其他 ACE 标志、无额外数据/空闲 ACL 空间。
- 接受两项等价 allow ACE 的相反顺序；拒绝额外、重复、外部 SID、deny、
  generic-all、少权限、继承、defaulted、空或不存在的 DACL；API 失败即拒绝。

采用公开 Win32 SD/ACL/SID API，补充具体权限语义核对，不另写通用描述符解析器。
Microsoft 明确说明 [IsValidSecurityDescriptor](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-isvalidsecuritydescriptor)
不保证所需组件存在，也不核对每项 ACE/ACL 的内容。
[ACCESS_ALLOWED_ACE](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-access_allowed_ace)
的 SID 是变长数据，因此在原生 SID 调用之前核对 ACE 内的完整 SID 范围。

## 构建和实际检查

沿用独立服务 CMake（C++20，CMake >=3.25）；根 CMake、Python 单包和冻结 SDK
均未增加构建输入。新静态库和测试仅在 Windows 64位构建，不链接到 maskproxy-owner。

```powershell
cmake -S clients/desktop/windows_service -B build/windows-owner-task218 -G "Visual Studio 17 2022" -A x64
cmake --build build/windows-owner-task218 --config Release -- /nr:false /m:1
ctest --test-dir build/windows-owner-task218 -C Release --output-on-failure -V
# 只运行该组件：
ctest --test-dir build/windows-owner-task218 -C Release -R '^storage_security$' --output-on-failure
```

实际本机 MSVC19.36.32548 / SDK10.0.26100.0，/W4 /WX /utf-8 /permissive-、静态 CRT
严格构建通过。最终 Release CTest 2/2 通过（0.07秒）：原生命周期8项，以及新组件
28个描述符/SID 场景。新场景使用真实 Win32 SDDL/SID 转换分配并调用真实校验函数，
包括2个合法顺序、错误预期 SID/空输入、17项 ACL/owner/group 变体和5项控制标志变体；
通过路径逐项核对 LocalFree 成功，Release 不移除检查。测试 SID 是明确替身，
不是实际服务身份证明。没有打开文件或服务、改变系统 ACL、执行流量或远端测试。

PATH 上的 Chromium clang-format 包装器因不在 Chromium checkout 而失败，未声称
格式通过；随后使用实际 Visual Studio LLVM 工具格式化并重新严格构建/测试。
原始命令输出保存在被忽略的 build/task218-plan/，旧构建和失败输出保留。

本次只为独立库/测试扩展服务 CMake，宿主源码和原215镜像保持字节不变。
历史216/217 QA 将旧 CMake 列为冻结输入，现会按原约束拒绝当前构建入口；
旧 QA 和断言未修改，原 CMake 字节另存于 build/task218-plan/old-CMakeLists.txt。
后续原生验收需要登记并核对新的构建上下文，不能据此放宽旧上下文或补算 UNKNOWN。

## 后续仍需验收

函数返回 true 只表示该稳定内存中的描述符符合上述策略，不证明目录/文件所属代次、
路径、父目录、reparse/hardlink、镜像、对象替换或原始执行者退役。
真实安装权限、普通用户访问拒绝、固定目录/文件句柄、安装身份、新独立 schema、
DPAPI 服务身份/重启解密、写前持久意图与精确重放、IPC 和崩溃恢复均未完成。
不为旧用户日志放宽兼容，不迁移或清理旧 UNKNOWN；其他 SYSTEM/管理员/内核仍属于
特权威胁边界。当前是同一代理实施、验证和审核，没有独立安全认证。

## TASK219：原始句柄对象观察组件

[observe_storage_object](../clients/desktop/windows_service/storage_object.cpp)新增未接线的
只读组件。调用方始终持有原始活 HANDLE；函数不打开、重开、关闭、分配或修改对象。
只接受预期的普通文件/目录，使用 GetFileType 和两次有界的原生属性/tag、standard、
FileIdInfo 查询；拒绝非磁盘类型、reparse/device、删除挂起、多链接、错误类型和失败
查询。同句柄两次观察的卷号/完整128位对象 ID 必须一致，成功才返回可选身份值。
失败返回明确错误和空身份，不能留下可误用的旧输出。

卷号和 ID 保持原生不透明值，不擅自把零当成无效值。参见
[FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)。
它们用于比较当前观察，不赋予重新打开、接管、修改或删除的权限；
[文件 ID 可随时间变化或被复用](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information)。
两次读值不是原子 CAS，也不构成跨启动代次的安装身份或写入者退役证明。

调用方如果先跟随了符号链接，普通目标 HANDLE 不再反映原路径中的 reparse；
因此受保护父目录遍历、正确打开标志、原始对象固定句柄、ACL 和安装身份仍是后续
必做准入。本组件不判断路径是否本地受信任，不接入旧日志、SCM 或公开连接入口。
独立存储库仍未链接到服务宿主；218描述符组件保持原字节。

本机 Windows 原生 fixture-only 验证：MSVC19.36.32548 / SDK10.0.26100.0，
C++20 /W4 /WX /utf-8 /permissive- 和静态 CRT 构建通过；原构建及 CTest 协调器
均直接取得退出码0，最终 Release CTest 3/3（0.10秒）。新12项覆盖实际文件/目录、
独立原生128位 ID 比对及重复观察、错误类型、空/无效句柄、无效枚举、实际删除挂起、
实际管道和硬链接的两条原始句柄拒绝；原28项描述符和8项生命周期回归通过。
通过队列的6个原始句柄均关闭，3个新自有文件独立缺失，临时根目录删除后另行确认缺失。
没有递归删除、扫描或清理旧目录，失败的未知句柄不重试关闭，也不先释放目录 pin。

原生符号链接 fixture 创建返回1314（缺少权限），明确 SKIP。没有启用权限或用其他
机绕过；该原生 reparse 拒绝分支尚未实测，不用整体 CTest 通过掩盖。其他平台未执行。

第一次全测和随后定位测试均失败于第9项：测试错误地假定 DELETE_ON_CLOSE 会立即
使 FileStandardInfo.DeletePending 为真，实测该字段为假。原资源均取得清理回执，
代码、二进制和失败输出保留在 build/task219-plan/。只修正夹具：普通新文件原句柄
消费一次 FileDispositionInfo，再独立要求实际 DeletePending=true；清理不重复删除。
这是 [SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)
的明确删除请求，不以标志或成功调用代替状态观察。产品拒绝断言保持，没有为通过
测试降低限制。后续仅为诊断、原生身份负载核对和完整清理回执修改测试后复验。

构建仍用上述独立服务 CMake，选择新目录 build/windows-owner-task219；单测命令：

```powershell
ctest --test-dir build/windows-owner-task219 -C Release -R '^storage_object$' --output-on-failure -V
```

测试仅操作明确新建、受控本机 build 夹具资源；它不证明对抗同账号恶意进程的路径
所有权或生产恢复。实际 SYSTEM/service SID 目录 ACL、普通用户访问拒绝、受信任祖先、
安装代次和持久存储/DPAPI/IPC 接线仍未验收。TASK217 和遗留保护 UNKNOWN 保留。

## TASK220：真实 SYSTEM/service SID 存储组件验收

本项在主 Windows 机运行独立的 MaskProxyStorageProbe220 临时服务，实际调用未修改的
218描述符和219对象观察函数。它不是产品 MaskProxyOwner 宿主，也不重跑或补算
TASK217。旧服务、旧 UNKNOWN、72289/72296 和原日志均保留；备用机未使用。

SYSTEM 进程先核对自身 TokenUser、无线程模拟、启用的确切测试服务 SID，再等待
本项私有协议。监督程序必须先通过原始活进程 HANDLE 核对唯一固定镜像、创建时间
范围、LocalSystem 和确切服务 SID，才写入 go。PID 只是查询提示，不是操作权限。
产品宿主未加等待分支，也没有用虚报 SERVICE_RUNNING 取得实验通过。

服务新建受保护 anchor、其内 store 目录及 state 文件，各有原始句柄；owner/group
为 SYSTEM，受保护 DACL 恰为 SYSTEM 和实际服务 SID 两项显式 full-control allow。
三个实际对象的 GetSecurityInfo 与完整128位 ID 均通过产品函数校验，清理前再次
校验同一组原始对象，累计6次安全描述符/对象校验及6次查询描述符释放。
服务实际写入、flush 并读回8字节固定公开数据，没有账户凭据、网络转发或生产日志。

监督程序对自己的测试账号令牌执行 CreateRestrictedToken：禁用 Administrators、
禁用最大权限，派生自己的模拟令牌，再核对实际有效线程的 User/分组/权限。
允许 SeChangeNotify 的系统例外，不启用新权限；该 API 的权限行为见
[CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)。
它对 store 的 READ_CONTROL、WRITE_DAC、DELETE、LIST_DIRECTORY，以及 state 的
READ_DATA、WRITE_DATA、WRITE_DAC、DELETE 共8次实际打开均返回 ERROR_ACCESS_DENIED=5。
随后一次恢复并直接确认线程没有模拟令牌、原令牌/访问句柄退役，才写清理确认。
这是实际降低权限的本机账号访问测试，不是全部 Windows 用户/权限组合或生产 IPC。

文件先退役，再退役子目录、anchor；每项消费一次原句柄 disposition/关闭，另行
确认名称缺失。最终 proof 不能独自建立安全结论：监督程序还取得原服务进程同一
HANDLE 的退出50、原启动线程退出0、SCM STOPPED/1066/50、配置/完整SD不变、重复
CreateService 拒绝1073、一次原 DeleteService/关闭以及确切服务名不存在1060。
没有强制结束服务进程，没有按旧 PID 或名称重开原资源后宣称清理。

实际队列 task220-storage-4e5ca2b950，原协调器21956退出0、日志已关闭。
前后两个只读 WFP 观察器均完整核对保留规则策略/SD，四帧320字节、engine-closed、
EOF、原进程退出0。actor 输出四帧1260字节。三个原 Job 关闭前为空、退出0、关闭和
排空；之后117个保护引用逐项逆序关闭，每条均观察原 Job 退役、服务缺失。
Windows92项/Linux41项保护文件前/后/finally 共6张图匹配；最小空闲1472278528字节，
保持原256MiB保留、RPC262144、原生输出16384、单镜像262144等限制。SDK复制为0。

## TASK220 来源、失败保留和剩余边界

原始材料在被忽略的 .idea-to-code/continuous-hardening/artifacts/：

- qa_task220_service_storage.py：新明确来源绑定、构建、原监督与严格回执校验。
- task220-storage-probe.cpp / task220-service-actor.c / task220-storage-wire.h：
  固定专用服务、监督和136字节测试 wire；没有通用特权命令或生产安装接口。
- task220-native-cmake.txt / task220-storage-build.json / task220-storage-audit.json：
  构建来源、当前收据和实际原生验收；队列目录保留字节精确执行源码及原始输出。

actor167424字节 SHA256 b2e702931f36bb0dc3637ee0617e8d522281ff589b6d2ab77a91c3210c97fded；
storage137728字节 SHA256 1fc88c7c596a783ec58d13438acaf94f635a598af381012054a9f9cc1579f403。
固定 MSVC19.36.32548 / SDK10.0.22621.0，C11/C++20、/W4 /WX、静态 CRT 构建通过。
当前产品10项原生来源、142项来源、SDK96/元数据4、冻结98和历史包保持。
新生成上下文明示绑定当前原生 CMake；旧216/217断言仍拒绝该变化，没有修改或放宽。

第一次构建因 C 头文件排序让 sddl.h 先于 windows.h，触发严格编译警告而失败；
已分组修正包含顺序，不修改 SDK 或关闭警告。源码审核另发现原监督复制代码的启动
线程引用栈中 Owner，失败早退存在生命周期问题；本项只有一个场景，改用进程期静态
Owner 保留原线程引用。首次成功构建原镜像/源码/JSON收据完整归档，新 current-build
收据链接原始哈希；这些镜像从未执行远端服务。旧217源码和失败证据保持原样。
最初模型对严格拒绝的异常类型预期过窄；修正测试接收真实 ValueError，校验规则未变。
最终7项模型及格式/风格均直接退出0；基于本次实际回执的76次损坏输入全部拒绝，
原始协调器及两个生成 RPC 脚本均与实际执行副本逐字节一致。

复核本地模型（沿用既有 QA 依赖环境）：

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task220_service_storage.py --self-test
```

不要直接重复 --remote：审计存在即拒绝，已有证据不能覆盖。本项同一代理实施、验证
和审核，没有独立安全认证。私有文件 gate 是受控测试协议，不是双向认证的产品 IPC。
父层为测试账号持有的受控 cohort，不能证明崩溃后持久可信祖先；其他 SYSTEM/管理员/
内核以及同账号恶意代码不在此夹具威胁假设内。普通用户访问拒绝不等于 System 最小
权限已经成立。实际安装根/祖先固定、新独立 schema/DPAPI、精确持久重放、生产 IPC、
服务崩溃恢复和完整 VPN/设备闭环仍须实现和验收；219的 reparse 原生跳过仍保留。
