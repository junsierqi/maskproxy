# Windows 服务存储安全描述符组件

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
