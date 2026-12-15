# 新私有批准运行时：路径隔离可行性

TASK184 / REQ184 在Windows85完成两份新建私有OpenVPN运行时副本、实际版本运行和
只读AppID A/B/A比较。未增加产品SDK或激活过滤规则。source109/工作SDK83及
[dev21安装SDK81](desktop-package-dev21.md)保持；生产暂存、归属日志、清理与完整VPN
仍待实现。[前一步内存ABI结果](windows-wfp-udp-native-initializer.md)保留其范围。

## 为什么要做

批准可执行文件哈希/私有ACL/读句柄不证明共享路径只被当前会话使用。本实验验证
可行替代：在全新自有目录中复制批准的六文件，使计划中的本程序会话有不同路径。
它不提供对恶意同账号代码或管理员的隔离，也不证明AppID是PID身份。

固定源为已批准OpenVPN2.7.10六文件目录，不接受调用者清单、源路径或PATH回退。
使用既有ApprovedRuntime保留源7个读句柄，原始私有目录helper通过
[CreateDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw)
创建原先不存在的A/B目录并直接设置私有安全描述符；已有目标拒绝，不继承为本次资源。
逐文件只以xb创建，不硬链接、覆盖、重命名或采纳旧副本。每65536字节检查空间，
核对精确长度/SHA256、flush/fsync和私有文件权限，再分别以原ApprovedRuntime批准
并固定两副本各7个读句柄。读共享约束见
[CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)。

两副本合计最多64MiB，起始至少256MiB加预计写入量，每次检查仍至少256MiB。
这是空间观察而非内核预留，不保证其他写入者不会同时占用空间；同步Windows文件/
RPC调用也没有通用强制取消时限。失败文件和自有写对象保留，不猜测删除。

独立C只调用[GetAppId](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)
和[FreeMemory](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfreememory0)，
按A/B/A各调用一次；复制最多2048字节后释放原始分配。实际API返回后的调用计数均3。
FreeMemory返回void，计数证明函数返回，不是额外内核释放回执。没有engine、filter、
socket或创建进程API；进程创建由持有原始Job的QA父进程完成。

## 实际结果

最终task184-paths-4c8b1935dd，原协调器0；日志
build/task184-runtime-final-1797332471286.log。新私有根为
C:/Users/test/mpqa-20261210/t184-paths-fb7bae7275c2，下面runtime-a/runtime-b各六文件。
合计14896814字节，244次空间检查，最小空闲2323935232字节，均满足原边界。
没有删掉这些新QA证据、旧测试目录、历史记录或服务。

两个独立核心--version原始Job各输出357字节，固定Windows构建头及amd64验证通过；
两个输出SHA256均4a3a16008f3758a3e8dcef6f54c594be69e62858f939a98d41bc79c0dfd766ab。
第三个只读C Job输出1196字节；AppID A/B/A各190字节，A与B不同、A重复完全一致。
三个原始Job均观察exit0/EOF/normal/exit_confirmed/job_drained，关闭前为空；
实际job_terminated属性仍true，反映close对已空Job也调用终止API，不代表杀活进程。

三个Job先退役，源及两副本共21个原始运行时读句柄关闭，最后94个源码/解释器/
目录/本次C程序读句柄关闭。原始写句柄均关闭；未知状态不会当0或释放依赖。
父进程用已批准私有dev21解释器/原boot、固定九模块内存bootstrap及已安装81源码
来源/哈希；没有安装SDK83。Windows旧92/Linux旧41 before/finally逐项相同。
本机仅编译/链接/查导入，不运行原生程序；TASK169本机未知终态继续保留。

7项QA测试通过：实际复制helper的六文件正例、已有目标拒绝、错误哈希/低空间/
总量边界和失败证据保留，AppID输入/重复/区别/类型/计数，版本构建/平台/git/架构/
输出边界反例，原Job/资源/句柄未知拒绝及实际生成代码。复制模型只把ACL/空间/
中断上下文显式替换，使用本地新自有小文件，不能代替真实WindowsACL。Ruff检查/
格式及来源/文档复核通过，未跑完整根套件/CI/设备/流量。

## 两轮失败和测试校验修正

- task184-paths-0eabfba3b1：首次在版本文本校验处退出1。没有保存版本原文，不能
  将后续数据追称首轮已采集；旧两主机保护finally一致，原执行脚本/日志保留。
- task184-paths-e01cfa2852：增加有界版本原文与实际退役诊断后，观察357字节Windows
  版本头；原始版本Job0/正常/EOF，21个运行时读句柄关闭，旧92/41 finally一致。
  诊断版本仍未达到AppID阶段，没有过滤/完整成功回执。

原因是QA误用了vpn_runtime.check_version；源码调用位置在Linux分支，要求
x86_64-...格式。批准Windows核心实际首行为带git/build日期的Windows格式。
不改冻结产品函数，也不把失败当成功。QA改为精确批准Windows首行/七行边界和
独立amd64行校验，增加错误版本、平台、git、架构和超界/额外行反例后，使用全新
根重新实际执行通过。仅首行/架构等指定字段验证，不声称七行每个动态字段全相同。
实际版本/签名/哈希不是实时漏洞清查。

## 来源

artifacts前缀为.idea-to-code/continuous-hardening/artifacts/；原始材料被忽略，
不是Git异地备份：

- qa_task184_runtime_paths.py SHA256
  c7898e6a970ea05c26a92c04eaf779237e22c73d2be412776d98114b7035f58d。
- task184-runtime-appid.c SHA256
  91fd441b9a88aa09d58379f025c40564ced38a34161b50aedbd20e2996ca9f11。
- task184-runtime-paths-build.json SHA256
  eb6348310bc2a274305306d0079a723a85113162f62f26080f6b4de1f1d1231a。
- task184-runtime-paths-audit.json SHA256
  03f8c001c31369590f5f8db02ac11222d809e8ceb90e3c4156f2e0e0287fe99a。
- build/task184-runtime-paths-so5zf9i8/appid.exe，134144字节，SHA256
  e900176a3f55eb43c87fa9d6d6b8aacd70ccb837340387c1697c875f879c481d。
- 最终及失败队列均保留executed-coordinator/create/run和原始回执；
  最终复核build/task184-final-check.py。

后续继续产品创建/暂存和持久归属/恢复设计。新目录存在、名字或相同AppID都不能
授权未来按路径删除、采纳新进程或关闭未知句柄。本次保留QA副本不等于生产清理
已经实现；没有激活共享路径过滤器、完整网络生命周期或公开Windows连接入口。
