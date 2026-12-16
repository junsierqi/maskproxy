# 重启后的只读 Windows 验收上下文

TASK217 [native SCM admission](windows-native-service-admission.md) is partial: enabled/missing SID cases complete with50/5; extra-argument case has only later readonly STOPPED/87, not original retirement. Retain UNKNOWN service and117 unreleased protection references; no full acceptance, production isolation or recovery authority.

TASK-216 / REQ-216 / MB-4，fixture-only / source-only。
这是[持久所有者架构](windows-persistent-owner.md)下一项服务测试的前置上下文，
不是服务安装、权限隔离、持久恢复或完整 VPN 验收。Windows 公开入口继续拒绝，
旧 boot、旧日志、72289/72296 和 UNKNOWN 均保留。

## 为什么另建上下文

恢复主测试机连接后，原 TASK213/210 上下文在 Original boot changed 处拒绝；
该队列退出1，未创建服务或调用策略写入。独立只读诊断在新原生 boot 标识上
连续观察三次相同值，主 Windows/Linux 的选定旧保护文件前后匹配。
本项只在新生成脚本中绑定明确的新标识，不修改旧脚本、旧 boot 选择器、
安装回执或历史归属。备用机未被用于绕过主机检查，没有再次重启。

新上下文只适用于随后全新资源的验收；重启不补足旧写入者、Job、句柄或 RPC
退役回执。当前运行时 ID 与历史相同也不证明跨 BFE 代次所有权。
参见[WFP 生命周期](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)。

## 固定只读观察器

[新 C 观察器](../.idea-to-code/continuous-hardening/artifacts/task216-retained-reader.c)
复用不可变 TASK213 的完整策略/安全描述符比较函数，按两个固定 GUID 查询。
核对原 AppID 路径数据、tag、层/子层、精确65标志、优先级、四个互异条件、
BLOCK 动作、显示字段，以及原用户 owner/SYSTEM group、protected 两项精确 allow ACE。
AppID 数据查询不执行旧二进制，不修改旧路径或记录。

新镜像156672字节，原固定 MSVC/SDK 工具以 C11、/W4 /WX /MT 构建通过。
六个 WFP 导入严格限定为 Engine Open/Close、Filter GetByKey/GetSecurityInfo、
GetAppId 和 FreeMemory；没有 Add/Delete/Set、按历史 ID 查询或事务变更。
原生成功且非空返回才接管分配，一次释放/关闭，不重试未知结果。
静态 CRT 的系统导入不能被解释为整个镜像“没有任何副作用”；此处只读范围
针对已检查的 QA 代码和 WFP 调用路径。

## 本轮实际证据

最终队列 task216-context-211b786755，原协调器20880退出0、日志已关闭。
两个完整对象/SD 均匹配，当前 ID 仍为72289和72296。这只是现时内容观察；
没有删除、重建、认领规则或清除旧 UNKNOWN。

原查询程序输出 waiting、两次 observed、engine-closed 四个精确帧，共320字节，
随后 EOF 和原进程退出0。原 Job 关闭前为空、排空、关闭均直接取得回执。
114个唯一索引读句柄在原查询引擎/进程/Job退役后逆序关闭，每次关闭前均观察
原资源已退役，包括固定解释器、96项安装来源、4项包元数据、新镜像及目录句柄。
SDK复制字节为0；固定安装来源不代表执行了全部SDK产品功能。

六次新 boot 观察一致；旧 Windows92/Linux41 的六份 before/after/finally 映射
匹配。最低可用空间1474740224字节，保留原256MiB门槛；这是观察而非系统预留。
原单行8192/进程总输出16384、RPC输入262144和编码输出16384限制未增加；
完整编码回执1264字节。

7项源码/协议模型通过（最后一轮11.799秒）；28种基于实际完整回执的损坏负例拒绝，
覆盖 boot/身份错配、布尔冒充ID、遗漏阶段、伪删除/关闭/空Job、提前释放、
丢句柄、来源计数改变和虚构恢复授权。固定142来源、SDK96、冻结98输入、
历史9组及TASK215四个原生产品文件保持原字节；Ruff/格式检查通过。

从仓库根目录、使用既有 QA 依赖环境运行：

    python .idea-to-code/continuous-hardening/artifacts/qa_task216_service_context.py --self-test

单项模型：

    python -m unittest discover -s .idea-to-code/continuous-hardening/artifacts -p qa_task216_service_context.py -k test_readonly_source_has_no_mutation_or_old_id_lookup

协调器 --remote 只接受标准输入中的私有测试上下文，要求新独占目录及明确 boot；
不把密码写进脚本、日志或参数。原生构建和接受回执独占创建，不覆盖历史。

## 失败、来源及剩余边界

首轮原协调器13600退出1、日志关闭。新观察器已输出 waiting，协调器对实际
FileIO 错误调用 write_all，在发送 go 之前报错；固定源码在 go 之前不打开 WFP。
原 finally 尝试清理，但缺少可接受的完整原 Job/句柄退役回执，这部分继续 UNKNOWN，
不以新成功队列补认。修复为原 FileIO.write 单次3字节写入、精确长度检查、无短写
重试，补充执行真实生成 helper 的成功/短写/布尔/空返回负例及失败退役诊断。
没有放宽原生断言、删旧日志或重新认领旧 PID。

Node启动环境最初未发现既有用户站点 Paramiko，协调器在连接前退出1；
随后显式使用原已安装依赖路径，无依赖安装。旧 boot 拒绝、只读诊断及失败原始
日志保存在 build/task216-plan/、各独占 preflight/原生目录，没有重写成成功。

原协调器源码按原字节归档。两个便利脚本副本受 write_text 的 Windows CRLF
转换影响，只按文本核对；账本脚本摘要对应实际 RPC 字符串的 UTF-8 字节。
另存 accepted-*-rpc-string.utf8 从不可变协调器重建相同字符串，不能冒称网络原始
抓包。原便利副本、原生C编译输入和全部冻结包字节均保留。

- [QA源码](../.idea-to-code/continuous-hardening/artifacts/qa_task216_service_context.py)，SHA256 21eb4df7dd0e1469f003e6fcccacf317edcf1c6aa5cdc022a8bae77ee39fb927。
- [构建回执](../.idea-to-code/continuous-hardening/artifacts/task216-reader-build.json)，镜像SHA256 13322bd90eeed759ffdfbe8d448a8d6971cea639b64d6847a98648f8ac99fdea。
- [新上下文](../.idea-to-code/continuous-hardening/artifacts/task216-service-context.json)，SHA256 31f6e35338d370112c933870ce32b65030cff297e4d4b70c11d3c23a4623ebf0。

没有本机原生执行、服务创建、WFP写入、发包、路由/DNS/网卡变更、重启或发布。
实际正向 SCM/token、普通用户权限拒绝、服务存储/IPC、持久执行器、崩溃及跨BFE恢复
仍待逐项实现/验收。下一队列不能只信 START_PENDING PID：
[QueryServiceStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex)
明确此时 PID 可能无效；必须独立验证进程 HANDLE/镜像/身份与原始退役证据。
SCM STOPPED 或 DeleteService 成功不单独证明资源已退役。
