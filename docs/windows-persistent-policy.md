# Windows 持久规则：限定原生实验

TASK214 records the inactive [production owner, privilege and recovery architecture](windows-persistent-owner.md). Source/manual review only; service implementation, native isolation and crash recovery remain unverified. Public Windows networking stays unavailable; retained72289/72296 and all UNKNOWN contexts are preserved.

TASK213 native QA-only exact DACL conflict/refusal and owned restoration/positive cleanup passes:4Jobs/115pins/10oldmaps;retained72289/72296 read-only guards pass. Product persistent ownership/global policy/fullVPN remain open. See [security conflict evidence](windows-persistent-policy.md#task213-security-conflict).


TASK212 native QA-only same-key replacement refusal passes:old originalID72294 versus replacement72295,observer zero Delete calls,replacement independently preserved then its original owner removes it;5Jobs/116pins/10oldmaps and retained72289 guards pass. Product persistent ownership/DACL conflict/global policy/fullVPN remain open. See [persistent conflict evidence](windows-persistent-policy.md#task212-same-key-replacement-refusal).


TASK-211 / REQ-211，2026-12-15。**fixture-only**，不是产品持久执行器、
崩溃后全局断流或完整VPN验收。TASK210真实installed96产品父图仍保持原范围；
本项复用固定QA进程/Job/读句柄工具及批准解释器，不声称执行了installed96持久产品路径。
工作142源码、SDK96、冻结98及9组历史归档保持原字节。

## 实测结果

最终原协调器52448退出0，日志句柄关闭，日志为build/task211-native-final-1797373475219.log。
实验目录task211-persistent-28394efc3e保留协调器、实际脚本、输入、完整原始及解码回执、
16组旧Windows92/Linux41保护映射；所有映射与原基线一致。

| 分支 | 创建者退役后 | 受控清理 | 原始资源 |
| --- | --- | --- | --- |
| normal，ID 72292 | 引擎关闭0、进程0/EOF/Job退役后规则仍存在 | 观察器核对原ID/键/策略/安全描述符，事务中DeleteById一次、commit0，ID/键均为特定NOTFOUND | 两原Job正常退役；115读句柄最后释放 |
| force，ID 72293 | 活跃创建者原Job强制终止/排空后规则仍存在 | 同样显式删除及双重缺失检查，观察器正常关闭0 | 创建者exit_code为null，关闭前Job非空；没有正常引擎关闭/退出0见证；115读句柄最后释放 |

两轮共4原始Job。每轮115读句柄具有唯一原始索引，规则缺失和两Job退役之后
才逆序关闭。固定installed96源码及自身4项元数据仅只读核对，SDK复制字节0。
仅上传162304字节自有镜像。每轮观察两次剩余空间，最低分别
1409118208和1408880640字节，均保留256MiB阈值。
这是观察/准入检查，不是操作系统资源预留。

创建者先停在私有go之前；观察器先打开静态会话并确认新键不存在。
父进程观察两个原始子进程身份，将calling0意图独占创建、flush/fsync并固定读取，
然后才发go授权创建。该文件始终保持calling0且明确无恢复权限；
这里没有实现产品持久日志，也没有把磁盘行变成删除能力。

过滤条件固定为本次自有镜像AppID、UDP17、文档地址192.0.2.20和端口1194，
ALE_AUTH_CONNECT_V4/BLOCK。没有发数据包或修改路由/DNS/网卡；
仅只读引用内置universal子层，不创建、删除或修改共享子层/提供者。
生产自有provider/sublayer、服务权限、安装和恢复另行实现验收。

## 原生检查与证据

固定C工具由批准MSVC、SDK头/库和12项WFP导入清单构建，只在Windows85执行。
它显式请求PERSISTENT|INDEXED，完整标志必须精确等于65，不掩盖未知位。
核对原ID、键、provider及数据、layer/sublayer、weight、四个互异条件、
action/context及显示字段。安全描述符检查用户owner、SYSTEM group、
protected DACL、恰好两项无继承allow ACE及映射后的精确权限。
这不隔离同账号进程、管理员或内核，也不能代替服务SID方案。

只有成功且非空的原生输出才被接管；不释放失败调用返回的未知指针。
WFP返回的整个描述符块释放一次，内部SID/ACL不单独释放。
关闭/提交先消耗尝试，未知结果不重试。事务锁等待参数不是RPC截止保证；
父管道/Job采用有界观察，不能声称任意原生API永不挂起。
8项源码模型通过，无跳过；含错误drain字段、假零退出、假空Job和回执损坏反例。
另核对真实完整回执变异、冻结来源、归档、Ruff/格式、文档链接和索引字节。

- [原始QA](../.idea-to-code/continuous-hardening/artifacts/qa_task211_persistent_policy.py)，SHA256 3ebe9d59c30dd0a0e98e7ad13894996c82dd62fe8bfe50b7fcdb81608a56cd7c。
- [固定C源码](../.idea-to-code/continuous-hardening/artifacts/task211-persistent-creator.c)，SHA256 a808d08367660ee5afc1ef9421055d21d5d618a6de806d9012947e213d07da2e。
- [构建记录](../.idea-to-code/continuous-hardening/artifacts/task211-persistent-build.json)，镜像SHA256 830ca6cf7a013b8c62d1fd595de63883a35abb4909295f5c54f724cd9b8f1031。
- [最终审计](../.idea-to-code/continuous-hardening/artifacts/task211-persistent-policy-audit.json)，SHA256 ad31e0835a22dcaff2fa96d6160f6abed7319cb2b7c881c99cbd66a561d9ae4f。
- [官方契约检查索引](../.idea-to-code/continuous-hardening/artifacts/task211-persistent-sources.json)，人工检查，不伪造网页原始字节哈希。

## 失败与保留状态

首轮task211-persistent-a777ffba29请求标志1、原生读回65，在created-proof严格拒绝；
协调器37328退出1，日志已关闭。新只读观察器确认旧ID72289、
键0518533e-f85d-3e43-9d71-e19720447981仍存在，没有因此取得清理权限。
保留C:/Users/test/mpqa-20261210/t211-persistent-a913c2b4a792的原意图/镜像/日志，
以及首轮原始Job和外层读句柄未验收的退役状态。
后续成功不清除此UNKNOWN，不运行旧镜像，不按保存的ID/键删除。

独立只读诊断31492和复核42384均退出0，各新引擎及106新读句柄正常关闭，
没有策略修改。第二次诊断用了固定输出名，覆盖了本轮诊断的便利副本；
两份原协调器完整输出仍保留在build/task211-plan，不将重建副本冒称原始字节。
后续诊断必须独占生成新文件名。早期静态构建的旧记录和镜像也保持。
没有执行本地169原生路径。

第二轮task211-persistent-97c45ccf69两轮原生操作均删除/验证缺失，
所有4Job及每轮115读句柄已关闭；本地验收器误用drained字段而退出1。
原14组保护映射和回执保留。修正为原有精确job_drained/force-null协议后，
全新最终轮通过16映射。没有修改原生结果、降低权限或跳过清理。

## 后续边界

[对象生命周期](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
区分动态自动删除与持久对象存留；
[过滤器标志](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)
区分持久、启动期、禁用和索引。没有停止BFE或重启宿主机，
也没有证明BFE故障期间持续分类、启动期无窗口或provider服务激活。

[DeleteById契约](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterdeletebyid0)
使用Add返回的运行时ID，但不能外推为跨BFE重启的不可复用代次。
[描述符内存契约](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetsecurityinfobykey0)
规定整个返回块释放；同键/同SD/同nonce不单独证明持久归属。

下一项先验证同键重建、安全描述符冲突、旧写入者退役和原始能力拒绝路径，
同时保护首轮遗留对象。当前读检查加事务不宣称对所有外部安全描述符写入形成原子CAS。
服务SID/Guardian、丢失上下文、策略/父进程崩溃后的全局保护、
方案1路由/DNS恢复、设备切换/安装及MB5仍未完成。
Windows公开connect/recover继续固定拒绝，不能翻转产品动态会话标志来复用关闭/日志语义。

## TASK212 same-key replacement refusal

TASK-212 / REQ-212，2026-12-15，**fixture-only**。原协调器52420退出0、日志已关闭，
日志为build/task212-native-1797374763031.log；
实际实验目录为task212-persistent-a1894da8c5。
本项保持TASK211源码、原始审计与失败现场，也不修改142产品源码、SDK96、
冻结98输入或9组历史归档。不是installed96产品持久执行器验收。

原始观察器先打开静态会话并确认新键不存在。第一个原始创建者添加规则后，
观察器通过原私有管道绑定成功添加回执的ID 72294。
创建者随后只删除自己内存中原始Add ID，确认ID/键缺失并正常0/EOF/Job退役。
之后另一个受控创建者用完全相同的键、tag、自有AppID、四条件、优先级及SD，
添加得到不同的实际ID 72295。
这两者的相同元数据是有意构造的反例，不能用来认领新对象。

旧观察器收到删除请求后，在RW事务中看到旧ID特定NOTFOUND，
又只读确认同键新ID及完整策略/SD。它中止事务并进入终态拒绝，
**没有调用原生删除接口**。新对象随后由自己的原始创建者独立再次读取并确认仍在；
该创建者最后仅删除其内部保存的原始Add ID，确认缺失、正常退出。
观察器最后只读核对旧ID和键均缺失并关闭0。

| 原始进程 | 删除调用数 | 终态 |
| --- | --- | --- |
| 旧观察器 | 0 | replaced拒绝、替换对象存留、最终只读缺失；正常0/EOF/Job |
| 首个创建者 | 1 | 只删除原ID 72294；正常0/EOF/Job |
| 替换创建者 | 1 | 拒绝后独立确认仍在，再只删除原ID 72295；正常0/EOF/Job |
| 前后两个遗留保护观察器 | 各0 | 固定只读旧ID72289；各正常0/EOF/Job |

每一次原生DeleteById都只能经过一个先消耗尝试、先递增计数的包装函数；
唯一原生调用点经过源码/导入核对。观察器保留真正的原ID存在时清理分支，
不是一个无条件拒绝的替身。当前实验未使用该正分支，不把TASK211的正例
冒称为这个新镜像正分支已执行。

5个原始Job均已确认正常退出、关闭前为空并排空。116个独有索引读句柄在
规则已缺失、所有原Job退役之后逆序释放，包括两个独占创建、flush/fsync、
固定读取且始终未改写的calling0意图文件。SDK96/自身4项元数据只读固定，
SDK复制字节为0。新C镜像165376字节。最低剩余空间1408212992字节，
保留256MiB门槛；每条原管道单行8192字节/总量16384字节、完整回执65536原始/
16384编码及RPC262144输入边界未放宽。
10组旧Windows92/Linux41前后/finally映射精确一致。

独立的前后遗留检查分支只读固定ID72289及其原键、tag、旧镜像AppID、
精确65标志、四条件及保护SD。此分支在任何Add/Delete路径前分流。
这是内容存留观察，不是旧镜像二进制/原进程退役或归属恢复的证明；
旧首轮UNKNOWN及其全部文件、日志继续保留，不清理、不采纳、不运行旧镜像。

8项源码模型通过，无跳过，本轮源码模型用时4.839秒；
另执行真实回执变异拒绝、固定来源/归档、Ruff/格式、文档/索引检查，结果见活动账本。
所有输出目录和本轮日志采用新名称，不复用TASK211诊断的固定便利输出名。

- [固定QA](../.idea-to-code/continuous-hardening/artifacts/qa_task212_persistent_aba.py)，SHA256 f82ca696464cedc5d095d7f68e723a15ba0e8503b1dd85b61dac94c66ce8356e。
- [新C源码](../.idea-to-code/continuous-hardening/artifacts/task212-persistent-creator.c)，SHA256 14c0fc5b7739493a6fdcad34c244c5a8aca29aa74a3342c6a9055f0ec63bb5e3。
- [静态构建记录](../.idea-to-code/continuous-hardening/artifacts/task212-persistent-build.json)，镜像SHA256 92dcad361ef13058b58df5a05cb66eb9ca34b2bc3a36ad5938e073c3f989b75d。
- [原始审计](../.idea-to-code/continuous-hardening/artifacts/task212-persistent-aba-audit.json)，SHA256 e2947e02dec5bbb846f664e6b12f2ff0500a195718d3bbacc01d8fe4c5a4b3ca。

没有本地169原生执行、发包、全局规则、共享子层/提供者写入、BFE重启或宿主重启。
运行时ID只表示原上下文回执，不证明跨BFE代次不可复用。
下一节点验证DACL冲突/受控恢复；服务SID、生产持久所有者/日志、
策略或父进程崩溃后的全局保护、路由/DNS、设备切换和完整VPN仍未完成。

## TASK213 security conflict

TASK-213 / REQ-213，fixture-only。最终原协调器6176退出0、日志关闭；
实验目录task213-persistent-9aebea4bdc，8项源码模型通过、无跳过（4.491秒）。
原创建者持有原始Add ID 72297，只将自己的保护DACL从用户GA/SYSTEM GA
改为用户GR/SYSTEM GA。观察器确认完整规则及精确受限SD，在事务内拒绝并中止，
删除调用数0。负例刻意在受控写入者仍活跃时提出，不授权产品提前清理。
原创建者仅恢复自己已记录的改动，验证完整原SD并正常退出/Job退役。
之后观察器重新核对原ID/规则/SD，首次DeleteById、commit0，确认ID/键特定NOTFOUND。
创建者Set计数2/Delete计数0，观察器Set计数0/Delete计数最终1。
4个原Job均正常0/EOF/排空，115读句柄在规则缺失及全部Job退役后逆序关闭。
10组旧92Windows/41Linux保护映射一致，两个只读进程前后均核对72289及72296，
没有清理、运行或认领旧资源。最低可用空间1406689280字节，保持256MiB门槛。
完整回执原始11538字节、编码1961字节，原有容量限制保持。

首轮task213-persistent-967fd4cd30使用DACL字段与PROTECTED高位组合，
返回0x8032001E INVALID_FLAGS。50700退出1、日志关闭，3原Job关闭/排空；
ID72296、目录t213-persistent-f627e61fc7c0、意图/镜像/日志及外层115句柄未验收状态保留。
没有重试旧写入或按保存ID清理。独立只读元数据诊断2824退出0。
新实验只请求DACL_SECURITY_INFORMATION字段，仍严格要求protected位、两ACE、
用户/SYSTEM精确权限；没有掩盖SD差异、接受继承放宽或强制夺取所有权。
两次成功写入都在显式事务之外。Set接口按键且存在读写间隙，
本实验不证明对任意外部写入具备原子CAS、服务SID隔离或持久恢复能力。

- [QA](../.idea-to-code/continuous-hardening/artifacts/qa_task213_persistent_security.py)，SHA256 e66f97a345d308d0f5deb0b742e1c6867e09c67b9c7e75c793c4596de0de2957。
- [C源码](../.idea-to-code/continuous-hardening/artifacts/task213-persistent-creator.c)，SHA256 356f71f691356d37961240e24423ddb9c8150dc935b9a2096985ae7a96b481e6。
- [构建](../.idea-to-code/continuous-hardening/artifacts/task213-persistent-build.json)。
- [原始审计](../.idea-to-code/continuous-hardening/artifacts/task213-persistent-security-audit.json)，SHA256 b9e2c3437506b0892aac0373f8d397aed0577642730cbaf870e58e0bfb46f78f。
- [官方接口检查](../.idea-to-code/continuous-hardening/artifacts/task213-security-sources.json)。

离线11种真实回执变异拒绝，已固定的142产品来源/SDK96/冻结98/历史9组及211/212保持。
无本地169原生、发包、全局规则或宿主重启。后续转入生产持久所有者/权限/恢复架构；
全局崩溃保护、路由/DNS、完整VPN、设备切换和MB5仍未完成，公开Windows入口保持拒绝。
