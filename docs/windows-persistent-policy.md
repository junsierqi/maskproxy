# Windows 持久规则：限定原生实验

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
