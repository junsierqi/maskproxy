# dev21 SDK81：安装与 Windows 公开入口策略验收

TASK178 / REQ178 将[TASK177 的入口修复](windows-controller-policy-gate.md)和
[TASK173 UDP 转接组件](windows-udp-relay-component.md)纳入新的不可变安装包。
实际安装后的 Windows connect/recover 固定拒绝，Linux 策略检查为空操作。
完整 VPN、默认路由/DNS、可靠归属、故障/重启恢复、正式控制器激活及 MB-4 尚未完成。

## 构建与来源

构建 `desktop-package-t178-dev21-db41dee30a`，版本 `0.1.0.dev21`。
SDK81、包输入83、选定源码103；wheel86成员、sdist91成员，各含81项SDK源码。
仅在构建前澄清 README 的冻结时状态；冻结后全部83项保持原字节，后续结果记录在
本页。新源码及根检查脚本与已接受 TASK177 一致；README 变化与本地提交0f3109f
逐字节比较。旧172复制82项、旧归档及更早历史保持不变，不拿当前元数据冒充旧包。

| 产物 | SHA256 |
| --- | --- |
| wheel | 745467dd0c5a0dadb436ae2a79d7ef3cd44715681c8db0574b62a7f13b81c40e |
| sdist | de56609405f93d88b0b0d35687c3d151d21dd1b31ee19dd236443bd52a1bca83 |

[构建记录](../.idea-to-code/continuous-hardening/artifacts/task178-build.json)
SHA256 `96b6e58e53c13934b8dc73dd0713e787503764dd6d41b6c303632410ec09374a`；
[源码清单](../.idea-to-code/continuous-hardening/artifacts/task178-source-manifest.json)
SHA256 `5c4490788d8719876f63f9e59d200b62f8cb031ba43ce79fd34ec43014ee06c3`。
这些被忽略的原始验收材料保留在工作区；本地源码提交不等于异地证据备份或发布。

## 实际安装结果

新队列 **task178-684355c78a**，原始协调进程退出0，持续监控至最终回执：

- Windows85：16模式/16回执，安装根
  `C:/Users/test/mpqa-20261210/t178i-e9022e413eda`。
- Linux99：13模式/13回执，安装根
  `/data/maskproxy-t178-data-0feffd7ea2ae/t178i-6b4524d80c93`。
- 两端81项安装模块来源/字节、明确批准解释器、原4项离线依赖目录均验证；
  Django不进入客户端环境。两把自有TPM夹具密钥签名、导出拒绝与退役完成。
- 原有模式及新的 policy-gate-contract 均通过；旧Windows92/Linux41保护在内外层
  before/finally检查一致。没有重启、清空旧日志、采纳新基线或清理其他服务。

新模式实际运行已安装包的 `__main__`，没有替换生产控制器。Windows4次CLI退出1并
返回精确策略错误、2次SDK先于锁/状态拒绝；两端真实帮助入口退出0，Linux策略为空
操作。8种非法转接端口都在资源创建前拒绝。导入后的调用区间，审计记录文件写入、
socket、ctypes、Popen等外部效果尝试0；argv和信号处理器恢复。该审计不是整个
解释器/操作系统的穷尽副作用证明，也没有在Linux调用真实connect来冒充完整连接。

Windows原6个空WFP、7个持久父端原生案例，37文件批准Python3.14.11、固定20源
胶囊/raw166681、frame196608、15s启动/10s终态限制保持不变。原始子进程/Job
先于根/运行时读句柄释放；已知关闭案例持久终态、独立BFE查询及写/删除权限打开32
均满足。abort仍SQLactive、exit_code=None、无持久关闭和worker_retired证明；
withheld/overlap未知状态保留，不能用Job退役代替引擎关闭。没有激活过滤器。

Linux35次资源检查：峰值62155490字节，最小root_free235278336、
scratch_free1942425600、MemAvailable2544070656。原TASK168文件型/data上下文、
启动身份、祖先及挂载行保持；根盘192MiB余量、scratch准入1GiB/后续768MiB和
128MiB观察预算不变。这些是有限样本观察，不能当OS配额、预留或重启耐久验收。
测试安装实际留存，不表示生产部署。

## 验证与边界

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task178_package.py --self-test
python scripts/build_desktop_test.py
```

19项本地QA模型、11项构建模型及新QA的Ruff/格式通过；4个实际执行脚本与生成字符串
按明确CRLF到LF规则比较并解析AST，原始证据字节保留。首轮模型暴露继承断言中的
SDK80字符串未更新；修复精确AST字符串后19项通过，没有放松SDK数量或资源断言。
一次本地只读检查未设置已有Paramiko导入路径而失败，补齐既有PYTHONPATH后通过，
未安装依赖或新增远端队列。

QA/实际协调器SHA256：
`ff04fa8ef37fe90bbad0274817292a343cd0187d6f337e76f7922eba084a6c93`。
新模式是入口策略和非法输入验证，不是新的UDP报文、核心TLS、计费或全VPN验收；
历史[TASK174转接](windows-udp-relay-native.md)与[TASK175核心TLS](windows-openvpn-null-tls.md)
保留各自范围。哈希/版本/签名不提供实时漏洞清查。本次未执行完整根检查、旧Windows
网络/HOLD路径、物理断电、移动平台、发布或持久Linux部署。
