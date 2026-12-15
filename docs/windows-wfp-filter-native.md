# Windows 动态 WFP 规则：自有程序 UDP 流量实测

TASK179 / REQ179，实际队列 **task179-filter-39e5783783**，原协调器退出0。
本项首次验证真实过滤规则对限定测试流量的作用；不是正式过滤执行器、全局
kill-switch、完整VPN或Windows方案1恢复验收。生产控制器入口仍保持拒绝。

## 规则与原始资源

C夹具使用固定批准SDK及编译器，创建一个原始动态WFP会话、随机子层和一条
`ALE_AUTH_CONNECT_V4` / BLOCK规则，四个相等条件必须同时满足：

- 本轮私有 `owner.exe` 路径经 `FwpmGetAppIdFromFileName0` 得到的应用标识。
- UDP协议17、远端IPv4 `10.20.11.99` 和本轮独立peer的明确端口。

没有宿主通用规则、路由/地址/DNS/驱动修改、DeleteByKey或旧对象接管。GUID仅为
观察键，不是删除或接管授权。计划键、程序和端点在首次规则调用前记录；这是QA
公有意图记录，不是产品持久事务日志。应用标识是路径标识，不是PID、不可变代码
或端口代次证明；原父端另持两个私有镜像、批准解释器与81个安装来源的读句柄。
两镜像字节相同但私有路径不同，对照不会匹配owner的应用路径。

每轮四个原始原子Job分别运行owner、不同镜像control、只读observer及原镜像after。
全部原始子进程/Job在95个固定读句柄之前退役；不根据保存PID操作。观察者通过
独立只读引擎按精确键确认过滤器和子层都不存在，然后运行after。
父端10s阶段/16384字节输出、固定至多12条阶段标记、原生可执行文件262144字节
上界保持。NativeReadPipe只读原始管道，未知关闭不重试、不补造正常结果。

## 两轮独立收包与真实回执

| 观察 | normal | force |
| --- | --- | --- |
| 基线 / 不同镜像对照 / 关闭后实际往返 | 3 / 3 / 3 | 3 / 3 / 3 |
| 受阻探测 | 3次sendto均返回73，200ms未收到回声 | 同左 |
| 立即拒绝 / 未完成发送 | 0 / 0 | 0 / 0 |
| 独立Linux序号 | 0至8，阶段0、3、2各3包 | 同左 |
| Linux peer退出 / EOF / 原始socket关闭 | 0 / 是 / 是 | 同左 |
| 精确过滤器 / 子层独立缺失 | 是 / 是 | 是 / 是 |
| 实际观察的owner退出码 | 0 | None，未制造0 |
| 终止API前Job已为空 | true | false |
| 原始终止API被调用 | true | true |
| 正常Job完成 | true | false |

`sendto`返回成功不等于报文被对端收到，更不能作为计费成功量。这里的受阻结论
来自限定时间内的无回声、独立peer严格序号及不同镜像/前后正向对照；没有把
WSAEWOULDBLOCK当作发送完成或规则拒绝。每个probe创建新socket，只发送一次，
非阻塞FIONBIO配合200ms select/一次recvfrom，核对实际回声源地址和端口，没有
connect、重传或排队。本项不覆盖既有流的重授权或任意时长网络。

normal明确释放并取得engine_closed终态、实际退出0和终止前Job空。底层关闭
随后仍调用TerminateJobObject，因此API调用为true不等于杀死了活动子进程。
force走原始Job强制关闭、退出码未知且无正常engine终态；关闭首先关闭stdin，
可能与EOF处理交错，不能推出唯一的内核终止原因或补造engine_close。
独立规则缺失与原始Job退役是分开的事实。动态会话消失会撤去阻断，本实验不证明
全局阻断在崩溃后仍有效，不授权激活正式VPN或宽松恢复。

## 构建、来源与验证

第三构建 `build/task179-filter-build-v99f_l1x`，可执行文件155648字节，SHA256
`8df98c13f3e7a8cca91035486cb0bff70772cd2786b219c360fea89041251dcb`。
C源码SHA256 `346e69ad784aa455f894664be88fc0d2c3bb362cf16e5312cc7cf9e9d44a82f1`。
[第三构建](../.idea-to-code/continuous-hardening/artifacts/task179-filter-build-v3.json)
SHA256 `f9cc7753b044369d582e997fe879675536dd9037e24770b3cf33fadfbe102477`；
[最终回执](../.idea-to-code/continuous-hardening/artifacts/task179-filter-audit-v2.json)
SHA256 `80636fb83ee6d4422acc7ba19c8a12cfd257bf380da5a3f0c8ccff33e65eeb96`；
QA/实际协调器SHA256
`dc89f5eea68e4ad66f3a80f996329649de3230ecaa78c7048cfcccd26ba62fcc`。

精确编译器、链接器、既有socket/IP SDK以及3个WFP头/2个附加导入库逐项核对。
严格C11/W4/WX/静态CRT编译和原生WFP API导入集合检查通过；未在本机运行此原生
程序。实际父端使用TASK178已验收的私有安装解释器及其固定哈希，不从PATH回退。
固定9源QA引导保持原字节；当前103项源码、dev21冻结83项、历史包保持不变。
所有成功/失败队列的旧Windows92/Linux41保护before/finally一致。

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task179_filter_native.py --self-test
```

8项模型通过，覆盖实际独立peer的错误阶段/重复包/短发送/超时/未知关闭，强制结果
不能冒充0、缺失独立观察、未完成发送和错误类型拒绝；实际生成的ready、一次关闭、
代码祖先检查及原始Job属性读取函数都执行正反例。Ruff/格式、三个执行脚本逐字节
与AST、来源/旧保护/文档链接另行核对。没有运行完整根检查或产品过滤器写入验收。

## 保留的失败与审核修正

- `684fe267b6`：生成脚本缺stat；启动native前拒绝。补导入并增加实际生成祖先
  检查的执行模型，不能用AST解析通过代替依赖执行。
- `4b35b3fe68`：旧QA工具解释器未通过这里的私有文件检查，仍未启动native；
  改用已验收的TASK178私有安装解释器，保持原严格ACL，没有修改权限或策略。
- `f8a7973aad`：首次native就绪超时，未采集内部阶段。不能以后加诊断追称当时
  已知卡在哪一步。另一个原始只读C观察者正常0，确认该轮精确规则/子层缺失。
- `c6d5ca3084`：第二不可变构建增加阶段，实际到blocked-probes后超时，peer仅3个
  基线包。原Job关闭、退役/排空及终止API均确认，退出码仍None；另行只读查询确认
  缺失。具体阻塞系统调用未确认。第三构建改用非阻塞探测，没有延长超时。
- `678c39d8b5`：两轮原协调器0和流量通过，但审核发现job_terminated是按分支
  填值，不能充当原始属性。原[暂定回执](../.idea-to-code/continuous-hardening/artifacts/task179-filter-audit.json)
  保留；改为读取实际属性及终止前为空，增加真实类型对象的生成函数模型，最终
  新队列39e5783783通过。未重写旧回执或把旧字段改称已经直接采集的属性。

前两构建及复制C/可执行文件、所有原始脚本与失败日志保留。原始peer均完成有界
收集及EOF；测试资源和来源不靠删除历史、重启或清空日志来通过。被忽略的原始
QA材料留在工作区，本地Git源码提交不是这些材料的异地备份。

依据Microsoft [对象管理](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)、
[FilterAdd](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0)、
[应用标识](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)与
[ALE层](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers)确定候选契约，再以本次实测
限定结论。未证明生产持久过滤日志、崩溃后持续阻断、IPv6、路由/地址/DNS归属、
控制器集成或完整VPN；运行时版本/签名/哈希也不是实时漏洞清查。
