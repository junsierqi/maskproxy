# Windows 正式网络入口的恢复策略检查

TASK-177 / REQ-177。当前开发源码版本为 **0.1.0.dev21 / SDK81**；新版构建/安装
验收仍待后续任务。原dev20的82个构建副本、归档及已安装SDK80保持不变；它们没有
这次入口修复。不要用旧安装包代表新源码行为，也不要修改旧回执补认新能力。

## 已确认缺口与修复

正式控制器的 `connect` 在旧网络日志为空时仍可进入旧TAP/core路径，`recover`
也仍调用旧全状态检查和适配器恢复。旧机器的待恢复保护记录不等于全新状态的
策略检查。TASK173–175的UDP/核心实验尚未接入完整恢复流程，因此不能据其通过
就允许正式Windows网络入口运行。

新增不可由环境或CLI选项打开的 `require_network_policy()`：Windows上的
`connect/recover` 返回稳定错误 `windows_network_policy_unavailable`，CLI退出1。
CLI在构造Controller之前检查；两个SDK方法在读取对象属性或进入网络锁之前检查。
不访问配置目录、密钥、运行时、驱动、网络记录或恢复执行器，不回显传入路径；
旧记录保留，状态查看仍是独立入口。信号处理器在CLI结束时恢复。

帮助、TAP只读查询、初始化/注册、打开密钥和状态查询没有增加此限制；Linux检查
为空操作，原方法主体及CLI派发经AST比较保持不变。此检查约束正式公开入口，
不是针对管理员自行执行内部辅助函数或修改Python代码的OS沙箱。

先前Windows正常连接/HOLD/恢复结果保留为历史，不代表当前入口可用或方案1完成。
仍须实现并验收可靠归属的网络写入、转发隔离、地址/路由/DNS、断流、崩溃/重启
恢复，然后另行审核公开激活。不能提供临时绕过开关来恢复旧路径。

## 测试与实际平台证据

从已准备的开发环境运行：

```powershell
python clients/desktop/test_windows_controller_gate.py
python clients/desktop/test_controller.py TapStatusDispatchTests CoreStopTests LoopTests
python clients/desktop/test_windows_udp_relay.py
python clients/desktop/test_windows_udp_transport.py
python scripts/build_desktop_test.py
```

新增10项明确替身测试通过，覆盖SDK先于锁/属性拒绝、CLI先于构造拒绝、私有路径
不探测/不回显、环境不能绕过、信号恢复，以及Linux和非网络命令的正向派发。
28项既有纯控制器模型、34项转接、24项UDP和11项构建模型通过，无跳过。
原18个Windows旧网络组合测试明确标记平台跳过；Linux原断言和方法主体不变。
没有跑完整旧Windows网络/HOLD硬件验收或完整根检查，不能把这些跳过算通过。

6项QA模型另通过旧方法触及锁的无OS效果反例、旧82副本/历史归档、新103来源及
窄AST差异、18个显式跳过、输入/输出类型和来源拒绝、原Job限制、生成代码AST与
生成定义的实际解码执行。Ruff/格式及根PS/Bash脚本语法通过。改动保留旧文件换行。

实际Windows85队列 **task177-gate-2c686d81d9** 使用原批准Python3.13、已安装80个
旧依赖及固定新控制器源码。新源码嵌入原始私有、固定读句柄持有的QA脚本后编译；
它不是从新版安装包加载的控制器，也没有通用的产品动态代码执行接口。
原始进程/Job退出0且正常关闭，先于93个源码/脚本/解释器/目录读句柄释放。

实际Windows平台完成4次CLI策略拒绝与2次SDK拒绝；导入后调用区间的socket、
ctypes DLL/调用和Popen审计尝试为0，信号恢复，Windows旧92项/Linux旧41项保护
开始/finally相同。此项没有进行网络流量、CNG密钥或宿主网络修改。
[原始回执](../.idea-to-code/continuous-hardening/artifacts/task177-windows-gate-audit.json)
记录新控制器SHA256
`bf1c3e7e20675c73777e7fa75d6918eec1222090f282fc0b6ac9ac6dfe54f652`。

最早本地模型曾因精简PATH找不到Git而中止，未连接远端；改为明确Git路径。
远端失败队列 `task177-gate-248c67c9cf` 保留，原子进程退出1，未取得成功终态回执，
两端旧保护finally一致。生成子脚本漏导入 `re`；补齐导入并增加实际生成定义的
解码测试及仅阶段/异常类型的受限诊断后，全新队列通过。没有修改产品门禁来通过
测试，也没有把后加诊断追称首轮已采集的错误文本。

后续安装验收须明确验证dev21的真实CLI；在此之前，本项只接受源码与固定嵌入
新控制器的原生平台拒绝组件，完整Windows VPN/恢复及MB-4依然未完成。
