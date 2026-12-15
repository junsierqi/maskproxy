# POSIX 根检查入口：LF 修复与验证边界

TASK181 / REQ181 修复 `scripts/check.sh` 的实际 Linux 启动缺陷。原文件的第二行
`set -eu` 带CR，Linux `/bin/sh` 在运行任何项目检查前就退出2；同样前两行改LF
后退出0。Windows Git Bash 接受这两种输入，`bash -n` 也不能代替 Linux 实际运行。
初次本地预期失败检查因此拒绝；真实Linux两行探针确认原因，未执行后面的项目命令。

## 有限改动

`.gitattributes` 继续默认 `* -text` 保留原始字节，仅新增
`/scripts/check.sh text eol=lf`。该入口改为UTF8/LF；PowerShell保留原CRLF。
两根入口在原生工具前各运行一次 `scripts/check_entry_test.py`，并将它加入两条
Ruff检查/格式参数清单。其余命令和选项保持原字节内容；没有移动目录或改变根
CMake负责原生后端、Python/Web各用自身工具的结构。

新便携回归不依赖Git、服务器或原生运行时：5项测试检查实际入口字节、BOM/CR/
编码/头部反例、仅一个LF属性例外，以及早期登记/格式检查接入。根默认字节策略
未放宽，82项工作SDK及83项冻结dev21包输入、副本/旧归档保持不变。

Windows实际Git使用另一个临时索引，`core.autocrlf=true`检出87个选定文件：
入口仍为LF，83个冻结输入逐字节一致，真实索引未改。没有stash/reset、强加忽略
文件或处理无关untracked local。临时索引/检出证据保留在本地验收目录。

## 真实 Linux shell，依赖明确为空操作

实际队列 **task181-posix-f500f71854**，原始协调进程退出0。测试使用批准的
Python3.12工具路径/哈希和既有启动身份，核对已安装81项QA来源；root控制的
系统shell/true和选定包版本在开始/结束相同。观察到dash版本0.5.12-6ubuntu5、
coreutils9.4-3ubuntu6.3；不是升级依赖或实时漏洞清查。

脚本来源经固定哈希白名单、最多65536字节stdin传入，写入封印的匿名memfd后
由 `/bin/sh` 读取。没有在服务器写临时脚本或更改PATH、目录、配置等全局状态。
新子进程自己的PATH指向不存在路径；dirname/find/cmake/ctest/npm是固定shell
函数，manager固定为 `/bin/true` 或已确认不存在的测试路径。虚拟脚本根仅用于
验证cd和参数；没有运行clang-format、编译、Python项目测试、npm、网络、TPM或浏览器。

| 分支 | 实际退出码 | 观察耗时ms | 含义 |
| --- | --- | --- | --- |
| 原CRLF两行前缀 | 2 | 62 | 在任何项目命令前拒绝 |
| LF默认流程 | 0 | 166 | 早期回归、CMake/CTest/Ruff/Web参数编排 |
| 全部可选参数 | 0 | 177 | browser/network/device-hardware/legacy参数及环境传递 |
| CMake失败夹具 | 7 | 68 | 后续CTest/项目检查不再派发 |
| 缺失manager路径 | 1 | 68 | 在工具派发前明确失败 |
| 未知选项 | 1 | 171 | 保留默认检查后拒绝未知参数的现有语义 |

5s阶段、每例16384字节输出上界保持，最大实际输出8252字节。耗时包含启动和
空操作，不是构建/测试性能数据。回执记录实际观察的退出码，不把预期非零改成0。
“未创建主机测试文件”描述固定夹具的显式操作；本项没有进行整机逐系统调用写入审计。
真实root检查依赖仍需安装，以上退出0只接受夹具编排，不表示完整检查链通过。

六个原始GuardedProcess使用未回收leader的WNOWAIT身份及原始进程组清理；每例
结果、EOF和关闭已确认后才显式释放95个只读FD，95个均已关闭。没有按旧PID
重新认领，未触碰TASK169本机未知原生进程。源FD/路径/哈希和root权限核对不是
Linux不可变FD执行保证，也不证明外部服务队列退役。旧Windows92/Linux41保护
before/finally一致，没有修改驱动、网络、Docker服务或旧日志。

## 证据与可重复检查

```powershell
python scripts/check_entry_test.py
python .idea-to-code/continuous-hardening/artifacts/qa_task181_posix_entry.py --self-test
```

5项便携测试及6项QA模型通过，无跳过，Ruff/格式及PS/Bash语法通过。模型实际执行
生成的帧解析/metadata helper，拒绝重复键、非法来源/选项/类型、错误退出/未知
关闭、错误顺序/可选命令泄漏/环境、外部可写工具及额外根脚本改动。实际Linux
结果和Git检出另行执行，未从这些模型推定真实平台成功。

[原始验收回执](../.idea-to-code/continuous-hardening/artifacts/task181-posix-entry-audit.json)
SHA256 `221c5529586d5cf84836038785b1c85738ebaa05933463232d2c91b51068d497`；
QA/实际协调器SHA256
`7d22c527609c7c925660a2056014d570499cb108bd39eb6b7a5e5261d28e129b`；
修复后shell SHA256
`e29b5f21275733b52fbf541b9ced37be1bc7c5c916332021b688802019b041db`。
选定107来源相对TASK180的105项，仅有两根入口授权差异，并纳入属性文件/新回归。
旧的当前105来源检查器按预期拒绝后来的根入口变化；新检查明确核对差异，历史
回执和冻结包不重写。首次QA曾误认为属性文件也是CRLF，按原属性实际LF检查追加
例外后通过；没有归一化其他文件来迁就断言。

这是开发入口可靠性修复，不是新客户端打包、原生过滤执行器、VPN/恢复、Windows
网络激活或MB-4完成。后续继续[固定过滤意图](windows-wfp-udp-intent.md)的归属与
执行集成；[开发规则](development-rules.md)继续约束财务、设备及原始资源退役。
