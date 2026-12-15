# 暂存运行时：实际原始子进程生命周期

TASK186 / REQ186 在Windows85验证[RuntimeStage源码组件](windows-runtime-stage.md)的
正常恢复执行和挂起中止。source111/工作SDK84不变，安装依赖仍为[dev21 SDK81](desktop-package-dev21.md)，
仅将精确RuntimeStage源码作为一个固定模块内存装载；不是安装SDK84或完整VPN验收。

## 固定实际路径

父进程使用批准的私有dev21解释器/精确SHA/原boot，固定九模块QA bootstrap和
已安装81项源码的原读句柄及来源核对。RuntimeStage模块固定SHA
a753e5adb34b2cf6478593a1ca8e72525970aae03d31993f328d66145d8fdc3a，
虚拟模块路径不作为文件资源消费者；批准清单仍由已安装原SDK读取。

每轮新私有根/暂存父目录，实际查询当前token profile。源为C:\Windows的反例
明确替换private_directory/Pin构造为目标探测陷阱；真实profile代码先拒绝，陷阱
次数0且stage注册表为空。这是选定目标接口的实际反例，不是全系统调用无I/O审计。
正常构造则使用真实Approval/ACL/Pin和独占新副本，源/目标与祖先共21个读句柄。
空间观察包装器调用原disk_usage并原样返回，不替换空闲值或放宽资源边界。

核心使用已安装包自己的NativeWindowsProcess/MessagePipe精确类型，在原Job中
挂起启动，固定参数仅msg-channel和version；不进入拨号。Stage关联原child/channel，
核对确切新路径、原进程身份及当前token owner SID。正常轮用原句柄取得
ResumeReceipt(previous_count1/相同identity)，读版本及EOF；中止轮不调用resume。

另一个原QA Job只运行[TASK184不可变只读C](windows-owned-runtime-paths.md)，
对新副本/批准源/新副本查询AppID。原构建/源码/可执行文件/工具/导入哈希保持；
没有新编译或本机原生执行，没有BFE engine/filter、socket或网络配置写入。

## 最终逐次关闭观测

最终队列task186-stage-ec596d356f，原协调器0；日志
build/task186-native-traced-1797335588738.log。正常/中止各一个核心和一个C原始Job。

| 实际字段 | 正常轮 | 挂起中止轮 |
| --- | --- | --- |
| 原始resume attempted/result/receipt | true/1/true | false/None/false |
| 核心观察退出码/EOF/normal | 0/true/true | None/false/false |
| 核心Job关闭前为空 | true | false |
| 核心closed/exit_confirmed/job_drained | 均true | 均true |
| 核心job_terminated实际属性 | true | true |
| 核心输出 | 357字节/严格Windows头 | 0字节/无版本结果 |
| 只读C Job | 0/EOF/normal | 0/EOF/normal |
| 只读C输出 | 1424字节 | 1424字节 |
| 副本/空间检查 | 7448407字节/123次 | 7448407字节/123次 |
| 最小空闲 | 2133098496字节 | 2125205504字节 |
| profile反例目标探测 | 0 | 0 |

job_terminated在正常轮也为true，因为底层close对已空Job仍调用终止API；不代表
杀死活进程。中止轮保留None和缺少正常回执，不能说核心正常退出或已经执行VPN。
挂起/本夹具未resume也不构成排除恶意管理员外部操作的沙箱证明。

关闭由真实Stage执行：原child/channel退役后，才允许每个内部原Pin.close。QA只在
这段期间临时包装精确已安装Pin类的close，按原对象身份识别21个句柄；每次调用
原方法之前直接记录core.closed/exit_confirmed/job_drained/channel.closed，要求
四项原始值均为true，再对同一对象调用原方法一次，并在finally恢复类方法。
两轮各21条完整观测全部通过，随后内部21个原句柄和外层94个源码/解释器/目录/C
程序读句柄全部关闭。此项是明确仪表化的顺序证据，不是无仪表时延或全系统审计。

只读C先正常退役；Stage关闭原始核心/通道/内部Pin后，外层原生命周期标记才允许
释放QA Pin。部分构造/原关闭未知保留原Stage/通道/Job与外层Pin，不按PID/名字
重新认领，也不再次尝试不确定关闭。关闭后四个Stage观察属性均固定类型拒绝，
注册表空，既有进程内安全资源检查无pending。没有持久归属/恢复或删除操作。
两主机旧Windows92/Linux41 before/每轮after/finally逐项一致，source111/冻结83/
历史副本和归档保持。保留新副本，不清理旧记录、原始日志或本机TASK169未知现场。

## 初轮证据及模型

初轮task186-stage-81e1a84935正常/中止、源/身份/Job和最终句柄状态均通过，
原协调器0，日志build/task186-native-1797335284604.log。初轮关闭顺序由精确执行
源码和最终状态关联，未逐Pin采样；保留为初轮组件结果，不冒充最终直接观测。
补独立preclose采样后，用全新队列和v2 audit取得上面的逐次顺序证据；产品源码
没有改动，超时/资源/保护断言未放宽。

7项QA模型通过，覆盖正常/中止严格类型与字段、force不冒充0/receipt、未知/错误
闭合/源/profile/资源/身份/AppID拒绝，执行实际生成的状态读取函数、清理finally
以及Pin observer正反例。四项原终态任一false时，模型确认原Pin.close未被调用。
原生成清理代码在未知原关闭时不重试、生命周期标记保持拒绝；不是另写一套模型
函数替代真实生成定义。首次本地模型漏装require依赖，补实际生成依赖后通过；
Ruff长行在远端运行前修正。没有远端失败队列。

Ruff检查/格式、执行脚本与AST/来源、文档链接另行复核；没有完整根套件/CI、新版
包安装、真实VPN流量、设备/计费、路由/地址/DNS、崩溃/重启或实时漏洞清查。

## 来源

artifacts前缀为.idea-to-code/continuous-hardening/artifacts/。原始材料被忽略，
本地Git提交不是这些材料的异地备份：

- qa_task186_runtime_stage_native.py SHA256
  5c72b8fedf697311df57f9baba73d4eddfab5e651e7a1363f01cd5d307642fb2。
- 最终task186-runtime-stage-native-audit-v2.json SHA256
  ab7a3eba2d73d559dfee4e8903c6ee3ddf346c9ca88c0b2af3204fbe06f1b3ae。
- 初轮task186-runtime-stage-native-audit.json SHA256
  9f1a86230d864563385ec9113bae217cb6eccff1c6193f23e9fea25a9e06b9ce，
  初轮实际协调器SHA25f57460845980846afee5b86f1f539f09dd2d597f971e4551fd0e5c8983fd58。
- 最终create脚本SHA256
  7b5e114841fdfb9c6e234dcccd69e2d9568a2f7f65904c3dc219efdaf6aa7445；
  run脚本SHA256 a3780c1300a46df069ed3a8e1758a8fb53926ba711003f59b0771231a29b1a4b。
- 两队列原始协调器/执行脚本/normal和abort回执/保护快照完整保留；
  最终复核build/task186-final-check.py。

下一步继续持久目标归属、原始过滤执行器/日志与控制器集成；当前不自动打开正式
Windows连接入口，不凭路径/hash/AppID重构原始资源，不把组件通过称作需求全部完成。
