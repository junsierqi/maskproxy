# Windows 原始本地 UDP 转接实测

TASK-174 / REQ-174，**fixture-only**。真实 Windows85 使用 TASK-173 暂存转接源码，
依赖原 dev20 的 SDK80 安装内容，与 Linux99 独立对端完成九次 73 字节往返。
这次核心替身是自有 UDP socket，没有启动 OpenVPN，也不是新版安装发布或完整 VPN。

## 来源和执行边界

[源码组件及设计](windows-udp-relay-component.md)的转接模块 SHA256 为
`abaca5877e5110b906d3d917e330e05dcfc687e0debc1306000063f1cf39357b`。
原 dev20 的 82 个当前输入、构建时副本和归档保持原字节，已安装的 80 个依赖源文件
继续逐一核对并持有原读句柄。新转接模块另存于本次独占私有目录中的 `relay.py`，
严格校验私有文件、固定 SHA 和原读句柄后，以固定包子模块名显式加载并核对来源。
**单独暂存的一个文件不是已经安装的 SDK81 发布包。** 不从当前工作目录或 PATH 回退。

沿用已批准 Windows QA Python3.13 解释器、九源固定内存预检、严格私有状态根与
代码祖先 ACL 角色。原始 `NativeWindowsProcess` 原子 Job 启动新子进程，使用
`-I -B -S`；并未换成 WFP 验收的 37 文件 Python3.14 运行时。父进程传输头保持
8925 字节、16384 上限、原始非阻塞管道和 10 秒阶段界限；输出上限 16384。
源文件、脚本、解释器及目录的 **94 个原始读句柄**一直保持到原子进程/Job 正常关闭。
这些有限超时不是内核取消或性能保证。

QA 复用 TASK-172 的实际函数与协调器 AST，使用新命名空间和逐一核对的窄接缝，
没有修改历史辅助模块全局变量。快照 `finally`、固定 Linux 对端、原 Job 生命周期、
输出和资源界限保持原语义。新增一个暂存源的固定持有步骤，不放松 ACL 或旧保护。

## 实际结果

成功队列 `task174-relay-3004b19881`，原始本地协调器退出码 **0**。
Windows 私有执行根为
`C:/Users/test/mpqa-20261210/t174-relay-196308aaa828`；确切根以
[不可变验收回执](../.idea-to-code/continuous-hardening/artifacts/task174-relay-native-audit.json)
的 `remote_root` 为准。

- 创建六个真实原始 socket：两个转接对象各有回环和外部 socket，另有一个核心替身
  socket 与一个外来发送者 socket。它们都不可继承；本地 socket 独占绑定回环端口。
- 初始 `step()` 返回 `(0,0)`；一个外来端点报文被丢弃，仍返回 `(0,0)`。
  四个非法构造参数在 socket 创建前被拒绝；一个错误线程调用在 I/O 前拒绝。
- 转接对象 A 完成三次、B 完成六次往返；外部源端口分别为 **54103、54105**，
  目标 Linux 临时端口 **41507**，接口 index21/LUID1689399716741120。
  这里两个对象均选择相同接口，不是默认/选择/复位对照或网卡代次固定证明。
- Linux 独立对端实际收到并回送九包，验证序号 0–8 以及前三包/后六包源端口分组。
  外部共 18 个 UDP 数据报，不含回环九次往返及一个被丢弃报文，不能混作账单用量。
- 两个转接对象正常关闭，两个组件原所有者集合为空，两个夹具 socket 原始关闭
  各返回 `None`。Windows 原子进程退出0、Job正常关闭、先于94个读句柄释放。
  Linux 原始 peer 的 SSH 进程退出0且EOF，保留终态 `socket_closed=True`。
- Windows旧92项、Linux旧41项保护在开始及finally核对一致。

Windows 子进程观察702毫秒包含初始接收超时；Linux观察1917毫秒含启动等待。
这不是吞吐、延迟基准、物理出口、进程认证或性能优化验收。

## 失败与修正

首轮 `task174-relay-97216aa7b5` 保留，原协调器退出1。新编排错误地使用累计报文
序号，而固定独立 peer 要求每阶段0–2；peer严格拒绝并退出1/EOF。Windows父进程
没有获得正常退出0的验收回执，故整轮拒绝，不补造关闭或成功证明。旧92/41保护
finally一致。仅修正 QA 序号，产品转接源字节不变；本地模型增加独立的阶段/序号
协议检查和拒绝分支，避免用简单原样echo掩盖编排问题。后续 QA 还保留有界失败
子进程输出，不能把首轮缺失诊断追认为当时已经采集。

预运行模型另曾因假 socket 缺少 `local_address` 失败，补齐假对象对应观察属性，
并修正生成函数参数/静态名称检查；这些都是远端执行前的 QA 问题。没有放宽真实
peer、断言、来源或时间限制。新建成功队列与私有根，没有重用失败资源、清旧日志、
重启、改宿主配置或触碰 TASK-169 本机退役未知的原进程。

## 重现与证明范围

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task174_relay_native.py --self-test
```

9项模型全部通过，无跳过；覆盖实际有限编排的替身执行及独立协议、错误echo、
关闭拒绝、输入头/来源/类型/计数/终态、精确源码接缝、生成代码AST和固定上限，
九源预检定义的原生效果拦截尝试为0。Ruff/格式、当前冻结输入/历史归档、实际执行
代码/输出哈希、成功与失败快照及文档链接通过。没有重复完整根测试。

实际远端模式需要现有私有连接上下文通过标准输入，公开命令形状为：

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task174_relay_native.py --remote --installed-result .idea-to-code/continuous-hardening/artifacts/task172-c83f8706fb/result.json
```

QA SHA256 `b62e92c0797936f51a8acb7875810f6da3258dfce849f71c4ca21cc7ddd7ae2d`，
回执 SHA256 `59f10cdbc030fa2352031b296705d7754c7e5e3ae20162be1d9c34b8d2895fff`。
真实核心启动/配置白名单、核心身份和设备授权、SDK81新安装、完整路由/DNS/断流/
崩溃/重启恢复、后续协议与平台仍未验收；MB-4未完成。
