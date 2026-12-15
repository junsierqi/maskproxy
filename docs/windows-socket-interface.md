# Windows 自有 socket 出站接口验证

TASK169 / REQ169 完成的是原生 socket 组件夹具验证。完整 VPN、物理接口出口、
OpenVPN 接入、默认路由、DNS、长会话和恢复验收仍未完成。

## 实现与实际结果

独立 C11 程序使用固定 Windows SDK 声明，静态 CRT、W4/WX 编译。
只有 GetIfTable2 / FreeMibTable 两个 IP Helper 导入，读取唯一软件回环接口；
没有地址、路由、DNS、过滤器或驱动写入，也没有创建子进程的原生代码路径。
观察到接口 index1、LUID6755399441055744；这是当前观察，不能作为代次或归属证明。

[IPv4 文档](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
规定 IP_UNICAST_IF 设置使用网络字节序、读取使用宿主字节序。
[IPv6 文档](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ipv6-socket-options)
规定 IPV6_UNICAST_IF 使用宿主字节序。实际 Windows85 队列
`task169-c3009ab1ce`、原始本地协调进程 exit0 的结果如下：

| 观察 | IPv4 | IPv6 |
| --- | --- | --- |
| 设置值 / 读取值 | 16777216 / 1 | 1 / 1 |
| 未设置的兄弟 socket / 复位后的 socket | 0 / 0 | 0 / 0 |
| 选择接口 / 兄弟 socket / 复位后请求与回声 | 3 / 3 / 3 | 3 / 3 / 3 |
| 原始独占 port0 绑定后端口 | 53389、53390、53391 | 53392、53393、53394 |
| 已成功 closesocket 的原始 socket 数量 | 3 | 3 |

所有请求和回声逐个核对长度、完整序号载荷、原始对端地址和端口，共18次往返、
36个数据报。IPv6 明确 V6ONLY；接收端及兄弟 socket 的接口选项始终为0。
设置、复位均作用于保留的同一个原始 SOCKET，没有根据数字句柄重新认领对象。
WSACleanup 成功。elapsed_ms 为0仅反映本次时钟粒度，不是吞吐或延迟测量。

远端使用原有批准 Python3.13 工具、已验收 dev19 的79个 SDK 源文件及原始
NativeWindowsProcess 原子 Job、NativeReadPipe、PinnedPath 和 NativePins。
原始 native child exit0、normal_job_closed、child_before_pins 均为真，之后才释放
源文件、目录和可执行文件读句柄。旧92项保护在前后快照中一致，原有启动身份未变。
新根目录为 `C:/Users/test/mpqa-20261210/t169-socket-753104a8bfba`；
只添加自有测试文件，没有新安装、改系统权限或采用旧未完成状态。

## 上界及失败记录

程序固定每个接收/发送 socket 超时200ms，执行中检查5s期限；协调方10s检查
原始 child，输出最多16384字节，可执行文件150016字节，小于262144字节限制。
同步系统调用及内核取消不受用户态期限的强制中止保证，不能把期限当成所有
平台均能及时退役的证明。

首次本地构建 `build/task169-socket-if-_63cw4oo` 严格编译与导入检查通过，
原生执行却没有返回输出；10s后协调程序仍未完成，随后原始执行会话被中断，
会话结果为1。诊断通过保留的查询句柄核对新建私有构建路径、实际可执行文件哈希、
父进程49876及创建时间 `2026-12-15T03:48:10.006496Z`，观察到退出码已为1、
原始进程句柄等待仍返回258。由于已处于退出状态，诊断没有调用 TerminateProcess。
这个本地进程的最终退役仍未确认；不认定 socket 正常关闭，不重启或删除其文件。
确切内核原因没有确定，不能据此认定接口选项不支持或找到了超时根因。

首次远端队列 `task169-f2ca6bd944` 在上传及启动原生程序前拒绝创建目录：
private_directory 默认 create=False，调用缺少明确 create=True。
修正这一调用参数后使用新随机目录重跑。前后92项保护一致，失败材料保留。
没有放松目录权限、采纳已有目录或减少断言。

## 可复现与证据

仅源码/模型检查，不执行原生程序或连接测试机：

    python .idea-to-code/continuous-hardening/artifacts/qa_task169_socket_interface.py --self-test

五组模型挑战实际输出消费者的字节序、类型、计数、端口、重复/未知/缺失字段、
大小、截断、额外内容、顺序及关闭证明，并验证冻结81输入、选定97源文件及历史归档。
实际原生运行使用 --remote，由私有入口通过标准输入提供既定 Windows85 上下文；
不要把口令或上下文写入命令行、文件、日志或版本库。默认不执行本地原生重试。

- [不可变结果](../.idea-to-code/continuous-hardening/artifacts/task169-socket-interface-audit.json)
  SHA256 `d26c6668bcdd5944e1e9e492c03762a51a4e9a1237ae698038619b0915c58a6e`。
- [协调代码](../.idea-to-code/continuous-hardening/artifacts/qa_task169_socket_interface.py)
  SHA256 `a61d67d47cb3fa7c5b8570636f41ab5b695a56c3e01d41c4a9035c289ee65675`。
- [原生代码](../.idea-to-code/continuous-hardening/artifacts/task169-socket-interface-oracle.c)
  SHA256 `370ed7e2f9a3650503ca88d894cf56745cc43cc3b2b5402b66829decb69c3f63`。
- 可执行文件 SHA256
  `b2f529756e844436c459f3f41b7351e598807663e4ebef0f9654668b3e8e3efb`；
  原始输出 SHA256
  `0ca93183e26a30c4a3170aab1559ca0b1a5fe41a92eb788d35e0c9d16e9e7ac3`。

当前 QA 与队列中的 executed-coordinator.py 字节相同，原生源码与最初编译副本相同。
dev19 的81项冻结构建输入、97项选定源文件及旧归档保持不变。本项没有发布新版本，
也没有改变 SDK、业务、额度或设备绑定逻辑。

接口选项不会限制默认收包接口，不能固定接口 index 的代次或证明物理 egress。
回环样本不证明 OpenVPN 的绕行路由、SOCKS UDP 行为、策略1恢复或完整隧道安全。
下一步仍需独立规划跨机器传输和成熟核心的实际接入；旧恢复保护继续保留。
