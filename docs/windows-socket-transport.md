# Windows 到 Linux 的自有 UDP 传输验证

TASK170 / REQ170 在[双栈回环验证](windows-socket-interface.md)之后，完成了实际
Windows85 到 Linux99 的有限 UDP 请求与回声夹具。未接入 OpenVPN 或客户端控制器，
没有更改默认路由、地址、DNS、防火墙、驱动、服务、计费或设备逻辑。

## 实际结果

实际队列 `task170-902d34c8a7`，原始本地协调进程 exit0：

| 项目 | 观察结果 |
| --- | --- |
| Windows 源 / Linux 目标 | 10.20.11.85 / 10.20.11.99 |
| Linux 原始 port0 绑定后的端口 | 59062 |
| 当前接口 index / LUID / 类型 | 21 / 1689399716741120 / 6 |
| IPv4 网络序设置值 / 宿主序读取值 | 352321536 / 21 |
| 未设置 socket / 复位后 socket 的选项 | 0 / 0 |
| 未设置接口、显式接口、复位后三组往返 | 3 / 3 / 3 |
| Windows 两个独占原始源端口 | 52290 / 52291 |
| Linux 独立观察源端口 | 前3个52290，其后6个52291 |
| Linux 独立观察序号 | 0至8，顺序完整 |
| 成功请求 / 回声 | 9 / 9，共18个数据报 |
| Windows 原始 socket / WSA | 2个正常关闭 / 正常清理 |
| Windows 原始 Job / 文件句柄顺序 | normal_job_closed、child_before_pins 均为真 |
| Linux 原始 socket / SSH 进程 | 正常关闭 / 原始退出码0且EOF |
| 旧 Windows / Linux 保护 | 92 / 41项与TASK168基线和最终快照相同 |

每个载荷为73字节，含本次64个十六进制字符的测试标记、组号和组内序号，逐个比较完整
字节、长度、对端IP及端口。九个请求和九个回声各657字节应用载荷；这是测试载荷，
不能作为业务账单、IP开销或加密层字节的证明。标记只用于夹具关联，不是认证凭据。
Windows elapsed_ms=0受时钟粒度限制；Linux elapsed_ms=860还包含等待Windows启动的
时间，两者都不是吞吐或链路延迟测试。

Windows 使用[GetBestRoute2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2)
读取固定目标的路由和源地址，要求源为85；随后用
[GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2)
核对当前LUID、index、非回环及Up状态。只有这两个IP Helper导入，没有网络表写入。
类型6及跨机器回声不证明所有物理跳数或具体硬件出口，更不固定接口index代次。

## 执行边界

本机仅严格编译、链接、导入检查，不执行新原生程序。Windows85复用批准工具、
已验收SDK79及原始原子Job/读句柄，程序独占两个绑定现有源地址的port0 socket。
固定200ms IO超时、程序中5s检查、父端10s轮询、16384字节输出和262144字节可执行
文件上界；实际可执行文件147968字节。同步系统调用及内核取消不因此获得绝对期限。

Linux99原始SSH进程使用批准的root控制解释器及既定启动身份，只拥有一个绑定99的
port0 socket。首次就绪消息交回端口，30s总期限、最多64次读取、200ms等待、81字节
读取上界；错误来源、标记、错序、源端口变化及部分回声发送立即拒绝。finally仅关闭
保留的原始socket一次；关闭失败不能生成成功终态。父端在Windows失败时也收集原始
Linux进程终态，不根据保存的PID发送信号。没有Linux安装或文件、挂载、包、服务改动。
Linux批准路径执行仍不是不可变FD执行或实时漏洞清查。

新Windows私有根为 `C:/Users/test/mpqa-20261210/t170-socket-6e73973d60eb`。
旧TASK169本地失败进程最终退役仍未确认，保留其文件和证据；本项未重试它或重启宿主。
dev19冻结81项输入、97项选定源文件、历史归档和旧保护保持不变，没有新版本发布。

## 检查、失败与证据

    python .idea-to-code/continuous-hardening/artifacts/qa_task170_socket_transport.py --self-test

七组模型实际调用与远端相同的peer函数，覆盖正常交换、错误来源/载荷/重复/端口、
部分发送、读取预算/期限、就绪输出失败、关闭失败，以及独立原生/peer输出消费者的
类型、字节序、计数、关闭、未知字段、重复字段、截断和大小拒绝。模型不是跨机器证明。
--build仅构建新独占输出；--remote由私有入口通过标准输入传入既定两机上下文，
不得在命令行、文件、日志或仓库保存口令。已经存在的build/audit记录拒绝覆盖。

首次构建 `task170-socket-build-yv3jc9e5` 编译、链接和模型均通过，导入检查器漏了
BestRoute前缀，导致实际GetBestRoute2未被匹配而拒绝。修正检查器后，新构建
`task170-socket-build-4bmjdy3s`要求准确匹配GetBestRoute2和GetIfEntry2，保留旧日志，
没有降低只读API限制。构建记录中的native_executed=false保持构建阶段事实；
后续实际运行结果单独写入audit，不回写旧记录。

- [构建记录](../.idea-to-code/continuous-hardening/artifacts/task170-socket-transport-build.json)
  SHA256 `eaf8295a520321a224464bf5b7b10c594c00ff20ae2a47f4168e3323624ac005`。
- [实际结果](../.idea-to-code/continuous-hardening/artifacts/task170-socket-transport-audit.json)
  SHA256 `749e941ab658c82dd5a4566cf61708228211cb87cedf3934646c430e5000734a`。
- [协调代码](../.idea-to-code/continuous-hardening/artifacts/qa_task170_socket_transport.py)
  SHA256 `0850b7c5c422e0ec8f29a10602bb075b49d9e000501f85bad4c883d13df5447e`。
- [原生代码](../.idea-to-code/continuous-hardening/artifacts/task170-socket-transport-oracle.c)
  SHA256 `d172e9a0fb3f6148f00818addc0af37fa6c701b0d69ab55a98bd58c949ad5b05`。
- 可执行文件 SHA256
  `2ffeb2c012649fd8afba30fa85280039e8dd15f08015b32660f83f5e28d6e55c`。

完整执行副本、原始输出、对端就绪/终态、原始退出状态和前后保护快照保存在上述
实际队列。结论仅为既定网络中的有限UDP传输支持；不证明断网、故障、重启、持续
运行、接口代次隔离、入站过滤、OpenVPN绕行路由或完整VPN验收。下一项应在独立
范围中实现客户端传输组件及其拒绝/恢复边界，再验证成熟核心接入。
