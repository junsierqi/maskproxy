# Windows 隔离验收环境

## TASK121 最终本轮结果：外部介质受阻

TASK121 / REQ123 已按外部依赖受阻关闭本轮执行，尚未验收。官方只读
ISO 的范围读取在既定20秒HTTP、40秒客户端和1200秒控制租约内不稳定；
最终 `task121-81383d409d` 实际引导约7分钟后仍仅约3%，没有 DISM 索引结果。
原客户机退出0、自有cgroup空；原16GiB文件身份/分配/首尾样本和声明回执
后置核对一致。保留所有旧保护、失败与组件证据，未安装 Windows。
当前512KiB块的缩小缓存夹具以10个独立客户端各读1块，最终分配1MiB；
该有限夹具不证明完整缓存负载。SDK62/dev4保持原历史边界。
外部验收保持待续，同时继续 MB-4 可单独推进的工程开发。

最终证据目录：`.idea-to-code/continuous-hardening/artifacts/task121-81383d409d/`。
`guest-retired.json`：normal=true/original_returncode=0/owned_cgroup_empty=true；
`current-image-after.log`：原FileID、16GiB实际分配、原声明/调用/完成回执及
首1MiB/尾4KiB哈希一致。样本不等于全盘哈希。`component-result.json`与
screen-03保留，不因生命周期成功补造DISM结果。此前f6ec真实到达WinPE命令行，
串口无输出和批处理报错仍未解决；不能把当前CDN慢解释为已证明全部根因。
原控制租约1200秒/空闲300秒从控制器ready后计，准备阶段各有自身20/40秒
与RPC限制；不能把控制租约表述成整个准备加执行的统一总上限。
旧分支/缓存块大小/失败记录原样保留；当前512KiB块的缓存虚拟EOF为
8152678400，仅缓存映射对齐，Windows后端精确16GiB EOF/分配不变。

TASK122 接续未激活的服务通道/准备日志组件，采用本地显式替身测试；不会借此
宣称原生网络写入、资源归属恢复、Windows安装或其他协议/平台已完成。

## TASK121 早期执行记录（历史，未验收）

以下保存REQ123早期逐阶段观察，最终结果以本节前的受阻摘要为准。
共用 Guest/LIMITS 已提取至 `qa_private_guest_context.py`，保留原默认/镜像
生命周期；源码模型确认七个原方法和 limits AST 相同、两个分支的原启动参数
相同。QMP exchange 新增有界参数入口，仅 QA 私有控制器使用。
`task121-785f5306a1` 实际媒体独立导出的两轮父死亡回归通过：监督进程
退出73/-9，原 pidfd 均观察 CLD_KILLED/SIGKILL，补救信号为空，导出器退役、
cgroup 空、持有最后释放。原生检查确认当前已完成镜像/133回执/声明及样本、
旧44不变。旧零文件验收没有重放；SDK62/dev4不变。

`task121-f826a50bdb` 的暂停态图确认仅有只读官方 ISO 和公开 FAT12
软盘，无数据盘/NIC。`control-preflight.json` 记录成熟 qemu-img 转换后的
1,474,560字节 FAT12 中两个文件内容匹配；原 socket peer/私有控制/外部UID
拒绝、并发执行锁拒绝、完全相同请求重放、修改/未知/非法命令拒绝通过。
首次 FAT 检查误用默认类型而失败，改为与客户机相同的显式 FAT12 参数，
旧失败记录保留。更早两轮 VGA 固件查找/错误 driveA 属性退出也保留，均未
启动 CPU、原客户机退出1、cgroup空；固定已有 vendor VGA 路径并使用
isa-fdc + 独立 floppy 设备，不修改系统安装/权限/服务。

该基线启动 CPU 后观察到官方引导的 Loading files 画面，并记录
真实内存/交换空间余量和自有 cgroup peak/events。当时尚无完成的 WinPE
控制台、串口 DISM 版本/索引或正常最终退役证据，TASK121 不能记为通过。
不接受 EULA、不设账号/密码/密钥、不安装系统、不连接客户机网络；所有
既有镜像/失败记录/保护信息均保留。这里的 CPU 引导不是已安装 Windows
或完整客户端验收。

该基线随后按原1200秒租约正常退出，实际1200.347秒，serial0；原客户机/
导出器退役、cgroup空、原镜像与保护字节相同。旧协调器的 `result.json`
仅代表生命周期组件成功，保留原字节；新增 `strict-expiry-audit.json`
明确 task_accepted=false，当前严格验收函数拒绝缺失的 DISM 元数据。
20份资源样本峰值474,021,888字节，宿主可用最小1,760,116,736字节，
SwapFree3,279,945,728字节，各样本无OOM；不是整段运行的峰值或压力证明。

已修正请求根/operation类型检查及截图句柄读取/root私有复制；源码自测新增
10项命令拒绝、5项不完整验收拒绝、8项资源边界，ACL为明确的公开夹具替身。
带同一执行锁的媒体父死亡成功 `task121-bce94c74fa`，并发入口实际拒绝
`task121-0d76455bef`；最终类型/截图原生反例仍待新探针。

受控媒体优化仍在验证：仅公开只读 ISO 使用既有签名 nbdkit cache 过滤器，
私有UID TMPDIR，32MiB近似LRU、1MiB块、writethrough，高90/低75；40MiB
观测分配拒绝门槛和所有原租约/资源条件保持。首轮单一客户端超时，保留
`task121-78b1b3c584`，原导出器均退出0；改为不变40秒子进程上限的分批
读取。`task121-00075df1a3` 同一32KiB小块序列直读17.3679秒、热缓存
0.00850秒，SHA相同；有限样本不等于OS引导提速或通用性能排名。
随后元数据拒绝保留；`task121-7a1e70f859` 诊断证实缓存为原UID、0600
普通文件、nlink0、分配10MiB，虚拟EOF8,152,678,400，等于官方ISO
8,152,356,864按1MiB向上对齐。原断言误把缓存EOF上限当成介质长度；
现按成熟过滤器的块对齐规则改为**精确的对齐EOF**并核对实际FS块大小，
保持32/40MiB分配条件。此规则仅适用公开缓存，不修改原Windows16GiB精确
EOF/分配、48GiB镜像或旧回执。[上游缓存块实现](https://raw.githubusercontent.com/libguestfs/nbdkit/master/filters/cache/blk.c)
解释对齐规则；该链接为当前上游源码，实际1.36.3行为以上述原生诊断为据。

新一轮 `task121-f6ec67cbca` 已通过分批读取40个不同1MiB块的实际回收：
观测分配10/20/28/28MiB，虚拟EOF精确对齐。该轮32KiB序列直读1.9023秒、
热缓存0.00462秒且SHA相同；不将热命中数据外推冷读或OS性能。
`control-preflight.json` 的真实JSON非对象/operation非字符串3项拒绝、
原请求重放/修改/未知拒绝、外部UID和执行锁竞争拒绝均通过；原生截图
NOFOLLOW、UID/nlink/大小/零尺寸拒绝及重命名后原FD不被替换通过，
公开24字节PNG头夹具不代表完整PNG格式验证。另有真实QMP PNG从root
私有600回执复制传输并由本地观察，避免再次读取guest可替换的文件名。
该轮CPU正在运行，尚未完成WinPE/DISM/原对象最终退役，仍不算TASK通过。

该轮随后实际进入Windows Server Setup与CMD（10.0.26100.32230），F10/
软盘脚本正常；脚本发生三次找不到文件、serial0，未取得DISM数据。原对象
已正常退出0/退役且严格验收拒绝，`component-result.json`保留为组件证据。
QEMU8.2的[isa-serial源码](https://raw.githubusercontent.com/qemu/qemu/v8.2.2/hw/char/serial-isa.c)
声明PNP0501，但当前PE串口失败的具体原因未证实，不声称已诊断为缺驱动。
当前改为固定公开批处理显示完整DISM/版本/状态/来源数/本轮标记，仅X:RAM
写公开文本；已有私有QMP截图、root保护的原调用/返回与图像哈希，以及明确
人工图像观察共同验收。不是自动像素/文字真实性或设备/财务证明；不注入驱动、
修改厂商镜像/活跃媒体、添加可写输出盘或网络，所有原限制保持。

`task121-fe62f8bbf2` 的缓存预检因CDN1MiB分段20秒超时/EIO而拒绝，CPU
未启动，导出器均退出0；保留原失败。仅对确认只读官方ISO的已失败pread
增加最多一次重读并记录计数，仍受原20秒HTTP/40秒子进程/总租约约束，
成功后须完整长度及原样本哈希一致。不是重放控制命令、初始化、写入或未知
账本状态；不会把失败或不完整内容当成功，也不增加时限。

`task121-3282731cad` 的有界重读仍遇40秒子进程期限，保留失败；原cache
导出器等待退出超时后经原Popen强制退出-9，另一导出器0，不能记为正常
完成。当前缩小为256KiB块，保留真实缓存32MiB近似/40MiB观测拒绝及全部
原20/40/1200/300秒限制。先在新UID/run的独立1MiB近似缓存上，以两个
客户端各五个不同块验证缩小回收夹具，2MiB观测拒绝、最终分配<=1MiB；
原客户端/导出器/持有退出后才准备真实缓存和客户机。缩小夹具不代表完整
32MiB或高负载验收；历史1MiB块/40MiB读取证明保持历史，真实缓存仍在
引导中逐次检查原FD。新公共缓存EOF按256KiB精确对齐，不涉及原16GiB文件。

TASK113 / REQ115 建立的是测试工具能力，Windows 客户机尚未安装。
旧 Windows85 revision5 与备用机旧 TAP reported8 记录继续保留；不能将
新环境或后续成功测试用作旧操作的退出、归属、恢复或清理证明。

## 已执行与证据

账本证据根：`.idea-to-code/continuous-hardening/artifacts/task113-bdb5f7d46b/`。
`plan.json` 记录本任务精确自有准备目录和 tmpfs 缓存；每次续跑使用新的
`run-PHASE-ID`，保留执行脚本、引擎与失败日志，未覆盖旧结果。

Linux99 实际可用 KVM。只在新自有目录使用独立 APT 配置、官方 HTTPS
Ubuntu noble/main/universe、updates/security 与系统 archive keyring，
保留签名、有效期和 TLS 检查，下载但不安装22个包。压缩19,633,016字节，
解包694条目、普通文件92,843,403字节。版本为 QEMU8.2.2
（1:8.2.2+ds-0ubuntu1.20）、swtpm0.7.3、nbdkit SSH1.36.3。
实际签名元数据与包字段/大小/SHA256、提取条目和系统依赖哈希均留存。
未运行维护脚本、全局 apt hooks、dpkg 安装或升级；系统包状态、用户/组、
全局 apt lists 及选定旧核心/helper/节点/基线字节前后相同。

纯公开 vendor 文件从私有准备目录移到新自有
`/opt/maskproxy-qemu-runtime-f3752250ba8f`，不修改旧祖先权限。
移动前核对完整清单、原 inode/device、同一文件系统、目标不存在、历史
探针数字 UID 无活动进程，以及仅存在已知公开 canary；意图先 fsync，
`renameat2(RENAME_NOREPLACE)` 原子禁止覆盖，原身份和完成回执持久保留。
结果不确定时只能按原 inode/内容/自有意图核对，不采纳不同目标。
准备和探针回执仍在原 root700 私有目录。

实际探针使用未占用的数字 UID/GID、仅既有 KVM 补充组，不写用户数据库。
原目录 FD 固定工具上下文；公开 canary 可读，私有父目录 canary 拒绝。
QEMU 只用64MiB/单 CPU、KVM、暂停、无默认设备、无磁盘/网络/显示，
seccomp sandbox、NoNewPrivs=1、有效 capabilities=0。QMP 核对 KVM
enabled/present、prelaunch、不运行、TPM emulator 和 NBD 参数类型图；
quit 后实际 exit0，再释放原目录 FD。安全夹具12项包含路径/链接/哈希/
碰撞/硬链接/可写输入拒绝。本地另有6个 QMP 类型图正反例。
首个通过探针为 `run-probe-00202856`；最终脚本 `run-probe-abc2092b`
也已通过，原脚本/引擎、完整 QMP 类型图/会话、原 inode 移动意图/回执及
Windows44文件终态哈希已收回，根盘剩余252,010,496字节。各自
`result.json` 为终态结果；缺少它的运行不算通过。

全部 SDK62 输入和不可变 dev4 包保持原哈希；备用 Windows 原 Python34、
核心6、旧 TAP4 文件共44项前后哈希保持相同。以上不是整机网络不变证明。

## 保留的失败与修正

前三次探针保留：swtpm 还需要已认证的 swtpm 子目录库路径；nbdkit 能加载
SSH plugin，但 realpath 经过旧私有祖先时报告 Permission denied；
`-tpmdev help` 使用非零退出约定。修正为显式库子目录、只移动自有公开
vendor 文件、使用 QMP `query-tpm-types`；不忽略 stderr error 或普通非零退出。

后两次探针已启动暂停 QEMU，但错误地按源码类型名查找 NBD，未通过验收。
QMP introspection 的类型名是无语义标识，应从 `blockdev-add` 的 arg-type
沿 driver enum 和 nbd variant 引用核对。缺失/重复/错误类型仍拒绝，
失败子进程仍由原 Popen 对象回收，未按历史 PID 操作。公开诊断与原日志保留。

## 执行命令与剩余工作

本机只读检查：

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task113_virtualization_tools.py --self-test
build/manager-venv/Scripts/python.exe -m ruff check --config manager/pyproject.toml .idea-to-code/continuous-hardening/artifacts/qa_task113_virtualization_tools.py
```

远端分阶段命令为同一脚本 `--phase prepare|extract|probe`；恢复精确自有
上下文用 `--resume task113-bdb5f7d46b`，不重复 prepare/extract。
上下文只从标准输入读取，禁止在 argv、仓库或日志保存私密连接信息；
SSH 拒绝未知主机密钥。新环境必须重新评估版本、资源与授权，不能复制本任务
ID 或把历史路径当作当前可信运行许可。根盘保留至少192MiB；实际通过后
剩余约253MB，不能在此下载多 GB 客户机镜像。

微软公开下载链接仅做 HEAD：ISO8,152,356,864字节、VHD11,686,379,520字节，
未下载正文、提交账号或安装系统。备用 Windows C盘发现约24.99GB可用；
SFTPv3 宣告 fsync extension1，但尚未实测远端写入/flush/重连持久性。
下一步先对新的独立存储做小型实际 durable-write/flush/失败恢复验收，
再决定镜像、客户机磁盘与虚拟 TPM 状态布局；未证明存储持久性前不写客户机。
Windows 安装、客户机服务、完整驱动/可信请求处理/网络执行/归属恢复、
设备切换、包装、其他平台及协议均未因此完成。

## 依据与信任范围

- [QEMU8.2.2 QMP introspection](https://raw.githubusercontent.com/qemu/qemu/v8.2.2/qapi/introspect.json)：类型引用规则。
- [QEMU8.2.2 TPM QAPI](https://raw.githubusercontent.com/qemu/qemu/v8.2.2/qapi/tpm.json)：query-tpm-types。
- [QEMU TPM](https://www.qemu.org/docs/master/specs/tpm.html)：swtpm emulator。
- [nbdkit SSH plugin](https://libguestfs.org/nbdkit-ssh-plugin.1.html)：后续远端存储协议选择。
- [微软 Windows Server2025 Evaluation](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025)：公开试用镜像来源。

系统库依赖及 root-controlled 路径属于现有宿主信任边界，目录 FD 不是
不可变可执行文件证明；签名/哈希/版本不是实时漏洞或吊销清除证明。
列出 TPM backend 不是启动 TPM、物理硬件证明或设备不可克隆验收。

## 小型远端存储前置验收（TASK114 / REQ116）

`qa_task114_windows_storage.py --self-test` 检查8个协议支持/成功/错误/
未知应答用例，并核对 SDK62/dev4。实机 `task114-ffb4dfffa9` 与
`task114-967497d5ad` 均已通过：使用原批准 Python3.13.17/34文件和
TASK112 的 SDK62/63项源码上下文；先核对哈希、原 token/profile、
私有父目录/运行时/源码 ACL 和旧 ownership marker，再新建独立
`storage-probe-ID` 私有子目录、独占写入并 fsync 公开意图。
只保留非秘密测试数据，没有创建客户机磁盘或更改旧权限。

实际 SFTP3 协商 fsync1；原打开句柄写入1,048,576字节后明确发送
`SSH_FXP_EXTENDED fsync@openssh.com`，同步收到成功 STATUS，而非仅
调用本机缓冲 flush。原句柄关闭后的 fsync 被服务端拒绝；拒绝后原连接
仍可 stat 同一已知文件，超时不会被当作成功反例。两个独立 SSH 连接竞争
同一路径独占创建，仅一个成功写入36,864字节；失败连接仍可 stat 确切
目标，未覆盖获胜内容。另一个65,536字节文件完成真实 fsync 后注入调用方
返回丢失，关闭连接；没有重试写入，新 SSH 连接读取三个文件大小/哈希一致。
这不是实测网络丢包或断电，仅后置异常注入。

原生终检确认确切文件集、私有 ACL、单链接普通文件、大小/哈希和意图；
Windows44旧文件、SDK62/dev4及旧私有 marker 保持不变。SFTP 握手、
读写各有超时，连接和原文件句柄正常关闭；所有独立测试文件/意图/回执保留。
总载荷1,150,976字节，分配前至少20GiB可用，首轮后约24.98GB可用。

最终脚本还修正了失败诊断的异常链，`task114-95303cba6f` 已完整通过，
确切执行脚本与当前文件相同。每轮保存脚本/checker/公开计划、协商、拒绝、并发、注入、
原生终检和旧44文件前后哈希，只有存在 `result.json` 才算终态通过。

此结果只证明当前服务器明确应答 fsync 成功且重连后数据存在。它不证明
存储硬件断电持久性、远程目录项持久性、NBD/libssh/QEMU flush 链路、
大文件容量、实际 Windows/vTPM 或完整设备客户端。
下一项先用成熟 NBD 客户端验证 nbdkit SSH 的实际读写/flush/失败传递，
禁止从插件列出的 has_can_flush 直接推断 guest 存储安全。
协议依据：[OpenSSH SFTP extensions](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL)。

## 小型 NBD 链路验收（TASK115 / REQ117）

工具准备 `task115-697604ca95` 已完成：私有新签名元数据选出
libnbd0/python3-libnbd1.20.0-1，共2包、压缩163,410字节，提取26条目、
普通文件602,174字节。不全局安装；新运行时
`/opt/maskproxy-nbd-runtime-a0b08d6e2224` 按原 inode 意图/no-replace
发布。原工具 helper 只增加固定配置选择，并调整 prepare/runtime_location
两处函数；默认 qemu 的包列表/预算/旧 marker 路径保持原行为，其他原函数
AST相同。回归 `run-probe-c7033510` 已实际通过暂停 QEMU 全部检查。
本地9个固定配置正反例通过，SDK62/dev4/旧44文件保持不变。

首轮实际存储探针
`run-probe-2b3d899f66b5` 在 socket 权限检查拒绝，未进入数据写入；
原服务器 exit0、无输出，原始子进程已退出，全部证据/新零文件保留。
nbdkit 文档明确提示其 socket 可能过宽，须用私有父目录限制访问。
脚本原本已有数字 UID700 父目录；现在额外用 O_PATH/O_NOFOLLOW 持有
新 socket 的原 inode，先核对类型/设备/inode/属主，再仅将该原对象设为
0600，并保留前后模式回执；不改旧目录，不降低权限断言。
原 socket pin 在原服务器退出之后才释放。数字 UID 选择还排除历史
QEMU canary 和本任务旧数据目录的 UID/GID，新 Linux 上下文先落盘，
保留每个失败轮次，避免采纳旧数字身份或重复使用 socket 路径。

此阶段源码为 `qa_task115_nbd_storage.py`，真实 NBD 客户端使用已认证的
libnbd Python3.12绑定，未自行实现 NBD 协议。主机公钥来自已固定校验的
SSH连接，存入新的 root0公开只读上下文；密码仅标准输入至协调器、再用
继承 FD 交给 nbdkit，不进入 argv/env/文件/日志；日志额外脱敏。
Windows 新1MiB零文件/意图按原 token/profile/ACL/source/runtime核对。
`run-probe-d8afae4c5453` 已全部通过：数字UID955114323，无附加组，
实际 libnbd1.20.0 协商1MiB可写导出/can_flush，三处确定性块写入、
真实 flush/read 和全新 NBD 连接读取通过；Windows 原生私有 ACL/意图/
大小/哈希终检及另一独立 SFTP 逐字节读取均匹配本地独立构造的预期：
SHA256 `556590ad352d9c573b91bef755e4cfda023ae4a9f8f8b45f4825806af094e549`。

越界写由 libnbd 默认严格检查拒绝；实际只读导出协商 readonly=true，
写入同样由成熟客户端拒绝，未宣称将这些非法写包发送到服务端。
第三个客户端先建立原连接，父协调器终止原服务器，再允许其调用 flush，
得到真实失败。该自有服务器 SIGTERM10秒未退，原 Popen 对象强制结束，
实际退出码-9；这不是正常退出。只读服务器随后退出码0，两者 stdout/
stderr 均空。所有原客户端和服务器实际退出后才释放工具目录 FD；
socket原inode的O_PATH持有在对应原服务器退出后释放。
socket 实际初始0755，原 inode 限制后0600，父目录始终数字UID700。

整个探针的确切协调器/checker/client/helper源码、公开计划、依赖/上下文/
前后socket模式、客户端/服务器日志、Linux结果和Windows独立结果均保留。
SDK62/dev4、旧Windows44文件和选定Linux/global包状态保持，根192MiB
保留线检查通过。只有小型 SSH/NBD 协议链路通过；尚无 QEMU guest 磁盘
实际读写、可增长大文件/容量恢复、Windows客户机、vTPM或断电持久性验收。
下一步先根据官方镜像与实际容量确定单独客户机磁盘和启动配置，不重复
下载/改写旧镜像，不触动旧 TAP 或 revision5/reported8 保护。

依据：[nbdkit socket 访问约束](https://libguestfs.org/nbdkit.1.html)、
[libnbd Python](https://libguestfs.org/libnbd-python.3.html)、
[libnbd flush](https://libguestfs.org/nbd_flush.3.html)。

## 固定容量 QCOW2 与只读媒体（TASK116 / REQ118）

私有工具 `task116-93d991d89c` 实际签名验证3包（qemu-utils及libaio1t64/
liburing2），压缩2,249,868字节、提取35条目/普通文件11,389,875字节，
新 prefix 为 `/opt/maskproxy-qemu-utils-runtime-3734523bcd5f`。
原 qemu/libnbd 默认配置和旧 markers 保持，未全局安装。

共用 `qa_private_nbd_context.py` 管理原服务器/客户端/socket/目录 FD、
精确 raw/image 私有路径、固定官方 HTTPS URL、根控制公钥上下文、继承
密码 FD和日志脱敏。原始 NBD 回归 `run-probe-22dcf33bb0c0` 通过。
首次镜像原型 `run-probe-98f26db98c6f` 通过：196,616字节成熟 QEMU
QCOW2 seed，虚拟64MiB，复制入两个新 Windows 固定8MiB文件。
公开 seed 经有界压缩传输，再在原生 worker 中校验完整长度/哈希并用
r+b 打开、核对原文件ID后写入，未截断EOF，也未改变SDK16MiB状态文件
限制。压缩格式不属于产品接口；9个本地错误/截断/尾随/膨胀/哈希用例拒绝。

正例实际 qemu-io 写入/flush/模式读与 writer 退出后的 qemu-img info/check
通过。独立 libnbd 原始文件哈希、Windows 原生文件ID/EOF/实际分配字节及
另一次 SFTP 读取一致。负例32MiB写入被8MiB导出边界拒绝：qemu-io退出1、
No space left on device；原服务记录 NBD_CMD_WRITE 范围错误，文件内容
已改变，因此保留为不可复用/不重试目标，未清空或修复。两个原文件EOF和
实际分配均8,388,608字节。三个原服务器均正常退出0，原目录/endpoint持有
在全部原始子进程退出后释放。

官方 ISO 只读 curl/NBD 实际报告8,152,356,864字节；仅在32768读取64KiB，
ISO9660签名与独立HTTPS206样本SHA
`5ebd2738cca3b17468215d4d36fedd12e752b4b0280cec2d87ad51dc045cdd57`
一致。严格TLS、protocols=https、禁止重定向/代理、单连接、readonly；
写入由成熟客户端拒绝，无完整镜像下载。这不是整张ISO校验、Windows启动、
16GiB真实分配或48GiB客户机磁盘验收。

复核发现旧 UID 扫描后使用存在跨工具竞争，不能从不同随机UID样本推断原子
占用。现已共用 `reserve_uid`：检查范围/原 receipt/run/issuer、pwd/grp/
proc和历史身份，随后原子mkdir新的root700
`BASE/qa-uid-v1-UID`，持久写入原意图并fsync目录/父目录后，才创建数字
身份目录或子进程。任何已有/不完整/丢返回记录均不采纳、不重试、不释放，
不改全局用户组。该机制仅约束受信任root与协作脚本，不防宿主root攻击。
`run-reservations-34d0fc9f6170` 实际两个独立进程到达barrier后竞争同一
候选，仅一个获胜；两次重放拒绝且原marker不变。完整返回后注入丢返回、
marker写入前失败、实际mkdir后丢返回三类均保留原占用且拒绝再次使用，
没有启动数字身份子进程。另有10个纯范围/路径/issuer正反例。

加入原子占用后的默认QEMU `run-probe-c1c2fedf`、原始NBD
`run-probe-af91153a3bf9` 已通过。最终镜像轮
`run-probe-d6b0ac9801e1` 在Windows准备阶段因原生文件元数据不满足
边界而拒绝，尚未进入该轮QEMU写入，旧断言保持。随后只读诊断两文件均
显示8MiB，仍未采纳或重放这次失败。所有旧保护、
Windows44/SDK62/dev4和失败目录/证据保留，不清理旧TAP或宿主日志。

即时诊断进一步在 `run-metadata-b3ace80daa07/case-2` 复现：overflow.bin
EOF为8,388,608字节，而FILE_STANDARD_INFO报告AllocationSize为9,371,648
字节；链接/类型/文件ID正常。这三个新并发夹具2个通过、1个被原物理边界
拒绝，原文件和即时诊断保留，不能因稍后分配缩回而认定原调用成功。

准备代码现在在本轮新文件保留的原FileIO句柄上，先确认EOF恰为8MiB，
再用 `SetFileInformationByHandle(FileAllocationInfo=5)`将分配绑定到
相同大小并fsync。创建使用独占x+b，seed仍为r+b，不截断已确认EOF。
只借用原HANDLE，关闭权属于原FileIO，不单独CloseHandle；native失败
不重试。写零和seed两个已知阶段分别绑定，随后原ID/EOF/分配/哈希检查
照旧，不修改任何旧失败文件。3个模型检查原句柄/类型5/8字节输入、
未知EOF先拒绝，以及native失败不重试或伪造成功；本地用例共43项。

修正后 `run-metadata-8128481caf81` 的三个独立并发准备夹具均通过，六个
文件原生EOF和分配均为8,388,608字节。最终
`run-probe-1341a9cec9dc` 已完整通过QCOW2写/flush/offline check/read、
容量拒绝/失败目标隔离、官方只读64KiB媒体读取及Windows独立原ID/EOF/
分配/原始字节核对。最终协调器/checker/helper及工具引擎快照保留。
这是有界小型存储与媒体前置验收；不证明16GiB真实分配、48GiB客户机、
完整ISO/Windows启动/vTPM/断电或产品网络执行已完成。

`public-inputs-ca22ee1075bb` 另按原清单SHA256/大小只读归档三个工具
cohort的公开DEB、签名InRelease和Ubuntu公开keyring，共39项/23,581,421
字节，避免远端tmpfs重启后只剩文字摘要。所有远端输入仍保留，未归档私有
连接上下文或用户密钥，未进行发布/再分发操作。

依据：[QEMU images](https://www.qemu.org/docs/master/system/images.html)、
[QEMU offline image tools](https://www.qemu.org/docs/master/tools/qemu-img.html)、
[nbdkit curl](https://libguestfs.org/nbdkit-curl-plugin.1.html)、
[Windows FILE_STANDARD_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_standard_info)。

分配API依据：[FILE_ALLOCATION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_allocation_info)、
[SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)。

## 真实有界宿主容量（TASK117 / REQ119）

QA-only `qa_task117_capacity.py` 使用新的私有 `capacity-storage-12hex`
目录，不改应用 SDK 的16MiB状态文件限制和30秒操作限制。原生 token/profile、
旧marker、source63（含SDK62）和嵌入runtime34核对后，用104个原生只读
固定对象覆盖源码、运行时和目录；固定解释器启动现有 `run_bounded` /
`NativeWindowsProcess` Job 子进程，原子进程退出后才关闭固定对象。
命令行只有公开代码，私有连接上下文仅由标准输入提供。

新文件采用独占创建，记录原FileID。每个操作先排他写入并fsync
`started-NNN.json`，完成后才写 `done-NNN.json`；已有、不完整、丢返回
或不同身份一律拒绝，不采纳、重试或修复旧文件。QA独立大文件策略要求
私有ACL、普通文件、单链接、无reparse/sparse/compression/encryption，
原FileIO借用HANDLE的FILE_STANDARD_INFO与fstat身份/EOF一致。

固定分配先用FileAllocationInfo=5、FileEndOfFileInfo=6设置同一目标大小，
不缩减已确认EOF，也不用FileValidData。随后对非稀疏/非压缩文件逐段调用
FSCTL_SET_ZERO_DATA（SDK常量0x980c8；两个64位范围字段），每段最多256MiB，
fsync并检查原FileID、精确EOF/AllocationSize和两端4KiB零样本。每个原生
子进程沿用30秒限制；未知退出不重试。开始需目标容量加4GiB空闲，之后
每段仍需至少4GiB。NTFS分配量不是底层精简池/去重存储的物理预留保证；
有限样本也不是整个16GiB的独立哈希或断电证明。

原生小夹具 `task117-6ac645a93e` 通过8MiB精确分配/初始化、两个正常
操作和三个独立拒绝子进程：越界、不同原身份、完成分配重放，命名空间、
文件长度/mtime/FileID保持。`task117-0f92cfe893` 在真正零写入/fsync后
注入原子进程退出73，保留started-001而没有done-001；后续独立
`fault-audit.json` 用同一成熟worker拒绝重放，完整8MiB哈希、原ID和所有
记录不变，原Job退出后才释放104个固定对象。此退出为夹具注入，不是真实
断电或网络丢包。首个探索轮的源码在运行期间调整，因此最终源码归属只以
执行前冻结的协调器字节为准，不用运行结束时的可变路径哈希冒充执行来源。

实际16GiB轮 `task117-1b0f826a9b` 已完成65个正常原始子进程：一次固定
分配/EOF和64段256MiB初始化，每段原ID/EOF/AllocationSize均一致，最终
17,179,869,184字节；128个4KiB边界样本通过，仍不是整文件独立哈希。
最终剩余7,744,753,664字节，大于4GiB门槛。该目录
`final-source-audit.json` 已逐字匹配三个最终执行协调器/checker/worker，
检查全部65组原ID/大小/分配/意图/完成摘要和128个样本；协调器SHA256为
`ae72302a5252a5c4b47a678fef454cdaec0ca66f1db26ae6b3189d54a927a285`。
所有原子进程先退役，再释放104个固定对象；Windows44/SDK62/dev4保持。
文件、全部意图/完成记录和失败夹具保留，供后续有明确新意图的客户机磁盘
初始化使用；历史成功本身不能授权随意写入、清理或重放。

Linux只读发现另保存 `build/task117-discovery-1797213822487207200.json`：
cgroup v2 memory/cpu/pids等控制器已存在；本轮未写cgroup、移动进程或改动
宿主服务。这不证明客户机资源边界已经建立。48GiB虚拟盘、独立客户机/
导出器身份、资源限制、Windows启动和原生网络恢复仍须后续任务，
不复用旧reported8/TAP/revision5。

依据：[FSCTL_SET_ZERO_DATA](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_zero_data)、
[FILE_ZERO_DATA_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-file_zero_data_information)、
[Microsoft SDK winioctl.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/winioctl.h)。

## 只读暂停客户机隔离（TASK118 / REQ120）

新增固定 `capacity` QA配置，仅指向TASK117成功的新16GiB backing；
所有capacity导出强制readonly，不更改原始文件/133份记录，也不放宽SDK
文件限制。Windows前后原生检查私有ACL/token/profile、原FileID、单链接/
非reparse/非稀疏/非压缩/非加密、16GiB精确EOF/AllocationSize/mtime、
全部133份记录哈希及128个零边界样本。旧44文件和SDK62/dev4保持。

首次 `task118-fc79ba2b2b` 原生发现 `ide-hd` 拒绝readonly后端，退出1；
失败证据、空cgroup及原UID预约均保留，两个导出器正常退出0，未执行
客户机CPU或写入Windows文件。只读暂停测试改为支持只读的VirtIO块设备，
不是Windows VirtIO驱动/安装兼容性证明。修正轮 `task118-6a71b73836`
通过，补齐原生已存在cgroup拒绝夹具后的终态 `task118-7ff91e8201` 通过。

终态guest UID922947775与持有SSH凭据的exporter UID938728102分离；
仅加入现有KVM组993，CapEff=0、NoNewPrivs=1，不创建系统用户/组。
相同guest UID原生helper无法遍历导出器700目录或打开其原进程mem，
均EACCES且没有读取秘密。root连接两个原私有Unixsocket，通过
SO_PEERCRED核对原Popen进程/UID/GID，再将原连接FD和公开QEMU目录FD
交给客户机；密码不进入客户机argv/env，root的cgroup.procs写入FD在
降权前关闭，原生客户机FD清单未保留该权限。密码只stdin/继承FD进入
原exporter，SSH固定主机公钥、官方媒体TLS/精确URL和socket600保持。

新自有root控制cgroup严格读回memory.max=2560MiB、high=1792MiB、
swap.max=512MiB、pids.max=128、cpu.max=200000/100000、oom.group=1。
可信固定launcher只把自身PID写入原cgroup.procs，再降UID/GID/能力并
exec原QEMU。实际QMP报告KVM启用、prelaunch/running=false、2GiB虚拟
内存/2vCPU、无网卡，以及通过数字FD打开的16GiB原始盘和8,152,356,864
字节媒体均只读。没有cont/resume命令或客户机CPU执行。实测VmRSS仅
45,488kB、cgroup memory.current=25,452,544字节；这是暂停态小工作集，
不是2GiB驻留负载、资源压力、Windows启动或完整镜像验收。

自有cgroup已存在夹具实际触发FileExistsError，原inode/限制不变、没有
客户机子进程，失败UID预约保留，未接管对象。正常原虚拟机QMP退出0，
随后关闭原连接，再使两个原导出器退出0，最后释放endpoint/runtime及
cgroup持有。原cgroup为空、root控制器设置不变；所有自有cgroup、UID
预约、目录和回执保留，未移动其他进程、启用root控制器或改宿主网络。

`final-source-audit.json`逐字核对协调器及7个执行引擎，协调器SHA256为
`e57b56b9ceaa9aee2d6b2eb6425dc518de52a6107366663c8ae7a028145664c6`。
共用helper只有context_policy/prepare/start增加capacity分支，另外15个
方法AST不变，旧raw/image策略结果相同。原raw完整QA要求20GiB空闲，
当前16GiB文件分配后约7.7GB，因此本轮只做默认分支源码/策略回归，
没有放宽20GiB门槛或冒称完整原raw链路重跑；capacity只读原生链路实测。
本地14个原容量策略和10个上下文正反例、源码编译及7文件Ruff通过。

控制器异常死亡后的退役/parent-death dispatch尚未验证，不能从正常
退出样本推断；后续必须先处理该原始生命周期边界，再初始化可写48GiB
QCOW2和启动Windows。现有UID/旧保护/原文件不能因历史回执而被接管或
清理。Linux root控制路径执行并非immutable-FD执行或漏洞清单已清除。

依据：[QEMU8.2 SocketAddress](https://github.com/qemu/qemu/blob/v8.2.2/qapi/sockets.json)、
[VirtIO readonly feature](https://github.com/qemu/qemu/blob/v8.2.2/hw/block/virtio-blk.c)、
[Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)。

## 原始客户机父进程死亡（TASK119 / REQ121）

Linux会在effective UID/GID等身份变化时清除PDEATHSIG，因此在setpriv之前
设置不能证明降权后仍有效。QA launcher现在接收原创建者显式提供的parent
字段；写入自有cgroup并关闭原procs写入FD、完成UID/GID/能力下降后，使用
明确的批准Python wrapper设置PR_SET_PDEATHSIG=SIGKILL，再比较getppid，
通过后才exec固定nice/QEMU。关闭前的父进程消失由比较拒绝；设置后的
实际死亡由内核信号处理。没有修改应用SDK，凭据不进入该公开启动帧。

`qa_task119_guest_death.py`显式选择并复用现有Guest/LIMITS的AST；测试
监督进程仅接收本次仍持有的公开配置/原FD，不接收SSH密码。原监督进程
持有真实暂停QEMU的Popen/QMP，在子进程仍由其持有且未被回收时创建pidfd，
通过原socketpair的SCM_RIGHTS传递确切内核描述符和有界challenge/暂停
证据。观察器在任何校验之前强引用并登记原pidfd；只临时改变自身进程的
subreaper属性，用waitid(P_PIDFD)收养并精确回收这棵新夹具的原子进程。
不使用保存PID发信号、不做P_ALL等待，不修改系统init/服务或其他进程。

实际 `task119-5e9dd121b6` 两项均通过：新监督进程主动退出73，以及通过
其原Popen对象SIGKILL（-9）。两次原暂停QEMU的内核waitid结果均为
CLD_KILLED=2/SIGKILL=9，UID分别963946996、918311164，与对应exporter
UID918280325、966711818分离；cleanup_signals均空，未借助补救信号
制造通过。原pidfd精确回收并关闭、自有cgroup为空，导出器退出0之后释放
原资源固定对象。两次错误parent helper均在exec前退出194。观察器自身
subreaper实际0→1→0，仅限该进程及自有后代；不是全局宿主设置变更。

更新后的正常暂停链路 `task118-5bf9e0add8` 也通过原QMP退出0、只读FD/
UID/cgroup/已存在对象拒绝检查。两轮Windows原FileID/ACL/EOF/AllocationSize/
mtime、133份原始记录哈希、128个零边界样本和旧44文件前后相同，SDK62/
dev4保持。没有执行客户机CPU、写入原Windows文件、改宿主网络或清空日志。

8个源码级原KernelChild/注册集合反例覆盖缓存终态、未收养保持未知、
原pidfd信号、关闭后丢返回不重复close、wait失败、超时、子进程先退役再
释放、设置FD属性失败前已登记；这是夹具，不是额外原生故障结果。
`final-source-audit.json`逐字核对8个死亡引擎及7个正常引擎/协调器；
死亡协调器SHA256为
`4d99537bacc017d10680e07c8dcdbcd4b80bb698a36e8dd1aceb6d8a81b0e723`，
原Guest只有start增加公开parent，其余方法AST不变，6文件Ruff通过。

结论限于可信、单主线程的新监督进程及这两次真实内核事件；PDEATHSIG
针对创建线程，不能推广到任意线程/祖先进程、恶意root、宿主断电或完整
产品恢复。测试观察器本身未被杀死，保留原FD供验证；原Linux路径执行/
内核/QEMU信任边界照旧。下一步才是独立新意图绑定已证实的16GiB原文件，
初始化有界48GiB QCOW2、客户机启动与Windows安装/原生执行集成。

依据：[PR_SET_PDEATHSIG](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html)、
[process-local subreaper](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html)、
[waitid/P_PIDFD](https://man7.org/linux/man-pages/man2/wait.2.html)、
[Unix SCM_RIGHTS](https://man7.org/linux/man-pages/man7/unix.7.html)。

## 有界可写镜像交接（TASK120 / REQ122）

执行前，新的默认只读 `task118-96c027bfef` 与父进程死亡
`task119-064348e14a` 原生回归通过并与当时源码/共用helper逐字绑定。
随后成熟qemu-img在自有小型tmpfs生成48GiB虚拟、64KiB cluster、无backing/
lazy-refcounts关闭的197,376字节seed，证据 `task120-seed-6aa0be329e`，
SHA256 `4cc555ca476d6838eaca7a532a62159bcb490ddcb0dc68403efd67f26bb6ac8d`。
压缩输入有界、完整长度/哈希/尾随/膨胀检查，不是自制镜像格式。

`task120-9969ee66ff` 两个独立Windows原生调用先核对原FileID/私有ACL/
16GiB EOF/AllocationSize/原133份记录及零样本，再创建各自新的私有
`guest-image-run`意图。确切原容量目录内`image-claim.json`排他创建，
一个获胜且收到确认：`a32a1002d83c`；一个已知FileExists败者：
`f8c0fc601ede`，保留自己的意图，没有创建calling或写入backing。
赢家calling fsync和再次核对原声明后才启动任何镜像写入者。声明SHA256
`a0c3cc8b3ff772fd906e93c15faba4be71424d18c1a80efaad9a3f2b10e7bb1d`；
已存在/不完整/丢返回不采纳，不覆盖声明、清空镜像或回退旧零基线。

固定capacity-image QA配置只允许该成功容量和新handoff run/hash/原身份，
原capacity仍强制只读。成熟libnbd真实seed写/flush/读回、qemu-io的4KiB
确定模式写/flush/模式读，再将该已确认成功范围按预定初始化步骤写零/
flush/读零均通过；该步骤不是修复未知失败。两轮离线qemu-img info/check
都在原写入者/客户机退役后执行，无错误、dirty/corrupt=false，镜像末端
393,216字节。逻辑容量51,539,607,552字节，NBD宿主文件仍固定
17,179,869,184字节，没有新的大文件分配或完整ISO副本。

实际暂停客户机使用可写QCOW2/SATA/AHCI，媒体保持只读；QMP同时核对
48GiB qcow2与16GiB NBD图、2GiB/2vCPU、prelaunch/no NIC。guest UID978369026
与exporter UID900930894分离，继承原连接FD/私有socket、cgroup与降权后
父死亡保护照旧。原虚拟机及两个导出器退出0后释放对应固定对象，未执行
客户机CPU。独立Windows原生与新SFTP读取的首1MiB及末4KiB哈希，与成熟
libnbd样本相同；首样本SHA为
`fae95424337d05951b127d350cdab582f5a225e1bdbdc973ba173771188d4aef`。
EOF与AllocationSize均16GiB，剩余7,739,297,792字节，原133份记录/旧44/
SDK62/dev4保持。完成记录SHA256为
`708225820098164dff844feebe4980dbadd430532e97142791b3e5e3f0374bca`。

5份新增公开回执（claim、赢家intent/calling/completed、败者intent）已按
原哈希只读归档。原零文件namespace检查和重复complete实际均拒绝，
检查前后这些回执字节相同。**容量已进入新claimed/格式化状态，旧TASK117–119
的原生零文件命令刻意拒绝；不能修改旧断言、移除声明或重复初始化来重跑。**
本地self-test仍适用，下一次验证/启动须有新操作和当前镜像证据。

复核发现原Guest资源意图仍固定记录readonly=true，与实际可写QMP图矛盾；
原`guest-intent.json`保留，不能当作未来恢复/授权证据。生成逻辑已改为
readonly=not image并显式记录image_mode。
`metadata-correction-827a2b487fe7`实际仅执行当前Guest原生资源准备，
确认readonly=false/image_mode=true、零backing服务器、未创建客户机、
没有Windows访问，原依赖子进程退役后释放cgroup持有。AST逐节点确认
此后Guest与完整镜像轮执行输入仅有该意图字典差异；没有重放镜像初始化、
改写原错误回执或宣称修正后整条可写链路再次原生运行。后续新操作使用修正
后的意图。该遗漏提示扩展模式时必须同时核对执行分支和持久意图字段；
此学习保留在活动账本，没有改动已安装skill。

`final-source-audit.json`记录上述完整轮、字段修正、独立样本和拒绝边界，
协调器SHA256 `911fcdad5640ae9c40c3577ca0e5e27d23a65c48336e6669a00e7bf0fec16409`。
本地41个继承/新策略、模式、seed输入用例及3个原write_once源码级夹具
通过；后者明确使用ACL stand-in，只证明正常/同步前失败/实际同步后丢返回
均拒绝再次排他创建、不重复fsync且保留字节，不是原生私有ACL或断电证据。
8文件Ruff通过。有限首尾样本不是整个16GiB独立哈希/存储池物理预留；
仍未安装Windows或完成OS/驻留负载/物理设备/完整网络执行及归属恢复。
