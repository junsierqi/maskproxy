# 开源实现对照与改进记录

核对日期：2026-12-10。本项目是单实例、共享额度的OpenVPN/HTTP CONNECT/SOCKS5服务；对照项目的目标与计量层次不同。本记录只比较公开接口、源码与可重复验证的工程行为，没有进行跨项目吞吐或安全评级排名，也没有复制第三方实现代码。

## 已核对的来源与当前结论

| 主题 | 一手依据 | 本工程事实与处理 |
| --- | --- | --- |
| 管理接口与数据授权分离 | [OpenVPN 2.6.19 management notes](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/doc/management-notes.txt) | 使用私有Unix socket和管理授权；TLS会话成立不代表仍有额度。不能用周期bytecount消息替代内核硬配额。已有分离继续保留。 |
| 原子规则与旧计数终态 | [nftables原子替换](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement)、[Linux v7.0 owner表释放](https://raw.githubusercontent.com/torvalds/linux/v7.0/net/netfilter/nf_tables_api.c) | 原实现虽然原子安装规则，但整个结算期间冻结造成周期中断。REQ-2已改为独立预留、原子轮换、RCU屏障后结算退役计数；保持严格额度，未直接删除冻结保护。 |
| 可重复诊断工具 | [Hysteria Speed Test](https://v2.hysteria.network/docs/advanced/Speed-Test/) | 对方提供固定时间/数据量的诊断入口；本工程原先主要依赖分散测试与临时脚本。REQ-3新增共享UDP序号探针、JSON/退出码和原始追踪，复用于原生连续性测试。它不是Hysteria测速协议，也不探测最大链路容量。 |
| 流量、在线设备与连接数 | [Hysteria Traffic Stats API](https://v2.hysteria.network/docs/advanced/Traffic-Stats-API/)、[trafficlogger源码](https://raw.githubusercontent.com/apernet/hysteria/master/extras/trafficlogger/http.go) | 本工程分别记录额度事件、VPN证书会话、Proxy来源IP与TCP连接；没有将TCP连接数当设备数。对方stats的清零选项不能复制为清空本工程账单或审计记录。当前计量语义保留。 |
| DNS、连接数和连接时限 | [3proxy配置手册](https://3proxy.org/doc/man3/3proxy.cfg.3.html) | 原64个连接名额虽有上界，同步DNS及逐地址3秒等待没有总截止时间。REQ-5已实现固定4解析线程/32排队/64候选、整体3秒及数值绕过；慢解析不再使请求线程或停机无限等待。完整Proxy20项、真实NSS、资源饱和/正常退出及账本回归已通过，不能声称超时真的取消系统NSS。 |
| IPv4地址策略 | [IANA特殊用途地址表](https://www.iana.org/assignments/iana-ipv4-special-registry/) | REQ-4已修复原C++误封192.0/16、198.51/16、203.0/16，改为明确CIDR，保留私网限制和保守192.0.0/24、明确拒绝弃用192.88.99/24。核心61个断言及实际Linux Proxy回归通过；准入不代表可路由，完整策略见Proxy文档。 |
| 标准SOCKS5认证 | [RFC1929](https://datatracker.ietf.org/doc/html/rfc1929)、[Mihomo SOCKS节点格式](https://wiki.metacubex.one/en/config/proxies/socks/) | 本工程要求用户名密码；协议本身并非没有密码。凭据轮换、旧缓存配置及已有流断开将另列验收；订阅下载token与节点密码必须分开。 |
| 稳定配置与设备绑定 | [Tailscale注册凭证](https://tailscale.com/docs/features/access-control/auth-keys)、[OpenVPN双重认证](https://openvpn.net/community-docs/using-alternative-authentication-methods/) | 当前导出私钥可以复制，只有证书单活。MB-4拟保留标准客户端和固定入口，通过注册工具增加本机密钥证明/设备授权；账号用户解绑只撤销设备授权，配置证书保留；配置泄露时另行注销证书。尚不是现有能力。 |
| 硬件持钥与平台兼容 | [OpenVPN PKCS#11说明](https://openvpn.net/connect-docs/using-yubikey-with-openvpn-connect/) | Windows/Linux先做，后续macOS/Android/iOS；TPM/安全硬件支持必须实际验收。移动令牌绑定的是令牌，普通软件密钥不能称为不可克隆硬件身份；不能仅凭MAC/IP或自报UUID。 |
| Shadowsocks与订阅 | [Shadowsocks SIP002](https://shadowsocks.org/doc/sip002.html) | 当前没有SS服务或订阅管理，不能将支持导出字段算作实现了协议。用户新增凭据失效、订阅导入/导出及二维码需求已记录为下一候选；外部节点的实际撤销权属于其运营方，不能仅改本平台下载token就声称缓存节点失效。 |

Hysteria源码引用的是当日公开master，文档也是当日快照；OpenVPN与Linux引用固定标签。比较采用原理和接口核对，没有将不同项目的默认参数、加密协议、硬件或负载混为相同性能实验。

## 当前源码与验收映射

- REQ-1/REQ-2：`nodes/openvpn/agent.py`、`nodes/wireguard/firewall.py`及`nodes/openvpn/test_sync.py`。真实60秒3000包从2776回显改善到3000回显；另加200ms控制延迟的独立实验也为3000/3000。共享账本、完整协议及故障回归见稳定性记录，不外推任意网络无丢包。
- REQ-3：`tests/traffic_probe.py`、`tests/test_traffic_probe.py`及原生`--sequence`入口。节点不新增服务端口、不改路由，不解析非数值域名。通过实际Windows/LinuxUDP/CLI正反场景，原生测试仍要求300发300收。
- REQ-4：`backend/include/maskproxy/proxy_address.hpp` 共用精确IPv4准入，实际节点集成与双平台核心边界已通过；REQ-5：`backend/src/proxy_resolver.cpp` 与节点共享总时限和固定解析池，最终验收通过；底层NSS不可强制取消、4调用全挂时的域名降级必须明确。
- MB-3：更长混合流量与CPU/数据库/FD资源边界尚待执行，尤其要测量新轮换两次同步请求的开销。
- MB-4：新设备授权功能尚待实施，不把当前普通导出证书称为固定物理设备。

## 诊断结果解释

探针的missing/loss_percent表示成功发送后，直到排空期限仍未收到同一序号回显的数量/比例；没有目标端独立记录时，不能分辨单向丢包或归因于某段网络。乱序单独计数，不冒充丢包；重复回显不重复记成功，损坏/错误运行标记被拒绝。

RTT只统计收到的唯一有效回显，包含回显进程调度；零回复时为null，不输出零延迟。发送字节/发送窗口表示提供的UDP应用负载，排除IP/UDP/VPN头；它不是额度账单，也不是链路容量或外网测速结果。调度短缺、发送/接收错误和超过阈值的迟到分别报告。

单次至多100000包、24–1200字节载荷、3600秒发送和10秒排空；持续回显也必须回到时钟检查。原始追踪只含运行标记、序号、时间戳和重复标记，接收事件最多200000条，截断不改变统计。既有追踪文件拒绝覆盖，URL误输入不会把凭据回显到错误输出。
# TASK-144 Windows 上游接入核对

[固定源码审计与证据](windows-network-upstream-audit.md)已核对原批准 OpenVPN
2.7.10 与 Wintun 0.14.1 精确提交。当前控制器 disable-dco 正确；Wintun 已从
该核心移除，其公开入口还可能清理非本次设备、改名外部接口，故拒绝直接接入。
没有安装驱动或改变保护策略，未穷尽 DriverInstall 全部辅助副作用。
这是 source-only 结论；动态 WFP 规则生命周期、完整客户端恢复、MB-4 与后续协议
需求仍未完成，不以来源或 API 文档替代真实网络验收。


### TASK152 supported filter contract before native effects

See [WFP filter contract and ABI audit](windows-wfp-filter-audit.md). Primary
contracts reject disabled-placeholder and unproven no-op/callout assumptions.
Exact pinned SDK/MSVC construct-only oracle verifies filter200/condition40/
action20/value16 layouts and pointer-free golden, with6models including negatives; no WFP
API/network call or live filter executed. Current93/frozen79/dev17/old archives
remain unchanged. Native transaction/filter/packet/controller/fullVPN work is
separate; no existing product defect or route-ownership solution is asserted.
# TASK154 primary route contracts and initializer ABI

[Windows route lifetime audit](windows-route-lifetime-audit.md) records Microsoft
MIB/Create/Initialize contracts and the reserved compartment getter restriction.
Pinned SDK/C and current ctypes match104-byte layout/defaults/synthetic finite
golden; five models pass. This is initializer-only fixture/source evidence;
finite kernel expiry, safe rotation/foreign changes and supported mutation scope
remain unverified. No upstream route ownership solution or product defect is
inferred, and no accepted SDK/package/host state changes.

