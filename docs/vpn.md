# 历史 WireGuard VPN 节点

> 本文仅记录旧方案，当前 VPN 使用 [OpenVPN](openvpn.md)，安装与迁移见 [部署指南](deployment.md)。新版网页不再生成 WireGuard 配置，不能同时运行两种 VPN Agent。下列浏览器行为和网络测试指历史版本；保留代码用于兼容回归。

## 组件与安全边界

VPN 使用原生 Linux WireGuard；`nodes/wireguard/agent.py` 独立运行，管理专用接口 `mpwg0` 和 nftables 表 `maskproxy_mpwg0`。网站的 Python 进程不需要 root。Agent 不修改主机默认路由，不清空已有防火墙，不接管其他 WireGuard 接口。首次启动发现同名但未登记归属的接口或表时直接拒绝。

客户端私钥由浏览器 WebCrypto X25519 在本地生成，只在当前页面显示并可下载。服务端只收到公钥。也可本机运行 `wg genkey` 和 `wg pubkey`，再填写公钥、将返回模板的私钥占位符替换为本机私钥。每台设备使用独立密钥；更换公钥会替换旧配置。删除设备撤销对应 Peer。

套餐的 `max_devices` 同时限制新增设备记录和绑定的 VPN 公钥数量，服务端拒绝超额申请；删除后释放名额。换成更低上限的套餐时保留记录，节点按设备创建顺序只放行上限内设备的数据，其余停止联网。用户可删除旧设备释放名额。这里按独立公钥识别设备，不提供不可复制的硬件身份认证；复制同一份配置不会形成新的可信硬件身份。

当前是 IPv4 全隧道出口。客户端配置同时接管 `0.0.0.0/0` 和 `::/0`，服务器拒绝 IPv6 数据，以阻止未受管理的 IPv6 出口。默认禁止访问节点本机、其他 VPN 设备、内网/回环/链路本地和保留目标；不是企业内网互联配置。

## 协议与客户端选择

本期采用 WireGuard：公钥与独立设备绑定直接对应，配置较少，Linux 内核转发适合当前节点分层。它使用 UDP，支持终端地址变化；账号、套餐、密钥分发和流量额度仍由本工程管理。性能取决于硬件、网络和实现，不能宣称任何环境下都比 OpenVPN 快。

OpenVPN 可使用 UDP 或 TCP，并提供成熟的证书、TLS 和认证集成；某些部署还可使用数据通道卸载。若未来需要这些兼容性，可增设 OpenVPN 节点适配器，共用账号、订单和预算业务，但需要独立实现认证、计量和撤销验证。

两种协议都可先使用现成客户端，无须先开发自有客户端。OpenVPN Connect 导入 `.ovpn`，WireGuard 官方客户端导入 WireGuard 配置；WireGuard 客户端不能连接 OpenVPN 服务，配置文件不能互换。支持两者的应用需要分别集成两套协议。本期仅实现 WireGuard，不提供 OpenVPN 配置下载。

参考：[WireGuard 官方说明](https://www.wireguard.com/)、[OpenVPN Connect 配置导入](https://openvpn.net/connect-docs/import-profile/)、[OpenVPN 手册](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)。

## 客户端与服务器准备

用户客户端使用 WireGuard 官方实现。Linux `wg-quick` 的 DNS 设置需要 `resolvconf` 或相应系统集成；全隧道配置还需要客户端 IPv6 路由可用。若系统已明确禁用 IPv6，可按该系统调整配置；不能在 IPv6 仍可用时只删除 `::/0` 来绕过设置错误。测试使用原生 WireGuard 与隔离路由，不修改主机 DNS，也没有宣称验证过所有操作系统的客户端界面。

安装 Python 3.12+、`wireguard-tools`、`iproute2`、`nftables`。内核必须支持 WireGuard、nftables 的配额/限速/计数对象、超时集合及 conntrack/NAT；仅能创建 nftables 表并不足以证明配额支持。运行 `python nodes/wireguard/test_firewall.py` 做隔离内核预检。精简 WSL 内核可能未启用 `CONFIG_NFT_QUOTA`，应使用带此能力的 Linux 或按内核维护流程补齐，不能关闭配额检查绕过。

管理员明确启用 IPv4 转发，例如 `sudo sysctl -w net.ipv4.ip_forward=1`，并自行配置持久化。确认现有防火墙允许专用接口转发和 WireGuard UDP 监听端口。Agent 的规则不会绕过其他表中的拒绝规则。

使用 `umask 077`、`wg genkey` 创建服务端私钥文件，并以编辑器创建仅属主可读的配置：

```json
{
  "interface": "mpwg0",
  "egress_interface": "eth0",
  "server_address": "10.77.0.1/24",
  "private_key_file": "/etc/maskproxy/server.key",
  "listen_port": 51820,
  "endpoint": "vpn.example.com:51820",
  "control_url": "http://127.0.0.1:8080",
  "node_token": "REPLACE_WITH_RANDOM_PRIVATE_NODE_SECRET",
  "dns": "1.1.1.1",
  "nat": true,
  "allow_private": false
}
```

替换出口网卡、实际可达域名/地址及随机节点密钥；密钥与管理服务的 `MASKPROXY_NODE_TOKEN` 相同。密钥文件、JSON 配置权限均为 `0600`，所在目录由运行者拥有且不可被其他用户写入（建议 `/etc/maskproxy` 为 `0700`）。远程控制链路使用经验证的 HTTPS；本机回环可用 HTTP。

```sh
sudo python3 nodes/wireguard/agent.py /etc/maskproxy/wireguard.json
```

Agent 保留配置旁的 `.state` 和 `.lock`。状态文件包含公开节点身份、预算与恢复日志，不包含客户端私钥。重启必须保留它们；不要在旧进程仍运行时复制配置启动第二个节点。当前仅支持一个 VPN 节点和一个逻辑出口，不提供多节点调度。

## 配额、失联与恢复

账户共享 VPN/Proxy 总预算。VPN 每次最多预留 1 MiB，通常只取当前可用部分的一半，为 Proxy 留出空间；小额尾段可能全部分配。界面把“节点暂占预算”单列，未用部分在结算后返还，不重复扣费。

同一账户所有 VPN 设备、上传及下载共用一个内核配额对象。计量单位为内层 IPv4 数据包字节，包含 IP/传输层头，不包含 WireGuard 握手和外层加密开销；Proxy 计量应用数据，两种协议的计量层次有差别。刷新时先冻结放行集合，再读取获准包计数并结算，之后授予新预算。

内核放行项最长三秒过期；Agent 卡住、管理服务不可达或同步失败后不会无限放行。预算租约最长 30 秒；无法确认的过期租约按完整预算保守计费，单独显示为 `unconfirmed_bytes`，不会伪装成上传/下载。预算不足以容纳最后一个完整包时，其尾额也计入未确认部分，避免显示尚有几字节却永远不能联网。正常结算只扣实测包字节，返还其余部分。失联后的迟到报告不会追溯退款。

账号停用、到期、配额耗尽或超出设备上限后，下次同步撤下放行预算；即使同步失效，放行项也会自行过期。未撤销的公钥保留，以便恢复时继续使用现有加密会话；WireGuard 握手不等于获得数据转发权限。删除设备才移除对应 Peer。有效期边界预留两秒时钟余量，可能提前停止；节点与控制端应同步系统时间。有效期内续费保留已用量，增加额度和时长；过期再开通新周期后可恢复。

Agent 正常停止时冻结全部放行项，保留专用接口及会话，方便无须重建客户端配置的恢复。彻底拆除时先停止 Agent，再删除其专用接口，最后删除对应 nftables 表；保留管理数据和预算日志用于结算，不可先删除防火墙留下可转发的接口。

配置 VPN 设备后，VPN 与 Proxy 各分配套餐速率上限的一半，各协议内部合计所有设备/连接的上下行；未配置 VPN 时 Proxy 使用完整上限。VPN 的内核字节令牌桶允许短时突发，限速对象在预算刷新间保留。当前采用明确固定分配，尚未提供空闲带宽借用。

## 验证与参考

`tests/vpn_test.py` 在临时网络命名空间中创建客户端、节点及出口回显服务；需要 root/CAP_NET_ADMIN 和实际内核能力，不接触主机默认路由。使用管理服务虚拟环境执行，C++ 节点须先按 Linux preset 构建。该验收覆盖真实加密隧道、共享预算、耗尽/续费、撤销/停用/到期、设备/主机隔离、重启与失联规则过期。

实现依据：[WireGuard 官方快速入门](https://www.wireguard.com/quickstart/)、[nftables 状态对象说明](https://wiki.nftables.org/wiki-nftables/index.php/Stateful_objects)。生产吞吐、公网端口可达性与长期运行仍需在实际部署环境验证。
