# OpenVPN 节点与访问策略

当前设备模式在标准OpenVPN之外，强制要求独立设备密钥证明和短期票据；单独把共享 `.ovpn` 导入普通客户端不能完成授权。固定配置、离线保留绑定、用户解绑与目标指纹批准、独立证书注销见[设备注册协议](device-registration.md)。正式Windows/Linux控制器、安装及完整硬件双机拨号仍在开发/验收中，本文的成熟引擎说明或历史包转发结果不代表正式工具已经交付。

## 组件与信任边界

VPN 使用原生 OpenVPN，初版验证环境为 Linux OpenVPN 2.6.19。管理服务负责证书、公钥请求、套餐与预算，`nodes/openvpn/agent.py` 单独管理专用 `mpov0` TUN 和 `maskproxy_mpov0` nftables 表，并启动 OpenVPN 子进程。管理接口使用私有 Unix socket，普通网页不需要网络管理权限。

初版显式关闭 DCO，以确保流量经过已验证的 TUN 与内核配额路径。DCO 不作为已经测试的可用选项。UDP 与 TCP 的基础转发均已通过真实客户端验证，生命周期、并发、配额与失联场景主要使用 UDP 验收。节点不清空其他防火墙，不更改主机默认路由或全局转发开关；遇到未登记归属的同名接口、表或不安全配置文件时拒绝启动。

## 设备证书

运行管理服务对应的 Python：

```sh
python manager/manage.py init_openvpn_pki
```

默认在持久数据目录的 `openvpn-pki/` 中生成 CA 和服务端证书、私钥；`MASKPROXY_OPENVPN_PKI_DIR` 可指定明确路径。目录初始化拒绝覆盖已有目录，部分失败保留供检查。CA 私钥仅供管理服务签发，不能复制给客户端或暴露到节点接口；部署节点只需 CA 公共证书及服务端证书、私钥，分别保持正确属主和 `0600` 权限。

客户端本地生成 P256 密钥和签名 CSR，仅向 `/devices/{device_id}/openvpn` 上传 CSR。服务端验证请求签名、设备归属及有效套餐，主题固定为设备 ID，只签发客户端用途证书，不采纳请求中的 CA 权限。每个设备仅一张有效证书；同 CSR 重试幂等，换证撤销旧证书，公钥不能复用于其他有效设备身份。客户端证书有效期最多九十天并受 CA 有效期限制；换证后需导入新配置。

证书文件可复制，不能证明物理设备不可迁移。每证书只允许一个有效 VPN 会话；复制后的第二个并发会话会被管理授权拒绝。OpenVPN 配置中的 `duplicate-cn` 用于让管理授权决定是否接纳，避免默认行为先踢掉旧会话；不表示允许同证书多会话。

设备删除撤销证书和会话，保留归属与审计历史，列表隐藏该设备；已有 WireGuard Peer 同时删除。证书轮换、账号停用、套餐过期都会在后续同步撤销数据权限，不能仅依赖证书 TLS 握手成功来判定可用。旧 WireGuard 和 OpenVPN Agent 不允许同时刷新为活动 VPN 节点。

地址池耗尽时，管理服务只回收已删除至少三十五秒、没有有效未撤销证书或在线会话的设备地址映射，并继续要求节点近期已成功应用策略。等待期覆盖最长三十秒预算及安全余量，避免立即把仍可能获旧许可的地址交给新设备。回收不删除设备、证书或审计历史，也不改变有效设备地址；真正满额或尚在等待期时仍明确返回地址池已满。过程与签发在同一事务内，失败不会留下部分签发记录。

## 在线数量与流量

VPN 设备身份/会话上限与 Proxy 在线来源 IP 上限分开。Proxy 同来源多条连接只占一个 IP 名额，NAT 后多设备可能合算一个来源，不能将其标为物理设备数。统计分别返回 `vpn_sessions`、`proxy_source_ips`、`proxy_connections`，不把三个数相加当设备数。

两种协议共用账户上下行总额度。Proxy 转发前扣减应用数据；VPN 按内层 IPv4 包字节计量，包含 IP/传输层头，不含外层 TLS/UDP/TCP 开销。两者计量层次不同，页面和文档保持明确。

VPN 按账户取得最多 1 MiB 的短期预算，通常使用当前可用部分的一半，为 Proxy 留出空间。所有该账户 VPN 会话上下行共享当前租约的内核配额对象。正常同步先保留当前预算和放行权限，申请独立预留的新预算；将新旧租约同时落盘后原子切换规则，保留已退役的旧计数对象。经过内核 RCU 屏障确认旧规则不再处理包后，立即用不申请新会话的同步请求结算旧用量；当前预算始终仍被预留，不能提前退款。两类请求均保存原始载荷与本地用途标记，重试使用同一请求标识。余额全部被旧租约占用时采用有界的冻结、结算、重新申请回退；失联、时钟异常或系统工具失败时仍冻结并依靠三秒许可失效。过期或无法确认的预算保守记为 `unconfirmed_bytes`，不伪装成实测流量；完整包无法消费的尾额也按此规则处理。

内核数据许可最长三秒，预算租约最长三十秒，会话最长十五秒无续期即失效。Agent 被暂停、控制服务中断或响应过旧时不会无限放行。正常停止先冻结预算并结算、撤销会话，再退出子进程；进程意外死亡时管理 socket 断开使 OpenVPN 退出，残留内核许可仍自行过期。新进程使用新实例身份，旧会话不能冒充新实例。

配置 VPN 后，VPN 与 Proxy 各使用套餐速率的一半；这是固定分配，不支持空闲带宽借用。IPv4 数据出口受控；IPv6 路由接入隧道并阻断 IPv6 数据，避免未经管理的原生 IPv6 出口。默认拒绝节点本机、其他 VPN 设备和私有/保留目标；测试中的私网放行仅用于隔离实验网络。

## 节点配置与客户端

节点配置为仅属主可读 JSON，例如：

```json
{
  "interface": "mpov0",
  "egress_interface": "eth0",
  "server_address": "10.78.0.1/24",
  "listen_host": "0.0.0.0",
  "listen_port": 1194,
  "endpoint": "vpn.example.com:1194",
  "protocol": "udp",
  "ca_file": "/etc/maskproxy/ca.crt",
  "certificate_file": "/etc/maskproxy/server.crt",
  "private_key_file": "/etc/maskproxy/server.key",
  "control_url": "http://127.0.0.1:8080",
  "node_token": "REPLACE_WITH_PRIVATE_RANDOM_NODE_TOKEN",
  "dns": "1.1.1.1",
  "nat": true,
  "allow_private": false
}
```

替换真实出口网卡、地址及密钥。地址池不能与现有网络重叠，服务端必须使用池内第一个可用地址。分别启动管理服务与节点：

```sh
python manager/manage.py --env-file /etc/maskproxy/manager.env serve
sudo /opt/maskproxy/build/manager-venv/bin/python nodes/openvpn/agent.py /etc/maskproxy/openvpn.json
```

Linux 需要 TUN、OpenVPN、iproute2、nftables 的配额/限速/超时集合，以及明确开启的 IPv4 转发。Node token 必须与管理服务相同。配置与 CA、证书身份不符时同步拒绝；节点状态只有收到近期成功应用回执后才显示可用。

设备授权接入保留标准OpenVPN引擎，但单独运行 `openvpn --config device.ovpn` 不能提供独立设备证明。同一有效配置可以复制导入，注册工具须持有本机独立密钥并通过私有管理通道提供短期用户名/密码；未登记副本不能拨号。正式Windows/Linux工具与用户后台仍在后续阶段，不能把测试专用软件注册夹具当作已发布客户端。协议、解绑和注销区别见 [设备注册](device-registration.md)。DNS须按版本与客户端系统明确集成：历史2.6原生Linux路径不自动替换系统DNS；本项目批准的2.7.10构建已包含默认DNS up/down hook，可能调用resolver服务或修改文件。当前Linux控制器的level0是否阻止该hook由TASK39完整隔离推送目标实测，不把独立helper或路由通过称为正式DNS验收。Windows及其他resolver后端、冲突与崩溃恢复仍须分别验证。

## 验证与维护

`tests/openvpn_test.py` 使用临时数据库、私有 CA、独立网络命名空间和实际 OpenVPN/C++ 进程，不接触宿主默认路由。完整场景结果以验收记录为准，尚未通过的项目不能声称完成。

节点阶段已执行十项完整真实网络场景及新增三项针对性场景，全部通过：包括 UDP/TCP、共享额度、复制证书拒绝、并发硬配额、耗尽/续费、停用/到期/撤销、重启恢复、原生 IPv6 阻断、设备间隔离、伪造源地址在实际出口计数为零、降档、失联许可过期、独占锁和非自有表保护。首次启动暴露 IPv6 与 `nopool` 的配置不兼容，修正为明确的设备 IPv6 配置后通过；IPv6 回显夹具的双栈端口冲突也已修复，保留连接前可达、连接后阻断的正反断言。没有放宽流量断言替代修复。

备份数据库、CA 私钥、节点配置和 `.state` 日志；这些文件不得提交。节点实例、地址池和服务端密钥变更需停机检查，不能覆盖身份日志强行接管现有网络。CA 默认十年、服务端证书默认一年有效，运维需监测并在到期前规划续签；客户端证书轮换不等于更换 CA。恢复旧数据库前先停止数据面并确认旧许可撤销，不能让旧预算与恢复额度同时使用。

参考：[OpenVPN 管理接口](https://openvpn.net/community-docs/management-interface/)、[服务端配置示例](https://github.com/OpenVPN/openvpn/blob/master/sample/sample-config-files/server.conf)、[3proxy 连接限制文档](https://github.com/3proxy/3proxy/wiki/3proxy.cfg/)。复用其公开接口，不将 TCP 连接数或来源 IP 冒充硬件设备数。

## 开源参考与取舍

- OpenVPN：直接调用成熟进程，使用管理接口的客户端授权/断开事件，不重写隧道、TLS 或加密算法。管理通道保持本机私有，公共文档的通用示例不构成安全部署默认值。
- [Easy-RSA](https://github.com/OpenVPN/easy-rsa)：借鉴 CA、服务端、客户端用途分离及签发/撤销生命周期。本工程用 cryptography 验证签名 CSR、Django 保存逻辑撤销与审计，没有集成或复制 Easy-RSA 实现，不引入另一份证书真相。
- [Hysteria 统计接口](https://www.hy2.io/docs/advanced/Traffic-Stats-API/)：其客户端实例数与实际代理流数有明确区别，说明“连接”必须定义具体口径。本工程支持通用浏览器/代理客户端，无法证明它们的物理设备身份，按已确认需求采用来源 IP，而不假冒其专用客户端实例计数。
- 3proxy：参考成熟代理的授权、连接限制与计量职责分离。来源 IP、凭证、TCP 会话各有独立含义，不把一项计数替代另一项。

上述为架构与公开接口参考，不代表复制其控制面、许可证或获得生产性能保证。第三方运行程序及依赖的许可需在发布时单独核对。

## 私有控制通信边界

Python 节点只接受完整来源（HTTP 回环或默认验证证书的 HTTPS），拒绝 URL 用户信息、路径、查询、片段和远程明文；所有重定向均拒绝，不将节点令牌转发到第二个来源。控制响应最多 1 MiB，有 Content-Length 时必须完整接收。连接与读操作使用两秒 socket 超时，收到响应头后单独计算两秒响应体传输期限，允许 localhost 正常 IPv6/IPv4 回退。DNS 使用系统 resolver，不能将此描述为包含 DNS 和所有响应头的绝对两秒总期限。同步失败继续冻结数据权限，旧许可仍按内核期限失效。

## 连续预算轮换与恢复边界

当前轮换要求 nftables 支持空表的 `flags owner`。一次性 `nft` 子进程创建不可预测名称的自有空表，关闭 netlink socket 时由内核同步清理并经过 RCU 宽限期；不会改动当前转发规则。启动会实际执行该能力，失败时拒绝服务，不以固定睡眠或普通计数快照冒充同步屏障。实现依赖一次性进程退出，不能直接替换为保留 socket 的常驻 libnftables 调用而省略等效屏障。参考 [内核 owner 表释放实现](https://raw.githubusercontent.com/torvalds/linux/v7.0/net/netfilter/nf_tables_api.c) 和 [nftables 原子规则替换](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement)。

私有 `.state` 新增退役租约、未安装预算标记和待处理请求用途；兼容原日志的默认字段。重启先冻结、同步并持久化所有已知计数；缺失已安装计数时拒绝不安全退款，只有确认为尚未安装且对象全不存在的预算可按零用量结算。上一进程的回执可以用于安全排空，不能用来放开新进程的启动。停机先重放未完成请求，再分批停止结算，不激活回执返回的新预算。每批最多256条结算，保持现有1000条和256KiB API边界。

本轮代码及真实逐包、配额、故障验收进度见 [稳定性记录](stability.md) 的 continuous-hardening 开发清单；有限测试不代表所有部署环境都无丢包。

## 设备授权接入与销毁屏障（节点阶段已验收）

每次CONNECT/REAUTH在同一管理事务中兑换配置证书、设备绑定、代次、节点实例及session/CID/KID限定的短期票据，随后才创建/接受会话；每次策略同步再次检查当前绑定，不能把先前读取的ORM对象作为长期授权缓存。用户名对一个绑定保持稳定，重新协商更换密码，不推送auth-token绕开后续证明。内部sync区分policy与settlement；结算请求的空会话列表不是撤销所有连接，也不能产生换绑屏障或作为新策略应用回执。

普通解绑撤销设备身份/票据并进入待切换，证书和配置保留。Agent保留撤销中的CID映射，不在client-kill成功时丢弃；同一管理通道的完整status3须有TITLE/TIME/CLIENT_LIST列头、路由列头、统计和END，才据CID消失报告实际关闭。通知与status可交织，部分/迟到/失败响应不提供关闭证明；单一在途请求、200ms最小发起间隔、2秒期限和有限消息大小防止忙轮询及无界等待。status在途先收帧，有界暂存客户端通知，避免正常HTTP调用占掉读取时限；超时使该流不可再用，须关闭原daemon重新启动，不能将迟到旧快照当新证明。

switch_fences只是特定profile/switch/代次的撤权意图。Agent安装不含旧地址的策略并完成内核quiesce后才发布applied_request_id。管理服务还须确认全部旧会话disconnected_at才完成切换；expires_at仅为授权期限。旧地址回收也不能忽略实际未关闭的历史会话。

重启前先冻结/屏障，验证私有配置归属的旧OpenVPN PID、启动ticks、boot ID、UID、命令及exe，用同一pidfd发送信号并等待实际退出。PID重用不向替代进程发信号；未知归属拒绝启动。旧版无PID日志只接受精确匹配的私有socket/接口/PKI及已知参数，不宽泛pkill。新子进程设置父进程死亡SIGKILL并检查父PID，堵启动至日志落盘窗口；要求普通root所有、不可由他人改写、无setuid/setgid/file-capabilities的OpenVPN二进制，不使用降UID或daemon化参数。新实例ID本身不是死亡证明。

配置可选 `reneg_seconds` 为10..3600整数秒，默认3600，控制标准OpenVPN重新协商；不扩大45秒票据或内核许可。测试用10秒观察多个新KID票据，软件注册夹具不代表正式受保护客户端。`--management-hold`跨RESTART保留，注册工具须处理每次HOLD，后台重连只请求既有binding的票据，不自动重新登记。

实际完整回归、首轮失败及修复、后续边界以稳定性记录为准。参考：[OpenVPN状态输出源码](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/src/openvpn/multi.c)、[缺少用户名密码时的TLS拒绝](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/src/openvpn/ssl.c)、[Linux父进程死亡保护](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html)、[pidfd退出证明](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)。

管理服务与Agent须配套升级，正式注册工具验收前不独立发布此阶段。仅证书的旧客户端将被拒绝，需要独立设备证明；没有不安全的“缺少票据时继续放行”兼容模式。新Agent在admit和sync激活前要求整数 `device_auth_version: 1`，防止混用旧管理服务时其忽略新票据而仍按旧授权放行；旧回执只可安全排空，不能作为新进程启用策略的证明。此版本标志是可信内部协议约束，不是远程硬件证明。

未确认关闭记录的本地队列与发送批次均有256项上限。达到队列上限就结束准入、冻结并实际终止自有daemon，保留未确认队列、不可变pending和精确daemon身份；停机不再追加无界会话尾部。下一次启动先验证旧进程死亡，再由明确daemon_reset使旧实例记录收敛，不能直接丢弃队列或假定新ID已安全。服务的自动重启策略负责可用性；若未配置重启，则保持安全停止并由运维重启，不以放行换可用。原生容量故障回归把测试子类上限设为4以有限时间触发同一路径，正常产品上限仍为256，控制同步失败为明确夹具。

TASK-27 native update: the authorized capable Linux kernel has executed the existing actual firewall test and all21 current native OpenVPN scenarios, including owner A-B-A, stopped-daemon recovery, new-ticket renegotiation and closure-cap failure. These existing registrations are explicitly software fixtures and do not establish protected physical-device delivery. Exact commands, current source/binary provenance, prior WSL capability failure and results are retained in stability.md.

The separate `tests/desktop_vpn_test.py --runtime /absolute/approved/prefix/sbin/openvpn` target exercises actual TPM and the production source controller/approved client with real Auth, unique tunnel traffic, reauth, owner unbind and independent accounting. Its control bridges are isolated test fixtures rather than external HTTPS. It respects the approved2.7.10 initial60second renegotiation gate using test-server70seconds and observation90seconds; the existing2.6 baseline interval and all production permission/ticket/counter limits remain unchanged. No physical Windows/Linux switching, DNS or driver clearance follows from adding or running a same-host target.
## Desktop Linux DNS companion invocation (TASK-41)

The desktop source controller now explicitly selects the approved core's compiled-default DNS companion using `--dns-updown force` with builtin level1, after runtime/helper trust validation and before network resource creation. It does not accept arbitrary helper paths or user script2 from imported profiles. This does not change server pushes, authentication,45second proof tickets, permits or billing policy. The exact official2.7.10 systemd helper and supported conventional prefix are checked; actual private fallback DNS/route/normal-stop and independent packet/accounting evidence are recorded in stability.md. Service backends, durable crash/network cleanup and full Windows DNS acceptance remain separate.

TASK-42's test-only `--dns-write-denied` mode denies writes in the exact private etc bind mount before starting the original protected controller/core. It preserves original server pushes, fixed builtin/helper selection, ticket/admission/permits, strict traffic and accounting. The actual readonly/EROFS proof and DNS/connection/flow result diagnose backend failure; they do not change product behavior or turn a failed DNS assertion into success. Helper exit status itself is not captured, and service/crash/durable network receipts remain separate.

TASK-43 adds Linux controller recognition of the approved core's exact reported DNS helper result on its verified private realtime management channel. The fixed subscription precedes HOLD release; missing/failure results reject public connected state and invoke existing bounded owned stop. Server pushes, admission/ticket/authentication, permits, accounting and helper/runtime approval remain unchanged. Reported helper success is narrower than actual OS/service configuration or durable network-retirement proof; packet exposure before controller observation and full Windows/service/crash acceptance remain separate. The explicit denial rejection test and unchanged healthy full path are documented in development.md/stability.md.

TASK-44 active Linux source requires the checked built-in companion, not the original f077 helper whose file backend ignored sed failures. The deterministic two-line error-return derivative retains upstream provenance/header and uses the same compiled default/builtin1 path; no user script2 or server/authentication/budget/journal change is added. Original runtime stays preserved; new core prefix/companion approval and actual healthy plus write-denied rejection must be verified together. Service/OS receipt and durable network/crash semantics remain open; see development.md/security.md/stability.md.


## Controlled parent context for desktop acceptance (TASK-45)

The new explicit Linux-root fixture isolates the whole test parent before invoking the unchanged protected-source full-push healthy or denied-DNS rejection target. Strict DNS query/unique UDP/reauth/IPv6/normal routes-resolver/accounting/host assertions stay in the original native fixture; only the host being compared is now the explicitly owned parent context. Original outside-host snapshots are retained separately without claiming global preservation. Kernel/root/standard server and exact approved checked client remain trusted; this is neither a production launcher nor complete backend/OS/crash acceptance. TASK44 global-host failure remains historical evidence; see [stability](stability.md).

TASK45 scoped verification now passed: both40-case safe suites (Linux4/Windows5explicit skips), real Linux-root parent self-test, unchanged original full healthy target (38strict echoes/DNS1/real reauth/IPv6/normal routes-resolver/independent6012up6028down) and distinct actual EROFS rejection (`vpn_dns_failed`, only starting/no connected, zero-probe accounting0). Exact outer/inner retirement and both host audits passed; prior168 source files were unchanged. These results close only reported file-error/checked-companion and normal trusted fixture scope. The preceding pending text describes the initial plan; detailed source/runtime hashes, finite windows, retained failures and remaining limits are recorded in [stability](stability.md). Global host/service/crash/full Windows/package guarantees remain open.

## TASK-46 active Linux core-crash diagnostic (implementation; actual result pending)

Controller intent completion/recovery currently proves process ownership/closure, not an independent route/resolver retirement receipt. This is an evidence gap until actual active-core failure is measured; TASK45 healthy and reported file-error acceptance stay historical. New `tests/desktop_crash_test.py` reuses the original native full healthy target without source/assertion changes and injects one exact journal-bound pidfd SIGKILL only at its existing post75second stop point, after live controller/core/private mount/network identities and applied DNS/strict38echo proof. A durable private intent precedes the signal. Only the original exact source-exit1-versus-normal130 assertion failure may qualify the diagnostic; unrelated native failures/errors remain failures. Diagnostic success is not a production repair or healthy native pass.

Safe cross-platform tests: `python tests/test_desktop_crash.py -v`. Explicit Linux-root actual command, after a fresh parent self-test: `python tests/desktop_parent_isolation.py --directory /absolute/new-root-private-directory --runtime /absolute/approved-prefix/sbin/openvpn --action crash-diagnostic`. Only exact checked cc3/d51 context is used for this scoped acceptance; fixed original fixture dependencies apply. Each non-self-test action now captures native stdout/stderr in an exclusive0600 private `native.log` with256KiB output limit; unknown output/child/cleanup state remains failure with exact outer owner/pins retained, not automatic recovery. No private core logs/keys are exported.

After original cleanup, independent route/resolver/canonical recovery/account and lease checks determine whether process closure has falsely cleared pending network state; only the exact new fixture TPM key can be deleted after known retirement. All owned parent/inner namespace/process/host checks and separate outside observations remain strict. Initial local safe fixture tests failed3positive cases because Windows path semantics were applied to synthetic Linux records; explicit PurePosixPath model corrected the fixture, while production identity checks stayed unchanged. No actual fault had started then. Root checks include the safe suite; product/server/financial and original native files remain unchanged. Actual observed result and any confirmed defect must be added below/in active ledger before a separately scoped production repair.

TASK46 diagnostic now confirms a defect on unchanged product source: after one exact owned active-core SIGKILL following38strict echoes/applied DNS, routes and resolver were not restored while canonical `recovery_required` was already false. Original native1case91.487s failed its unchanged normal exit130 assertion (actual1); dedicated diagnostic records this exact failure, not a healthy pass or product fix. Independent actual OpenVpnLease/account/events/owned cleanup checks pass; both47safe suites have explicit Linux4/Windows5skips. Full hashes, retained initial fixture/QA query mistakes, stage/ownership proof and limitations are in [stability](stability.md). Durable before-network state and independent post-cleanup network verification require separate production scope; no global reset or journal bypass is implemented.

## TASK-47 read-only Linux regular-file network baseline (component, verification pending)

`maskproxy_device.network_state` adds a standalone strict bounded validator, capture and fresh verifier for future durable retirement integration. Capture requires Linux root and a single-threaded caller, a root-controlled nonsymlink regular single-link resolver (1..16384bytes, safe mode/owner), and no `/sbin/resolvconf` entry. The exact checked helper's systemd-symlink and resolvconf backends are intentionally unsupported by this component. All IPv4/IPv6 route JSON fields, duplicates and expiry observations are retained; exact mount/network identities and DNS SHA256/mode/group are compared. Routes use only root-trusted fixed `/usr/bin/ip` through the existing bounded EOF/exit/cleanup owner,3seconds/16KiB per family/256rows, baseline total49152bytes. Unknown capability/path/file/JSON/ownership state refuses; no PATH fallback, DNS contents in receipts or product OS writes exist.

Regular resolver reads use nofollow/nonblock FD, metadata identity/mode/size/time checks before/after and repeated DNS observation around route capture; namespace identities must remain stable. This is a conservative bounded observation, not an atomic whole-OS snapshot or protection from malicious root/kernel/dynamic libraries. Trusted root pathname execution remains the same explicit trust boundary. Dynamic expiry and legitimate unrelated route changes can cause safe refusal; they are not silently ignored. A clean engine exit or reboot is not accepted as restoration evidence.

Safe command: `python clients/desktop/test_network_state.py -v` (native cases skip). Actual owned component command: after a fresh approved private parent self-test, `python tests/desktop_parent_isolation.py --directory /absolute/new-root-private-directory --runtime /absolute/approved-prefix/sbin/openvpn --action network-self-test`. Only this component action masks admin tools in its private view; other original native actions retain required server tools. Native cases require exact live parent birth/acknowledged namespace and private etc/run view proof before changing only owned resolver/route/backend fixture resources, and restore those exact resources before strict parent/namespace retirement. Do not invoke mutation cases with a fabricated context or on a live host view.

This component is not yet wired into Controller or SessionJournal. TASK46's confirmed crash/journal-clear defect remains open until separately gated durable before-input storage, post-owned-cleanup and explicit recovery checks are implemented and verified. Service backends/full Windows/cross-boot policy/automatic restoration and production-wide guarantees remain separate. Actual results will be recorded below/in active ledger; successful source checks are not crash acceptance.

TASK47 standalone component now passed: both final18safe suites14pass4native skips, unchanged48-case safe evidence preserved, and fresh explicit private Linux18cases0.368s all passed with no skips. Actual private DNS/route/backend changes are refused, exact fixture restoration and parent/process/namespace/source audits pass. Final174-source529f15 changes only new component/test and parent/test pair versus prior172; Controller/SessionJournal and original native sources remain unchanged. Pre-serialization Python-shape bounds were strengthened after review and retested, first source/results retained. Exact counts/provenance and limits are in [stability](stability.md). This closes REQ49 component scope; the confirmed TASK46 recovery defect still needs durable integration.

## TASK-48 durable Linux network guard (scoped regular-file acceptance)

Linux source connect/recover now serializes network operations in the canonical per-user coordination root before taking the profile lock. Any guarded or legacy pending network record blocks another Linux profile from adopting stale state as a new baseline. Status adds `network_recovery_required`; it is false on Windows, where existing adapter/process ownership behavior remains separately scoped and does not imply network restoration. Existing account/provider/auth/financial/server semantics and original native assertions remain unchanged.

New session payload v3 stores the accepted regular-file DNS/full-route/namespace baseline before spawning, commits exact child identity, and commits an armed flag **before** configuration EOF. Linux capture requires root/single-threaded operation, trusted regular nonsymlink resolver and no resolvconf entry; service-backed or uncertain environments reject before core input instead of falling back. Cleanup still retires exact core, ticket worker and adapter first. Journal deletion additionally requires fresh observed baseline equality under current CAS. Explicit recover keeps old controller/child/descendant proof and verifies saved network state before deletion. The original error and any separate verifier cleanup owner remain retained; unknown/changed state leaves the row and blocks reuse. The product does not restore routes/DNS automatically.

Linux v1/v2 records have no trustworthy baseline and cannot be silently migrated, attached/upgraded or automatically cleared, including after reboot. Retain them and their private context for an explicitly designed migration; never delete journals or invent a clean baseline. New v3 startup-without-input remains distinct from armed networking. A verified changed OS boot permits only namespace identity replacement during recovery: persistent DNS hash/mode/group and complete routes still must match. Physical reboot behavior is not yet accepted; modeled policy branches are labeled tests. Full-route/dynamic/unrelated changes conservatively refuse, and the verifier is a bounded observation rather than atomic whole-OS protection from trusted root/kernel changes.

Scoped integration acceptance now has actual healthy, reported DNS rejection and exact SIGKILL pending/wrong-context/dirty/verified-recovery evidence, with independent read-only OpenVpnLease/account/event/ownership audits. Current-source controller50 also passed with equal bounded raw mount snapshots; the earlier mountinfo-only failure remains unexplained historical evidence. Both changed crash-fixture suites pass10/10. Only the recovery fixture restores its exact private resolver and independently proved single `192.0.2.1` eth0 host-route delta; product code has no OS reset or journal bypass. The old failed private pending record is retained. Detailed chronology, exact source and finite platform/boot/service limits are in the TASK-48 resume sections of [stability](stability.md).

The explicit Linux test parent now overlays an owned private coordination directory at the same **existing trusted canonical pathname** after checking the outside journal is clear and establishing PRIVATE propagation. All source child namespaces and copied state directories still share that canonical backend and actual network lock. Outside and owned journals are audited separately; failed private records remain evidence rather than contaminating unrelated root sessions. This test command requires the pre-existing approved private coordinator; it never shadows a live pending context or modifies its data. `--action controller-self-test` exercises actual protected CLI/HOLD in the acknowledged private regular-file/admin-mask context; `--action crash-recovery` requires retained pending state and real read-only recovery refusal before fixture-only restoration permits actual recovery. Default healthy/rejection assertions stay byte-identical. Native output is bounded/private and streamed promptly for diagnosis. These explicit namespaces do not establish cross-mount global coordination, full host/service DNS, physical reboot, Windows crash or distribution acceptance.
