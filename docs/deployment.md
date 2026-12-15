# 单实例部署与 OpenVPN 迁移

## 环境与进程

完整部署使用同一 Linux 实例：Django 管理服务、非特权 C++ Proxy、独立 root OpenVPN Agent，通过回环私有控制接口共享 SQLite 预算。Windows 原生只运行管理站点；WSL 用于开发验证。不要同时用 Windows/WSL 服务写同一个数据库。

需要 Python 3.12+、Node 22.13+、CMake 3.25+、C++20 编译器、Ninja、OpenSSL 开发包、OpenVPN 2.6、iproute2、nftables、TUN 和内核配额/限速/超时集合。Ubuntu 示例依赖：`sudo apt install python3-venv ninja-build libssl-dev openvpn iproute2 nftables`。

在项目根目录构建：

```sh
python3 -m venv build/manager-venv
build/manager-venv/bin/python -m pip install -r manager/requirements-dev.txt
npm --prefix web ci
npm --prefix web run build
cmake --preset linux
cmake --build --preset linux --parallel 4
sudo build/manager-venv/bin/python nodes/wireguard/test_firewall.py FirewallTests
```

最后的路径是两种协议共用的 nftables 实现预检，只执行 FirewallTests，不要求 WireGuard。必须实际通过，不能跳过缺失的配额模块。显式配置主机 IPv4 转发及持久化（例如 `net.ipv4.ip_forward=1`）；Agent 不修改全局开关或默认路由。地址池不可与现有网络重叠。

内核版本号不能代替功能预检。当前本地WSL实测 `CONFIG_NFT_QUOTA` 未启用且没有可加载模块，虽然TLS/设备证明可成功，创建quota会失败并冻结转发；这种宿主不能做真实VPN验收。须使用实际通过quota、limit、counter、超时集合及owner-table/RCU屏障预检的目标，不能删除硬额度或以旧机器/同版本号的历史结果代替。本指南不要求或自动执行宿主内核升级，当前证据见稳定性记录。

### 与 Docker 的转发策略共存

实际测试服务器的 Docker 使用 `FORWARD DROP`。MaskProxy 的专用 nftables 链在 priority -50 执行配额/隔离后，后续宿主转发链仍可能丢弃合法 VPN 包；因此节点心跳正常也不能代替真实包测试。2026-12-10 实测不加宿主许可时 VPN 回显为零，添加下列接口/子网范围许可后恢复，移除后再次断流。

如宿主确实使用 `DOCKER-USER`，由管理员核实实际 VPN 接口、出口网卡和地址池后添加对应许可。下面使用默认 `mpov0`、示例出口 `eth0`、默认池 `10.78.0.0/24`，执行前替换为本实例配置；既有 MaskProxy nftables 配额及隔离检查必须保留。相同规则用 `iptables -C` 检查，避免重复插入：

```sh
sudo iptables -I DOCKER-USER 1 -i mpov0 -o eth0 -s 10.78.0.0/24 \
  -m comment --comment maskproxy-vpn-up -j ACCEPT
sudo iptables -I DOCKER-USER 1 -i eth0 -o mpov0 -d 10.78.0.0/24 \
  -m conntrack --ctstate ESTABLISHED,RELATED \
  -m comment --comment maskproxy-vpn-down -j ACCEPT
```

保留宿主默认策略和其他 Docker 规则。测试结束用相同参数的 `iptables -D DOCKER-USER ...` 仅移除本实例所加规则；生产持久化应纳入已有宿主防火墙管理。其他防火墙管理器需要在其对应链中配置同样明确的范围，并重新验证真实流量、耗尽断流及设备隔离。程序不自动改写其他服务的链。

## 本机 Proxy 开发

```sh
build/manager-venv/bin/python scripts/configure_nodes.py
build/manager-venv/bin/python manager/manage.py --env-file data/node-configs/manager.env serve
# 另一个终端
build/linux/backend/maskproxy-node data/node-configs/proxy.json
```

默认仅回环访问，不生成管理员。生成器拒绝非空输出目录，不输出秘密。

## 完整部署的私有 PKI

示例安装路径为 `/opt/maskproxy`，持久目录 `/var/lib/maskproxy`，配置目录 `/etc/maskproxy`。先创建系统账号 `maskproxy`，再以该账号初始化签发目录，避免 CA 私钥误归 root：

```sh
sudo useradd --system --user-group --home-dir /var/lib/maskproxy --shell /usr/sbin/nologin maskproxy
sudo useradd --system --gid maskproxy --home-dir /nonexistent --shell /usr/sbin/nologin maskproxy-proxy
sudo install -d -m 0700 -o maskproxy -g maskproxy /var/lib/maskproxy
sudo -u maskproxy env MASKPROXY_DATA_DIR=/var/lib/maskproxy \
  /opt/maskproxy/build/manager-venv/bin/python /opt/maskproxy/manager/manage.py init_openvpn_pki
sudo /opt/maskproxy/build/manager-venv/bin/python /opt/maskproxy/scripts/configure_nodes.py \
  --output /etc/maskproxy --service-user maskproxy --proxy-user maskproxy-proxy --data-dir /var/lib/maskproxy \
  --pki-dir /var/lib/maskproxy/openvpn-pki \
  --vpn-endpoint vpn.example.com:1194 --egress eth0 --secure-cookie
```

账号或目录已存在时先检查并复用，不要机械重复创建。替换真实域名/IP、网卡和端口。默认 UDP、地址 `10.78.0.1/24`，可用 `--vpn-protocol tcp`、`--vpn-port`、`--server-address` 调整；服务端必须为池内第一个可用地址。外部 NAT 转发自行配置，公开入口目前为 IPv4/域名。

生成器验证现有 CA/服务端证书与密钥，复制 CA **公共证书**和服务端证书/私钥到 root 节点目录，绝不复制或读取 CA 私钥。原签发 PKI 始终归管理账号所有，不能删除；管理服务和节点使用同一证书身份。输出包含 manager.env、proxy.json、openvpn.json、ca.crt、server.crt、server.key。目录 root:maskproxy 0750，Proxy 配置归 maskproxy-proxy:maskproxy 0600、其他文件 root 0600；原 PKI 与数据库目录由 maskproxy 持有且为 0700、文件 0600。

生产生成必须同时指定不同的非 root `--service-user` 和 `--proxy-user`；缺失、同 UID、root 或未知账号会在输出前拒绝。Proxy 服务以独立 UID 和 maskproxy 组运行，该组只用于配置目录的遍历；私有文件的组权限为零，管理数据目录 0700，因此 Proxy 不能读取 CA/数据库，管理进程也不能直接读取 Proxy 配置。仅本机无 service-user 的单用户开发模式不提供这种进程隔离。

升级旧版同 UID 部署时，先备份配置并停止 Proxy，创建专用账号，将现有 proxy.json 的属主改为 maskproxy-proxy:maskproxy、保持 0600，安装新版 Proxy unit 后再启动并验证。保持管理数据/CA 属主和 0700/0600 不变；不要重建 CA，不用生成器覆盖非空目录，也不要 chmod 放宽权限作为兼容办法。

仅 Proxy 时不需要 PKI。更换 CA、服务端证书、地址池或节点身份不能覆盖原配置直接重启，应停机规划迁移；客户端证书轮换与服务端证书续签是不同操作。

## 初始化数据库与服务

编辑私有 manager.env，设置真实网站域名；其余随机节点 token、持久目录和 PKI 路径由生成器写入：

```text
MASKPROXY_ALLOWED_HOSTS=127.0.0.1,localhost,[::1],portal.example.com
MASKPROXY_COOKIE_SECURE=1
```

网站部署于可信 HTTPS 反向代理后。仅回环 HTTP 开发改为 0。环境文件是字面量键值，不执行 shell；进程环境优先。systemd 由 PID1 读取 root 环境文件后传给非特权服务。交互维护不要给私有环境文件放宽权限，可用 root 读取后切换 UID：

```sh
sudo /opt/maskproxy/build/manager-venv/bin/python - <<'PY'
import os, pwd, subprocess
from pathlib import Path
env = os.environ.copy()
for line in Path("/etc/maskproxy/manager.env").read_text().splitlines():
    if line and not line.startswith("#"):
        key, value = line.split("=", 1)
        env[key] = value
user = pwd.getpwnam("maskproxy")
with open("/dev/tty") as terminal:
    for command in ("migrate", "bootstrap_admin"):
        subprocess.run(
            ["/opt/maskproxy/build/manager-venv/bin/python", "/opt/maskproxy/manager/manage.py", command],
            env=env, user=user.pw_uid, group=user.pw_gid, extra_groups=[],
            stdin=terminal, check=True,
        )
PY
```

这使数据库、持久会话密钥与 CA 均保持管理账号属主。没有默认密码，bootstrap_admin 不会提升已有普通账号或重置管理员。之后的维护命令也必须使用同一私有环境、账号和数据库路径。

检查并安装三个模板：`maskproxy-manager.service`、`maskproxy-proxy.service`、`maskproxy-openvpn.service`。先启动 manager，再 Proxy 和 OpenVPN。**不要安装或启用 legacy WireGuard 服务**；OpenVPN 模板与其互斥。Agent 单独拥有 CAP_NET_ADMIN 和低端口绑定权限，管理/Proxy 无网络管理权限；Agent 配置目录可写以保存私有 journal/socket/lock，代码目录只读。三个原模板已经过实际 Linux systemd 隔离部署验收，保留原限制、仅映射账号/路径/端口，见稳定性记录；新的宿主仍需按实际身份、网络及防火墙验证后决定开机启动。

```sh
sudo install -m 0644 /opt/maskproxy/deploy/maskproxy-manager.service /etc/systemd/system/
sudo install -m 0644 /opt/maskproxy/deploy/maskproxy-proxy.service /etc/systemd/system/
sudo install -m 0644 /opt/maskproxy/deploy/maskproxy-openvpn.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start maskproxy-manager maskproxy-proxy maskproxy-openvpn
sudo systemctl status maskproxy-manager maskproxy-proxy maskproxy-openvpn
```

## Proxy 公网 TLS 与来源 IP

C++ 默认回环 1080，不直接实现 TLS。生成远程入口时添加 `--proxy-endpoint proxy.example.com:4433 --proxy-tls`，必须已经配置受信任的外部 TLS 入口。该选项同时启用 `tls_terminated` 和 `proxy_protocol`；节点要求 PROXY v1，每次接受连接读取可信回环转发的原来源，不能用普通中继替代。

HAProxy 示例（替换实际证书文件，验证 TLS 策略）：

```text
frontend proxy_tls
    mode tcp
    bind :4433 ssl crt /etc/haproxy/private/proxy.pem ssl-min-ver TLSv1.2
    default_backend maskproxy_tcp

backend maskproxy_tcp
    mode tcp
    server local 127.0.0.1:1080 send-proxy
```

PROXY 头不具备密码学认证，只信任本机受控入口；多用户不受信宿主不适合此信任模型。不能把接受 PROXY 头的监听器开放给公网。客户端需 TLS 代理适配器验证服务器证书，再使用 CONNECT/SOCKS5；普通浏览器 SOCKS 配置不会自动包装 TLS。该示例未代替实际公网 TLS 验收。

## 使用、状态与迁移

管理员创建套餐；用户申请；管理员授权；用户下载共享 .ovpn 或生成 Proxy 凭证。VPN仍使用标准OpenVPN引擎，但本期设备模式强制要求独立设备密钥证明与短期票据，仅用普通客户端导入配置不能获得授权。首次登记占绑定，离线也保留；换机由账号用户解绑、等待旧会话/地址撤权确认，再批准确切目标指纹，正常不注销共享证书。正式桌面入口、安装和完整硬件双机拨号尚未交付，当前组件/测试软件夹具不能作为正式客户端发布。流程及阶段见[设备注册](device-registration.md)和[桌面工具](device-client.md)。DNS配置、路由清理及断线保护需客户端系统分别验收，不把HOLD测试或普通导入称为系统VPN可用。

节点心跳或新鲜成功策略回执超过八秒没有进展时显示不可用。健康状态不证明公网端口可达。单证书只允许一个有效 VPN 会话；Proxy 限来源 IP，NAT 可合算，不承诺硬件绑定。

从旧 WireGuard 迁移前，在线备份 SQLite、CA、持久密钥、环境和节点 journal；校验备份。停止旧 VPN/Proxy 数据面，再停止管理，保持原数据库路径，执行当前 Django migrate（包括0006–0010，不清库），管理/Agent的强制设备授权及桌面挑战codec须配套。0010不为历史解绑设备自动批准目标，旧格式未完成挑战需重新请求；仅证书的旧客户端会拒绝，正式客户端就绪与实际双机验收完成前不能据此发布完整服务。原账号、订单和账本保留；旧公钥不是 OpenVPN 证书，用户需重新导出 .ovpn。旧订单缺 Proxy IP 字段时按兼容值 3 开通，不改写快照。两种 VPN Agent 不得同时活动；历史迁移演练范围仍按原验收记录保留。

运行中 SQLite 使用在线 backup API，不只复制主文件。恢复旧库前先停止并撤销数据面许可，校验备份和恢复时点；旧 journal 可能引用备份不存在的租约，不能与恢复额度同时放行。清理内核状态时只处理已核实属于本实例的专用接口和表，不可删除其他服务资源。

本轮已实际演练的安全恢复点采用：先停止 Proxy/OpenVPN，确认所有待结算/预留归零及 journal 不含活动或待处理预算，保留管理 API，以管理 UID 进行 online backup；恢复前再停止管理及所有写入者，核对私有目标路径和属主后离线切换数据库，保留匹配 CA、持久密钥及已冻结 journal。启动前核对完整性与原始表值，启动后核对身份、账本和原客户端实际流量。只对已关闭、确定没有 WAL 写入者的备份/离线文件采用 immutable 只读检查，在线数据库必须读取其 WAL。测试快照之后的专用订单标记按恢复点回退，期间没有数据面流量；不能将此演练当作任意旧在线快照的零损失灾备或自动恢复工具。

前端更新先构建并保留旧 hash 资源，最后切换入口，避免已打开页面懒加载 404。生产建议独立目录构建后原子发布。

当前没有公网部署、支付、多节点、高吞吐承诺、自动灾备或第三方安全审计。实际结果见 [验收记录](acceptance.md)，协议边界见 [OpenVPN](openvpn.md)。
