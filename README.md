# MaskProxy

一个账号使用 OpenVPN VPN 和 HTTP CONNECT / SOCKS5 TCP，共享套餐上下行流量额度。Python / Django 管理账号、套餐和预算，C++20 转发 Proxy，OpenVPN 与 nftables 执行加密隧道和硬配额，Vue 3 + TypeScript 提供官网、用户控制台与管理后台。

当前提供单实例、单 VPN 节点版本。VPN 按设备证书/会话限制，Proxy 按账户同时在线来源 IP 限制，另外展示 TCP 连接数。普通文件证书可复制，来源 IP 也不代表物理设备。**在线支付延期**：用户申请套餐，由管理员授权开通，不标记为已支付。

## 页面入口

| 页面 | 地址 |
| --- | --- |
| 官网 | <http://127.0.0.1:8080/> |
| 注册 / 登录 | <http://127.0.0.1:8080/register> / <http://127.0.0.1:8080/login> |
| 用户总览 | <http://127.0.0.1:8080/console> |
| VPN / Proxy | `/console/devices` / `/console/credentials` |
| 套餐 / 订单 | `/console/plans` / `/console/orders` |
| 运营总览 / 用户管理 | `/admin` / `/admin/users` |
| 套餐 / 订单 / 节点管理 | `/admin/plans` / `/admin/orders` / `/admin/nodes` |

普通注册只创建普通用户。管理接口独立验证角色。节点未连接时显示不可用，网站能打开不等于 VPN 已接通。

## 启动管理站点

要求 Python 3.12+、Node.js 22.13+。在仓库根目录运行。Windows：

```powershell
python -m venv build/manager-venv
.\build\manager-venv\Scripts\python.exe -m pip install -r manager/requirements-dev.txt
npm.cmd --prefix web ci
npm.cmd --prefix web run build
.\build\manager-venv\Scripts\python.exe manager/manage.py serve
```

Linux：

```sh
python3 -m venv build/manager-venv
build/manager-venv/bin/python -m pip install -r manager/requirements-dev.txt
npm --prefix web ci
npm --prefix web run build
build/manager-venv/bin/python manager/manage.py serve
```

生产运行依赖为 `manager/requirements.txt`；开发检查使用开发依赖。默认持久目录为 `data/`，数据库为 `data/control.sqlite3`，前端为 `web/dist`，默认路径不依赖启动目录。缺少前端入口会报错退出；明确使用 `--api-only` 才关闭网站。开发前端另开终端运行 `npm --prefix web run dev`，访问 5173，API 转发至 8080。

## 管理员与套餐

没有测试账号或默认密码。用对应虚拟环境的 Python 执行：

```sh
python manager/manage.py migrate
python manager/manage.py bootstrap_admin
```

交互输入管理员邮箱和至少 12 字节的密码，不会提升已有普通账号或重置管理员。登录后台，配置流量、有效期、速率、VPN 设备上限、Proxy 来源 IP 上限和凭证上限。用户申请后，管理员在订单页授权开通。

有效期内续费追加流量与时长，保留用量；过期后开始新周期，不按自然月自动重置。两种协议共享上传和下载额度，耗尽停止转发。详见 [套餐规则](docs/commerce.md)。

## OpenVPN 与 Proxy 节点

真实数据面运行于 Linux；Windows 可用 WSL 开发验证。需 OpenVPN 2.6、TUN、iproute2、nftables 配额/限速/超时集合、CMake 3.25+、C++20 编译器、Ninja 和 OpenSSL 开发包。完整配置、PKI 初始化、文件属主、服务启动和 TLS 入口见 [部署指南](docs/deployment.md)。

浏览器本地生成 P256 配置私钥与 CSR，服务器签发证书，私钥不上传。标准 `.ovpn` 仍需独立设备注册工具提供本机密钥证明和短期连接票据；仅导入普通 OpenVPN 客户端不能完成当前设备授权。首次有效登记占用绑定，离线不自动释放；普通换机在账号内解绑并等待撤权完成，再确认目标指纹，保留共享配置证书和用量。泄露处置另行注销证书，见[设备注册协议](docs/device-registration.md)。正式桌面工具/安装包及完整硬件双机拨号尚未交付，不能将现有组件或网站下载功能当作已经可直接使用的完整客户端。DNS 集成及正式系统拨号仍须分别验收。Proxy 默认回环监听；远程入口必须经外部 TLS，并通过受信任的 PROXY v1 链路保留来源 IP。

## 开发验证

目录和各语言构建入口见 [工程目录与构建职责](docs/repository-layout.md)。根 `CMakeLists.txt` 聚合 `backend/` 的原生目标及相关 CTest；Django、Vue 和桌面 Python 包使用各自入口，全仓库检查由 `scripts/check.ps1` / `scripts/check.sh` 串联。

桌面设备组件位于 clients/desktop/，按 [设备工具说明](docs/device-client.md) 分阶段开发，正式 CLI、安装打包及完整硬件双机拨号尚未交付。安装 desktop 与 manager 依赖后，可从根目录用对应 Python 解释器执行 python clients/desktop/test_vpn_runtime.py；实际已批准运行时使用 --runtime 指定 Linux 可执行文件或 Windows 私有核心目录。未提供时明确跳过真实目标，不自动使用 PATH 或旧版客户端。此项是完整性/受控 HOLD 接口检查，不是已连接或流量结算验收。

```powershell
powershell -NoProfile -File scripts/check.ps1 -Browser
```

```sh
sh scripts/check.sh --browser
# 真实网络测试需要 root 和临时网络命名空间权限
sudo sh scripts/check.sh --network
```

统一检查包含 C++/CTest、Ruff、业务测试、迁移漂移、OpenAPI、类型/lint/格式/构建；可选浏览器和真实协议测试。实际计数、失败修复和环境限制见 [验收记录](docs/acceptance.md)。配置检查文件不等于远程 CI 已运行。

## 文档

- [架构](docs/architecture.md) · [贡献约定](CONTRIBUTING.md) · [开发](docs/development.md) · [界面](docs/ui.md)
- [部署](docs/deployment.md) · [安全](docs/security.md) · [OpenVPN](docs/openvpn.md) · [Proxy](docs/proxy.md)
- [套餐](docs/commerce.md) · [API](api/openapi.yaml) · [验收](docs/acceptance.md) · [路线图](docs/roadmap.md)

`AGENTS.md` 保留原指南全文，并追加当前工程入口与强制接续规则；所有会话先读 [开发规则与安全验收约定](docs/development-rules.md)，再从活动 bundle 继续工作。当前布局与命令以现行文档为准。旧 C++ 管理层与 WireGuard 仅保留迁移/历史回归，不能当作新的 VPN 入口。旧 C++ 库先备份，用 `import_legacy <旧库绝对路径> --dry-run` 检查后导入，不能直接交给 Django。

尚无邮箱验证、密码恢复、MFA、在线支付、多节点调度、生产规模测试或外部安全评审。许可证待维护者选定，公开发布前核对第三方许可；本次不提交、推送或公开发布。

## Desktop CLI (scoped source and installed acceptance)

Run `python clients/desktop/maskproxy_device --help` from the repository root with the documented Python environment and desktop requirements. This source entry composes explicit protected-key initialization, public fingerprint/status, owner-approved enrollment and foreground approved OpenVPN management. TASK-57 also accepts the installed Python CLI in protected Windows/Linux/Windows switching. Native installer, driver distribution, GUI and full platform network/restart acceptance remain open. See [desktop commands and recovery](docs/device-client.md#source-cli-and-durable-recovery-task-26--req-28).

```sh
python clients/desktop/maskproxy_device init --profile - --origin https://portal.example.com < /path/to/shared.ovpn
python clients/desktop/maskproxy_device status PUBLIC_IDENTITY
python clients/desktop/maskproxy_device enroll PUBLIC_IDENTITY
python clients/desktop/maskproxy_device connect PUBLIC_IDENTITY --runtime /absolute/approved/prefix/sbin/openvpn
```

Use the identity/fingerprint returned by init and complete any required account-owner target approval. Interrupted init uses `open-key PUBLIC_IDENTITY`, never silent replacement. Windows runtime is the approved private six-file directory; Windows can pipe the ASCII profile using `Get-Content -Raw -LiteralPath ... | python clients/desktop/maskproxy_device init --profile - --origin ...`. Direct profile/portal-CA files require private local storage. Pending sessions require explicit `recover PUBLIC_IDENTITY`; ambiguous same-boot startup cannot be cleared by deleting state. Never put portal passwords, private keys or tickets in arguments.

Active Linux connections require the checked built-in DNS companion described in [desktop runtime preparation](docs/development.md#task-44-checked-linux-dns-companion-preparation). From the repository root and documented Python environment, `python clients/desktop/prepare_dns_helper.py --source /absolute/authenticated/systemd-dns-updown.sh --output /absolute/new-prefix/libexec/openvpn/dns-updown` creates only an absent output under Linux root-controlled ancestors. It accepts exact approved upstream2.7.10 bytes and preserves all except two explicit file-error checks. Build the approved core for that new prefix; keep the original runtime. This preparation tool supplies only the checked companion. Integrated Linux file/service lifecycle evidence is recorded in TASK-55; full host and physical reboot acceptance remains separate.

### Linux desktop network recovery scope (TASK-48, scoped verification)

The launcher requires Linux root and an explicitly supported regular-file or systemd-resolved DNS context with the approved checked companion and trusted observation. TASK-55 accepted scoped file/service healthy, rejection and crash/recovery paths. A durable baseline and armed phase precede core input; exact owned cleanup and fresh route/DNS verification gate journal retirement. Unknown or legacy pending state remains blocked. The product performs no automatic OS reset. Full host/reboot and Windows network/crash acceptance remain separate. See [development](docs/development.md) and [stability](docs/stability.md).


Linux desktop file/service lifecycle (TASK-55), current-source protected physical A-B-A (TASK-56), and freshly installed CLI A-B-A (TASK-57) have scoped acceptance. Full Windows default-route/DNS/crash/restart, physical reboot and native distribution remain open. VMess, VLESS and REALITY are pending MB-5 work.

Build the SDK-only wheel/sdist from the repository root with a dedicated environment and `scripts/build_desktop.py --output build/desktop-package-0.1.0.dev6` (a new directory). See [build/install commands](clients/desktop/README.md) and [installed evidence](docs/stability.md#task-57-installed-cli-package-accepted). The CLI requires separately prepared approved runtime/driver/TPM components; current component and platform acceptance is tracked in the active ledger.
