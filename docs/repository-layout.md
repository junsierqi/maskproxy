# 工程目录与构建职责

TASK227 is [partial: independent reader experiment](windows-owner-state.md#task227-independent-reader-experiment-remains-partial). Remote Job-accounting failure has no complete child/SCM retirement or nonce proof; retain the new service/cohort/117 protections as UNKNOWN. TASK226 remains separate accepted fixture evidence; no production activation or restart acceptance.

TASK226 records [combined SYSTEM root and identity-file evidence](windows-owner-state.md#task226-combined-system-root-and-identity-file-fixture): actual protected native file/DPAPI/new-object read, restricted access and original resource retirement. Production service, separate-process/restart and recovery acceptance remain pending; historical UNKNOWN is preserved.

TASK225 adds an inactive [native protected identity file](windows-owner-state.md#task225-native-protected-installation-identity-file): fixed exclusive-create/existing-only handles, current-user DPAPI and strict context validation, actual local disk/negative tests. SYSTEM/root integration, restart and recovery acceptance remain pending; old UNKNOWN records are preserved.

TASK224 adds inactive [original OS ancestor admission](windows-owner-state.md): fixedProgramFiles candidate,conservative native SD policy/originalNtHANDLE chain/explicit retirement,40SD+34lexical and actual local tests. No product root/state creation or SYSTEM bootstrap/recovery acceptance;old UNKNOWN preserved.

TASK223 records [production owner-state integration](windows-owner-state.md): native held-HANDLE single writer,installer/runtime distinction and DPAPI/content/durability boundaries. Design/source review only;no store/root/DPAPI/recovery implementation or new runtime acceptance.

TASK222 [actual SYSTEM handle-relative state creation](windows-service-storage.md) passes in a fresh dedicated fixture: exact committed221primitive/218SD/219IDs,8restricted deny5,original service/files/process/thread/SCM/3Jobs before117pins. Host and production persistence/IPC/recovery remain unimplemented;all old UNKNOWN preserved.

TASK221 adds inactive [handle-relative exclusive state creation](windows-service-storage.md): actual renamed-directory/replacement trap,collision and concurrency fixtures pass16cases. Caller root/ACL admission and durable storage/recovery remain open;host unlinked,217 UNKNOWN and219 reparse skip preserved.

TASK220 [actual SYSTEM/service-SID storage components](windows-service-storage.md) pass in a dedicated native fixture:3protected objects,8restricted access denials,original service/process/thread/files/SCM cleanup,3Jobs before117pins and6oldmaps. Product host/schema/IPC/crash/fullVPN remain unverified;217 UNKNOWN and219 reparse skip remain.

TASK219 adds inactive [original-handle storage object observations](windows-service-storage.md): actual file/directory/hardlink/pending-delete/pipe fixtures pass;reparse fixture explicitly skipped1314. No filesystem ownership/ACL/recovery authority;host unlinked and217 UNKNOWN preserved.

TASK218 adds an inactive [native service-storage security predicate](windows-service-storage.md): strict SYSTEM/service-SID descriptor semantics and native Win32 structure fixtures only. Not linked into the service host;real filesystem isolation,storage/DPAPI/IPC and217 original lifetime remain unverified.

当前工程按管理服务、数据面、节点和客户端划分为一个多语言仓库。顶层划分基本合理；根目录的 `CMakeLists.txt` 是原生代码的聚合入口，不负责全部语言的构建，也不表示完整产品已经验收。

## 当前目录

| 路径 | 职责与边界 |
| --- | --- |
| [manager/](../manager/) | Django 管理服务：账号、设备授权、套餐、预算、结算和数据库迁移，是当前管理业务的权威实现。 |
| [backend/](../backend/) | C/C++：现役 Linux TCP Proxy、共用库和旧管理程序的兼容回归。旧管理服务不再承接新业务。 |
| [nodes/openvpn/](../nodes/openvpn/) | OpenVPN 节点控制、准入和预算策略执行。 |
| [nodes/wireguard/](../nodes/wireguard/) | 共享 nftables 支持与历史 WireGuard 回归；目录名不表示 WireGuard 是新的产品入口。 |
| [clients/desktop/](../clients/desktop/) | Windows/Linux 设备注册、受保护密钥、批准运行时、系统适配和桌面 Python 包。组件通过不等于完整安装包或 VPN 通过。 |
| [clients/desktop/windows_service/](../clients/desktop/windows_service/) | Separate C++20 fixed Windows service entry and CTest; source/console refusal stage only, no installer, network executor or Python package input. |
| [web/](../web/) | Vue/TypeScript 官网、用户控制台与管理界面。 |
| [api/](../api/) | 对外接口合约。 |
| [tests/](../tests/) | 跨模块、协议、计费和真实平台验收工具；模块自己的单元测试也保留在相应模块附近。 |
| [scripts/](../scripts/) | 仓库检查、构建和配置工具，不承担线上领域业务。 |
| [deploy/](../deploy/) | 服务部署配置；历史 WireGuard 配置与现役服务须区分。 |
| [docs/](./) | 架构、开发、安全、协议、部署与验收说明。 |

生成物和本地状态单独存放：

- `build/`：CMake 输出、开发虚拟环境、桌面构建与本地验证产物，已忽略。
- `web/dist/`、`node_modules/`、测试报告、Python 缓存：生成物，不能当作源代码或验收证据本身。
- `data/`：本地运行数据，已忽略；不能作为可删除的构建缓存处理。
- `.idea-to-code/current.json` 指向当前任务账本。历史记录保持历史；被忽略的 `artifacts/` 是运行证据目录，不是产品源码。凭据和私有上下文不得写入版本控制。

## 谁负责构建

以下命令从仓库根目录运行；依赖安装和平台条件见 [开发说明](development.md) 与 [README](../README.md)。

| 范围 | 入口 | 说明 |
| --- | --- | --- |
| 原生 C/C++ | [根 CMakeLists.txt](../CMakeLists.txt)、[backend/CMakeLists.txt](../backend/CMakeLists.txt)、[预设](../CMakePresets.json) | 根文件设置 C++20、启用 CTest 并引入 backend；Windows/Linux 产物进入 build/windows、build/linux。 |
| 原生相关测试 | `ctest --preset windows` 或 `ctest --preset linux` | 包括 C++ 核心测试和调用 Python 的旧 API 回归，不是整个仓库的全部测试。 |
| Django | [manage.py](../manager/manage.py)、[requirements](../manager/requirements.txt) | 安装 Python 依赖后运行服务、迁移和 Django 检查；manager/pyproject.toml 当前主要配置 Ruff。 |
| Vue/TypeScript | [web/package.json](../web/package.json) | `npm --prefix web ci` 安装锁定依赖，`npm --prefix web run build` 执行类型检查和 Vite 构建。CMake 不自动执行它。 |
| 桌面 Python 包 | [pyproject.toml](../clients/desktop/pyproject.toml)、[build_desktop.py](../scripts/build_desktop.py) | PEP 517/setuptools 构建 wheel/sdist；新输出目录示例：`python scripts/build_desktop.py --output build/desktop-layout-check`。按开发文档准备构建环境。 |
| 全仓库检查 | [check.ps1](../scripts/check.ps1)、[check.sh](../scripts/check.sh) | 串联原生构建/CTest、Python 风格与回归、Django 和 Web 检查。额外浏览器、硬件验证有明确开关与前置条件。 |

`maskproxy-node` 仅在 Linux 上构建，承担现役 Proxy 数据面；`maskproxy` 是保留的旧管理程序。旧 C++ API 测试通过，不能替代当前 Django 管理业务验收。CMake 的 Web 根目录配置只是引用 `web/dist`，不会生成 Vue 资源。

## 需要逐步整理的地方

顶层无需为了外观统一而全部套进一个 `src/`。当前更具体的维护问题是：

1. 桌面包较平：此次审查有 54 个 Python 文件和一个批准运行时 JSON。密钥/身份、进程与运行时、私有存储、Windows/Linux 系统适配适合后续按依赖关系分组。
2. `backend/src` 同时放着现役代理和旧管理兼容实现。后续可分离代理、共用库和兼容回归，保留必要测试，不再向旧管理层新增业务。
3. 部分开发、安全、设备说明累积了任务流水。稳定的使用说明应易于查找，任务证据通过账本和稳定性记录追溯；整理时保留旧结论、失败证据及其适用范围。

上述物理拆分尚未实施。尤其桌面包不能直接移动文件：

- setuptools 当前显式列出单个 `maskproxy_device` 包；[构建输入校验](../scripts/build_desktop.py) 逐个枚举该目录，拒绝未审查的子目录。
- 隔离运行的 worker、相对导入、入口点、批准源码清单和归档边界依赖现有路径。
- 每次实体拆分须同时核对包发现与资源、导入/worker 路径、构建输入和归档验证，并验证 wheel/sdist 内容及新安装上下文中的 CLI/worker。旧归档和历史回执不能冒充新路径的验证结果。

目录整理不改变预算、设备绑定或系统恢复规则。当前 Windows 首次安装任务仍有未退役记录与严格校验失败；常用协议集成、国际化及后续平台等仍见活动账本，不能通过整理目录宣称它们完成。

TASK215 standalone native entry commands and limits: [Windows service entry](windows-service-entry.md). Root CMake and Python wheel/sdist ownership remain unchanged.


TASK275 adds installed_runtime.hpp/.cpp/_test.cpp to the standalone windows_service component (native54, eighteen CTests); CMake adds an inactive library and test only, host unlinked. Old51 inputs are archived byte-exact before CMake changes; old50 other native files/package inputs/root CMake remain unchanged. Configure/build and17/18 tests pass; preserved old fixture-ID collision blocks full local acceptance. See [partial composition checkpoint](windows-owner-installation.md#task275-inactive-installed-runtime-composition-partial).
