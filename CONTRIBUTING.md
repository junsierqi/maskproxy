# 贡献与开发约定

## 模块职责

`manager/` 是 Python 管理服务；`backend/` 包含真实 C++ Proxy 与旧管理兼容层；`nodes/openvpn/` 是特权 OpenVPN 适配器，`nodes/wireguard/` 保留历史适配器及共用 nftables 模块；`web/` 是官网与控制台；`api/` 为接口合约；`tests/` 为跨进程验收；`docs/` 为架构、决策和证据。数据、构建、前端产物和运行密钥不得提交。

新增业务先明确所属模块。HTTP 层做协议解析和授权；Store 做持久化约束；前端只表达交互，不作权限来源。不要让未来的 VPN/Proxy 引擎依赖 Vue 页面或管理数据库的内部表结构。

## 一致的语言风格

- 全工程 UTF-8、LF、2 空格缩进；Python 遵循 4 空格。以 `.editorconfig`、`.clang-format`、Prettier 为准。
- C++20：类型 `PascalCase`，函数、局部变量和文件 `snake_case`，私有成员尾缀 `_`。资源使用 RAII，禁止拥有资源的裸指针复制，避免手动 `new/delete`（第三方工厂接口除外）。
- TypeScript：严格模式，变量和函数 `camelCase`，类型及 Vue 组件 `PascalCase`。禁止 `any`、绕过类型的断言链和未经说明的 lint 禁用。
- Python：4 空格缩进，函数/文件 `snake_case`，类型 `PascalCase`；Ruff 负责格式、导入排序与 lint。管理业务用 Django ORM、事务和迁移，不能直接拼接用户输入到 SQL。
- JSON API 字段统一 `snake_case`，资源 ID 为字符串，时间为 Unix 秒。跨语言一致指规则清楚、自动执行，不强迫两种语言使用同一种命名法。
- 注释解释原因或约束。错误不能吞掉，不得将失败替换成示例数据。

## 基础开发控制

PR 前执行 [开发指南](docs/development.md) 中的完整检查。编译警告视为错误；前端 lint 零警告，类型检查和格式检查必须通过。新增行为应覆盖真实成功路径及关键失败路径；涉及身份、所有权、停用、密钥的变更必须补充回归。

测试是长期维护的产品测试：C++ 测试放 `backend/tests/*_test.cpp`，HTTP 集成放 `tests/*_test.py`，浏览器放 `web/tests/*.spec.ts`。目前不设未经测量的覆盖率百分比，以列出的行为矩阵为验收依据。

修改接口同步更新 `api/openapi.yaml`、前端类型和测试；修改架构同步更新架构文档，重要取舍写 ADR。Django 增加版本化迁移并检查漂移；旧 C++ 存储单独维护 `user_version`。迁移必须可重复运行并验证数据保留，不能清空用户数据绕过升级。

## 提交和评审

当前没有既有 Git 历史，采用聚焦、祈使式英文提交，例如 `Add device ownership validation`。PR 说明问题、行为变化、关联 issue、实际执行的检查与限制；界面变更附桌面及手机截图。

评审重点：范围是否合适，API 是否兼容，跨账号边界是否有效，错误与取消是否清楚，持久化是否正确，文档与实际能力是否一致。依赖升级须检查许可证与安全公告。发布前必须明确本项目许可证；当前尚未选择，不能据此假定源码已获某种开源许可。
