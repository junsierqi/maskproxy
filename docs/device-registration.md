# 设备注册、固定配置与换绑

本需求保留标准 OpenVPN。一个有效 `.ovpn` 可复制、导入多台机器，但同一配置只承认先登记的设备密钥，原设备离线也不自动释放绑定。账号用户自己在后台解绑；普通解绑保留该配置证书、名称、地址、套餐及用量。怀疑泄露时另行主动注销配置证书。

## 当前实施阶段

REQ-8/TASK-8基础服务和REQ-12/TASK-9六个HTTP接口已验收。REQ-9/TASK-10已接入真实admission/Agent的票据、实际会话销毁和地址屏障，并完成记录中的原生/后台/负面验收；范围与最后定向验证见稳定性记录。正式Windows/Linux工具及用户后台仍未完成，测试软件注册夹具不当作正式硬件客户端，不能把节点阶段通过称为MB-4整项已交付。

后续必做：REQ-10 Windows/Linux注册和标准客户端启动工具；REQ-11用户后台与完整集成验收。macOS/Android/iOS保留为MB-7，订阅/二维码及多语言分别为MB-5/MB-6。分阶段不表示已验证未实施的平台。

## HTTP 接口

路径均相对 `/api/v1`，请求体为至多8KiB的UTF-8 JSON对象；变更须有 `X-Maskproxy-Request: 1`，成功和失败都返回 `Cache-Control: no-store`。公开证明接口不要求后台cookie，凭共享配置和本机密钥双签名完成授权；cookie本身不能替代签名。公开入口在验签前按实际来源地址合计每分钟最多300次，挑战仍受每配置60次/来源300次上界；不信任调用方伪造的转发头。多用户共用反向代理来源可能共用限额，生产部署应按可信代理拓扑审查，不能直接信任任意客户端头。

| 方法与路径 | 输入与结果 |
| --- | --- |
| POST `device-auth/challenge` | 配置ID、serial、purpose、public_key、label、platform、key_protection；ticket用途另须binding_id。返回challenge及有效期，元数据不构成硬件认证。 |
| POST `device-auth/enroll` | challenge、profile_signature、device_signature；返回bound或revoking及明确绑定/切换状态。另一个密钥已占用时拒绝，即使原设备离线。 |
| POST `device-auth/ticket` | 同样双签名证明，但挑战用途必须为ticket；返回稳定username、短期password和expires_at，不自动登记。 |
| GET `devices/{device_id}/binding` | 当前账号自己的状态、公开绑定元数据及待切换ID；不提供公开查询或跨账号管理员捷径。 |
| POST `devices/{device_id}/binding/approve` | 账号所有者提交当前 serial、generation、approval_revision 和目标 public_key_hash；仅对已完成撤权且有历史绑定的空槽签发十分钟一次性批准。 |
| POST `devices/{device_id}/binding/unbind` | 仅binding_id；当前账号解绑自己的指定绑定，保留证书和账本，返回revoking，不将其误报为已完成物理断开。 |
| POST `devices/{device_id}/openvpn/revoke` | 仅serial；当前账号主动注销指定配置证书，旧配置副本失效，与普通解绑分开。 |

字段及响应契约见 [OpenAPI](../api/openapi.yaml)。公开HTTP和节点接入开发进度不代表完整设备限制功能已验收发布。

## 身份与信任边界

- 配置记录对应现有 `Device`，保留固定 ID、地址与公开证书。现有套餐的配置记录/并发会话上限不因换机重置或增加。
- `DeviceBinding` 代表这份配置当前登记的一把独立 P256 公钥；每份配置、每把密钥至多一个未撤销绑定。换机后保留历史，合法设备 A 可以在以后明确登记回来，不永久拉黑曾解绑的公钥。
- 配置中的 TLS 私钥用于证明持有这份配置，设备本机私钥用于证明是已登记身份。禁止把共享配置私钥再次作为设备密钥；本机私钥不写进共享 `.ovpn`。
- 平台、名称及密钥保护类型是签名关联的客户端自报元数据，不能当硬件认证。当前保证是登记密钥持有证明；远程硬件证明未实现，不能宣传为绝对物理防克隆。正式工具默认采用系统保护密钥，须实际验收。软件密钥完整复制、运行时凭据窃取及已绑定终端主动代理他人流量是不同边界，不能声称仅凭一个配置文件或自报字段就解决。
- 原配置证书的正常有效期仍适用，未承诺证书永久有效。正常解绑与证书过期/主动注销不同；主动注销后，旧配置的所有副本均须失效。

## 基础证明协议

服务端用 Django `TimestampSigner`，独立用途盐 `maskproxy.device-proof.v1`，签发最长60秒的无状态挑战。负载包含随机一次性 nonce、配置/证书、设备公钥指纹、授权代次、节点实例、用途及有限元数据；不能只改用途、节点或密钥再重用证明。

配置私钥和设备私钥分别对以下字节作 ECDSA P256/SHA-256 签名，传输标准 Base64 编码的 DER 签名：

```text
ASCII("maskproxy-device-proof-v1\n") || ASCII(challenge)
```

挑战必须有服务端有效签名、未过期且无明显未来时钟偏移，配置证书/账号/套餐/节点仍有效，授权代次一致。只有双签名均验证后才在事务中消费 nonce。耐久 `DeviceProofReceipt` 防止响应被再次提交；挑战中不存私钥、账户密码或可直接使用的连接票据。

首次 `enroll_device` 原子占用空绑定。不同密钥即使原设备离线也拒绝；同密钥以新挑战登记可幂等返回现有绑定，同一个挑战不可再次使用。只请求连接票据不会隐式登记或占用空槽；客户端后台重连不得调用自动重新登记来抢回已解绑的配置。

TASK-22 / REQ-24 修正后续换绑的服务端权限：只要该配置曾有绑定，空槽也必须取得账号所有者对目标 P256 公钥 DER/SPKI SHA256 小写指纹的明确批准；旧设备、新密钥及续证后的配置都不例外。先完成旧会话销毁和地址撤权屏障，再由用户核对目标指纹并批准，最后设备双签名登记。首次从未绑定的配置仍为第一个有效证明获胜；这不提供对共享配置私钥持有者的初次注册防抢占保证。

批准行绑定配置、当前有效证书、授权代次、目标指纹及单调 revision，600 秒到期，创建新绑定时与 nonce、审计一起事务消费。所有者从 binding 状态读取 revision（无记录为0）再 CAS 更新；携带旧 revision 的写入拒绝，携带当前 revision 的同目标重试不延长有效期。替换目标或过期后重新批准会递增 revision。挑战的签名负载新增整数 approval_revision：需批准的新绑定使用确切 revision，首次/已绑定同密钥及 ticket 使用0；enroll 再核对批准及 revision，B→A→B 不能复活最早 B 的挑战。旧格式未完成挑战拒绝，须获取新挑战；管理端和桌面编排须一起更新。

新表迁移0010不为历史设备自动创建批准。已有活动绑定保持；历史解绑设备默认拒绝未经批准的重绑，不能以缺记录兼容放行。解绑/注销递增代次使旧批准无效，保留批准历史行的 revision、证书和账本。公开挑战只返回固定拒绝码 device_owner_approval_required；批准元数据仅账号自己可读，不是 bearer token。正常返回 A 仍可由账号再次明确批准，不永久拉黑密钥。正式指纹展示、用户后台批准界面和完整双机硬件拨号仍属 REQ-10/11。

`issue_device_ticket` 返回45秒内有效的随机密码，服务端仅存 SHA-256 摘要，最多8张未兑换且未过期的票据。用户名固定为 `mpd_<binding-id>`；同一 TLS 实例重新协商时保持用户名、仅更换新密码。票据绑定证书、绑定代次、节点实例，首次兑换后绑定 session/CID/KID；只有同一兑换尝试可幂等重试，其他会话或密钥协商编号不得复用。

`redeem_device_ticket` 必须在外层 admission 事务中与会话创建一起完成，返回的 ORM 对象不能在事务外当授权缓存使用。签发/兑换都重新检查当前绑定、账号和证书；解绑使旧挑战/票据代次失效，不清空任何流量或预留。

基础服务保留消费记录、票据摘要和审计历史，不为通过测试清空证据；容量和保留策略另行审核。挑战有配置/来源速率上界，公钥、签名、负载和有效期均有限制。

## 解绑与注销的切换屏障

`unbind_device` 只允许账号操作自己的指定 binding ID。它递增授权代次、撤销设备授权/票据、结束旧会话的授权租期，创建 `DeviceSwitch` 待处理记录，保留共享证书和账户数据。重复旧操作不能解绑后来登记的 B。

`revoke_profile_certificate` 针对自己的指定证书 serial，注销证书并使相关授权失效，但保留配置记录和其他设置。重复注销旧证书不能伤及后来替换的证书。重新生成配置本身仍是明确的证书更换操作，后续集成必须同步处理绑定失效。

完成待切换状态必须同时有：实际旧服务端会话销毁记录，以及请求之后、当前节点已经应用的策略回执明确确认这个 switch ID/代次，旧地址不在 grant 中、旧会话不在 accepted 中。仅 `expires_at` 到期、一个 kill 命令返回成功或节点产生新 instance 都不充分。

OpenVPN2.6.19的 `client-kill` 成功表示安排退出，默认有退出延迟。REQ-9实现保留同一管理连接/同一进程的CID映射，完整状态快照核对旧CID消失；未知/失败/暂停时保持pending。重启用pidfd和私有身份确认旧进程死亡，不将管理EOF的软SIGTERM当死亡证明。旧地址撤权另需内核屏障和新策略确认，防止存活的旧TLS借用重新开放的同地址规则。查询限额、关闭队列背压和混合版本保护见OpenVPN文档。

基础服务测试的断开/回执仍是明确夹具，不能将其单独当真实证明；后续真实原生套件已覆盖节点集成。正式工具和用户后台完成前不发布完整设备绑定能力。

## 验证与参考

运行 `python manager/manage.py test control.tests.test_device_registration`，包含真实 P256 签名/拒绝、nonce/票据、A→B→A、外部账号与旧操作、切换条件及磁盘竞争包装。`tests/accounting_test.py` 新增两项通过真实文件数据库/独立连接竞争核心服务；配置建立沿用真实 HTTP，新增核心函数竞争本身尚不是新 HTTP 接口或拨号验收。

实际结果与未完成项见 [稳定性记录](stability.md)；所有会话遵循 [开发规则](development-rules.md)。

一手依据：[OpenVPN 管理接口](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/doc/management-notes.txt)、[管理连接选项](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/doc/man-sections/management-options.rst)、[用户名/密码与 auth-token 选项](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/doc/man-sections/client-options.rst)、[会话关闭源码](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.6.19/src/openvpn/multi.c)。系统保护密钥候选：[Windows TPM 提供方](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenstorageprovider)、[tpm2-openssl 1.2.0](https://raw.githubusercontent.com/tpm2-software/tpm2-openssl/1.2.0/README.md)。后两者的提供方可用性不等于硬件签名/完整客户端已通过。


## 正式桌面工具的导入阶段

TASK-11 / REQ-13 新增严格共享配置导入和独立可信后台来源组件，见 [桌面工具](device-client.md)。此层不创建绑定、不启动 OpenVPN；REQ-10 的硬件密钥与双机拨号、REQ-11 的用户自助界面仍待完成。导入文件不能携带脚本、插件或后台自动发现地址，普通复制配置也不会因此获取设备授权。


TASK-12 / REQ-14 增加真实 Windows Platform CNG 与 Linux TPM2 设备签名提供器、有限操作进程和同名操作锁，见 [桌面工具密钥说明](device-client.md)。这仍是 REQ-10 的前置组件，不代表可信后台传输、正式 OpenVPN 启动、用户后台界面和双机 A→B→A 全链路已经完成。服务端 hardware_attestation_verified 仍为 false。


TASK-15 / REQ-17 随后增加桌面明确注册与票据编排：先核挑战上下文和时效，再设备/共享配置双签名；票据申请不能自动登记，失败或取消后终止当前会话。真实管理 HTTP/SQLite 集成覆盖占用拒绝、用户解绑 A→B→A、主动注销及额度不变；该层节点就绪/撤权回执是明确可信节点夹具，不代替实际 VPN 断流。另行以真实 Windows/Linux 受保护签名器运行管理证明接口。客户端最近32个 nonce 缓存不替代服务器持久一次性校验，服务器硬件保护声明仍未经远程证明。完整本机存储、正式启动器和用户界面继续待办，详见桌面组件说明与稳定性记录。


TASK-16 / REQ-18 随后增加桌面私有持久状态：明确初始化、已提交的 pending 导入意图、稳定来源/设备 alias、公开设备key pin和revision CAS；存储层不生成设备密钥、不自动注册，也不保存票据。Windows用当前用户DPAPI及严格私有DACL/祖先权限，Linux用私有目录文件权限。相关故障、平台限制与正式工具剩余范围见桌面组件及稳定性记录，不能据此称双机实际拨号已完成。


TASK-17 / REQ-19 随后提供标准子进程保护原语：Windows创建时Job/精确handle继承，LinuxPDeath及不提前回收PID的自有进程组清理，私有有界stdin。仅进程夹具验收，未交付OpenVPN包信任、私有管理对端、连接锁、正式用户入口或真实双机同配置拨号；设备注册保证范围不因此扩大。详见桌面组件与稳定性记录。


TASK-18 / REQ-20 随后增加私有管理连接：Unix SO_PEERCRED或Windows精确TCP四元组/PID先于任何命令，未知/错误对端不给凭据；有界解析和匹配绑定代次的票据命令，无Binding只观察且不能释放HOLD。默认socket/protocol套件与真实OpenVPN停在HOLD的接口目标分开，不建立隧道，不扩大到版本批准、正式入口或双机实际切换验收。详见桌面组件/稳定性记录。

## 用户后台的绑定控制（TASK-23 / REQ-25）

设备页面选择“配置”后，同时显示该配置当前绑定及公开密钥指纹。离线绑定仍占名额；普通“解绑设备”只撤销设备授权，保留共享证书、套餐与历史用量。界面收到revoking只显示撤权待确认，最多自动刷新30秒，之后由用户手动刷新，不以超时作为释放证明。切换配置或关闭页面会取消旧读取，旧响应不能覆盖新选择；变更失败后先重新读取状态，不自动重发操作。

有历史绑定的空槽完成撤权后，输入目标设备注册工具显示的完整64位小写指纹，逐字核对并明确确认。页面提交当前证书/代次/批准revision，后台并发修改会被服务端CAS拒绝；批准不是自动登记或拨号。疑似泄露时另行选择“注销配置证书”，确认后旧副本失效、已有连接进入撤权；清除当前浏览器的配置私钥视图，保留配置记录和账本。普通换机不要重新生成或注销证书。

页面使用现有语言，网站英文默认/中文切换仍属MB-6；正式注册工具和硬件双机VPN完整验收仍开放。浏览器测试中的签名与所有者HTTP操作是真实路径，节点就绪/撤权回执为明确夹具，不能当成物理断流或硬件验证。实际执行结果以稳定性记录及主账本为准。
