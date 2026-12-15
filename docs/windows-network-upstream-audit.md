# Windows 网络执行：固定上游源码核对

TASK211 native QA-only persistent exact-target lifetime passes normal/force and explicit ID removal/absence:4 original Jobs,115 read pins per case,16 old maps;source142/SDK96/frozen98/history unchanged. First failed fixture ID72289 remains protected/retained,not adopted. Product persistent ownership/global policy/route/DNS/fullVPN remain open. See [persistent policy experiment](windows-persistent-policy.md).


TASK-144 / REQ-145，2026-12-14。此项为 **source-only** 与文档人工检查，
没有加载 DLL、安装驱动、创建网卡、修改路由或激活控制器。
本项完成不代表 MB-4、完整 VPN 或恢复路径完成。

## 可复核材料

原批准 OpenVPN 2.7.10 压缩包保留在活动账本 artifacts；
2137076 字节，SHA256
`0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63`。
本项直接从该包读取有界普通成员，没有执行构建。
[审计记录](../.idea-to-code/continuous-hardening/artifacts/task144-upstream-audit.json)
保存成员哈希、逐行摘录、原控制器哈希和 Wintun 来源。

Wintun 0.14.1 固定提交
`bfef136abfa1665c2592be09a7e383d646cdbe6e`，
来源为[官方标签](https://git.zx2c4.com/wintun/refs/)对应提交的
[adapter.c](https://raw.githubusercontent.com/WireGuard/wintun/bfef136abfa1665c2592be09a7e383d646cdbe6e/api/adapter.c)
和 [wintun.h](https://raw.githubusercontent.com/WireGuard/wintun/bfef136abfa1665c2592be09a7e383d646cdbe6e/api/wintun.h)。
原始文件及版权声明分别保存在
[adapter.c](../.idea-to-code/continuous-hardening/artifacts/task144-wintun-adapter.c)、
[wintun.h](../.idea-to-code/continuous-hardening/artifacts/task144-wintun.h)。
字节数和 SHA256 均在审计 JSON 中；不据此批准任何二进制或宣称无漏洞。

## 已确认的兼容性与副作用

1. OpenVPN `options.c:5892–5898` 明确指出 2.7 移除 Wintun。
   当前 `controller.py:224` 已使用 `--disable-dco` 选择 TAP 路径，
   先前文档也已说明；这里没有发现现有驱动选择缺陷。
   不降级批准核心以套用旧版接入方式。
2. Wintun `adapter.c:129–184` 的孤儿清理枚举整个 Wintun 设备集合，
   跳过健康设备，对问题设备尝试删除；范围不限于本次创建的对象。
   Create/Open/Close 入口都可能排队该清理。
3. `NciSetAdapterName:280–330` 遇重名会尝试改名另一个接口；
   CreateAdapter 还调用 DriverInstall/DriverInstallDeferredCleanup。
   后者全部辅助路径尚未审计，不能称为副作用清单已穷尽。
   这些已确认行为足以拒绝直接采用该公开接口，不应通过改用随机名称
   就推断全局副作用不存在。
4. CloseAdapter 返回 VOID，释放包装对象并排队全局清理；
   移除失败只记录日志。包装对象已释放不是所有设备效果已清除的证明。

## 系统契约不能替代实际退役证据

[SwDeviceClose](https://learn.microsoft.com/en-us/windows/win32/api/swdevice/nf-swdevice-swdeviceclose)
对 Handle 生命周期启动 PnP 拔出，但返回时移除可能未完成；
设备持久属性仍可保留，这不等于卸载。其回调静止保证不能外推为
网卡、路由和驱动完整清理已被确认。

[IPv4 选项](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
中 IP_UNICAST_IF 的设置值使用网络字节序，读取值使用宿主字节序；
[IPv6 选项](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ipv6-socket-options)
中 IPV6_UNICAST_IF 使用宿主字节序。它们选择单个 socket 的出站接口，
不能证明收包隔离、全局路由隔离或接口身份不会变化；本项没有调用它们。

## 传输与恢复边界

OpenVPN `socket.c:683–698` 的 SO_BINDTODEVICE 代码受 TARGET_LINUX 保护，
不能据此声称 Windows 已绑定物理接口。
`phase2_socks_client:1587–1620` 在 UDP association 后恢复实际 VPN 远端地址；
本地 SOCKS 转发不能单独证明 OpenVPN 不再创建远端绕行路由。
`route.c:950–1050` 的 redirect 分支与 def1 也不能被简单视为免绕行路由方案。

方案1仍要求保留外部改动，包括别人加到本程序专用网卡上的条目。
相同路由键、metric、age、快照、互斥锁或本程序 nonce 均不排除共享对象 ABA；
删除专用网卡也不能成为抹掉外部条目的捷径。旧保护记录继续保持原语义。

下一项候选是在现有固定 worker/原始 Job 内验证动态 WFP 规则的实际生命周期，
使用严格限定的自有测试流量，分别证明正常退出与强制退役后的规则状态。
该候选尚未计划、实施或验收；动态 session 当前只有空引擎证据。
即使其通过，也不自动解决 TAP 地址、路由、DNS、断流与完整控制器恢复。
