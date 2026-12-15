# Windows 自有 UDP 传输组件：源码阶段

TASK171 / REQ171 新增 WindowsUdpTransport，工作源码SDK80，选定源文件99项。
这是未接入CLI、控制器或OpenVPN的组件；实际Python socket原生行为、新版本构建及
安装来源验证仍待TASK172独立实施。现有dev19安装验收仍是SDK79，不能外推到新模块。
当前pyproject/README保留旧冻结版本，下一项先明确升版并冻结，再构建/安装新分发。
不要把当前新增源码冒充原有dev19归档内容或直接用同版本发布不同字节。

接口选项依据来自独立C的[双栈回环验证](windows-socket-interface.md)及
[双机UDP验证](windows-socket-transport.md)。那些证据没有执行这个新Python组件，
不能替代它的原生或安装验收。

## API与资源边界

构造 WindowsUdpTransport(interface, source, peer, port) 时，interface必须是确切的
InterfaceIds，GUID规范形式、LUID规范十进制文本、index为1至0xffffff的严格整数。
组件防御性复制标识；source与peer只接受规范的数字单播IPv4，允许私网及回环，
拒绝主机名、IPv6、别名、未指定、多播和保留地址。port为1至65535的严格整数，
拒绝bool/float。所有输入检查发生在socket和只读观察之前。

仅支持批准Windows amd64解释器上下文，使用解释器构建平台标识和指针宽度检查，
不能据此宣称已批准任意解释器、动态库或当前漏洞状态。复用现有只读接口和地址
观察，要求GUID/LUID/index符合预期、源地址属于对应观察、DAD为Preferred且有效期限
为正。AddressRequest中的add是旧只读观察器的查询格式，不会调用添加地址API。

组件内部只创建一个原始标准库UDP socket，禁止接收、暴露或重新认领数字FD。
它不可继承，使用独占绑定、现有源地址及port0、固定200ms超时和固定数字对端。
先要求默认IP_UNICAST_IF为0，再写入四字节网络序index、读取四字节宿主序值核对。
采用字节参数，避免合法index交换字节序后超过C有符号整数范围的问题。
local_address只是原始绑定后缓存的不可变地址/端口观察，不是socket或接口归属凭据。

- send(payload)：只接受1至16384字节的确切bytes，一次发送，要求确切整数完整计数。
- receive()：固定读取16385字节，仅成功返回1至16384字节的确切bytes；接收超时返回None。
- close()：只关闭保留的原始socket；只有已知关闭后才幂等成功。

每次IO前后复核只读身份、可用源地址以及原始socket的接口选项、源/对端、超时和
继承状态。重复观察不能固定接口代次，不能排除观察间变化，也不是入站隔离。
当前每包重复查询的成本尚未测量；没有吞吐、持续连接或所有OpenVPN配置兼容承诺。
200ms socket超时不保证同步IP Helper调用或内核取消能被及时中止。

## 错误、取消及关闭

组件保留创建时的Thread对象，拒绝其他线程与重入操作。进入忙碌状态和IO位于
现有中断延迟保护中，关闭尝试也在保护内；原始操作取消保留取消类型并走退役路径。
参数错误不发送数据，也不破坏已有可用端点。

短发送、发送超时、IO错误、数据报过大/为空、状态或身份不确定，都会使端点进入
终止路径并尝试关闭原始socket一次。发送不重放，接收不悄悄截断；IO成功仅表示
本次系统调用结果，不能推定对端收到、账单结算完成或活动预算可以退款。

关闭前先记录已经尝试。只有close正常返回None才报告closed；异常或非预期返回值
保留原始socket、强引用_OWNERS集合及error.cleanup_owner，再次close拒绝且不重试。
不会通过重新打开FD、清空集合或对象析构冒充成功关闭。对外错误是固定英文，
不包含输入配置或提供器原文；后续清理错误只添加固定说明，不抹掉首个操作失败。
进程终止时内核可能回收资源，不等于组件已经取得正常关闭证明。

## 源码验证与历史归档

    python clients/desktop/test_windows_udp_transport.py
    python .idea-to-code/continuous-hardening/artifacts/qa_task171_udp_source.py --self-test

24个明确替身测试覆盖严格输入、无效源地址状态、四字节参数、部分初始化、取消、
最大/空/超长数据报、完整/短/错误发送、超时、收发前后变化、线程/重入、未知关闭及
一次性关闭。测试清理只释放经过类型核对的测试替身，不是产品未知资源恢复机制。
QA审计在真实测试运行期间拒绝socket、ctypes DLL/函数及子进程事件，记录尝试0；
另有5个源码/哈希/不激活/审计守卫模型。新29项全部通过、0跳过，均不是原生验证。

相关旧测试通过接口标识32项、地址观察13项、有限地址10项；另3项需显式启用的
原生地址测试没有执行并保持跳过。Ruff检查及格式、PowerShell解析、Git bash -n
通过；只核对根检查脚本语法和新测试入口，没有运行全仓库检查或远端测试。

预验收审查发现忙碌状态进入原在中断延迟范围之外，已移入范围并增加“完成一次发送
后延迟取消”模型，要求不重放且原始socket退役。另强化amd64构建标识、原始端点
字段类型及非预期close返回值拒绝。新QA最初抄错旧build哈希时立即拒绝，修正拼写
后再核对；没有修改旧build记录或放松哈希断言。

旧79个SDK文件、81个原构建输入当前字节及其复制输入、dev19 wheel/sdist与所有历史
归档保持不变。新增模块和测试形成源码99/SDK80；旧SDK79的当前目录完整性检查不再
适用于新增源码目录，不能通过重写旧清单让它假称不变。本项QA逐个核对旧81字节与
复制输入/归档，再明确允许新模块/测试两项，根检查脚本仅各新增一个测试入口。

- [源码结果](../.idea-to-code/continuous-hardening/artifacts/task171-udp-source-audit.json)
  SHA256 `83322efce7bf70006ef33d824aa2f982750bbd31d894d007c9ff5ff2fe9344ae`。
- [模块](../clients/desktop/maskproxy_device/windows_udp_transport.py)
  SHA256 `e3ed7f507b511664a5f9da514e7b407a1ce9228380bb4948f7dabe8b2c69cc9b`。
- [测试](../clients/desktop/test_windows_udp_transport.py)
  SHA256 `088135d4e06e8010d47191c75457de14db394ce47df538d50d3f40c21498a395`。
- [QA](../.idea-to-code/continuous-hardening/artifacts/qa_task171_udp_source.py)
  SHA256 `8e1267bd644af4d48dea09e2e3c48c9de2199990fe160632b453fdebf6014ed1`。

没有新宿主网络写入、真实socket联网、远端安装、旧保护重置或旧日志清理。
TASK169本地失败进程的最终退役仍未确认，现场保留。本项不解决默认路由、DNS、
崩溃/重启恢复或完整VPN；下一项必须验证新版安装中的实际组件，再考虑核心接入。
