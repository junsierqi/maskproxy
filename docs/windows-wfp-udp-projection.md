# 固定 UDP 过滤结构：内存投影阶段

TASK182 / REQ182 新增 windows_wfp_udp_projection.UdpBlockProjection。工作源码
SDK83，最新已验收安装仍为[dev21 SDK81](desktop-package-dev21.md)。这是不执行
系统调用的结构组件；Windows正式入口继续按[现有策略](windows-controller-policy-gate.md)
拒绝未完成的网络生命周期。原生规则执行器、完整VPN还未完成。

## 输入与生命周期

输入为原始UdpBlockCandidate、1至65536字节的原始bytes AppID、两个不同且非全零的
16字节GUID。候选重新校验；AppID可以包含NUL，不证明它来自系统、文件或某个进程。
GUID采用Windows内存字节序，不赋予归属。固定ALE_AUTH_CONNECT_V4/BLOCK和四个相等
条件：AppID/BYTE_BLOB、UDP17/UINT8、远端IPv4/UINT32和端口/UINT16。IPv4和端口
为主机序，例如10.20.11.99:1194对应0x0a140b63和1194。flags/provider/context/
reserved/filterId为空或零，weight/effectiveWeight为EMPTY，未用union字节为零。

对应[SDK FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)
和[条件值定义](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ns-fwptypes-fwp_condition_value0)；
UINT64变体是指针，本组件没有把它当成inline整数，也不开放此变体作为输入。
复用Guid/_Blob/_DisplayData纯类型，不调用延迟加载的原生API。只允许小端64位：
value16、condition40、action20、filter200。名称为固定uint16 Windows UTF16数组，
避免Linux四字节wchar差异。

实例持有filter、四条件数组、blob、AppID和名称。snapshot先核对精确类型和全部
自有缓冲区完整字节封印，再观察字段，始终不跟随所存指针；指针改成地址1也拒绝。
返回独立语义字典，没有原始地址或engine/add/delete/execute/close/adopt接口。
封印检测意外损坏，不是对能替换Python私有状态/封印/模块全局的代码的沙箱。
错误固定英文不回显输入，普通repr没有候选路径。

## 已执行验证

仓库开发Python3.13分别执行以下脚本，通过14/17/5/11项，无跳过：

- clients/desktop/test_windows_wfp_udp_projection.py
- clients/desktop/test_windows_wfp_udp_intent.py
- scripts/check_entry_test.py
- scripts/build_desktop_test.py

14项投影测试覆盖固定字段/GUID/字节序/零值、真实自有指针关系和UTF16、GC后读取
与副本独立、AppID边界/NUL、错误类型/键/候选/子类/缺失状态、各缓冲区篡改和无效
指针拒绝、选定文件/socket/进程/DLL陷阱。陷阱只证明所测正常路径未尝试这些API，
不是穷举系统调用审计或模块导入无I/O证明。

独立C源只使用Windows SDK22621定义及static assertions，C11 /W4 /WX /MT编译
为.obj成功，覆盖大小/对齐/全部filter偏移及所用常量；没有链接或运行原生程序。
把filter大小200故意改为199的负例退出非零，报FWPM_FILTER0 size断言失败。
从固定哈希fwpmu.h的DEFINE_GUID声明另行核对五个GUID。真实远端C初始化器与Python
投影比较仍待执行；编译成功不能替代它。

继承TASK181选定107项，仅两根脚本各增加一次测试调用，再加模块/测试得到109项。
工作SDK83；旧SDK81/包83输入、构建副本、归档及七版历史原字节保持。check.sh为LF，
PS为CRLF。Ruff检查/格式、PS/Bash语法通过；未执行完整根套件/native/TPM/浏览器/CI。

首次QA后Ruff发现导入顺序、循环lambda绑定和QA长行，已修正。补丁重生成曾重复
根调用，已改为从固定ec960f5基线生成，恢复各一次；最终source109精确差异和入口
测试通过，没有降低断言。初次QA/audit/执行副本保留，最终验收用单独final-audit，
不把初次测试哈希冒充最终代码。

## 来源证据

原始证据被忽略，不是Git异地备份。以下路径相对仓库或artifacts目录：

- QA：.idea-to-code/continuous-hardening/artifacts/qa_task182_udp_projection.py，
  SHA256 b4083ccdb5959aa670615576d27b67e2b07578315f5425192be601e982ae65cc。
- 同目录C：task182-sdk-layout.c，SHA256
  db55bb5dafeabdc02d14fefb0e4b486cd5579b42fa36d7e3ac77b4cb8b5342f1。
- 同目录初次task182-udp-projection-audit.json，SHA256
  d2ecee63b71abcb66afddf655afefa5f7d5bfb338974f033c79c35f3e9811b06；
  原编译目录build/task182-sdk-layout-ollel06t，属于lint修正前来源。
- 最终build/task182-plan/final_check.py，SHA256
  df003fd7135da3a1c14e2f8e699c7646116547be1862a28dfe8d737940ab88df。
  最终build/task182-plan/final-audit.json，SHA256
  b5bd321bd6ccad600296a5a109026dfc43a5518fe3f6a3b650540e4bd8e41dc1。
  原始编译目录build/task182-sdk-final-_7ge4jxp，正确0/错误断言非零。
- 模块SHA256 e705ac8186d7f9c9ae373598aba505b2cfa3c72df76e53524affc171d61576e2；
  测试SHA256 8582faaa12cf97f615ba511361335becb74a330edf07ede91a1f119bc3cb4389。

## 后续必须继续

WFP AppID按路径匹配。批准六文件哈希/私有ACL/读句柄不证明路径只被本会话使用。
在独占目标和原始生命周期设计/验收前，不对共享OpenVPN路径激活通用过滤执行器。
继续真实远端初始化比较、目标归属、原始动态会话/持久日志和控制器集成。路由/
地址/DNS、崩溃/重启和设备切换仍待完成；动态关闭移除也不是崩溃后全局kill-switch。
没有改变旧日志schema、冻结包、控制器、旧保护记录或计费语义。
