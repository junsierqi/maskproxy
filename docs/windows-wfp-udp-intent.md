# 固定 UDP 阻断意图：未激活的数据契约

TASK180 / REQ180 新增 `windows_wfp_udp_intent.UdpBlockCandidate`。这是工作源码
SDK82中的数据组件，尚未打新包或接入原生过滤执行器；最新已验收安装包仍是
[TASK178 dev21 / SDK81](desktop-package-dev21.md)。没有打开正式Windows网络入口，
完整VPN、路由/地址/DNS归属和方案1恢复仍未完成。

## 固定范围与输入

候选仅有程序路径、预期SHA256、远端IPv4和UDP端口四个输入。输出固定v1、
候选kind、ALE_AUTH_CONNECT_V4、BLOCK、UDP17、四条件、动态会话、flags0和无provider。
不能从JSON指定允许规则、其他层/协议、持久flags、callout或原生AppID字节。

- 路径必须是原始str，复用已有local_windows_path词法检查并要求一致拼写、.exe
  后缀、最多512字符、每组件最多255个UTF16代码单元；拒绝UNC/设备/相对/ADS/
  保留名/点段/尾空白/非规范分隔符及无效Unicode。支持合法Unicode和空格。
  UTF16长度用字符计算，避免首次操作为了编码器加载而读取模块文件。
- 预期哈希为非全零的小写64hex；远端为规范单播IPv4，拒绝0/8、回环、链路本地、
  组播、保留地址、主机名、前导零及IPv6；端口为1至65535的原始int，bool不算int。
- 路径拼写与哈希仅是期望数据，不证明目标存在、私有ACL、实际文件字节、批准
  运行时、BFE应用标识、进程身份或原始资源归属。不同大小写/短名等也不能凭词法
  规范化被认定为同一个真实文件。组件没有任何add/execute/delete/adopt方法。

冻结dataclass使用slots并隐藏字段repr。构造、value和intent每次重验；未完整
初始化、删除属性、object.__setattr__篡改及子类均拒绝。value返回独立嵌套字典，
修改副本不会改原对象。错误为固定英文，不回显路径或其他输入。

intent为最多4096字节、ensureASCII/排序/紧凑JSON。共享严格解码器拒绝重复键、
额外/缺失字段、错误标量、过深结构、越界整数、非有限数、非法编码及非规范字节；
from_intent要求原始bytes和逐字节重放。相同字节不授权重放任何系统操作。
旧空WFP日志schema明确拒绝这种新候选，没有迁移、放宽或实际存储调用。

## 已执行验证

本机已有Python3.13开发环境：

```powershell
python clients/desktop/test_windows_wfp_udp_intent.py
python .idea-to-code/continuous-hardening/artifacts/qa_task180_filter_intent.py --self-test
python scripts/build_desktop_test.py
```

17项产品行为测试、4项独立QA模型、11项构建模型通过，无跳过。包括固定规则不能
变宽、输入类型/路径/Unicode/哈希/IP/端口边界、规范JSON、对象伪造/篡改、独立
副本和旧schema拒绝。实际数据操作在模块导入后执行，审计效果尝试0；文件stat/
lstat/resolve/exists/open、DLL、socket、Popen和SQLite接口替身均未被调用。
另外7次合成审计事件挑战单独计数，不能把它们称为原生操作或平台过滤验收。

独立QA在首次候选操作前启用审计，验证8种损坏输入和严格公共回执；错误来源哈希、
额外根检查修改或虚假native/fullVPN布尔声明都拒绝。规范样本SHA256为
`e86200e6a2193b2f7174274126aecc73b22af51b032673635d18729f4e6cae3b`。
新模块SHA256 `82ac83c50d96606540c460ae3073afb5e246d092bbdd0347947c9fda7ed905c3`；
测试SHA256 `45ff2f889d7520ff61ba02d34894477a5d5152c0737312dfb5395b624968e5c2`。
[源码验收回执](../.idea-to-code/continuous-hardening/artifacts/task180-filter-intent-audit.json)
SHA256 `dcd4b7ea0aea5fda237d99c71930e53af3db4e4325ef272efbdb715de47c324e`；
QA SHA256 `c608550e757c2ffbfd461902675cdadda6af92348b2abba118cd72393328545f`。

两根检查脚本只各增加一条测试登记，PS/Bash语法检查及新文件Ruff/格式通过；没有
执行完整根检查。选定105项来源等于TASK179的103项，只有两条登记改变旧来源，另加
模块/测试两项。81个旧SDK输入、83个冻结dev21输入及旧包副本/归档保持原字节。
SDK输入包含运行时JSON清单，不全是.py；初次QA因只枚举.py而拒绝，改为按实际
清单核对全部普通输入后通过，未降低82/105数量断言。

当前工作树的新模块不在旧dev21归档中；不能将直接从工作树构建的结果沿用旧验收。
下一次打包必须另行升版、冻结和安装验证。旧TASK179要求当前103来源完全一致的
检查器将按预期拒绝后来根脚本修改；新QA明确核对两条授权差异，不重写旧回执。
被忽略的原始证据保留在工作区，本地源码提交不包含所有私有/原始验收材料。

[TASK179原生过滤实测](windows-wfp-filter-native.md)仍只证明其固定C夹具；不能借用
为新Python组件的原生效果或持久恢复验收。实际目标批准/读句柄/原始会话、持久
过滤日志、执行器、胶囊、安装、IPv6、全局断流和完整控制器集成仍待后续实现。
