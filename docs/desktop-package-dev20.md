# dev20 SDK80：安装与原生 UDP 组件验收

TASK172 / REQ172 完成新不可变dev20分发、Windows15/Linux12安装组件验证，以及
新Python UDP组件在Windows原始Job内到独立Linux端点的实际收发。控制器没有启用
这个组件；完整VPN、默认路由/DNS、故障/重启恢复、核心接入和其他平台仍未完成。

## 冻结与安装

接受的[TASK171源码](windows-udp-transport-component.md)99项、SDK80及根检查脚本
哈希保持不变。仅在冻结前升版为0.1.0.dev20并审查README：更新版本示例、SDK80、
冻结时最新已安装的TASK168 dev19事实、尚待执行的Python UDP验证，以及显式文件型
/data测试上下文说明。历史tmpfs证据保持历史。冻结后未再修改82项包输入；README
中的“待验收”是冻结时事实，本页记录其后的结果。

构建 `desktop-package-t172-dev20-0ba07fb099`：

| 产物 | 成员 / SDK源文件 | SHA256 |
| --- | --- | --- |
| dev20 wheel | 85 / 80 | 1695aeb6ba4d88e4ce416d2e2e31236b7c8f110349233d10b2925e58949b8020 |
| dev20 sdist | 90 / 80 | 02eed1f89e3d5f1e11c20a6fea2ff7235785dde9bf952920b2f03c589236a702 |

[构建记录](../.idea-to-code/continuous-hardening/artifacts/task172-build.json)
SHA256 `c6be6cd29a52844984b5ed2c4834c93163d09e81dcc4c21cc9ea9a7b7a31ad14`；
[选定99项源码清单](../.idea-to-code/continuous-hardening/artifacts/task172-source-manifest.json)
SHA256 `e66bffad7bb06955401a3027328722133bf59f2dcb53d0c76f4960fb5cd5517d`。
旧168/164及151/143/136/127归档、旧81/80复制输入逐个核对保持原字节，不能用已
升版的当前README/pyproject冒充旧元数据仍在原位。

真实安装队列 `task172-c83f8706fb`，原始协调进程exit0：

- Windows85：15模式/15回执，安装根 `C:/Users/test/mpqa-20261210/t172i-1f2310f8df36`。
- Linux99：12模式/12回执，安装根
  `/data/maskproxy-t172-data-f2a213127b0a/t172i-c83a53d3056d`。
- 两端全80项安装来源/字节、精确离线依赖、CLI和原有契约均核对；两把自有TPM夹具
  密钥完成签名、导出拒绝和退役。旧Windows92/Linux41保护与前后快照相同。
- 新udp-source-contract只执行规范输入、14种错误输入和7种合成审计守卫挑战，
  没有创建socket，明确native_transport_accepted=false；不能把这个模式单独当原生验收。

原有Windows6个空工作者、7个持久父端案例保持原源码及语义：37文件批准Python3.14.11、
20源固定胶囊、196608字节/15s启动/10s终态上界未变。正常路径已知引擎/持久关闭，
独立BFE查询及根写/删除权限打开返回32；abort仍SQLactive、exit_code=None且无持久
关闭证明。withheld/overlap仍无已知关闭；原始子进程退役、runtime_closed及
child_before_pins不能替代worker_retired或engine_close。没有激活流量过滤器。

Linux33次资源检查观察峰值62125948字节，最小root_free231014400、
scratch_free2008678400、MemAvailable2616307712。保留原192MiB根盘余量、128MiB
观察预算、1GiB准入与768MiB后续scratch等限制；这些是观察，不是OS配额或预留。
复用原TASK168显式/data祖先、启动身份和挂载行上下文，未改挂载、清缓存、升级依赖
或采用自动fallback。文件型测试安装实际留存，不代表生产部署或重启耐久验收。

## 新安装组件的真实 socket 验证

单独队列 `task172-udp-0658adbcc8`，原始协调进程exit0，直接执行已安装的
WindowsUdpTransport，模块SHA256仍为
`e3ed7f507b511664a5f9da514e7b407a1ce9228380bb4948f7dabe8b2c69cc9b`。

| 观察 | 结果 |
| --- | --- |
| 实际原始socket创建 / 已知关闭 | 2 / 2，owner集合为空 |
| Windows源 / Linux目标 | 10.20.11.85 / 10.20.11.99 |
| 当前明确接口index / LUID | 21 / 1689399716741120 |
| Linux原始端口 | 44501 |
| 两个Windows源端口 | 57350 / 57351 |
| 实际往返 / 数据报 | 9 / 18 |
| 独立Linux序号及源端口 | 0至8完整，前3个57350，其后6个57351 |
| 初始未发包接收超时 | 返回None |
| 错误构造 / 错误载荷 / 跨线程拒绝 | 8 / 3 / 1，没有额外socket或测试数据报 |
| 原始Job / 子进程先于pins | normal_job_closed / child_before_pins均为真 |
| 原始Linuxsocket / SSH终态 | 正常关闭 / exit0及EOF |
| 原始头部 / 固定读句柄 | 8925字节 / 93个pins |

两个对象均显式选择接口21；三组为A发送3个、B发送3个、同一个B再发送3个。
这不是Python接口复位测试。未设置/设置/复位的独立C证据见
[TASK170](windows-socket-transport.md)。每个回声核对完整73字节标记/组号/序号。
Windows样本289ms包含200ms初始超时和多次只读核对；Linux1597ms包含启动等待，
不作为吞吐或延迟排名。接口比较不是不可变代次、硬件出口或入站隔离证明。

父端使用明确批准的Python3.13 QA工具及新安装解释器的绝对路径/哈希，原始原子Job、
非阻塞有界输入、原始ReadPipe和已验证来源/目录/脚本/解释器读句柄。固定单行头部
上限16384字节、10s父端阶段、16384字节输出；子进程使用-I/-B/-S，从父端固定的新
安装路径及全部80源文件加载，不从PATH或旧客户端回退。

此QA解释器依赖现有批准的3.13基础环境；不声称它具有独立37文件3.14工作者的完整
运行时批准边界，也不是实时漏洞清查。为先验证路径再读取目标代码，父端从已核对的
9个既有SDK源生成固定内存QA引导，复用原路径/Job/pin实现；调用者不能选源码，
与产品固定20源WFP胶囊无关。新建私有目录
`C:/Users/test/mpqa-20261210/t172-udp-b9d172a160ca`，仅保留自有测试脚本和证据。

## 拒绝记录及目录角色修正

首次原生队列 `task172-udp-edab0f2b91` 在创建子进程/socket之前拒绝：QA误把venv
代码文件的祖先目录当作私有状态根，调用了严格leaf-root检查。Linux只产生就绪消息，
随后原始读取预算到期，exit1及EOF；没有原生/peer成功回执。失败源码、日志和前后
保护保留，没有清目录、改权限、重置保护或将失败计为通过。

只读诊断exit0证明：安装根ownerUSER且受保护；五个代码祖先ownerADMIN、未设置
独立保护位，但只有继承的USER/SYSTEM两条完整控制ACE，没有其他主体写授权。
原SDK明确区分私有状态leaf-root与代码/文件ancestor。修正仅在QA调用方：

- 私有安装根和新QA根继续使用原严格private_directory。
- 已知代码祖先逐层核对目录/非reparse，调用既有WindowsSecurity ancestor策略，
  随即固定原始目录句柄，再检查后代。
- 每个源文件、解释器和脚本继续严格private_file、精确哈希及原始读句柄。

没有失败后尝试宽松fallback，也没有更改SDK安全规则或宿主ACL。新增模型实际执行
原ACL检查器：受保护USER叶根接受、继承ADMIN代码祖先接受、同一未保护ADMIN叶根
仍拒绝、不可信完整写ACE拒绝；另验证reparse/非目录在ACL读取前拒绝。

构建前继承模型曾漏传新namespace的nodes引用，已补齐后17模型通过；原生脚本生成
阶段的换行转义由AST检查拒绝，改为固定LF字节比较再验证。均发生在实际目标执行前，
未放松断言、改包或回写旧产物。

## 检查与证据

    python .idea-to-code/continuous-hardening/artifacts/qa_task172_package.py --self-test
    python .idea-to-code/continuous-hardening/artifacts/qa_task172_udp_native.py --self-test

安装QA17模型、原生/头部/消费者/祖先QA9模型、构建器11模型通过，无模型跳过；
Ruff/格式及生成脚本AST通过。模型不替代实际15/12安装或实际UDP队列。
没有运行全仓库测试、正式VPN或发布。后续重放不要覆盖已有构建、回执或旧日志。

- [安装QA](../.idea-to-code/continuous-hardening/artifacts/qa_task172_package.py)
  SHA256 `0840493a524de51da4ed35f960ba3a6e9f68a2b8786739b9d8832a4c66ee4250`。
- [原生QA](../.idea-to-code/continuous-hardening/artifacts/qa_task172_udp_native.py)
  SHA256 `0bc7e06c7a45cccc5178fdd7164525a99c383be0212356bf7a20c06148b99a83`。
- [原生结果](../.idea-to-code/continuous-hardening/artifacts/task172-udp-native-audit.json)
  SHA256 `07138adc3298b2aa06c1c400883c04d2feccc023a9e8de99f26857607c8e5143`。

两队列保存实际执行副本、原始输出、保护/资源及退出证明。TASK169本地异常原生进程
最终退役仍未确认，保持原现场；本项没有重试它、重启机器或更改旧保护。下一项仍需
独立规划成熟核心/relay接入，不能把这项组件验收标记为MB4或全部开发完成。
