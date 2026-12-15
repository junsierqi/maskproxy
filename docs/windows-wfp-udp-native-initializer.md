# 固定 UDP 投影：实际 Windows SDK 初始化比较

TASK183 / REQ183 在批准Windows85执行独立C内存初始化器，与
[TASK182产品投影](windows-wfp-udp-projection.md)比较通过。source109/工作SDK83不变，
最新验收安装仍为[dev21 SDK81](desktop-package-dev21.md)。实际运行父进程使用
已安装81项依赖并嵌入精确候选/投影两模块；这是明确的staged源码比较，不是安装SDK83。

## 实际范围

C使用固定Windows SDK22621的类型、GUID和常量，自行清零并初始化filter200、
四条件160、blob16、AppID4和UTF16名称60字节。输入固定为0001ff00、两个16字节
固定键、10.20.11.99:1194及名称MaskProxy UDP block candidate。没有BFE/WFP调用、
socket、流量、路由/DNS/驱动或共享运行时路径过滤。

C和Python分别检查原始四个自有指针关系，随后只在独立观察副本中将这四个地址清零，
比较所有其他字节，包括padding、未使用union、GUID、主机序IPv4/端口、blob和名称。
Python先调用snapshot核对所有自有封印，不读取任意指针指向的内存。匹配证明固定
样本的实际目标ABI初始化一致；没有证明原生FwpmFilterAdd兼容性、数据归属或完整VPN。
SDK定义见[FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)。

本机只编译/链接/检查导入，不执行原生exe。固定工具/SDK三头文件和UUID库哈希核对，
C11 /W4 /WX /MT，exe140288字节，低于262144上限；导入检查无Fwpm、WSA、sendto、
socket或CreateProcess。检查的是选定导入，不是穷举静态CRT行为的系统调用审计。

远端父进程为批准dev21私有解释器，精确文件哈希和原boot；固定九模块QA内存
bootstrap提供原始Job/读管道/读句柄。已安装81源全部固定哈希和读句柄，实际导入
来源核对；两个新模块以固定源码/哈希内存装载，没有调用者指定任意源码。
新自有私有目录只接收本次initializer.exe，没有改旧SDK、日志、保护记录或服务。
原始子进程先加入kill-on-close Job再运行，原始管道10秒/16384字节界限内收集。

## 已取得结果

实际队列task183-init-ffe93baa16，原协调器退出0；日志
build/task183-native-1797331429543.log。C输出968字节，严格JSON解析，完整缓冲区相等。
原始Job实际属性：exit_code0、closed/exit_confirmed/job_drained/normal均true，
job_empty_before_close true。job_terminated也为true：底层close即使已观察队列为空
仍调用TerminateJobObject；此属性不能推断有活进程被杀。94个原始读句柄在子Job
已退役后全部关闭。没有用模式字符串制造正常退出或把未知状态写成0。

Windows旧92/Linux旧41项保护在before/finally逐项一致，原boot及本地source109、
旧包83输入、历史构建副本/归档、编译工具和已执行协调器来源保持。
6项QA模型通过：真实规范化缓冲区长度、逐项数据不等、未知/错误Job属性、
句柄/输出界限、额外字段/错误来源和实际生成脚本语法。Ruff检查/格式通过。
初次Ruff长行失败在实际运行前修正，未出现远端失败队列；未执行完整根套件/CI。

## 精确来源

被忽略的artifacts/build原始证据保留，不是Git异地备份。artifacts前缀为
.idea-to-code/continuous-hardening/artifacts/：

- qa_task183_udp_initializer.py SHA256
  ccd1be87c23d8331689ee60baa88d9e094d989c2646af210bef8b01503c621f3。
- task183-udp-initializer.c SHA256
  9f1dac80003908441f6d29a304042b0e5e36366c943c28c597070f1fe497d2ed。
- task183-udp-initializer-build.json SHA256
  fb44a8cd2bab3c1c1aab77459186869e868cd408739086c301585d0e70816cbc。
- task183-udp-initializer-audit.json SHA256
  5e416f3bdfca5f620248031ed0fe3cadc7f0d5f831f54800f2f58fea53586daf。
- 原始build/task183-udp-init-ou1pgh2j/initializer.exe SHA256
  978a5684b757f29e4100b1d1a268595c0b8c0f402257beda4bef34acfe3676d8。
- 实际队列保存executed-coordinator.py、executed-create.py、executed-run.py、
  原始native输出及两主机before/finally回执。后续复核在build/task183-final-check.py。

## 保留边界和后续

原有TASK169本机原生句柄终态未知仍保留，未重试、重启或按旧PID操作。本次没有
启动本地原生程序。没有安装83、过滤执行器/原始动态会话/持久日志/控制器接入，
没有真实过滤/流量、目标路径独占归属、崩溃/重启/全局kill-switch/fullVPN验收。
继续目标归属设计：批准OpenVPN六文件字节和私有ACL不能证明同一路径只被当前会话
使用；不能直接把共享批准路径作为当前会话独占过滤目标。后续每个重要节点继续
观察原始测试结果、复核并本地提交；方案1旧保护和外部变化保留。
