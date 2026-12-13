# Windows Worker 独立综合复审

裁决：PARTIAL / P1 暂不准出。现有生产整改及两项原生竞争测试的真实通过结果予以保留；唯一当前关键未闭合项为原 R6 双流实际进展与原生跨边界写入在同一竞争场景内的联合证明。本轮未确认新的生产源码缺陷，不建议重新整改已通过的子系统。

## 最终增量裁决（2026-12-10）

**APPROVE：Windows Worker 专项技术核查结束。** 下文 PARTIAL 为历史裁决，唯一关键缺口已由后续真实联合竞争回归和独立核查闭合。本裁决仅限已审 Windows Worker 范围，不代替 E06 整体准出、跨平台集成验证或未完成的全量独立审查。

24 项新审查输入复核通过（target/p1-joint-review-input/SHA256SUMS.txt，SHA256 925b619353870c76f78babe471c4bb061629459061e300737bc7f8a831943d27）；7 项不变文件与原审查输入一致。Stop、Timeout 两项原始证据复算 PASS，四条输出流各 16384 B，完整序号 0/1；同一次原生写请求的双 pending 采样覆盖两流实际接收和控制边界。终态唯一、线程与进程退出、Job 自然空树、生产方关闭均通过。

独立冷上下文 Agent Run wc_agent_run_CWUmGboLg0cTQRwmCjmKqLhzczbzzanqqkyh_b9ZT_s（opencode/deepseek-v4-pro high plan）completed/end_turn，正式返回 APPROVE：grant 后分别记录两流实际字节进展，编号帧全字节复算和固定单次 WriteFile、双 pending 采样证明联合竞争缺口闭合。此前两次尝试分别因时限及不支持的配置未完成，未计入有效裁决。此为新增差异针对性复审，不冒称全量独立审查。

后续集成前仍需处理共享 Reader 的非 Windows 回归覆盖；本次不重新打开 Windows Worker 专项。既有源码候选未提交、未集成、未推送。

## 对象与独立性

审查父基线 4ba428a1a26da8825e73dd812430132ad13c54ac，候选为其上的 9 个实际未提交文件。独立 Worktree E:\agent-proj\.webcodex-worktrees\local-agent-runtime-260c7e6e-203ee2b5-e25ed749-4002c850-7a38cd8f-129db925；target/p1-review-input/SHA256SUMS.txt 含 44 项，SHA256 a3cf071ed198b4e0f3edc32b6ec6e358f1d6d80784de00c7e3f5b7cb7d81bd39，复核 44/44 PASS。源候选 HEAD 未变、staged=0，diff --check PASS。遵循 v2.0，不恢复旧流程准入要求。

独立 OpenCode deepseek-v4-pro high plan，未传入开发 Session。首轮较广纯文本审查 Run wc_agent_run_dt3cx3lShy1AlHJd5PK4wGn2TD_l4mZr2bV42Y8rnJk 达时限 cancelled，无正式结论，不计为完成。第二轮针对 R6 技术合同、实际夹具与 observer 源码、两个 native-io.txt 原始记录的独立审查 Run wc_agent_run_3QSdl5BDNs38O9Pxx6jJlnz1QyrAwhQu_SdKt4LtYTI completed/end_turn，未调用工具或修改源码，返回部分达标、R6 不足闭合的结论。全候选其他路径及原始日志核查由协调者完成（此前参与开发，非冷上下文）；不将其冒称为全范围独立 Agent 审查。未复跑任何进程测试。

## 已确认的事实

- 当前新增 source delta 的 shell_worker/shutdown/job_manager 钩子为 cfg(test, windows)，非测试构建不变。原 PATHEXT 检查在合并前、显式/继承值固定、Prepared Profile 回归证据未发现新冲突。Reader 断开后退出、缺失管道 fail-closed、64 消息批次、1s reader 绝对期限、Unconfirmed 后续步骤阻断等核心路径方向正确。
- 原 5 个 exact 单元测试日志 PASS；13 个实际 Worker 子场景重新核对 terminal_count=1、worker_count=0、pending=0、producer_threads_joined=2、receiver_disconnected=true。Complete 双流各 1,310,771 B；Profile valid/override 各 1,310,868 B、exit37；配置拒绝无 Worker native、Unconfirmed 注入终止后续步骤。原 Stop/Timeout 实际生命周期 PASS 保持。
- 新归档 test exe 155a90a945f3e2bf0492c314fea2c84f384301f33ca848ff4d5f6a8715d3f0b3；fixture 98d39529ee27000116a86256e62039af457d628175cc1d61068487682675bb05；guard 210b4f7cc4e36e90efec2f119c5e598cd348d12c5ba96bbf2eedad39003350f3；inputs 35155ddc8a2529421a77361eef56e461cff5ab5cb0d58dd3af76c194319e664c，均复算吻合。旧 consolidated exe 原可变输出路径已覆盖，历史日志保留，不声称旧 exe 可直接复跑。
- 原生 Stop 的直接 OwnedChild PID 78168、两 TID 44540/39080；idle false/false，pre.after 911977138337 <= stop_before 911977138338；stop_after 911977138339 <= post.before 911977138339，双 true。Timeout PID 66148、TID 54556/46984；armed.after 911985577712，最早 deadline 912035331618、最晚 912035331634，post.before 912035333576。两次 pending 跨界下界 4975.5864ms。每一 writer 在握手后只执行一次同步 WriteFile；稳定线程句柄及真实管道、禁止继续读取的 gate 消除重复请求歧义；两次原生 pending 不是仅用户态 begin/no end。Windows API 语义参见 Microsoft GetThreadIOPendingFlag 和 CreatePipe 官方文档：https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadiopendingflag 与 https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe。
- 两原生场景终态 stopped/timeout 各一次，native direct/tree 真、线程 handles signaled、producer join=2、receiver disconnect、outer natural empty 且无应急清理。原 15s/5s 预算未放宽。

## 唯一当前关键缺口：联合竞争覆盖（验收证据不足，非生产缺陷）

R6-contract §2 要求 Stop 场景至少两流在已验证竞争窗口内有实际进展并有真实写入跨越边界；Timeout 与实际写入重叠。原生夹具 p1_native_writer.rs:83–93 先各写 8192 字节 prefix，然后握手、各执行一次 1 MiB 同质填充 WriteFile；p1_native_io.rs:120 起 GateReader 读完 prefix 即封闭读取直到 tree decision；p1_windows_worker.rs:439–480 只检查 nonce 前缀、两侧 pending、终态和所有权。实际全流均只有 8192 字节。原连续双流测试证明进展但不证明跨界；新增测试证明同一内核请求跨界，但未在同一竞争窗口证明两流实际字节推进。独立审查确认此证据缺口及缺少递增帧验证。注意：完整总量/终止标记的严格断言仅适用 Complete，不能要求被中断用例自然结束；双侧 pending 本身确实证明受控跨界，不应否定。无需 ETW/权限提升或重写产品，也无需把 PowerShell 后代额外定义为新强制门禁。

建议集中补齐测试夹具：保留同一单次同步写、稳定句柄及双边 pending，令大写入由有 nonce/stream/序号的 <=8KiB 逻辑帧构成；在锁定读取前允许两流受控接收该写入中的至少一完整帧，记录独立 read/receive QPC 和内容/序号，证明实际数据推进后仍处于同一 pending 请求；Stop 在两流数据推进与 pending 已确认后触发，Timeout 沿用原 Job deadline。验证终止后的实际接收前缀无损坏/重复，不强求被中断 suffix 或自然结束标记。只需针对两项竞争用例，不重跑已确认的配置/Complete/Unconfirmed，不降低原合同。若选择不同但等价方法，明确证明同一竞争窗口及两流进展即可。

## 其他限制与非阻断事项

共享 spawn_reader 的 consumer-disconnect 行为也影响 SSH/Unix 路径（execution_io.rs:25–80）；目前只有 Windows 回归，原 R4 规定旧共享调用方/Unix 行为不变。该异常退出变化未发现实际回归，但需在后续集成前明确范围及进行适当的共享 reader 回归或限制作用范围。观察锁对测试 Stop 时序有干预，故不将本用例推论为自然负载全部调度覆盖。现有证据不推导所有 PowerShell 后代同步退出信号。未发现需要额外生产整改的确证缺陷。独立 Agent 已完成关键争议范围，整体冷上下文 Agent 初次任务未完成，不能宣称全量独立复审 APPROVE。

结论：保留已通过成果；完成一个针对性联合竞争证据补齐后仅核查新增差异与两项测试，不重启综合历史审计。未授权或执行生产源码修改、Git commit/merge/push、真实 Provider、凭据或部署。
