# E06-R3-P1-CONSOLIDATED — Windows Worker 执行可靠性集中整改与验收

状态：Windows Worker 专项技术验收 CLOSED / APPROVE（2026-12-10）。生产整改、原回归及新增联合竞争回归通过，新增差异针对性独立核查正式 APPROVE；不再开启本专项整改轮次。P1 Windows Worker 范围关闭，不等于 E06 整体准出、跨平台回归或集成完成。当前新增测试候选未提交、未集成、未发布。

## 边界与基线

- 当前执行规范为 docs/DEVELOPMENT_GOVERNANCE.md v2.0；既有技术、安全和验收合同及用户授权继续有效。
- 独立 Worktree: E:\agent-proj\.webcodex-worktrees\local-agent-runtime-260c7e6e-203ee2b5-e25ed749-4002c850-7a38cd8f。
- Git HEAD e2a03f14d5c741126e6ba8bfd6a94923b03d4f34；以冻结 R8 **实际产品候选**重建（不是仅 checkout HEAD），编辑前核对 3339/3339 项；R8 product-final-sha256.txt SHA256 e79ae24a5dbf97c8b7c182a5ee8bda3f26e6459ebf1073ea5f93252a017f5daf。R4–R10 原始事实及已通过证据沿用，未重跑无关专项。历史 Worktree、原守卫、原始证据未修改。
- 合成夹具、真实本地 Worker、离线构建。先前阶段未提交；本轮按明确授权已本地提交主目录规范 `9ed6df948540212d1606fed370e175149b7e526d`，及独立 Worktree 检查点 `4ba428a1a26da8825e73dd812430132ad13c54ac`。之后的竞争测试改动未提交；无 merge/push、真实 Provider、凭据操作、系统安全策略修改、部署或其他专项。

## 源码整改

路径前缀 crates/webcodex-runner/src/webcodex_runner/：
- shell/environment.rs、shell/commands.rs、shell/profiles.rs：Windows PowerShell 目标入口在环境层合并之前检查同一层大小写不敏感重复 PATHEXT 键（包括同值），返回 shell_environment_invalid 而不回显变量值。不同层合法覆盖仍允许；确认的继承/显式 PATHEXT 固定至本次 child Command，不改宿主全局环境；缺失时保持 R8 合同的默认扩展补齐。Prepared Profile 从 init 捕获后仍走合法性检查。未扩大既有扩展语法，非目标 Shell 不新增 PATHEXT 规则。使用有效配置层的键迭代器适配 HashMap/BTreeMap。
- execution_io.rs：输出消费者断开时 reader 退出并返回 false；EOF 尾部交付失败同样 false，不再继续消耗无人接收的数据。共享 reader 异常路径变化，已做 Windows 回归，非 Windows 未跑。
- job_manager/shell_worker.rs：缺失 stdout/stderr 任何必需管道均为 output_unconfirmed，不可当作正常 EOF。
- job_manager.rs、job_manager/delivery.rs、retained.rs、shell_worker.rs、shutdown.rs、job_manager_tests.rs 及新 job_manager/p1_observer.rs、job_manager_tests/p1_windows_worker.rs：test-only 观察/注入与生产方线程实际 join。delivery/heartbeat spawn 返回真实 JoinHandle，生产构建仍丢弃句柄维持原行为，测试 Windows 保留并验证关闭。记录 terminal attempt/accept/deliver、真实 native owner/tree/direct signal、worker/pending/receiver 等；不扩大 production retained tail/queue/deadline。
- tests/fixtures/p1_owned_test_guard.rs：基于 R8 原守卫的独立新 fixture，固定测试、原有夹具、PS5.1、程序集、环境与哈希；不替换历史拒绝或修改原守卫。新的 Stop/Timeout 仅作为实际生命周期回归，不把它们解释为 R6 独立内核重叠门禁 PASS。6 组串行执行，遇失败或所有权不明停止。

## 构建及测试

cargo test --locked --offline --no-run -p webcodex-runner --jobs 1 --message-format=json：PASS。早期 MSVC lib.exe 1104/Cargo 101 多次失败，路径缩短、fresh target、显式 AR 未解决；独立构建 TEMP/TMP 加 jobs=1 后通过 native 构建；实际 Rust 类型错误（profile.env BTreeMap）修正后最终 build exit 0。构建目标使用独立生成目录 E:\agent-proj\.webcodex-worktrees\p1build-7a38cd8f；未更改工具链、系统或安全设置。
- 最终测试 exe SHA256 fd597e4f35756d50175b193418cdc54f7c45ac830b4f0f5ab97202a876f46970。
- 守卫 SHA256 7f2c1d3ba4afa6bd17cd7a74ef557b8f060e013e6c1b550113ee4586dc9577d0；guard-inputs.json SHA256/ID 729eaf121ded37a57daee32ab8a77d428e377b8bf0daa24fe5a43177c51d838d。
- 5 个 exact 纯回归全部 PASS：native_powershell_pathext_layers_are_deterministic、worker_reader_stops_when_output_consumer_disconnects、r4_terminal_real_reader_eof_read_error_and_panic、closeout_worker_terminal_and_next_step_fail_closed、r8_pathext_command_boundary。预期 fixture panic 属负向测试，不是测试失败。
- 6 个 exact 真实 Worker 测试全部 PASS（进程守卫退出码 0；13 个子场景；区别实际用例测试 PASS 与尚缺内核观测的合同门禁）：

| 测试 | 场景及证据 | 结论 |
|---|---|---|
| invalid_config | missing-exe、blank、illegal-extension、conflict、same-value；NotStarted，禁止启动 sentinel 不存在 | PASS 5/5 |
| prepared_profiles | profile-valid、profile-override：init 实际生效，Worker 双流完整及预期 exit37/failed；profile-invalid、profile-conflict：启动前拒绝 | PASS 4/4 |
| complete | 真实 Inherit 缺失 PATHEXT；stdout/stderr 各 1,310,771 字节、160 帧逐帧校验、exit0、completed | PASS |
| unconfirmed | 真实 2-step validation，原生清理确认后 test-only 注入 output_unconfirmed；error=validation_step_wait_failed，completed=0，exit_code=null，无 failed_step、后续 marker 不存在 | PASS（边界注入，不是实际 OS 故障） |
| stop | 15s budget，活跃双流，实际 stop；stdout/stderr 各 8192 字节；stopped，所有权确认 | 生命周期回归 PASS；内核 I/O 重叠 NOT_PROVEN |
| timeout | 原 5s budget，无外部主动 Stop，双流各 3,850,240 字节，timeout；所有权确认 | 生命周期回归 PASS；内核 I/O 重叠 NOT_PROVEN |

13/13 子场景 attempted_terminal=1、overflow=false、worker_count=0、pending=0、producer_threads_joined=2、receiver_disconnected=true；测试消费直到真实断开，不以首条终态、手动 close receiver 或固定 sleep 代替生产方关闭。6 个已启动 Worker 场景均有真实 native/tree/direct exit 证据，清理结果 Some((true,0,0,false))；6 个外层守卫均在应急清理前自然空树、direct signaled、清理后空树。7 个启动前拒绝场景无 Worker native 记录；profile-invalid 的准备进程不等同于 Worker 启动。Stop/Timeout 未超出原 Job budget/生产 cleanup 常量；诊断守卫上限独立，不替代业务预算。

原始日志：target/e06-p1-consolidated/ 下 final-build.jsonl、final-build.stderr.log、5 项 pure logs、guard-inputs.json、guard-*.log、guarded-runs/<group>/stdout.log、stderr.log、evidence/<scenario>/{summary.txt,updates.json,stdout.full,stderr.full,worker-events.tsv} 及相应用例 producer.tsv。保留失败构建日志。git diff --check exit0；HEAD 未变、staged=0。禁止使用本报告的 PASS 字样代替原始记录或整体独立审查。

## 剩余门禁与低风险事项

- R6/R5 要求 Stop/Timeout 时存在有身份、独立证实的真实内核 I/O 区间跨越控制边界。原生命周期回归为 NOT_PROVEN；后续直接 Worker 补证见下方实际结果，待独立复审判断是否充分覆盖强制合同。不得把控制背压测试解释为未经干预的 PowerShell 负载实验。最终冷上下文综合复审尚未开始。
- 低风险/未证实事项：共享 reader 非 Windows 回归、异常环境配置中的非目标扩展边界以及各后代独立 signal（不由 accounting=0 推断）；不另设专项或扩大生产修改。仅有明确失败/证据缺口才作后续必要变更。

## 内核 I/O 竞争验证的技术进展（v2.0 生效后）

原始证据重新计算：Stop 的 stdout/stderr 第 0 帧 write_end 分别早于 stop_before 1.935/1.863 ms；Timeout 的第 469 帧分别早于最早超时边界 2.504/2.466 ms。两次均无完整用户态写入区间横跨相应控制边界；不能从这些记录推断内核 I/O 重叠。原生命周期 PASS 保持，重叠仍 NOT_PROVEN，不重复筛选原夹具。

新独立能力探针 `tests/fixtures/p1_pipe_pending_probe.rs`：仅使用本进程独占匿名管道、稳定 JoinHandle、单次同步 WriteFile 与原生 GetThreadIOPendingFlag；无其他写线程 I/O，无读取发生于两次正观测之间。空闲负控制 pending=false；受背压时两侧 pending=true；解除背压后完整接收并逐字节核对 1,048,576 B；退出码 0。原型说明可在不使用系统级跟踪或提升权限的情况下形成确定性内核 pending 证据。它尚不是实际 Worker Stop/Timeout 证据。真实用例需将受控背压、管道归属、同一次写请求、稳定线程身份及控制点前后证据关联，保持原始预算与安全边界。

原型源码 SHA256 `e2c79f2f6a23e928be38f35647ebc10a6e1f1fe8e39c025c0a7e8a9b1d3ec0a2`；exe SHA256 `262f11c464845b4f3cec49deced44f2c54a45e7de6ec6e0fd6d26133f1d56d90`；原始日志 `target/e06-p1-consolidated/p1-pipe-pending-probe.log` SHA256 `58de107a3eaebcc6073e8a9e6ac97ce5b486b794d9e5970b2072759a10f4b1be`。离线 rustc 复用既有 windows-sys 0.61.2 依赖工件，未改生产代码或运行真实 Provider。

## 真实 Worker 内核 I/O 竞争回归

检查点之后新增 `p1_native_writer.rs`、`p1_native_io.rs`、`p1_native_io_guard.rs` 及现有 Worker 测试与 test-only 观测入口。没有改变非测试构建的控制流程、生产超时、清理预算或安全合同。

测试通过 JobManager 的正常 configured shell 入口直接启动固定指纹的原生夹具（不是 PowerShell 后代）。夹具的真实 stdout/stderr 各一个独立线程，先写 8192 字节带 nonce 的前缀，再握手等待，随后各执行唯一一个 1 MiB 同步 WriteFile。仅 test-only reader 限制前缀后读取，直到真实 tree cleanup 决策后解除；此受控背压用于确定性建立 I/O 竞争，不代表自然负载。根据仍由 ManagedChild 持有的直接进程身份，保留两个已核对 PID/TID 的原生线程句柄。空闲 pending 双 false；同一写请求在控制边界前后 GetThreadIOPendingFlag 双 true。实际 Stop flag 写入由同一观测锁包围，Timeout 在真实 job-wide deadline 分支之后、tree cleanup 之前观测；没有新增生产等待。终态后原生线程句柄及 direct child 均 signaled，所属 Job 树清空。

| 用例 | 原期限 | 实际结果 | 时间证据 |
|---|---:|---|---|
| p1_guarded_native_stop | 15 s | PASS，stopped | 10 MHz QPC；stop_before=911977138338, stop_after=911977138339；双 pending 的 pre.after=911977138337, post.before=911977138339（同一 tick 允许等号，调用次序明确） |
| p1_guarded_native_timeout | 5 s | PASS，timeout | 双 pending 前观测较最早真实截止早 4975.3906 ms；后观测较最晚截止晚 0.1942 ms；同一写请求保持 pending 的下界 4975.5864 ms |

2/2 原生回归通过；每个 stdout/stderr 前缀各 8192 B；terminal_count=1、worker_count=0、pending=0、delivery/heartbeat join=2、receiver_disconnected=true、cleanup=Some((true,0,0,false))、外层 guard 自然空树、direct signal、无应急清理。两个写线程均 signaled。无需系统级跟踪、权限提升或外部服务。独立复审尚未执行；不能由本次 direct child 证明所有 PowerShell 后代在任意自然负载下同样竞争。

构建：首次 test-only reader 包装变量作用域错误（E0308），修复后 cargo locked offline no-run PASS。最终测试 exe SHA256 `155a90a945f3e2bf0492c314fea2c84f384301f33ca848ff4d5f6a8715d3f0b3`，保存为 target/e06-p1-consolidated/native-worker-test-155a90a9.exe。历史 R8 consolidated 测试 exe 的可变 Cargo target 路径被新构建更新，旧记录仍保留原指纹与结果，不声称旧二进制仍可按原路径复跑。
原生 fixture SHA256 `98d39529ee27000116a86256e62039af457d628175cc1d61068487682675bb05`，guard SHA256 `210b4f7cc4e36e90efec2f119c5e598cd348d12c5ba96bbf2eedad39003350f3`，guard-inputs SHA256 `35155ddc8a2529421a77361eef56e461cff5ab5cb0d58dd3af76c194319e664c`。
证据：target/e06-p1-consolidated/native-guarded-runs/native-{stop,timeout}/evidence/native-{stop,timeout}/native-io.txt；分别 SHA256 `acaa6e4a705975bdbf3996a23895cd4711b31d328ba8dee837f40eb8ac6939ff`、`e5dd41e67f89ad6173e22c103b014221285c7f6af7828ec6e1f5244e262e3464`。同目录原始 summary、updates、worker-events、全流、握手；外层 native-guard-*.log。原始时间与终态证据二次计算核对 PASS；源码 diff --check PASS。

## 双流实际推进与内核竞争联合回归

前次独立复审（独立 Worktree 报告 E06-R3-P1-INDEPENDENT-REVIEW.md）为 PARTIAL，已确认原生 I/O 跨界但同窗口双流推进未证实。按用户授权，仅调整四个 test-only 文件：p1_native_writer.rs、p1_native_io.rs、p1_observer.rs、p1_windows_worker.rs。守卫源码、非测试生产逻辑、15s/5s Job 预算、原清理期限和进程所有权保持不变。

每流先写 seq=0000 的 8192 B 前缀，再在握手后执行唯一一次 1 MiB WriteFile（128 个 8192 B 逻辑帧 seq=0001..0128，带 nonce/stream/序号及确定性填充）。独立双 pending 确认后，测试 Reader 才允许再读一个完整帧；实际 Worker 接收该帧的 QPC 由 capture_chunks 记录，两流接收后再次核验同一请求双 pending，之后才调用 Stop 或等待原 5s deadline。终态全流按独立构造的预期字节前缀验证，不强求被中断写入的未交付后缀。

| 用例 | 每流实际收到 | grant→stdout/stderr | 进展后仍 pending 的观测下界 | 终态 |
|---|---:|---|---:|---|
| Stop（15s） | 16384 B，seq 0/1 | 10.295 / 10.2951 ms | 0.025 ms，跨实际 Stop | stopped，PASS |
| Timeout（5s） | 16384 B，seq 0/1 | 12.1847 / 12.1848 ms | 4962.158 ms，跨实际 deadline | timeout，PASS |

Stop QPC：armed.after=921584436750，grant=921584436813，receipt=[921584539763,921584539764]，progress-after=[921584543829,921584543844]，stop_before=921584544093，stop_after=921584544094，post.before=921584544094。Timeout QPC：armed.after=921593033730，grant=921593033781，receipt=[921593155628,921593155629]，progress-after=[921593170826,921593170843]，deadline=[921642786979,921642786986]，timeout-after.before=921642792423。两侧原生 pending 双 true、idle 双 false。10 MHz QPC。无主动 Stop 混入 Timeout。

两项首次运行即 PASS，独立字节复算每流 16384 B 均 exact_prefix=PASS；终态唯一、线程与直接进程 signaled、Job 自然空树、worker_count=0、pending=0、两生产线程 join、receiver 自然断开、无应急清理。离线 locked no-run 构建 PASS，git diff --check PASS。原始测试及原生观测的历史证据保留；未重复无关回归。新证据仍限定于受控直接 Worker 子进程，不代表任意自然 PowerShell 后代负载；共享 Reader 非 Windows 回归未执行。

证据根 target/e06-p1-consolidated/joint-guarded-runs/native-{stop,timeout}/evidence/native-{stop,timeout}/，native-io.txt SHA256 分别 0b61e5b756f3c649bd489b031c24f0fafc6f7b72834cdbd75bac0178a948bd81、9e74c13fe3f8f10f7718f5f76f687e43e24e72e47394a7dea9213866a3b103a5。保留 summary、updates、全流、worker-events、握手、外层 joint-guard-*.log 与 joint-worker-build.*。归档 joint-worker-test-fc1a7bf2.exe SHA256 fc1a7bf207004b31e9d7fff41fc391523f1ce7cca671712901c898071039f9da；fixture 259e87fd2bc392869645558efa36494cbc77ff8716e3c12c09c9b492d8ce22ad；guard 292716d60e20cd5b4dfe0cf53b9d23462024b6e9a6842a2cbb32d82c62bca245；joint-guard-inputs.json 92a172c26d26f8bd74f10a7c5fe46a03fbed3847aa0a79bf98711bace05208dc。HEAD 4ba428a1，staged=0；本轮未提交。

## 集成前共享 Reader 兼容性验证

本地提交 7e9c8153 固化已通过的最终测试及审查报告。为保持 R4 原有 SSH/Unix 行为不变，新增 Windows Local Worker 专用 reader 入口，公共 inner 仅按 stop_on_disconnect 分流：Windows Local Worker 的已验收行为保持，其他共享调用方恢复原有 drain-to-EOF 行为，未修改 SSH/Unix 调用点。锁定离线构建 PASS，精确回归 3/3 PASS（legacy_shared_reader_drains_to_eof_after_consumer_disconnect 覆盖 LocalProcess/RemoteSsh，worker_reader_stops_when_output_consumer_disconnects，r4_terminal_real_reader_eof_read_error_and_panic），git diff --check PASS。证据位于原 Worker Worktree target/e06-p1-consolidated/reader-compat-build.*、compat-*.log。测试在 Windows 宿主执行，不宣称实际 Unix 平台构建/SSH 联机回归；旧分支语义保留且无跨平台行为变更。未重跑未受影响历史专项。

结论：独立复审指出的联合竞争缺口已有直接实证补齐，两项实际测试与原始证据复算均 PASS。最终独立增量核查 Run wc_agent_run_CWUmGboLg0cTQRwmCjmKqLhzczbzzanqqkyh_b9ZT_s 已 completed/end_turn，正式 APPROVE；24 项审查输入与 7 项不变文件一致，专项技术关闭。前两次独立审查尝试未完成，不计入有效裁决。详细裁决已更新于独立审查 Worktree 的 E06-R3-P1-INDEPENDENT-REVIEW.md。共享 Reader 非 Windows 回归仍是集成前覆盖事项；未获授权执行提交、集成、推送或其他专项。本次仅更新既有记录，不修改源码。
