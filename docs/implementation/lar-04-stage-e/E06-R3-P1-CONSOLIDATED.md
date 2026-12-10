# E06-R3-P1-CONSOLIDATED — Windows Worker 执行可靠性集中整改与验收

状态：生产整改与本地回归完成（11 个测试，6 个真实 Worker 测试包含 13 个子场景），P1/E06 仍 BLOCKED：Stop/Timeout 独立内核 I/O 跨边界证据缺失，最终独立综合复审尚未开始。不得据此提交、集成、发布或宣称 P1 整体 PASS。

## 边界与基线

- 遵循主项目现行 docs/DEVELOPMENT_GOVERNANCE.md v1.0，用户本轮集中开发授权；单一综合记录，不建立逐项准入/审计轮次。
- 独立 Worktree: E:\agent-proj\.webcodex-worktrees\local-agent-runtime-260c7e6e-203ee2b5-e25ed749-4002c850-7a38cd8f。
- Git HEAD e2a03f14d5c741126e6ba8bfd6a94923b03d4f34；以冻结 R8 **实际产品候选**重建（不是仅 checkout HEAD），编辑前核对 3339/3339 项；R8 product-final-sha256.txt SHA256 e79ae24a5dbf97c8b7c182a5ee8bda3f26e6459ebf1073ea5f93252a017f5daf。R4–R10 原始事实及已通过证据沿用，未重跑无关专项。历史 Worktree、原守卫、原始证据未修改。
- 本阶段仅合成夹具、真实本地 Worker、离线构建；无 Git stage/commit/merge/push、真实 Provider、凭据操作、系统安全策略、部署或其他专项。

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

- R6/R5 明确要求 Stop/Timeout 时存在有身份、独立证实的真实内核 I/O 区间跨越 Stop 请求/真实超时边界；已测生命周期回归明确输出 KERNEL_IO_OVERLAP=NOT_PROVEN。不能用用户态 QPC begin/end、进程活着、单次 GetThreadIOPendingFlag 或 Job accounting=0 代替该证据，也不能通过重跑筛样。需在现有安全边界内实现确定性、可核验的独立 I/O 观测，保持原预算和受控所有权；若现有权限/观测设施无法完成，保留 BLOCKED，不降低合同。尚未开展最终冷上下文综合复审（用户要求完成全部适用验收后再安排）。
- 低风险/未证实事项：共享 reader 非 Windows 回归、异常环境配置中的非目标扩展边界以及各后代独立 signal（不由 accounting=0 推断）；不另设专项或扩大生产修改。仅有明确失败/证据缺口才作后续必要变更。

## 内核 I/O 竞争验证的技术进展（v2.0 生效后）

原始证据重新计算：Stop 的 stdout/stderr 第 0 帧 write_end 分别早于 stop_before 1.935/1.863 ms；Timeout 的第 469 帧分别早于最早超时边界 2.504/2.466 ms。两次均无完整用户态写入区间横跨相应控制边界；不能从这些记录推断内核 I/O 重叠。原生命周期 PASS 保持，重叠仍 NOT_PROVEN，不重复筛选原夹具。

新独立能力探针 `tests/fixtures/p1_pipe_pending_probe.rs`：仅使用本进程独占匿名管道、稳定 JoinHandle、单次同步 WriteFile 与原生 GetThreadIOPendingFlag；无其他写线程 I/O，无读取发生于两次正观测之间。空闲负控制 pending=false；受背压时两侧 pending=true；解除背压后完整接收并逐字节核对 1,048,576 B；退出码 0。原型说明可在不使用系统级跟踪或提升权限的情况下形成确定性内核 pending 证据。它尚不是实际 Worker Stop/Timeout 证据。真实用例需将受控背压、管道归属、同一次写请求、稳定线程身份及控制点前后证据关联，保持原始预算与安全边界。

原型源码 SHA256 `e2c79f2f6a23e928be38f35647ebc10a6e1f1fe8e39c025c0a7e8a9b1d3ec0a2`；exe SHA256 `262f11c464845b4f3cec49deced44f2c54a45e7de6ec6e0fd6d26133f1d56d90`；原始日志 `target/e06-p1-consolidated/p1-pipe-pending-probe.log` SHA256 `58de107a3eaebcc6073e8a9e6ac97ce5b486b794d9e5970b2072759a10f4b1be`。离线 rustc 复用既有 windows-sys 0.61.2 依赖工件，未改生产代码或运行真实 Provider。

结论：集中整改取得实质性生产源码修改、测试和真实 Worker 回归；配置确定性、Profile/init、终态生产方关闭、Unconfirmed 的已列反证通过；Stop/Timeout 生命周期已验证但独立内核重叠未证明。P1/E06 BLOCKED，非整体准出。
