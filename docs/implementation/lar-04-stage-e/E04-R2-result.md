# E04-R2 最小缺陷整改与剩余验收补证报告

2026-12-09。实施者 Session wc_sess_099EY8CwdWAQtkh3；非独立审计者。父基线 c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d。
**实施侧离线专项回归 PASS（179 个不同测试、181 次执行），E04 完整验收 BLOCKED。禁止提交/集成。** 11/12 真实合成故障格通过；idle timeout 尚无定义或 N/A 审批。独立复审未形成结论。保留原 E04、R1 报告、状态合同、E00 冻结矩阵。

## 1. 最小整改与原反证
- F01：TerminalObservation 每代次固定首个终止事件阶段/原因，diagnostics→slot 单一锁序串行化 phase 变更与故障发布。成功收尾、回收和后续显式请求不得重分类首因。主动退役时 retiring 避免本地清理引入假远端 EOF；握手未完成本地取消区别于真实故障。旧代次槽隔离。原 independent_e04_terminal_stage_survives_successful_phase_transition 保持断言并通过。
- F02：Core Configured 必为 generation=0，零代次只允许从未启动的 Configured/Retired，无活进程、无协商协议；历史成功对必须属于有效代次。旧无代次兼容保留。原 independent_e04_rejects_impossible_generation_shapes 两形状均通过。
- F03：wait_for_provider_exit 与 retire_provider_snapshot 仅凭确认直接子进程退出清 P；未确认超时、查询失败保留最后观察，mark_retired/spawn 失败不冒充已退出。双语说明 P 不等于树归零；仍由 ManagedChild 管理。合成 OS 返回值注入证明诊断语义，未制造实际 OS 清理失败。
- F04：真实 fake stdio 夹具以收到请求 marker + release gate 同步注入 9 格故障；每格 8 次 Busy、4 次失败后快照，经 Core validate_response。新增 6 个测试函数：9格矩阵、两种 executable、缺 serverInfo、initialize 后 list 前退出、清理探针、配置替换历史；扩展既有模拟 Authorization Header canary。无主动 status ping、新线程监督、自动重放、新依赖；Cargo.lock 未变；R1 后 Server 文件未变。未削弱原断言。
- 实施者曾参与 R1 分析，不将当前报告冒充冷上下文独立认证。R3 另起执行者。

## 2. 本轮执行与复现
已安装 VS18 BuildTools，VsDevCmd.bat -no_logo -arch=x64 -host_arch=x64；沿用独立 target/e04-tests、target/e04-temp（不是干净新 target）。CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=2、CARGO_TERM_COLOR=never，进程内清除 AR/ARFLAGS/CC/CFLAGS/AWS_LC_SYS_PREBUILT_NASM。未重新测量工具链版本输出；没有安装、联网依赖或 wrapper。命令：
```text
rustfmt --edition 2021 --config skip_children=true <4个 E04 Rust 文件>
cargo fmt --all -- --check
git diff --check
cargo test --locked --offline -p webcodex-runner r2_ -- --test-threads=1 --nocapture
cargo test --locked --offline -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture
# 从最后 Cargo 输出绑定同一次 Server test exe，tool_request_trace::tests --test-threads=1
# 同次 Registry test exe，plugin_gateway / coding_agent --test-threads=1
```
| 作业 | Job / 退出 | 实际结果 |
|---|---|---|
| 第一轮整改（非最终源码）| wc_job_YEmkytNBt5IrN_bs / 0 | 121 PASS，原两反证转绿 |
| 新增专项 | wc_job_6JuQmEgpvTNx2lt0 / 0 | 6 PASS，0失败/忽略，20.27s；单包特性组合编译1m15s |
| 最终组合 | wc_job_EMhWqeAffJabvKfD / 0 | R2_FINAL_REGRESSION_PASS，181次179个不同测试 |
| 格式/差异 | 0 | cargo fmt --all -- --check、git diff --check |
| 统计/哈希 | 0 | 第一次 ForEach 拼写错误 parser exit1，未运行哈希或测试；修正后成功 |
最终 Server17、Core16、Runner76、Registry18、Trace41、Plugin9、CodingAgent4。0 FAIL、0 ignored；Runner94.00s，Trace0.35s，Plugin/CodingAgent各0.01s。日志实际名称去重，重叠2：tool_request_trace::tests::mcp_gateway_full_trace_does_not_serialize_runner_result、tool_request_trace::tests::mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies。零匹配、前轮及循环格不重复计入。既有 unused/dead-code warning 保留；不宣称全仓或可信发布构建。

## 3. 四阶段真实故障矩阵（R1-02）
| 阶段 | EOF | timeout | invalid response（非法 JSON 帧） |
|---|---|---|---|
| initialize | PASS provider_eof | PASS provider_timeout | PASS provider_malformed_json |
| tools/list | PASS provider_eof | PASS provider_timeout | PASS provider_malformed_json |
| tools/call | PASS provider_eof | PASS provider_timeout | PASS provider_malformed_json |
| idle | PASS 活进程关闭 stdout | BLOCKED 无在途请求事件定义，未批准 N/A | PASS 活进程非法帧 |
R2-matrix.log、R2-final-regression.log 的 R2 matrix 行为9格直接证据。initialize 的业务操作 NotStarted；已发出的 list/call OutcomeUnknown。start/init/list/call 计数分别 [1,1,0,0]、[1,1,1,0]、[1,1,2,2]（call组先有合法成功），status 前后无增量；故障后保持代次、首因、T/I/D=false、Failed/Retired。idle 两格及 initialize 后退出在最终回归重跑通过。三个被动可见用例从释放门之前开始计单调时钟并断言≤2s，未打印精确毫秒。不得为 idle timeout 补造主动 ping。

## 4. 十阶段/并发/历史迁移证据（R1-01/03/04）
P/T/I/D 分别为进程存活、传输、初始化、工具发现；g=连接代次，H=历史成功对。
| 边 | 事实/锁 | 证据与限制 |
|---|---|---|
| 新实例→Configured | 0000 g0 H空，registry | replacement/passive lifecycle PASS |
| Configured/Failed/Retired→Spawning | 0000 g+1 H保留，新slot，session+diagnostics | init retry/idle recovery PASS；Spawning 瞬时快照未注入 |
| Spawning→Spawned→Initializing | 1000→1100，session+diagnostics→slot | 握手 Busy 1100 PASS；Spawned瞬时快照未屏障 |
| Spawn失败/缺 env/cwd | 0000 g1 spawn原因 | executable两例、缺env/cwd PASS；管道、线程、runtime 启动早退未逐类注入 |
| Initializing→Initialized | 1110 同g，协议已协商 | r2_exit_after_initialize...真实握手 PASS |
| Initializing→Failed | P000 同g，initialize cause | 3格、缺serverInfo/capabilities/版本 PASS；未确认退出P保留 |
| Initialized/Ready→Listing→Ready | 1110→1111，同g | 真实 Busy、分页与发现 PASS；原R1首因收尾反证 PASS（状态级而非真实 queued response 交错） |
| Listing→Initialized/Failed→Retired | 1110或P000，list cause | first/repeat、pagination、3格 PASS；罕见早退待审 |
| Ready→Ready 预检拒绝/身份栅栏 | 无effect，NotStarted | schema/replace/stop/queue PASS；全部预算、poison、overflow未穷举 |
| Ready→Calling→Ready | 1111；合法non-error更新H，业务/相关错误不更新 | 实际Calling Busy、业务错误、拒绝结果 PASS；已有成功后的各类相关非法结果未逐项 |
| Calling→Failed→Retired | P000 同g H不变 | 3格先前成功后 PASS，清理合成结果 PASS |
| Initialized/Ready→Failed→Retired（idle） | P000 同g H保留 | 两格idle与init后退出 PASS；status被动 |
| 退役/替换→新Configured | 新身份不继承H，旧请求拒绝 | r2_replaced_instance...、busy replace、queued preflight PASS |
| 旧代终止迟到 | 原slot不污染新g | diagnostics_busy_snapshot... PASS |
| Busy状态 | 同快照phase/g/P/T/I/D/H，不等待操作 | 9格各8次真实握手，原锁交错 PASS |
清理探针输入 deadline 已至+Ok(false)、PermissionDenied、Ok(true)；前两者 P=true，后者 P=false，保留首因/H/g并通过Core验证。生产复用同一 helper；不能冒充 OS 树失败实际实验。真实 queued success 与 terminal 交错、所有稀有迁移以及调度空间未穷尽。状态级反证不能替代这些。

## 5. Charter 原始18条逐项复验
以下用例均在最终回归实际通过；PASS指限定合成场景。
|#|场景|测试或直接证据|结论|
|---|---|---|---|
|1|executable不存在|r2_missing_executable_and_invalid_executable_fail_before_dispatch（missing）|PASS|
|2|启动失败|同上，存在但非可执行文件|PASS|
|3|缺env|missing_mapped_source_fails_before_provider_spawn|PASS|
|4|initialize超时|r2_actual_transport_failure_matrix_and_busy_snapshots；initialization_failure_is_not_tool_dispatch_and_later_requests_retry_spawn|PASS|
|5|错误/不支持版本|protocol_version_compatibility_matrix_accepts_legacy_and_rejects_unknown|PASS|
|6|缺capabilities|initialization_failure_is_not_tool_dispatch_and_later_requests_retry_spawn：init_missing_tools|PASS|
|7|缺serverInfo|r2_initialize_missing_server_info_is_rejected|PASS|
|8|list失败|r2_actual_transport_failure_matrix_and_busy_snapshots；diagnostics_discovery_failures_are_not_ready_even_after_prior_success|PASS|
|9|分页|tools_list_pagination_is_followed_and_bounded|PASS|
|10|目录过大|tool_catalog_keeps_per_tool_nodes_total_bytes_and_envelope_depth_limits|PASS|
|11|description/result超限|long_provider_description_is_listed_and_oversize_names_the_tool；timeout_and_invalid_untrusted_outputs_are_bounded|PASS|
|12|initialize后退出|r2_exit_after_initialize_before_list_is_passively_detected（真实握手，私有连接边界隔离 list）|PASS|
|13|call后断线|r2_actual_transport_failure_matrix_and_busy_snapshots；crash_is_outcome_unknown_but_later_request_reconnects_without_replay|PASS|
|14|竞争/替换|真实Busy矩阵；queued_provider_call_does_not_dispatch_after_replacement_or_stop；provider_effect_is_fenced_when_replaced_or_stopped_during_schema_preflight|PASS限定交错|
|15|实例代次隔离|r2_replaced_instance_does_not_inherit_history_or_accept_old_requests；diagnostics_busy_snapshot_preserves_first_terminal_signal_and_generation；原两反证|PASS|
|16|模拟Token/Header|provider_diagnostics_report_negotiated_protocol_without_stderr（header canary）；provider_stderr_drain_retains_only_counts|PASS合成|
|17|stderr不外传模型|Core legacy stderr、Server 白名单诊断、Trace两MCP用例|PASS合成|
|18|活进程非Ready|diagnostics_idle_fault_is_passive_and_next_generation_retains_history；真实Busy/故障矩阵|PASS合成|

## 6. 安全门禁与裁决
E01：Runner固定计数不保留任意stderr，Core legacy字段丢弃，Server 白名单投影，Trace 在序列化前拒绝原始 MCP envelope，41项通过；新增合成 Header canary 不进入 wire diagnostics。历史凭据处置、ACL/保留期、真实组合保持 P0 BLOCKED。
E02：Registry18项入出队身份栅栏、一次相关和未知效果；Core request-aware/独立能力；Server wrong_response_and_unknown_fallback_never_say_not_started、provider_busy_recovery_requires_confirmed_non_dispatch；Runner schema/stop/替换/无重放/能力/实际故障全部通过。相邻 Plugin9/CodingAgent4 通过。真实运行时组合与撤权竞态仍未穷尽。
|门禁|判定|剩余|
|---|---|---|
|E04-01|BLOCKED，主路径PASS|全部特殊早退未穷尽|
|E04-02|BLOCKED，主路径PASS|先前成功后所有相关非法结果类别未逐项挑战|
|E04-03|PASS（限定离线）|真实闲置故障、忙态、恢复≤2s，不等于实机SLA或全调度|
|E04-04|BLOCKED|11/12格PASS，idle timeout合同待裁决，真实queued success终止交错待独审|
|E04-05|BLOCKED|18/18原场景已有实测映射；完整稀有状态边未全部证实|
|Q01|BLOCKED，离线专项PASS|限定合成断言0越权/重放/未知误报未开始/canary外传/旧实例重定向；真实组合与历史门禁未关闭|
|Q02|PASS（限定离线）|≤2s、首因阶段、计数不变；无隐式ping来自调用路径审查，未单独计ping|
|F01/F02|PASS原反证|独立复核未完成|
|F03|PASS合成清理模型|不冒充真实OS树退出失败|
|F04|BLOCKED|未闭合稀有迁移与idle timeout|
E04总判定 BLOCKED，不能结项或提交。禁止自主批准N/A；建议负责人单独裁决idle timeout，R3挑战剩余不变量。

## 7. 最终输入及证据指纹
实际 E00 Manifest 18/18一致。以下为文件字节 SHA-256（evidence/路径相对此报告目录）。
```text
90612d008f4e02cdbe081e26c3d6543a184734f2eafe1793d04105ff5d3c2fc6 crates/webcodex-core/src/mcp_gateway.rs
cad84b6d3ef5398badaf6454300e314b4e9a6371230f03aab0d4f5c3f57b4448 crates/webcodex-runner/src/webcodex_runner/fake_mcp_gateway.rs
b913fb94003d14449c67dd39276b2e09604d5deb488fb895bcd4db0b29220e65 crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
a4f92dac114decf20049214c43a84b2deb98fd8eb68a1d76b23bd8db20a917cd crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs
8824a97e9befbc27b977890a45127be6779343ac77b22109190ca9b656f4e8fc docs/MCP.md
038feed38a0d7ae96a930c521c524e6d4f6fd6e71d62021c7f8378175b142ec7 docs/MCP.zh-CN.md
48d9a343627b9623f944a2121ac877aea859b0c90e5f21d68dab318d71a414b0 src/mcp_gateway.rs
cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4 Cargo.lock
98f817fcfc44e5630381d47dc01d6fccc01c34665ce0adf4463fc3a0a38f8930 docs/implementation/lar-04-stage-e/manifest.md
09713e81bca75a5a8c56944bb9ee0f96551a3fc88e42eb6714e3a7d135216a12 docs/implementation/lar-04-stage-e/E04-result.md
ae40319a8ff0673fe0a44a47b4135f2cf3f6afbfe9fee93404b00bd536015b8b evidence/E04/independent-review.md
d23cf95f0b33ea11f80a6441c51e0b43c167c1d2791f8bb268dae5775e28b0a2 evidence/E04/state-contract.md
c0327130d780fb0be3d0febca9e1d796bd692f4a7ed35deca0bce63883c84dc3 evidence/E04/R2-first-regression.log
b407465997c44e4b4797c570cf324065770b1a4f54889d907dc9a11fb714efcd evidence/E04/R2-matrix.log
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 evidence/E04/R2-format.log
c5144f05e75ac26e83303e5f83bb4e3397ceed621fd3bf53c9a647c8d30ecc43 evidence/E04/R2-final-regression.log
a987f10e790aaea3a83b5aac2face4c70eaf5ff6603b52e830620d11a9b99df4 evidence/E04/R2-final-trace.log
1e8351619ab623e07a45134050155e726f1828815ab31cdc25a79724c8e536df evidence/E04/R2-final-plugin.log
147343c84e44f303431a1ba233ce45f30c2fcef0e1be731aee129c8c5ebae evidence/E04/R2-final-coding-agent.log
```
最终七 tracked 文件 +1609/-301（相对父基线，含原E04/R1，不是R2净差异）。暂存区空，HEAD未变，git diff --check通过；冻结原文和R1报告未覆盖。未暂存/提交/集成/推送，未启动E05–07、真实Provider、凭据操作或生产变更。

## 8. 停止和独立复审
执行任务卡 evidence/E04/E04-R3-review-task.md。另起冷上下文独立执行者，先审源码与冻结合同再对照R2；禁止改产品源码或提交。报告后实施者停写。复审可明确 REJECT/BLOCKED，不因本轮179项通过而自动签核。
