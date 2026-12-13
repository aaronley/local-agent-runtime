# E04-R5 独立冷上下文复审报告

**裁决：REJECT / NO-GO（E04 专项）。** R3-F01/F02 的原反证已独立转绿，D-R4-IDLE-A 获负责人批准且实测通过，但新增 P1 R5-F01：正代次启动阶段仍接受不可能的当前代成功事实及其他矛盾事实，E04-05 不通过；罕见异常路径仍有补证缺口。禁止提交、集成、进入 E05 或生产发布。

## 1. 身份、隔离及冻结

2026-12-09；Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d；父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；新 WebCodex Session wc_sess_TErkJBSFbkBzeOZV。采用 R3 成功方式：直接使用已授权项目工具，不启动 ACP，不继承开发 Session。由于在前一轮项目归属核对中已读 R4 报告与勘误，且本轮读 R3 报告作对照，不宣称完全盲审；以实际源码、独立执行及新增反证为依据。未逐 hunk 完成全仓扫描，不把局部源码审查描述为穷尽所有迁移。

开始与结束均实际核验 E00 Manifest 18/18、R4 冻结候选/历史证据 21/21；HEAD 不变、暂存区空、git diff --check exit 0。没有修改产品/测试源码、原冻结输入、历史报告、依赖或配置。仅新增 R5 日志、独立报告和批准增量；临时探针位于 target/e04-temp。批准原文及增量矩阵见 E04-R5-idle-contract-approval.md。

## 2. 独立执行

环境：已安装 VS18 MSVC x64（18.9.2），target/e04-tests、target/e04-temp，CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=2；只清除当前验证子进程的 wrapper/flags 环境，未修改全局配置。命令：cargo test --locked --offline --no-fail-fast -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture。主 Job wc_job_BzxZBgEOsr370S11：Cargo exit 0、139 PASS；包装脚本识别 Server 的 src/lib.rs 时误写 src/main.rs，导致包装 Job exit 2（不是 Rust 测试失败）。原日志保留。只恢复尚未执行的相邻验证，未重跑主测试。恢复 Job wc_job_vGO00XueatgBjg4j exit 0，以当次 Cargo 实际输出定位 Server/Registry exe；运行 tool_request_trace::tests、plugin_gateway、coding_agent，及 cargo fmt --all -- --check、git diff --check，均 exit 0。另 cargo test --locked --offline --no-run 同四包 --message-format=json exit 0，用于核验探针链接的实际 Core rlib。

| 集合 | PASS | FAIL | ignored |
|---|---:|---:|---:|
| Server mcp_gateway | 17 | 0 | 0 |
| Core mcp_gateway | 17 | 0 | 0 |
| Runner mcp_gateway | 87 | 0 | 0 |
| Registry mcp_gateway | 18 | 0 | 0 |
| Trace | 41 | 0 | 0 |
| Plugin | 9 | 0 | 0 |
| Coding Agent | 4 | 0 | 0 |
| 合计 | 193 | 0 | 0 |

从原日志提取标准 ok 测试名称去重为 191 个；两重叠 Trace 测试，不计零匹配 target。Runner 115.86s。另行 Core 探针 7 个观察（2 个控制、5 个不可能组合），不计入上述 Rust libtest 数。探针进程 exit 0 仅表示正常执行，5 个 ACCEPT 是相对独立 oracle 的反证失败。

## 3. 原问题与新增发现

R=crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs；C=crates/webcodex-core/src/mcp_gateway.rs；T=crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs。

### R3-F01：原缺陷整改 PASS（所测注入等价性）

R938–1186：生产 spawn 委托 spawn_with_worker_start，真实 std::thread::Builder::spawn 返回 Err 时传入闭包会销毁；R1735–1762 将工作保存在调用者持有的 Arc/Mutex/Option 内，先以 setup_failure 在 observation→slot 锁序封存第一事件及 retiring，随后释放 pending。R1685–1732 不覆盖已先发布的远端故障，R1170–1186 回收后仅确认直接子退出才清 P；外层 R721–750 已失败时不重写。初始化时 R1060–1144 保留 stdin sender，局部 service termination 不伪造 EOF；R1579–1603 区分实际管道故障与未完成握手的局部取消。

T1716–1840 实际 seam 销毁传入闭包后返回 Err，覆盖真实子进程、管道、已有 worker 及生产 setup 路径；与旧 R3 手动先 drop child 的注入不同，但模拟的是更靠近真实 OS 调用边界的同一故障。原 oracle（spawn/provider_writer_unavailable）保持，新增 NotStarted、fatal、first、retiring、P/T/I/D、代次、计数、worker 退出断言。R5 实测 writer 失败→writer_unavailable，stdout/stderr 失败→reader_unavailable，真实远端先发→EOF；初始化等待 stdin 关闭的 timeout 仍为 initialize/provider_timeout。原 R3 两条失败测试都通过。结论限于所测 seam：未强制触发真实 OS 线程创建失败，未直接注入 stdio 缺失、runtime builder fail 或 peer_info None；不冒充所有环境异常已穷尽。

### R3-F02：原零代次整改 PASS

C1017–1047：仅允许 g0 Configured/Retired 无故障，以及 g0 Retired/idle/provider_unavailable；不允许 P=true、协议版本或成功对。原两个零代调用故障反证、48 格组合、真实合成 poison 与合法未启动退役本轮通过。旧无 generation 的有界输入兼容保留；本轮并非 E05 四组旧新二进制验证。

### R5-F01 [P1, CONFIRMED] 正代次启动前置阶段可接受不存在的业务成功与失败事实

C1017–1056 只在 g=0 时检查阶段与故障形状，g>0 时只要求非 Configured；成功对仅检查 0 < success_generation ≤ generation；C1062–1072 只校验协商版本字符串形式。C536–559 Busy 接受任意 phase，只依赖上述 validator。R721–739 每次连接尝试先递增代次并仅继承旧成功对；R1147–1160 在 initialize 成功后才写入版本；R1274–1281 唯一成功更新发生在合法非业务错误工具调用完成时。故 Spawning/Spawned/Initializing 的本代成功（success_generation==connection_generation）不可达；Spawning 有协商版本或 tools_call/timeout 也不可能来自正常生产转换。Busy 仅表示锁占用，不能解除事实不变量。

独立探针直接链接实际 Core crate（非重写模拟 validator），用 McpGatewayResponse::success(ProviderStatus{state:Busy,diagnostics:Some(d)}) 调用公开 validate_response；控制组 g0 Configured 使用 NeverStarted。实际输出：
- control_zero_call_failure: REJECT（正确）
- control_old_success: ACCEPT（g2 Spawning 保留 g1 成功，正确）
- spawning_current_success: ACCEPT（不可能）
- spawned_current_success: ACCEPT（不可能）
- initializing_current_success: ACCEPT（不可能）
- spawning_negotiated_version: ACCEPT（不可能）
- spawning_call_failure: ACCEPT（不可能）

探针由已安装 rustc --edition=2021 --crate-name r5_core_probe -L dependency=<target/e04-tests/debug/deps> --extern webcodex_core=<该目录>/libwebcodex_core-150879aa5fc6627e.rlib 构建，rustc exit 0、probe exit 0；后续 Cargo compiler-artifact JSON 明确返回同一库路径 fresh=true，冻结源码哈希前后相符。库 SHA-256 2d26bc848067d154914410313b3d5bc7da100489ea994be0a75a4d39a90515b3。探针源和 exe 字节指纹见 R5-core-probe.log，源位于 target/e04-temp/r5-core-probe.rs。该实证证明 Core 入站校验接受不可能事实，未证明正常 Runner 会产生这些快照或真实宿主已发生误报。影响：下游可将不可能的本代成功、协商或调用故障当作有效诊断，违反 E04-05 的联合不变量；不是凭据泄露或重复执行实证。

最小整改建议（未授权实施）：对新代次 shape 按 phase 约束成功 generation、协商版本、故障阶段/原因；特别是启动三阶段只能保留严格更旧的成功对，Spawning/Spawned/Initializing 不能带尚未完成的版本或远端工具调用故障。保留 Initialized/Listing 可在同代已有成功后重新发现、Failed/Retired 保留真实历史、合法旧无代次兼容；不要笼统禁止同代成功或降低 E02 状态约束。新增上述五个反例及旧成功/合法同代重新发现对照，并复跑 Server 投影和全部 R5 回归。

### R3-F03、F04、F05

F03：原 61 位历史 SHA 声明不合法，追加勘误且实际64位日志摘要复核一致，原报告保留；本轮 Coding Agent 4 PASS。不能证明历史日志自生成以来的完整性。F04：负责人已明确批准 D-R4-IDLE-A，静默负向合同实测 PASS；原 E00 不覆盖。F05：R1377–1464 共用 child probe 分离已退出与 try_wait Err，原合成错误/确认退出/首因、正常清理、poison、握手取消通过；真实 OS 资源耗尽、实际进程树清理失败、stdio/runtime/peer_info None 稀有注入 NOT_RUN。静态路径共用 setup_failure，不把它当实测，也不宣称进程树归零。E04-01/05 全早退、迁移与罕见边覆盖仍未完全证明。

## 4. 迁移与门禁矩阵

P/T/I/D 定义同 state-contract.md。以下为独立源路径与本轮实测映射；PASS 表示所测场景非全调度证明。

| 迁移 | 事实/触发 | 证据与判断 |
|---|---|---|
| Configured→Spawning | 0000、显式请求 g+1；旧成功对保留 | R721–739；missing executable/environment；R5-F01 入站反证 FAIL |
| Spawning→Spawned | 1000，子进程成功启动 | R951–988；worker seam、真实 fixture PASS |
| Spawned→Initializing | 1100，transport 建立 | R1060–1091；初始化 fixture PASS |
| Initializing→Initialized | 1110，合法版本/能力/serverInfo | R1092–1164；版本/能力/缺 serverInfo/timeout PASS |
| Initialized/Ready→Listing | 1110，重新发现 D 清零 | R1190–1205；分页/上限/目录失败 PASS |
| Listing→Ready/Initialized | 1111 成功；1110 非致命失败 | R1203–1247；首次及后续发现失败 PASS |
| Ready→Calling→Ready | 1111；仅合法非业务错误更新成功对 | R1248–1292；15类非法/业务错误/成功时间 PASS |
| 任意已启动阶段→Failed | P000，首因槽保真 | R1685–1732；四阶段矩阵与 worker seam PASS，罕见边 NOT_RUN |
| Failed→Retired 或正常退役 | P000，保留 first；P=false 需确认子退出 | R1385–1474；cleanup、child probe、zero retirement PASS；真实树失败 NOT_RUN |
| Retired/Failed→Spawning | 显式请求 g+1、旧槽隔离；替换新逻辑实例不继承历史 | R697–750；busy/reconnect/replacement/admission fence/no replay PASS |
| Busy | 同一快照非单独 phase | R604–625；并发/队列响应终止交错 PASS，R5-F01 Core 拒绝约束 FAIL |

故障阶段矩阵：

| 阶段 | EOF | timeout | invalid response |
|---|---|---|---|
| initialize | PASS / NotStarted | PASS / NotStarted | PASS / NotStarted |
| tools/list | PASS / OutcomeUnknown | PASS / OutcomeUnknown | PASS / OutcomeUnknown |
| tools/call | PASS / OutcomeUnknown | PASS / OutcomeUnknown | PASS / OutcomeUnknown |
| idle | PASS / 活进程断链 | PASS / D-R4-IDLE-A 静默负向合同 | PASS / 活进程非法帧 |

实际9格 code 分别 provider_eof/provider_timeout/provider_malformed_json；调用计数 [1,1,0,0]、[1,1,1,0]、[1,1,2,2]。两 idle 实际故障原 ≤2s 断言通过；四组合法响应排队后终止实际5/5/7/5ms，Completed、阶段保真；5043ms/5000ms、101 次被动 status、隐式 ping=0，FIFO 后 [1,1,2,1]；新代次和显式请求才恢复。无主动探测，不声称真实 SLA 或全调度覆盖。

原 Charter 18 场景均在本轮原测试重跑中有对应（详细映射可查 R3 §4.3，测试名称在 R5-regression.log）：
1 缺 executable、2 无效 executable（r2_missing_executable_and_invalid_executable_fail_before_dispatch）；3 缺环境（missing_mapped_source_fails_before_provider_spawn）；4 init timeout（r2_actual_transport_failure_matrix_and_busy_snapshots）；5 版本（protocol_version_compatibility_matrix_accepts_legacy_and_rejects_unknown）；6 缺 capabilities（initialization_failure_is_not_tool_dispatch_and_later_requests_retry_spawn）；7 缺 serverInfo（r2_initialize_missing_server_info_is_rejected）；8 list 失败（diagnostics_discovery_failures_are_not_ready_even_after_prior_success）；9 分页（tools_list_pagination_is_followed_and_bounded）；10 目录预算（tool_catalog_keeps_per_tool_nodes_total_bytes_and_envelope_depth_limits）；11 description/result 超限（long_provider_description_is_listed_and_oversize_names_the_tool、timeout_and_invalid_untrusted_outputs_are_bounded）；12 init 后退出（r2_exit_after_initialize_before_list_is_passively_detected）；13 call 后 EOF（crash_is_outcome_unknown_but_later_request_reconnects_without_replay）；14 并发及替换（queued_provider_call_does_not_dispatch_after_replacement_or_stop、provider_effect_is_fenced_when_replaced_or_stopped_during_schema_preflight）；15 代次（r2_replaced_instance_does_not_inherit_history_or_accept_old_requests）；16 模拟 canary（provider_diagnostics_report_negotiated_protocol_without_stderr、provider_stderr_drain_retains_only_counts）；17 安全投影（provider_diagnostics_discard_bounded_legacy_stderr、provider_model_diagnostics_do_not_reflect_untrusted_identifiers、Trace）；18 活进程非 Ready（diagnostics_idle_fault_is_passive_and_next_generation_retains_history）。18 场景映射 PASS，不能替代完整迁移负向证明。

| 门禁 | R5 判定 |
|---|---|
| E04-01 | 实测主路径 PASS；全部罕见早退 BLOCKED/未证 |
| E04-02 | 所测实际业务成功/失败/历史语义 PASS；入站不可能成功由 E04-05 R5-F01 阻断 |
| E04-03 | 合成 PASS，Q02 时限与无隐式操作通过 |
| E04-04 | 11 个真实故障格 + 已批准静默负向格 PASS，F01 原首因反证 PASS；稀有早退仍留缺口 |
| E04-05 | FAIL：R5-F01；迁移与18场景不是同一概念 |
| E01-01/02/03 | 所测合成安全投影/Trace/环境隔离 PASS；真实 ACL/全部旧新宿主未执行 |
| E01-04 | BLOCKED：历史凭据处置不在授权范围 |
| E02-01/02/03/04 | 所测关联、变体、分发状态、身份、效果计数、禁止重放 PASS |
| E02-05 | 合成 PASS；真实副作用 NOT_RUN，未授权 |
| Q01 | 所测合成 PASS；既有发布门禁仍 BLOCKED，不关闭 |
| Q02 | 所测可证实故障≤2s及批准静默负向 PASS；不作生产 SLA/全局签核 |

## 5. 原始证据及摘要

以下相对本报告目录；保留失败包装 Job 与真实测试结果，不重复计算：

```text
007f9b067e9ea53a63f3e2343295e2ad97231598be59ce2392572db05b2ce58b R5-regression.log
1bb912fadbb9af1542ea451b81dda059d43546aa1e95f56fe52c872ca16f5ae6 R5-trace.log
5b9e0a612a1060a6f219349c583c745229e4c62af301caf84916b16a1061332d R5-plugin.log
94e429b8e1f5a281b0c4ef834860de3ec94b2955ed2270d0d8a57d17756ab9c5 R5-coding-agent.log
348f0fb718d8d0130295e982a02a7ce6874640f3ec0aa8db22c279bd10b6f479 R5-format.log
065009a825d0d5f1f98d353b031540ce9550693de15eb8631eb15cbb872855f3 R5-core-probe.log
8ab79d5d17f60c5b2c8fa86af242aab63e58318ebeb140980bf1fc7a47b0b975 R5-artifact-identity.log
```

复现探针输入：所有正代次反例使用 Busy；Spawning P/T/I/D=0000、Spawned=1000、Initializing=1100。g=1, sg=1, time=123，其他可选字段 None（前三条）；g=1, 无成功对，version=2025-11-25（第四条）；g=1, 无成功对，stage=tools_call, code=provider_timeout（第五条）。控制 g0 Configured/NeverStarted/0000 + tools_call/provider_timeout 应拒绝；g2 Spawning/Busy/0000 + sg1/time123 应接受。使用真实公开 validate_response，不以复制 validator 代替。探针源码另存 R5-core-probe.rs（审计材料，非产品编译目标）。

## 6. 停止

REJECT，建议下一批最小整改仅处理 R5-F01 与剩余可合成的异常/迁移证据，继续维持 D-R4-IDLE-A 与原 Q01/Q02。通过下一独立复审之前禁止提交或集成。当前未实施任何产品整改、暂存、提交、集成、推送、E05–E07、真实 Provider、凭据操作、生产变更或安装联网依赖。报告后停止。
