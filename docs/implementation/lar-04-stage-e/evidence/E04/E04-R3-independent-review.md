# E04-R3 独立冷上下文复审报告

**裁决：REJECT / NO-GO。** 两项 P1 确认反证失败；另有一项既有证据指纹缺陷及未获裁决的 idle timeout 硬门禁。禁止提交、集成和进入 E05。旧179个不同测试全部通过不构成签核。

## 1. 独立性、输入与停止边界

- 2026-12-09；父 HEAD `c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6`，Worktree `E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d`。
- 沿用 R1 成功路径：新 WebCodex Session `wc_sess_2KpOJOAxgeVJpVm0`，直接在精确注册项目审查和执行，不启动 OpenCode ACP、不导入开发 Session、不扩大权限。恢复任务路径时已知 R1/R2 简要历史，故不声称完全盲审；先检查冻结输入及 Core/Runner/Server 主要实现差异，再对照历史报告；部分差异输出受限，完整逐 hunk 审查未严格在读取开发报告前全部结束。独立性以新执行、实测和独立反证为依据，不以开发报告结论为证据。
- 初始暂存为空；E00 Manifest 18/18 实际哈希相符，R2 候选七文件 7/7 哈希相符。历史 R2 末条日志指纹例外见 F03。只添加六项合成测试、场景夹具和 R3 审计证据；原 R1/R2 断言未削弱，产品 Core/Runner/Server 与双语文档不改。
- 原 E04 冻结 Charter、matrix、决策、状态合同、P0 记录和历史 R1/R2 报告保留；不修改冻结矩阵。生产 NO-GO，真实 Provider、真实凭据、真实写操作、联网、安装、E05–E07、暂存、提交、集成和推送均未执行。

## 2. 实际执行及独立统计

使用已安装 VS18 MSVC x64、原独立 target/e04-tests 和 target/e04-temp，CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=2、--locked --offline、--test-threads=1。仅清除子进程可能污染构建的编译环境变量；无全局配置变更。

冻结候选（新增测试前）：
`cargo test --locked --offline -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture`
Job `wc_job_lDty9m7cotMrYd4L` exit 0。Server 17、Core 16、Runner 76、Registry 18，共 127/127 PASS；同一轮 Cargo 实际生成的测试 exe 上 Trace 41、Plugin 9、Coding Agent 4 全部 PASS。日志实读测试名称并去重：181 次、179 个不同测试、0 FAIL、0 ignored。两重叠名称为 tool_request_trace::tests::mcp_gateway_full_trace_does_not_serialize_runner_result 与 tool_request_trace::tests::mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies。R2 原始四份最终日志也独立得到 181/179、0 FAIL；零匹配 target 不计入。

新增六项测试后，以同样环境执行：
`cargo test --locked --offline --no-fail-fast -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture`
Job `wc_job_EAUi_mWXXHGuTEzB` terminal failed，exit 101，实际 133 次：131 PASS、2 FAIL、0 ignored。--no-fail-fast 确保 Registry 在 Runner 失败后仍执行。Server 17/17、Core 16/16、Runner 80/82、Registry 18/18。原127项仍 PASS；新增六项4 PASS、2 FAIL。与冻结候选相邻回归合并的覆盖口径：187 次、185个不同测试（183 PASS、2 FAIL），并非同一个编译轮次全部重跑；产品文件未变，不能冒充全仓回归或发布测试。两轮合计实际执行314次（312 PASS、2 FAIL），不作为独立测试数。cargo fmt --all -- --check 和 git diff --check 在补证后均 exit 0。

### 新增反证/补证（T = crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs）

| 测试 | 实际结果 |
|---|---|
| T1494 r3_queued_valid_response_cannot_erase_terminal_stage | PASS；真实 FIFO 合法响应后 EOF/非法帧，观测锁控制交错，list/call × 2 四组全部 Completed、真实阶段保留、无重放、正确成功历史；2/5/7/2ms |
| T1577 r3_related_invalid_results_preserve_existing_success_history | PASS；先有真实合成成功，再对15类相关非法/拒绝结果验证 OutcomeUnknown、成功时间及代次不变、退出在途状态、计数正确 |
| T1633 r3_local_retirement_and_zero_generation_are_coherent | PASS；未启动 g0 和已调用 g1 主动退役不产生虚假远端 EOF；不继承新逻辑实例历史；本测试不证明进程树归零 |
| T1680 r3_core_rejects_impossible_zero_generation_call_failure | FAIL；T1709，Core 实际接受 configured 与 never-started retired 两个零代 tools/call 超时快照 |
| T1716 r3_spawn_cleanup_eof_cannot_replace_known_local_setup_failure | FAIL；T1782，期望 provider_writer_unavailable，实际 provider_eof |
| T1786 r3_status_does_not_send_client_ping | PASS；16次被动查询后用显式 list 作 FIFO 屏障，client-ping=0，启动/初始化/list/call 计数无隐式变化 |

## 3. 独立发现、严重度及最小整改

### R3-F01 [P1, CONFIRMED] 部分启动失败的本地清理可抢占首因

R = crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs。R1015–1041 在 stdout reader 启动后创建 writer、stderr reader、runtime，多个 map_err(...)? 在 ProviderConnection 完全构造前返回。局部 ManagedChild 在返回外层前 Drop，Windows 实现 crates/webcodex-process/src/windows.rs:299–306 关闭 job；真实 pipe reader 可发布 EOF（R1503–1509,1655–1667,1715–1723）；外层 R745–756 才 record_provider_failure；R1601–1624 优先保留已占用的 first。完整连接的 terminate R1341–1368 会先设 retiring，但这里尚未构造完整连接。

反证实际启动独立 fake 子进程、真实 stdout pipe reader 和真实 ManagedChild cleanup，等 start marker，确定性模拟 writer 创建失败的早退顺序，待 EOF 首因发布，再走真实生产 record_provider_failure。日志：R3 setup cleanup: first=Some("provider_eof"), phase=Failed, diagnostic=Some("provider_eof")；T1782 left provider_eof / right provider_writer_unavailable。不是实机线程创建 API 失败注入；局部错误是合成，资源清理和首因槽路径真实。真实远端故障若先发生应保持原始首因，但已知本地故障引发的清理 EOF 不应夺取它。调用返回 NotStarted 本身未证实退化；缺陷在错误原因保真及本地/远端归因。

最小整改：在每个局部资源失败边界、析构前，以同代次槽冻结真实首因和本地清理标识；统一部分构造 guard/显式失败处理，覆盖 writer/stderr/runtime 以及 peer_info 缺失早退；不要无条件覆盖先前真正的远端终止。重跑两条 R1 反证、R3-F01 以及实际失败注入（可控 seam，不强迫 OS 资源耗尽）。不扩大 API 或引入后台监督线程。

### R3-F02 [P1, CONFIRMED] 新代次快照校验允许不可能的零代调用故障

C = crates/webcodex-core/src/mcp_gateway.rs。C998–1052 对 g0 限定 Configured/Retired、P=false、无协商版本及无成功对，但 failure_stage/error_code 只验配对与白名单；因此 g0 + tools_call + provider_timeout 可穿透 validate_response。Runner R519–533 初始化 g0；R721–739 在任何 spawn 尝试前加代，正常从未启动不能经历 tools_call。T1709 实际失败：zero-generation tools/call failure accepted: ["configured", "never-started retired"]。两种反例均使用真实 Core validator，非伪造返回；合法零代退役另实测通过。R1 原 Configured 非零与 Retired 零代活进程形状反证本轮均 PASS，本发现是不同的故障事实联合不变量。

最小整改：Core 明确零代次允许的故障形状，并拒绝任何不可能的远端/已分发阶段；审查合法未启动时本地锁/控制失败的表达，保留兼容的 legacy 无代次快照；禁止为通过测试直接禁止所有合法零代退役。补阶段×代次×故障字段组合负向测试，覆盖 Server 投影与 Runner 合法输出。

### R3-F03 [P2, CONFIRMED] 历史证据指纹格式错误

E04-R2-result.md 第7节最后一项 R2-final-coding-agent.log 声明 61 位而非64位：
`147343c84e44f303431a1ba233ce45f30c2fcef0e1be731aee129c8c5ebae`。
实际64位 SHA-256：
`147343c84e44f303431a1ba233ce45f30c2fcef0e1be731aee129c8fc8c5ebae`。
差异不能证明历史日志被篡改，也不能声称声明指纹已验证。原始日志4 PASS，本轮独立重跑4 PASS。冻结输入18/18及七候选文件初始7/7不受此例外影响。其余18条有效 R2 声明在初始候选匹配；补证后仅两个授权测试文件有预期变更。后续应以追加勘误及新证据 manifest 记录真实64位值，不覆盖历史报告。

### R3-F04 [P1, BLOCKED] idle timeout 无在途事件的定义未获批准

既无在途请求、又禁止主动 ping/探测，无法定义同一类请求 timeout 的触发。现有 post-initialize budget exhausted 不是无在途 idle timeout。任务卡明确禁止自定 N/A 或加主动探测。负责人须明确批准修订验收定义或定义可被动观测的事件，不降低 Q02 和无隐式操作合同。

### R3-F05 [待证，静态风险] 异常回收及罕见早退尚未穷尽

R707–712 将 child.try_wait Err 与退出并入 EOF fallback，而被动 status R650–655 区分 provider_unavailable；无法用真实 OS 错误试验定性影响，建议最小注入 seam 复核。R1085–1088 peer_info 缺失 ? 的首因顺序风险需要 SDK 可达性/故障注入证明。未运行实际 OS 资源/清理失败，也未证明所有调度的死锁不存在；不要以 E07 未授权为理由跳过当前可合成的边界。

## 4. R3-01～05 复审矩阵

| 项 | 实测/静态证据 | 判定 |
|---|---|---|
| R3-01 | 原 R1 两反证均通过；四组真实合法响应/终止交错通过；busy/旧槽/reconnect/reap/无自动重放主路径通过。静态锁序 session→diagnostics→slot，reader 只锁 slot；完整连接主动退役实测不伪造 EOF。部分启动 F01 失败；罕见早退/所有调度未穷尽 | FAIL |
| R3-02 | Core 原十阶段×布尔及原反证通过；合法零代退役、15类相关非法结果不改历史成功、业务错误、超时/EOF、显式恢复及新实例替换通过；Server 保留代次区分与旧字段有界白名单。F02 新联合不变量失败；旧新二进制混合不声称兼容 | FAIL |
| R3-03 | R2 cleanup helper 实际生产调用链：terminate→wait_for_provider_exit→retire_provider_snapshot；合成 Ok(false)、PermissionDenied、Ok(true) 分别保留/确认进程事实，实际正常退役与死进程回收通过。最后观测≠确认直接子退出≠树归零；spawn/no-session 稀有边界仍缺，F01 失败 | FAIL / 真实OS故障NOT_RUN |
| R3-04 | 独立回归 179/179 原用例，原两反证和六 R2 新测试全部通过；11/12阶段矩阵、18 Charter 场景均有测试对应。新增4 PASS/2 FAIL，指纹 F03，idle timeout F04，未穷尽迁移与竞争组合 | FAIL / BLOCKED |
| R3-05 | E01/E02 相邻实测不见已测合同退化；Q01/Q02 见下表。E04-04/05 有实证失败，禁止因旧回归通过而批准 | FAIL |

### 4.1 状态图及关键迁移覆盖

新连接快照实际含10个 phase：Configured→Spawning→Spawned→Initializing→Initialized→Listing→Ready→Calling；错误可入 Failed，退役入 Retired，恢复以新 connection_generation 开始。Busy 是粗粒度在途观测而非额外 phase；Healthy 可表示 Initialized 可复用连接，不等价 Ready。Core phase/四布尔与粗状态组合测试通过，但不等于历史迁移全集。实测正常发现/调用、坏目录/分页回退、非致命相关错误收尾、三阶段 fatal transport、idle fatal、正常退役、忙态和旧代迟到、新逻辑实例替换、重连历史成功；F01/F02 破坏联合时序或事实约束。所有罕见 early return、全历史迁移、全部线程交错未穷尽。

### 4.2 真实合成 transport 故障矩阵（原 12 格，不得自定 N/A）

| 阶段 | EOF | timeout | invalid response |
|---|---|---|---|
| initialize | PASS / NotStarted | PASS / NotStarted | PASS / NotStarted |
| tools/list | PASS / OutcomeUnknown | PASS / OutcomeUnknown | PASS / OutcomeUnknown |
| tools/call | PASS / OutcomeUnknown | PASS / OutcomeUnknown | PASS / OutcomeUnknown |
| idle | PASS / 活进程断链 | BLOCKED / 未裁决 | PASS / 活进程非法帧 |

前9格 R2 matrix 本轮两次实测：阶段 initialize/tools_list/tools_call，分别 code provider_eof/provider_timeout/provider_malformed_json；无 status 隐式操作计数 [start,initialize,list,call] 分别 [1,1,0,0]、[1,1,1,0]、[1,1,2,2]。idle 两格由 diagnostics_idle_fault_is_passive_and_next_generation_retains_history 真实 fixture 断言 ≤2s；init 后退出另 r2_exit_after_initialize_before_list_is_passively_detected PASS。新四组合法响应排队后故障 PASS；Q02观测2/5/7/2ms（合成样本，不是生产 SLA）。正常状态连续16次额外 ping=0。阶段矩阵11/12已测通过，不覆盖 F01 的局部构造失败。

### 4.3 原 Charter 十八场景逐项实测映射

以下 PASS 是测试场景结果，不是对应整个状态空间的签核。测试名称来自本轮 R3-final-regression.log；必要时参照 R3-supplement-regression.log。

| # | 原场景 | 实测映射 |
|---|---|---|
| 1 | executable 缺失 | PASS r2_missing_executable_and_invalid_executable_fail_before_dispatch |
| 2 | executable 无效 | PASS 同上 |
| 3 | 映射环境缺失 | PASS missing_mapped_source_fails_before_provider_spawn |
| 4 | initialize timeout | PASS r2_actual_transport_failure_matrix_and_busy_snapshots |
| 5 | 协议版本不兼容 | PASS protocol_version_compatibility_matrix_accepts_legacy_and_rejects_unknown |
| 6 | 必需 capabilities 缺失 | PASS initialization_failure_is_not_tool_dispatch_and_later_requests_retry_spawn |
| 7 | serverInfo 缺失 | PASS r2_initialize_missing_server_info_is_rejected |
| 8 | list 失败不 Ready | PASS diagnostics_discovery_failures_are_not_ready_even_after_prior_success；r2_actual_transport_failure_matrix_and_busy_snapshots |
| 9 | tools/list 分页 | PASS tools_list_pagination_is_followed_and_bounded |
| 10 | 工具目录预算 | PASS tool_catalog_keeps_per_tool_nodes_total_bytes_and_envelope_depth_limits |
| 11 | 超长 description/结果限制 | PASS long_provider_description_is_listed_and_oversize_names_the_tool；timeout_and_invalid_untrusted_outputs_are_bounded；新增15类 |
| 12 | initialize 后退出 | PASS r2_exit_after_initialize_before_list_is_passively_detected |
| 13 | call 后 EOF | PASS r2_actual_transport_failure_matrix_and_busy_snapshots；crash_is_outcome_unknown_but_later_request_reconnects_without_replay |
| 14 | Busy/并发及 admission fence | PASS r2_actual_transport_failure_matrix_and_busy_snapshots；queued_provider_call_does_not_dispatch_after_replacement_or_stop；provider_effect_is_fenced_when_replaced_or_stopped_during_schema_preflight |
| 15 | 替换与代次隔离 | PASS r2_replaced_instance_does_not_inherit_history_or_accept_old_requests；diagnostics_busy_snapshot_preserves_first_terminal_signal_and_generation |
| 16 | stderr/canary边界 | PASS provider_diagnostics_report_negotiated_protocol_without_stderr；provider_stderr_drain_retains_only_counts |
| 17 | Core/Server/Trace 安全投影 | PASS provider_diagnostics_discard_bounded_legacy_stderr；provider_model_diagnostics_do_not_reflect_untrusted_identifiers；两 Trace 重叠用例 |
| 18 | 活进程断链、非 Ready | PASS diagnostics_idle_fault_is_passive_and_next_generation_retains_history |

原 R1 两反证：independent_e04_rejects_impossible_generation_shapes、independent_e04_terminal_stage_survives_successful_phase_transition 均 PASS。原 R2 新六测试（matrix、cleanup、init 后退出、缺 serverInfo、缺/无效 executable、替换实例）均 PASS。

### 4.4 E04 冻结门禁和相邻合同

| 门禁 | 判定 | 依据 |
|---|---|---|
| E04-01 首次发现失败/早退 | PASS（实测主路径）；完整门禁 BLOCKED | 分页/超限/非致命结果退出在途；部分启动罕见早退仍需补证 |
| E04-02 业务成功时间 | PASS（所测合成覆盖） | 合法/业务错误/超时/EOF/历史代次及新增15类结果通过；未声称全部可能响应穷尽 |
| E04-03 被动观察 | PASS（合成场景） | 两活进程断链 ≤2s，死进程、busy、恢复与四组交错通过；16次正常 status 无 ping；非全调度证明 |
| E04-04 阶段/首因保真 | FAIL + BLOCKED | F01 已知 setup failure 被本地清理 EOF 抢占；11/12格通过，第12 idle timeout 未裁决 |
| E04-05 完整状态图/原 Charter | FAIL | F02 零代次联合矛盾，18场景有实测映射但迁移未穷尽 |
| E01-01 | PASS（合成） | 模型诊断无任意 stderr/测试 canary，Trace 41 PASS，Core 旧字段丢弃、Server有限白名单 |
| E01-02 | PASS（所测边界）/宿主权限 NOT_RUN | stderr 数值摘要、安全边界测试；本机真实 ACL 未审 |
| E01-03 | PASS（合成） | 环境映射、明确清除与私有执行上下文；未触碰真实秘密 |
| E01-04 | BLOCKED | 历史凭据处置确认保留，不由本轮关闭 |
| E02-01 | PASS（合成） | response variant、能力及 Registry 18测试 |
| E02-02 | PASS（合成） | NotStarted/OutcomeUnknown、相关非法结果、合法结果关联 |
| E02-03 | PASS（合成） | 故障与效果计数、无重放 |
| E02-04 | PASS（合成） | instance、Schema 预检、权限、合法结果与替换门禁 |
| E02-05 | 合成 PASS；真实写 NOT_RUN/另批 | 本轮禁止真实 Provider |
| Q01 | 所测安全/效果合同 PASS，整体 BLOCKED | P0 既有未关门禁仍保留，不能宣告生产安全 |
| Q02 | 已测被动观测时限 PASS；完整签核 BLOCKED | 合成≤2s、无隐式操作；F01 首因缺陷、idle timeout 未裁决，非真实 SLA |

## 5. 原始证据与指纹

所有日志相对本报告目录，字节 SHA-256：
```text
8079c5dbcc3f595cc2cf9c8a60cc15ac2f967aab73e14d57c0cef6dc02992d8e R3-final-regression.log
dbdaf1488db2aae5c30b0c9816b2e9131e5bfd721e0ae13ea445d61869389bff R3-final-trace.log
5b9e0a612a1060a6f219349c583c745229e4c62af301caf84916b16a1061332d R3-final-plugin.log
94e429b8e1f5a281b0c4ef834860de3ec94b2955ed2270d0d8a57d17756ab9c5 R3-final-coding-agent.log
692357825668715aa608be29118e2c321aba81fff2a9d608ef21b3569c061e19 R3-supplement-regression.log
```
两项失败的原始 log 保留，不过滤失败、不删测试。冻结候选七文件原始指纹见 R2 第7节，独立初始比较全相符。补证后的实际文件指纹：
```text
90612d008f4e02cdbe081e26c3d6543a184734f2eafe1793d04105ff5d3c2fc6 crates/webcodex-core/src/mcp_gateway.rs
c641bc9a73fb5e5af2e1334a3b5b5ee0f732a61f70d599ecf9b23271b7f6b1fc crates/webcodex-runner/src/webcodex_runner/fake_mcp_gateway.rs
b913fb94003d14449c67dd39276b2e09604d5deb488fb895bcd4db0b29220e65 crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
b329204fbaeff8d820dc1fe0314c6c03f373b16199857fd1b0f7bdd1a93a57a6 crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs
8824a97e9befbc27b977890a45127be6779343ac77b22109190ca9b656f4e8fc docs/MCP.md
038feed38a0d7ae96a930c521c524e6d4f6fd6e71d62021c7f8378175b142ec7 docs/MCP.zh-CN.md
48d9a343627b9623f944a2121ac877aea859b0c90e5f21d68dab318d71a414b0 src/mcp_gateway.rs
cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4 Cargo.lock
```

## 6. 停止与负责人决策

REJECT；建议另批 E04-R4 最小整改：F01 局部构造的真实首因与本地取消原子化；F02 Core 联合不变量；F03 追加勘误；F05 可合成罕见早退；负责人单独裁决 F04，不自行 N/A。之后以两条失败反证和全部旧测试重跑、补齐剩余 E04 适用门禁，再另起独立复审。不得在当前失败状态提交、集成或进入 E05。复审者停写产品源码，等待负责人授权。
