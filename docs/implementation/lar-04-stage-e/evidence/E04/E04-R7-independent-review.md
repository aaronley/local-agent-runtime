# E04-R7 独立冷上下文复审报告

2026-12-09。**裁决：REJECT / NO-GO（仅 E04 专项提交及受控集成）。** R5-F01 原五条反例全部转绿，R6 剩余 setup 合成注入得到独立重跑支持；四包及相邻回归 196 次通过。新增一个 P1 R7-F01：正代次已协商诊断接受不可能的协议版本事实，跨 Server 投影后仍可能宣称 Ready。E04-05 未通过。未发现实际正常 Runner 接受未知协议握手、凭据泄露、越权或自动重放的证据。不要求重写状态机、重复版本表、扩大 API 或引入探测。

## 1. 身份、独立性及授权

- Worktree：E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d；父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；本轮新 Session wc_sess_aej94AJgPJweithg。直接原生项目工具，未调用 ACP、未继承 R6 开发 Session。当前对话为新审计上下文，已知任务所给历史摘要，按任务要求读取 R6 报告及历史；不声称完全盲审。独立性依据实际源码、独立探针及本轮执行，而非 Session ID 或开发报告。
- 完整读取 E04-R7-review-task.md、项目 AGENTS.md、E00 源合同/matrix/manifest、R4 报告及 errata、R5 独立报告与签核记录、原探针、R6 报告，核对任务相关生产路径和测试。并非全仓逐 hunk 审计。
- 开工与终局：R6 候选 19/19、E00 18/18 文件字节 SHA-256 匹配；R4 18/21 不变、另3项恰为 R6 已登记并重新冻结的 Core/Runner/Runner tests，R5 7/7 日志一致。R4 errata SHA-256 807829dc19038a3d45b60038d8eaeeb43e57c4d4b3b8856de2fc18de0667d91d；历史 R2 61位声明按既有勘误核对，不冒称历史自生成以来完整性。
- 冻结清单 SHA-256 1f55ca9e0e52353023afa6a01065f27a9429df31ddb8fe3dbd406bad7f98f144；R6 报告 d0fa6b290729a6ce1b22115372c83f604f814d6c919014e4f2fae7e386eb45f3。最终逐项检查见 R7-final-identity.log（其 SHA-256 11bb7dae11cc97eae4209592171106a0ec6b255bcb804889bcd0a5b3f77940b8）；历史核验见 R7-history-identity.log。Git 暂存区空、HEAD 不变，候选仍 dirty，7 个 tracked 文件原变更保持；只新增 R7 探针/日志/报告。

## 2. 独立执行

Rust/Cargo 1.99.0，x86_64-pc-windows-msvc，原 target/e04-tests、target/e04-temp；CARGO_NET_OFFLINE=true，CARGO_BUILD_JOBS=2，子进程清除 wrapper/flags，不改变全局设置。使用隔离合成 Provider；不读取真实凭据、调用真实 Provider 或获取联网依赖。

主命令：
```
cargo test --locked --offline --no-fail-fast -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture
```
Job wc_job_CMKcTOZx450YvvyA，exit 0；Runner 119.23s。相邻测试由本轮 Cargo 输出精确定位 Server lib/Registry exe，分别以 tool_request_trace::tests、plugin_gateway、coding_agent 过滤，--test-threads=1 --nocapture；Job wc_job_jhtikgj64apCN7vm exit 0。各日志首行保留执行目标。格式和 diff 检查均 exit 0。

| 测试集 | PASS | FAIL | ignored |
|---|---:|---:|---:|
| Server MCP | 17 | 0 | 0 |
| Core MCP | 18 | 0 | 0 |
| Runner MCP | 89 | 0 | 0 |
| Registry MCP | 18 | 0 | 0 |
| Trace | 41 | 0 | 0 |
| Plugin | 9 | 0 | 0 |
| Coding Agent | 4 | 0 | 0 |
| 合计 | 196 | 0 | 0 |

原始日志重新统计 194 个不同测试名称，Trace 两名称重叠；零匹配 target 不计。Core 开发侧联合矩阵重新运行 102312 observations、1154 accepts；是候选自身 oracle 的回归，不是独立 oracle。

独立探针：用 rustc --edition=2021 -L dependency=<target/e04-tests/debug/deps> --extern webcodex_core=<同目录>/libwebcodex_core-150879aa5fc6627e.rlib 编译原 R5-core-probe.rs 和新 R7-core-probe.rs，输出 exe 位于 target/e04-temp。两次 rustc/probe exit 均 0。实际库 SHA-256 3a6e4a9f27b0fc397a156cb3e775e56869c4cd51550f42b380b600f1eeb6dc62；随后 Cargo 同四包 --locked --offline --no-run --message-format=json 返回实际匹配库、probe_rlib_current=true。见 R7-artifact-identity.log、R7-core-probe.log。两探针共23个观察，不计入 libtest 196 次。退出0不等同每个 oracle 满足。

## 3. 独立重建约束及反证

记 C=crates/webcodex-core/src/mcp_gateway.rs；R=crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs；T=同目录 mcp_gateway_tests.rs；S=src/mcp_gateway.rs；G=crates/webcodex-runner-registry/src/polling.rs。以下由实际生产读路径重建，不使用 R6 联合矩阵作独立预期。

| 转换/快照 | 实际生产事实 | 复验 |
|---|---|---|
| Configured→Spawning | R717–759，g由0起递增，只继承旧成功对；0000，无协商/新故障 | 原R5探针 PASS；首次/环境/进程启动夹具 PASS |
| Spawning→Spawned | R978–1005，环境/cwd 先于 spawn，成功后1000 | 真实子进程夹具及 worker seam PASS |
| Spawned→Initializing | R1033–1128，1100，首因槽先于工作线程，先发终止阻断握手 | 握手前 EOF PASS；启动本代成功/协商/调用错误拒绝 |
| Initializing→Initialized | R1127–1218，1110，只在有效 peer/version/capabilities/serverInfo 后写协商版本 | 已知/未知握手实测 PASS；R7-F01 入站版本语义 FAIL |
| Initialized/Ready→Listing | R1248–1267，1110，清D保留历史及此前非致命原因，完整发现才Ready | 初次/重发现失败、分页/超限 PASS；同代历史正例 ACCEPT |
| Listing→Ready/Initialized | R1255–1297，1111 或1110，成功清错误，非致命失败不宣称D | PASS |
| Ready→Calling→Ready | R1299–1345，1111，预检发现成功；合法非业务错误唯一更新成功对 | 15类非法结果、业务错误、超时/EOF、历史正例 PASS |
| 终止→Failed→Retired | R1438–1527、1664–1784，P000，首因保存；仅确认直接子退出清P | 原故障/清理反证、队列交错 PASS；真实OS树失败 NOT_RUN |
| Retired/Failed→Spawning | R677–789，仅显式请求重建，旧代次 fault 槽隔离；新逻辑实例不继承历史 | PASS（所测） |
| Busy/poison | R574–635、661–675，Busy 是锁占用而非独立 phase；同一快照；g0 poison 仅本地退役 | Busy 非法事实拒绝、g0 正负例、真实合成 poison PASS；未知版本 Busy FAIL |
| legacy 无g | C1001–1003、1160–1194，S326–349，旧有界 wire 保留；旧成功时间不作已确认业务成功 | 兼容正例 PASS；不将 E05 四版本组合视为已验收 |

原 R5 探针七观察：control_zero_call_failure REJECT；control_old_success ACCEPT；spawning_current_success、spawned_current_success、initializing_current_success、spawning_negotiated_version、spawning_call_failure 均 REJECT。R5-F01 原五例整改通过。

新增 R7 探针（实际调用公开 request-aware validator，非复制 validator）：

| 输入/观察标签 | 实际 | 独立判断 |
|---|---|---|
| ready_known_control | ACCEPT | PASS |
| ready_unknown_version | ACCEPT | FAIL：R7-F01 |
| ready_nonversion_hyphens | ACCEPT | FAIL：R7-F01 |
| busy_unknown_version | ACCEPT | FAIL：R7-F01 |
| ready_missing_version_control | REJECT | PASS |
| legacy_unknown_version | ACCEPT | PASS：保留旧格式的有界兼容 |
| call_pagination_classification | ACCEPT | 共享SDK分类，见下，不单列缺陷 |
| same_generation_rediscovery | ACCEPT | PASS |
| failed_initialize_after_valid_reply | ACCEPT | PASS：协商事实可先于终止，旧成功仍旧 |
| failed_initialize_with_current_success | REJECT | PASS |
| failed_call_after_valid_reply | ACCEPT | PASS：有效响应与终止事件可交错 |
| retired_zero_poison | ACCEPT | PASS |
| retired_zero_remote_failure | REJECT | PASS |
| retired_known_old_success | ACCEPT | PASS |
| failed_env_live_child | REJECT | PASS |
| busy_call_without_discovery | REJECT | PASS |

### R7-F01 [P1, CONFIRMED] 新代次的协商版本事实只要求存在、未要求有意义，Server 过滤后可保留矛盾 Ready

C1083–1090 对 Initialized/Listing/Ready/Calling 使用 has_version；C1165–1173 只检验非空、≤32字节和字符为数字或短横线，故 "---" 也满足。C539–559、572–589 进一步校验 phase/state 和请求形状，但没有排除上述值。实际 request-aware 探针以 g=1，Healthy/Ready/1111、合法成功代次1、version=9999-11-11；另以 g=1，Healthy/Ready/1111、version=---；以及 Busy/Listing/1110、version=9999-11-11，均 ACCEPT。合法2025-11-25对照 ACCEPT，缺版本对照 REJECT。

生产 Runner R1165–1208 仅在 KNOWN_VERSIONS 且 has_initialize、能力/serverInfo合法时才写入协商版本，R1873–1893 在 reader 提前拒绝不支持版本。故上述值不代表当前候选正常生产握手事实。G609 调用同一 request-aware validator；S725–753 直接返回诊断；S303–320 仍输出原粗粒度 state，S350–356 将非白名单版本过滤为 None，而不修正 phase/当前事实。由实际生产路径静态可知，若合成的被接受入站快照到达模型投影，仍可显示 Ready/Healthy、I/D=true 而不再有版本，与 C 对新代次 Ready 必须具备协商事实的约束不一致。Server 私有投影的这一组合未执行独立端到端注入，标记 NOT_RUN；不将源码推断冒充真实模型响应实测，不声称正常 Runner 会产生该快照或已发生宿主故障。已动态确认的 Core 入站不可达事实本身构成 E04-05 负例失败，和 R5-F01 同类。

最小建议：仅收敛正代次协商版本的 Core/Server 一致性，保证不可能版本不能作为当前成功事实；保持有界 legacy 兼容和实际已支持版本。避免复制多份版本表，可在现有有限投影/校验边界拒绝不一致形状或采用共享规则；由负责人选定最小实现。加入上述反证和合法版本/legacy 对照，单次针对性复验即可。不要借此启动 E05 协议关联/混合版本体系、重写 SDK 或重做状态机。本轮未整改。

### 其他重点：非阻断风险与范围界线

- Call pagination：R1402–1423 是 list/call 共享 ServiceError 分类，C1072–1082 允许 call/provider_pagination_limit，探针 ACCEPT。实际 R1355–1365 call_tool 单次，分页调用在 R1275–1281；没有证明实际 SDK call 能产生此变体。该保守分类非已证生产缺陷，不将它升格为额外 P1 或强制重构；如未来 SDK 行为证实再收窄。E05 明确负责 initialize 响应关联等协议治理，不在 E04 扩展。
- Retired、Busy、锁 poison、同代重新发现、旧代历史：所测生产路径和新增合法/非法对照均吻合。并发终止保真：R1709–1768 observation→slot 锁序，update 后重新投影首因，不由响应清除；合法排队响应仍可 Completed 而终止诊断保持。四组现测 list/call × EOF/invalid 2/6/5/2ms，未证明所有调度。
- 正代次退役可能源自本地清理/poison，不能无条件禁止所有无版本退役；不为理论不可达组合再添加防御机制。
- 真实 OS 极端错误、进程树实际清理失败、全调度、真实服务 SLA 皆 NOT_RUN；不存在要求为理论极端情况增加真实破坏性实验的授权。

## 4. Setup 注入等价性及阶段验证

R1007–1026 的三种 MissingStdin/Stdout/Stderr 在真实 Option.take/ok_or_else 边界使其为 None，前置 ManagedChild 和 stdio 配置不改；R1076–1096 RuntimeBuild 在真实 Result.map_err 分支模拟 Err；R1151–1164 MissingPeerInfo 在真实 peer_info Option 的 None 分支处理。不是强制 OS 缺句柄/资源耗尽实测。R1033–1074 worker 启动顺序与 R1788–1812 持有 pending 所有权先封存失败再释放，R1771–1784 local_cleanup/first 槽保持，R1220–1239 每个 setup Err 统一走拥有子进程清理。T1843–1942 真实合成子进程，断言 worker done/join、NotStarted/fatal、Failed、P/T/I/D、g2/旧成功g1/time123、无协商、first/retiring 和计数。本轮实际重跑 PASS：

| 注入 | 结果 | start/init/list/call |
|---|---|---|
| MissingStdin | spawn/provider_stdio_unavailable | 0/0/0/0 |
| MissingStdout | spawn/provider_stdio_unavailable | 0/0/0/0 |
| MissingStderr | spawn/provider_stdio_unavailable | 0/0/0/0 |
| RuntimeBuild | spawn/provider_runtime_unavailable | 0/0/0/0 |
| MissingPeerInfo | initialize/provider_initialize_invalid | 1/1/0/0 |
| 握手前实际夹具 EOF，T1946–2010 | spawn/provider_eof | 1/0/0/0 |

start=0是夹具未写marker，不是没有创建OS子进程。原 worker 失败三个本地格与远端优先格 PASS；初始化 timeout 不被清理 EOF 覆盖。R1490–1516 真实 cleanup 以同一截止时间调用 terminate_tree/wait_tree_exit/try_wait，P=false只来自直接子进程已退出；实际 tree 清理失败/OS try_wait Err 强制现场注入 NOT_RUN，已有确定性 child probe failure 合成 PASS，不宣称完整进程树已退出。生产 worker 使用 detached handle，测试的 join 是对受控夹具的退出确认，不外推所有真实 OS 调度。

| 阶段 | EOF | timeout | invalid |
|---|---|---|---|
| initialize | PASS / NotStarted | PASS / NotStarted | PASS / NotStarted |
| tools/list | PASS / OutcomeUnknown | PASS / OutcomeUnknown | PASS / OutcomeUnknown |
| tools/call | PASS / OutcomeUnknown | PASS / OutcomeUnknown | PASS / OutcomeUnknown |
| idle | PASS / 被动观察 | PASS / D-R4-IDLE-A | PASS / 被动观察 |

主日志 R2 matrix 各格错误码为 provider_eof/provider_timeout/provider_malformed_json，实际计数 init [1,1,0,0]、list [1,1,1,0]、call [1,1,2,2]。R4 静默 5041ms/5000ms、101次 status、implicit_ping=0，既有夹具 FIFO/计数及稳定快照断言通过；没有主动探测、静默超时/自动重连。Q02 的实际故障时限断言通过，不把静默解释为 timeout 或生产 SLA。

## 5. 原冻结验收映射（本轮）

| 原ID | 判定 | 本轮证据/边界 |
|---|---|---|
| E04-01 | PASS（合成范围） | discovery failures、分页、超限、相关结果早退及五类setup/握手前EOF |
| E04-02 | PASS（所测） | 业务错误、15类非法结果、合法成功、代次替换、历史、有效响应与终止交错 |
| E04-03 | PASS（合成） | 活进程通信失效、被动、busy、死进程、显式恢复；Q02及计数断言 |
| E04-04 | PASS（合成） | 11真实合成故障格+已批准静默负向；首因保真 |
| E04-05 | FAIL | R7-F01；虽18场景均有实测映射，联合诊断语义仍有反证失败 |
| E01-01 | PASS（所测回归） | Core legacy discard、Server 固定分类、Trace 不存原始 envelope、合成 canary |
| E01-02 | PASS（所测隔离回归） | 原始stderr不外传、bounded counts；真实ACL及所有敏感变体未重新穷尽，非本轮全量 E01 签核 |
| E01-03 | PASS（所测） | 环境映射与禁止敏感继承，未读取真实凭据 |
| E01-04 | BLOCKED（发布门禁） | 操作者凭据处置非本轮授权，不关闭历史门禁 |
| E02-01 | PASS（所测） | request-aware错配、无效响应、内容能力、代次关联 |
| E02-02 | PASS（所测） | NotStarted/OutcomeUnknown/Completed，错误响应与断线 |
| E02-03 | PASS（合成） | 效果计数、重放禁止、晚到/重复、显式恢复 |
| E02-04 | PASS（所测） | 精确实例/schema fence、业务错误、资源/图像边界；E05独立权限治理不提前验收 |
| E02-05 | PASS（合成等价）；真实 NOT_RUN | 真实副作用未授权，保持原合成合同 |
| Q01 | PASS（合成断言） | 已测0越权、自动重放、错误NotStarted、canary外传、旧实例重定向；非完整发布门禁 |
| Q02 | PASS（合成断言） | 故障≤2s，阶段保真、无隐式操作；不声称生产 SLA |
| D-R4-IDLE-A | PASS | 5041ms静默/101次 status、计数及后续显式 FIFO |
| 真实OS资源耗尽/实际进程树失败 | NOT_RUN | 合成 seam 已实测，不新增硬门禁；报告限制 |
| E05–E07、真实Provider及生产 | NOT_RUN | 明确禁止；不提前关闭发布门禁 |

原18项 Charter 必测场景（各行对应本次 R7-regression.log 中实跑 ok 测试，不以历史 PASS 替代；测试名称下列采用唯一短名称）：

| ID | 结果（场景） | 测试 |
|---|---|---|
| CH-T01 | PASS | r2_missing_executable_and_invalid_executable_fail_before_dispatch |
| CH-T02 | PASS | 同上，另 r6_rare_setup_early_returns_preserve_first_cause_and_old_history |
| CH-T03 | PASS | missing_mapped_source_fails_before_provider_spawn |
| CH-T04 | PASS | r2_actual_transport_failure_matrix_and_busy_snapshots |
| CH-T05 | PASS（实际未知握手拒绝） | protocol_version_compatibility_matrix_accepts_legacy_and_rejects_unknown；不消除 R7-F01 入站缺陷 |
| CH-T06 | PASS | initialization_failure_is_not_tool_dispatch_and_later_requests_retry_spawn |
| CH-T07 | PASS | r2_initialize_missing_server_info_is_rejected |
| CH-T08 | PASS | diagnostics_discovery_failures_are_not_ready_even_after_prior_success |
| CH-T09 | PASS | tools_list_pagination_is_followed_and_bounded |
| CH-T10 | PASS | tool_catalog_keeps_per_tool_nodes_total_bytes_and_envelope_depth_limits |
| CH-T11 | PASS | long_provider_description_is_listed_and_oversize_names_the_tool、timeout_and_invalid_untrusted_outputs_are_bounded |
| CH-T12 | PASS | r2_exit_after_initialize_before_list_is_passively_detected |
| CH-T13 | PASS | crash_is_outcome_unknown_but_later_request_reconnects_without_replay |
| CH-T14 | PASS | queued_provider_call_does_not_dispatch_after_replacement_or_stop、provider_effect_is_fenced_when_replaced_or_stopped_during_schema_preflight |
| CH-T15 | PASS | r2_replaced_instance_does_not_inherit_history_or_accept_old_requests |
| CH-T16 | PASS | provider_diagnostics_report_negotiated_protocol_without_stderr、provider_stderr_drain_retains_only_counts |
| CH-T17 | PASS | provider_diagnostics_discard_bounded_legacy_stderr、provider_model_diagnostics_do_not_reflect_untrusted_identifiers；Trace两MCP测试 |
| CH-T18 | PASS | diagnostics_idle_fault_is_passive_and_next_generation_retains_history |

这些是适用合成场景验证，不是全18项各自最终发布签核。E04-05 的跨字段入站反证仍独立阻断。未重新编造或修改 E00 原冻结 matrix。

## 6. 本轮原始证据指纹及最终裁决

下列均位于本报告目录，由终局实际计算；完整冻结候选清单由 R6-candidate-sha256.txt 锚定。原候选、原日志和测试源码未改。

```text
f19981e4bd5d4129131f0a33fe365e6c98394a3dd60d514a69bdab5bf44ce0 R7-artifact-identity.log
01f254bb4735a00cb277bd623162e6851485b4a9dec64ebf88cb110ac8fcf6b6 R7-coding-agent.log
646ec76b0d29501b6514b2d422915221f7af8aebfe1f610b829cccc8f7a4d651 R7-core-probe.log
6e6dd7b207d322f2c01688593c30e3d81e2bbdef9633c3390acd6af693622a09 R7-core-probe.rs
db1615a4d4cc6f0f3227de7e60390a5cc9e8e17b88b6b84710fa2dc38fd029fd R7-format.log
6eacece6f339c1a49b1117dab3175b4405e28abf43067c8fa848993ab91158de R7-history-identity.log
fbcd8f9320fd4c93847467153d4f132c2bb0d3672ca472b30e450aedea83d529 R7-plugin.log
469350cf9a2e94e99d5be352403af72b0b380566009e1c51fb9a5294067ca643 R7-regression.log
dd3dce1ac24248dda570b618231a82aed248a5f5c7868c4e0f71ef0daeabbb70 R7-trace.log
11bb7dae11cc97eae4209592171106a0ec6b255bcb804889bcd0a5b3f77940b8 R7-final-identity.log
```

最终裁决 **REJECT**。E04 尚未具备原冻结门禁下提交及受控集成的技术条件。唯一新确认阻断为 R7-F01，不要求另起系统性重构或大量理论反证循环。建议负责人仅授权收敛该项后以既有回归和独立探针作轻量定点复验（仍保留适用原门禁）；如负责人认为未知版本是未来兼容合同，也须明确如何让无意义版本不被当作协商事实，且不静默形成不一致投影。不得以通过数量直接覆盖 E04-05 失败。

本次未修改候选产品/测试源码、依赖、冻结合同或生产配置，未暂存、提交、集成、推送、启动 E05–E07、真实 Provider、凭据或联网依赖。完成报告后停止，等待负责人裁决。即使后续复验通过，也需另行授权方可提交及集成。
