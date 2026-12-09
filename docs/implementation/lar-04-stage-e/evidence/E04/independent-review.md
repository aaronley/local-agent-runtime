# E04-R1 独立冷上下文专项复审

- 日期：2026-12-09
- 结论：**REJECT — 已有可重复的独立反证失败，禁止 E04 提交/集成；剩余验收覆盖仍未关闭。**
- 执行角色：独立复审，未参与 E04 开发；新 WebCodex Session wc_sess_lwRNKPfat10EnInI；不引用开发会话作为证据。
- 父基线：c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d（用户路径漏了 agent-proj 后的分隔符，以实际注册项目精确匹配，不创建替代 worktree）。
- HEAD 与父基线一致；初始七个 tracked 修改，三份未跟踪任务/开发报告；未暂存。原开发 Agent 的停写承诺由调度合同给出；不能仅凭 peer 活动证明其他写入者已退出。
- 只允许新增测试与审计证据；本轮未改产品源码、冻结合同、原开发报告、原夹具。未安装依赖、未访问真实 MCP Provider 或凭据、未触碰生产、未启动 E05–E07、未暂存、提交、合并或推送。
- 本报告是阻断复审，不是全量覆盖认证。下面的 PARTIAL 说明统一归入 BLOCKED，未执行的补证明确 NOT_RUN；不以历史 PASS 代替实测。

## 1. 输入冻结与审查顺序

完整读取 E04-R1-review-task.md；先取得 AGENTS、冻结任务书 E04/通用约束、Manifest、原 Charter 摘录、决策日志 Q01/Q02、P0 集成记录，独立检查当前源码、状态与传输调用链、Core 验证及相邻 Runner 测试，再对照 E04-result.md 与 state-contract.md。首次路径形式入口 project_path_not_found，未产生改动，使用注册项目 ~p25 恢复；独立验证 Git HEAD。18/18 Manifest SHA-256 逐项实际比对一致。冻结文件未改写。

输入 SHA-256（实际文件字节）：

```text
45223b0151e05963980bf6bb74fe58b3a4cf98d0e0520631351142802c481385  AGENTS.md
cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4  Cargo.lock
ab74c1fcab441bf0568ffab91b93536851afba8e15d4c7cd9806da83ed6e6735  docs/implementation/lar-04-stage-e-remediation-charter.zh-CN.md
98f817fcfc44e5630381d47dc01d6fccc01c34665ce0adf4463fc3a0a38f8930  docs/implementation/lar-04-stage-e/manifest.md
32f3b7556148026ec3700ac13a4d985cc54ceda021d5e7d632af936983825bc7  docs/implementation/lar-04-stage-e/matrix.csv
eec25d3b95a0d87aaeae68b13038fb7cc772ea8bfc4ecda8a43ce8e44226d010  docs/implementation/lar-04-stage-e/decision-log.md
f1136ae11729620eff1637540f8a189ab98557f00ae7e2fd1fe23017ef079de8  docs/implementation/lar-04-stage-e/phase1-lar04-source.md
4c0010923e221653bf8fcbc8c83bfb98fd476e3084406db792e8da46d366eb3d  docs/implementation/lar-04-stage-e/P0-INTEGRATION-result.md
b1adf0774ba7452301de184c8360f7923c16f66467da58f7fc66700633825ec5  docs/implementation/lar-04-stage-e/evidence/E04/E04-R1-review-task.md
3aa452f3174c1ae82a50bcf65e3d50db7cf38f5b3f2488a2c319dfeee16c8683  crates/webcodex-core/src/mcp_gateway.rs
1aeb3fe481f17391c2cf51353988376ebac046c4bedc4923f837c87455e03f8f  crates/webcodex-runner/src/webcodex_runner/fake_mcp_gateway.rs
14340178ec0359bcec2a2f0a72851f7db71621a3c58d910340bceceb02d76a88  crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
f6399535e8b84ce1b44d6244fed23503a6ad1594c52a70d32a359202dcb011da  crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs (原)
9b0b1d0fb6ee6f050bab49cfa730a15ed765f3b21cf5d3c45c6511cdf0b5a780  crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs (仅新增两个反证后)
a31986344fb1c8837042ed19a6780c3c05ea2d09e2ba2a1f77c1b0959deced8a  docs/MCP.md
de3f17af564d0eb655f80ea005fffa241d3a8737e015652e13ec484d9bd4c8bd  docs/MCP.zh-CN.md
48d9a343627b9623f944a2121ac877aea859b0c90e5f21d68dab318d71a414b0  src/mcp_gateway.rs
09713e81bca75a5a8c56944bb9ee0f96551a3fc88e42eb6714e3a7d135216a12  docs/implementation/lar-04-stage-e/E04-result.md
d23cf95f0b33ea11f80a6441c51e0b43c167c1d2791f8bb268dae5775e28b0a2  docs/implementation/lar-04-stage-e/evidence/E04/state-contract.md
```

R = crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs；C = crates/webcodex-core/src/mcp_gateway.rs；S = src/mcp_gateway.rs；T = crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs；F = crates/webcodex-runner/src/webcodex_runner/fake_mcp_gateway.rs。行号对应本轮工作区；T 新增反证后，原 L1091 起后移76行。差异初始 +980/-249；新增 T 76 行后 +1056/-249（7个 tracked 文件）。git diff --check 通过。结构化全工作区差异初次因日志并行变化 snapshot_stale，测试结束后成功取得 snapshot wc_grs_419d352e00d8ef42bf93ab3482d6e5022559537f8425f74092eef5a686baa456；该差异返回分页，未逐页完整消化，不能声称全差异穷尽审查。关键调用链使用实际编号源码和定向 Git diff 审查。

## 2. 阻断发现

### R1-F01 — P1 / 阻断：终止故障阶段随读取时的 phase 漂移

定位：R554–568、R1155–1170、R1203–1245、R1486–1509、R1471–1484、R1621–1628、R701–708；T1128–1165（新测试精确断言 T1164）。

ReaderFault 槽仅记错误种类，不与发生时的 phase/generation 原子绑定。diagnostics_snapshot 克隆当前快照，再从当前 phase 推导 stage，并只对克隆调用 apply_failure。成功收尾可将 Listing 写成 Ready 并清空失败字段；随后同一故障被报告 idle。新显式请求和死进程清理也无条件以 Idle 写入。锁保证单次结构读取，不保证跨时间事件阶段一致，首原因 code 保存不等于首因 stage 保存。

最小确定性反例：真实 Fixture 正常启动并完成列表，持有 session 锁，显式写入与 tools_list 起始完全相同的 Listing/D=false 快照，通过真实 remember_terminal_fault 写 Malformed，status 观察 tools_list；在同一代次、同一 terminal slot 下模拟实际成功收尾 Ready/D=true；再次 status 观察 idle。没有 sleep 猜顺序。测试 independent_e04_terminal_stage_survives_successful_phase_transition 实际失败：left Some("idle"), right Some("tools_list")。它是状态级控制交错反证，不宣称已复现真实 OS pipe 事件的完整调度；真实排队的合法应答先于 terminal error 被消费构成需进一步管道级验证的路径。

影响：故障归属依赖观察时机，诊断与退役不能可靠保留首因；违反 E04-04、R1-01/R1-03 及 Q02 阶段保真。

最小整改：使用现有每代终止槽记录不可变的 {generation, observed_phase/failure_stage, code}，与 phase 进入、完成及故障发布建立单一锁序或等价原子一致性；区分已关联合法结果与后续终止事件，禁止成功收尾清除同代首个终止故障。所有 status、回收、初始化外层和新显式请求消费同一事件记录，不另以当前 phase 或固定 Idle 重分类。补实际握手/屏障控制合法响应与故障顺序、EOF/非法帧/timeout 矩阵，不新增 ping、自动重连或自动重放。

### R1-F02 — P1 / 阻断：代次不变量只做单向校验

定位：C985–1039、C539–559；R509–522、R715–733、R578–585；T1121。

实际测试 independent_e04_rejects_impossible_generation_shapes 构造新的 ProviderStatus/NeverStarted + Configured/P=T=I=D=false + generation=1，Core validate_response 返回 Ok，违反 Configured 仅 generation=0、0 为从未尝试启动的定义。测试实际失败：configured after a connection attempt。相同循环中的第二形状 Retired/generation=0/P=true 也从 C1015–1018 静态可见会被接受；因第一断言已失败，第二项尚未动态执行，不宣称已实测。Retired/generation=0/P=false 可能表示从未启动即删除/关闭，需明确允许并测试；不应一概拒绝。

影响：Core/Server 边界接受不可能的新代次诊断，状态契约不是 fail-closed；E04-05/R1-04 FAIL。现有 phase×布尔测试并不证明该代次约束。开发报告第65行已明确提及 Configured 非零代次缺口，与独立实测一致。

最小整改：generation=0 只允许 Configured 或未启动即 Retired 的无进程、无成功、无 negotiated 协议等事实形状；Configured 必须为0；非零代次不得回 Configured。明确 spawn 失败、从未启动关闭和旧无代次兼容，按实际可达性增加全组合负向测试；不得通过删除代次字段绕过新合同。

### R1-F03 — P1 / BLOCKED：process_alive 被逻辑退役无条件置 false

定位 R578–585、R1334–1365、R739–752。terminate_tree、wait_tree_exit 结果忽略，deadline 后仍可能 try_wait=Ok(None)，但最终无条件写 process_alive=false；spawn 错误外层同样无条件清零。合同要求区分当前事实、最后观测和实际清理，不能把逻辑退役等同进程树归零。当前为静态风险，不断言已观察到孤儿进程或清理失败。开发报告承认清理不证明进程树归零，仍不足以给出失败路径下 P=false 的依据。

最小整改：记录已确认的进程退出或最后可靠观察，清理未证实时不要将 P=false 当成已证实事实；明确逻辑 Retired 与实际进程退出/树清理的区别。通过可控合成失败或独立 ManagedChild 测试证明；不得触碰生产进程，不把此 E04 语义门禁整体转移给 E07。

### R1-F04 — P1 / BLOCKED：终止、忙态、早退与完整迁移尚未证明

R605–670 Busy 分支直接返回锁持有时快照，P 为最后观察；R715–774 启动/超时/二次 admission 早退，R398–423 预检缺工具/Schema 变化/剩余时限/dispatch gate 发生在 Listing 已成功后。源码没有明显残留 Calling/Listing 的常规返回，但 poisoned/终止/替换交错缺乏全快照证明；实际测试常用 sleep 或只观察粗粒度状态。必须补确定性握手，不将现有单一静态 helper 矩阵当完整迁移覆盖。

## 3. 十阶段可达迁移矩阵（R1-01）

P/T/I/D = process_alive / transport_connected / protocol_initialized / tools_discovered。g = 当前连接代次，H = 历史成功对。SLock = session 锁；DLock = diagnostics 锁；FSlot = 每连接终止槽；GLock = manager registry RwLock。表为从实际源码推导的边及已有实测映射，不是每条边均独立动态证明。

| 源 → 目标 / 触发 | P/T/I/D、代次、故障/成功事实 | 锁与源码 | 测试或缺口 |
|---|---|---|---|
| 创建 → Configured | 0000 g=0 H空，无故障 | GLock；R509–522 | passive lifecycle，粗状态 PASS |
| Configured/Failed/Retired → Spawning（显式请求） | 0000 g+1，H保留，故障清空，新 FSlot | SLock+DLock；R701–734 | transient init recovery、idle history PASS；Spawning 中间快照 NOT_RUN |
| Spawning → Spawned | 1000，g不变 | SLock+DLock；R974–982 | 正常 fixture 间接；独立屏障 NOT_RUN |
| Spawning/Spawned → Failed（环境/cwd/spawn/pipe/runtime早退） | 0000，g不变，spawn fault；H保留 | R955–998、1013–1037、739–759 | missing env/cwd PASS；启动失败和 pipe/runtime 细分未验证 |
| Spawned → Initializing | 1100；g不变，H保留 | R1050–1058 | init fixture 间接；初始化中快照 NOT_RUN |
| Initializing → Initialized | 1110，g不变，协议已协商，故障清空 | R1081–1138 | normal/legacy protocol PASS；终止竞态 F01 |
| Initializing → Failed | 0000，initialize故障，g不变，H保留 | R1059–1119、739–759 | init_crash/timeout/missing_tools PASS；畸形帧组合缺 |
| Initialized/Ready → Listing | 1110，g不变，D=false；旧故障/H在收尾前保留 | SLock+DLock；R1150–1158 | discovery fixture；中间快照反证用控制交错 |
| Listing → Ready | 1111，g不变，清故障，H不变 | R1159–1166 | 正常、分页、再次发现 PASS；F01 同代首因漂移 FAIL |
| Listing → Initialized（相关非致命失败） | 1110，tools_list故障，H不变 | R1167–1170、1497–1509 | first/repeat bad list、pagination loop PASS |
| Listing → Failed → Retired（致命错误） | P000→声称0000；g不变，故障应保留，H保留 | R1188–1199、779–785、1334–1365 | malformed/unknown id 实际错误分发 PASS；退役阶段全字段 BLOCKED |
| Ready → Ready（预检后缺工具、schema、期限、授权早退） | 1111，g不变，H不变；不发 effect | R398–414 | schema change、replacement preflight PASS；所有早退快照缺 |
| Ready → Calling | 1111，g不变，H不变，已过 dispatch fence | R414–423、1213–1226 | 常规 call PASS；实际在途 P/T/I/D 同步屏障缺 |
| Calling → Ready（合法业务成功） | 1111，H更新为本代成功时间，故障清空 | R1227–1235 | success_then_business_error PASS |
| Calling → Ready（isError 或相关非法结果/RPC） | 1111，tools_call fault；H不变，合法业务错误 Completed、异常 OutcomeUnknown | R1237–1244、1269–1299 | business error、rejected results PASS |
| Calling → Failed → Retired（EOF/timeout/致命） | P000→声称0000；g不变，H不变，tools_call fault | R1256–1266、779–785、1334–1365 | crash/timeout no replay PASS；阶段/退役完整快照缺 |
| Initialized/Ready → Failed（闲置 terminal） | P000，同g，H保留 | FSlot→DLock克隆；R554–568、605–641 | idle EOF/malformed PASS；F01 stage不稳定 |
| Failed/Ready → Retired（死进程回收） | 声称0000，同g，故障保留（Idle可覆盖） | R643–653、1334–1365 | exited connection reap 粗状态 PASS；F03实际清理缺 |
| 任意已配置实例 → Retired（配置替换/关闭） | g不变，T/I/D=false，P受清理影响；新逻辑实例 Configured g=0 H空 | GLock+SLock；R261–325、525–552 | identity/replace PASS；busy旧实例/零代次Retired细节未证 |
| 任意锁持有时 Busy status / admission 超时 | phase及g不应被 status 改写；不启动、不分发 | R605–623、672–710 | lock/channel测试 PASS；F01同代跨观察 FAIL |
| Poisoned / budget exhausted / overflow | 失败或早退；不可出现非法形状 | R611–623、693–695、721–722、762–774 | 未逐条注入，NOT_RUN |

R1-01 FAIL：已证明存在同代阶段漂移及不可能形状被接受，未覆盖全部可达边。

## 4. 四阶段 × 三类故障（R1-02）

下表“部分”表示已实际运行原夹具，但没有全部真实阶段、首因、退役后字段与分发联合断言。不是 PASS。

| 阶段 | EOF | timeout | invalid response |
|---|---|---|---|
| initialize | init_crash：实际 Failed/initialize/provider_eof/NotStarted PASS | init_timeout：实际 Failed/initialize/provider_timeout/NotStarted PASS | init_missing_tools/unsupported_protocol 实际拒绝，NotStarted 且阶段验证 PASS（畸形 JSON 专项 NOT_RUN） |
| tools/list | 在途 list EOF 专项 NOT_RUN；exit_after_list 是完成后退出，不冒充在途 EOF | unknown_id 导致实际 timeout/OutcomeUnknown；阶段/退役未断言，部分 | malformed 实际 transport 错误/OutcomeUnknown，bad_tools 等相关结果回 Initialized/阶段 tools_list；畸形帧退役阶段缺，部分 |
| tools/call | crash 实际 EOF/OutcomeUnknown、显式恢复不重放；退役后阶段未断言，部分 | timeout 实际 OutcomeUnknown、显式恢复且 call=1；完整 success 历史/阶段未断言，部分 | bad_result/unknown_content_result/oversized_result/rpc_error 实际相关错误，Ready/阶段/成功字段/OutcomeUnknown PASS；畸形 transport 帧组合 NOT_RUN |
| idle | idle_close_stdout 实际活进程、T=false、Failed/idle、无重放、显式恢复，Q02触发→观察≤2s PASS | 没有在途请求的 timeout 未定义；BLOCKED 等负责人合同裁决，不自行 N/A、不加 ping | idle_malformed 实际活进程非法帧、Failed/idle、被动≤2s与显式恢复 PASS |

R1-02 BLOCKED，且 F01 使 E04-04 FAIL。原 provider_failure_stage_distinguishes_context_not_error_code 为静态函数组合，并非 12 个真实传输实验。

## 5. 并发交错矩阵（R1-03）

| 交错 | 本轮实际证据 | 缺口或结论 |
|---|---|---|
| 初始化拒绝与 status | initialization_failure...、protocol_version_compatibility... | 拒绝后 phase 有断言；拒绝进行中的握手快照 NOT_RUN |
| 发现 in-flight 与 status | provider_effect_is_fenced... 使用 preflight-wait marker + 250ms sleep | 防分发证据有，Listing/代次/P/T/I/D 屏障不完整 |
| 调用 in-flight 与 status | concurrent_provider_call... lock + channel；busy test | busy/串行通过；真实调用处理中全字段握手 NOT_RUN |
| terminal 与阶段推进 | independent_e04_terminal_stage_survives_successful_phase_transition，持有真实 session 锁、固定 slot | FAIL：tools_list→idle，无 sleep 猜序；真实 pipe 级复现待补 |
| 死进程与回收 | provider_status_reaps_an_exited_connection_without_restarting_it | 粗状态、回收测试 PASS；实际树清理与 P 精确含义未证 |
| busy/排队/超时 | provider_admission_timeout...、provider_status_reports_busy... | 不发 effect、无新进程 PASS；各中间 phase 全字段不足 |
| config reload/stop 交错 | queued_provider_call...、provider_effect_is_fenced...、config_candidate_does_not_wait_for_busy_retired_provider | 不重定向/不等待忙连接有证；完整新旧快照隔离仍部分 |
| 旧代次迟到 | diagnostics_busy_snapshot_preserves_first_terminal_signal_and_generation | 旧 FSlot 写入不会污染新代，实际原测试通过；真实迟到 frame/跨线程发布缺 |
| idle fault 与新显式请求 | diagnostics_idle_fault_is_passive_and_next_generation_retains_history | EOF/malformed 实际原夹具 PASS，marker 证明没有额外 start/initialize/list/call；触发前开始单调计时是保守上界 |
| 状态查询无隐式操作 | R603–670、现有 marker 测试 | 本次两种闲置故障观察≤2s、无额外请求；未覆盖所有阶段且阶段漂移已失败 |

R1-03 FAIL。Q02 的两个 idle fixture 实测通过，但完整 Q02 不通过（阶段保真 FAIL；其他事件组合未关闭）。

## 6. 成功时间、代次与历史（R1-04）

| 条件 | 证据及结论 |
|---|---|
| 合法成功 | R1228–1235，原 success_then_business_error 测试确认成功对设定 |
| isError=true | 同测试确认 timestamp/代次保持，业务错误码 |
| 非法结果 | diagnostics_rejected_results_exit_calling_without_success，首次无成功不更新；已有历史成功后每类非法结果未实测 |
| EOF/timeout | R1260–1265、1237–1244 不更新；现有 crash/timeout 验证分发，历史成功后的精确时间不更新未逐类实测 |
| 重连 | idle fault 测试确认 generation2 保留 generation1 成功，下一合法 call 更新；PASS 局部 |
| 配置替换 | R289–301 新建 entry，历史不继承；现有 identity 测试，历史成功跨替换字段专项未实测 |
| Configured 非零 | 独立测试 FAIL |
| Retired 零代次 | 从未启动即退役可能合法；P=true 静态反例，循环第二项因第一断言失败未运行 |
| 旧诊断兼容 | S326–349 清旧成功对、降级未发现的 Ready；现有 Server 测试 PASS 局部，旧 coarse state 不一定与降级 phase 一致（兼容范围需明确），非完整混合版本证明 |
| process_alive | F03：逻辑退役不证明真实退出，清理失败路径 NOT_RUN |

R1-04 FAIL（代次），其余未覆盖部分 BLOCKED。

## 7. 原 Charter 18 项映射（R1-05）

编号来自冻结 phase1-lar04-source.md L87–104，以下按本轮实际回归及已读测试断言标注；仅测试名或源码路径存在不能作为完整 PASS。

| # | 场景 | 源码/测试 | 判定 |
|---|---|---|---|
| 1 | executable 不存在 | R957–975 | 专门夹具/独立断言未确认，NOT_RUN |
| 2 | 子进程启动失败 | R974–975/739–759 | 专门区分启动错误与不存在未证，NOT_RUN |
| 3 | 环境变量缺失 | R790–820/955；missing_mapped_source_fails_before_provider_spawn | PASS 局部 |
| 4 | initialize 超时 | R1056–1078；initialization_failure... | PASS |
| 5 | 错误/不支持协议版本 | R1085–1100、1590–1605；protocol_version_compatibility_matrix... | PASS |
| 6 | 缺必要 capabilities | R1101–1119；init_missing_tools | PASS |
| 7 | serverInfo 缺失 | R1102–1109；F 初始化固定 serverInfo | 缺专门实际负例，NOT_RUN |
| 8 | tools/list 失败 | R1150–1201；diagnostics_discovery_failures... | PASS 局部，致命阶段组合缺 |
| 9 | tools/list 分页 | R1184；tools_list_pagination_is_followed_and_bounded | PASS 局部 |
| 10 | 工具目录过大 | R1375ff；tool_catalog_keeps_per_tool_nodes_total_bytes_and_envelope_depth_limits | PASS 局部 |
| 11 | description/result 超限 | R1297–1299、1375ff；long_provider_description.../timeout_and_invalid_untrusted_outputs... | PASS 局部 |
| 12 | initialize 后退出 | R625–653；provider_status_reaps_an_exited_connection_without_restarting_it（exit_after_list） | 部分；initialize 后 list 前精确场景未证 |
| 13 | call 后断线 | R1256–1266；crash_is_outcome_unknown... | PASS 局部 |
| 14 | 多请求竞争与替换 | R261–325/672ff；queued_provider_call.../provider_effect_is_fenced... | PASS 局部，确定性全快照缺 |
| 15 | 新旧实例代次隔离 | R509–522/715–733；stale_provider_instance...、diagnostics_busy_snapshot... | 部分；F02 Core负例 FAIL |
| 16 | 模拟 Token/Header 脱敏 | R1659–1687；provider_stderr_drain_retains_only_counts、provider_diagnostics_report_negotiated_protocol_without_stderr | 排空无任意文本有证；本地受限脱敏各形态未完整证明，BLOCKED |
| 17 | 原始 stderr 不外传模型 | S326–365、C181ff；Trace 两个重叠 MCP 用例、Server白名单测试 | PASS 局部 |
| 18 | 不把单纯进程活误报 ready | R554–568/605–670；idle fault 实际夹具 | 两场景 PASS；阶段漂移 FAIL，整体 BLOCKED |

R1-05 FAIL（Core 不变量和状态迁移）；E01/E02 既有 focused 与 Trace 回归没有观察到新增权限/重放/泄露回归，不等于全部 Q01 已证明。E01/E02 尚未关闭的真实运行时组合、凭据、供应链、宿主门禁保留原 P0 结论。本轮严禁凭据处理。

## 8. 实际离线验证、证据和限制

使用已安装 VS 18 BuildTools x64，VsDevCmd.bat -no_logo -arch=x64 -host_arch=x64；rustc 1.99.0 b940084d7、cargo 1.99.0 5f94df478；原任务指定的独立 target/e04-tests、target/e04-temp（已有，未声称干净重建）。CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=2、CARGO_TERM_COLOR=never；进程内清除 AR/ARFLAGS/CC/CFLAGS/AWS_LC_SYS_PREBUILT_NASM；未引入 wrapper 或依赖。所有编译命令 --locked --offline。原测试先跑，结束后再加入 T 两项反证。

| 命令/过滤 | Job/退出码 | 结果 |
|---|---|---|
| cargo test --locked --offline -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 | wc_job_TXSdT_kW8pBvF5en / 0 | Server17、Core16、Runner68、Registry18；119 PASS/0 FAIL/0 ignored。Runner75.86s |
| 同一实际生成 Server test exe，tool_request_trace::tests --test-threads=1，首次遗漏隔离TEMP | 101 | 11 PASS、30 FAIL；至少多项明确 PermissionDenied 默认系统 Temp；保留原始失败日志，不能算产品故障或忽略 |
| 同一 Server exe，纠正 TEMP/TMP 及 cmd 重定向，tool_request_trace::tests --test-threads=1 | 0 | 41 PASS、0 FAIL/ignored；0.43s |
| cargo test --locked --offline -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex independent_e04_ -- --test-threads=1 | wc_job_5DsIS7hXV3CcTvOM / 101 | 2 项执行、0 PASS、2 FAIL、0 ignored；0.67s。两项为新增正确性断言失败而非编译/权限故障 |
| git diff --check | 0 | PASS；没有暂存变更 |

独立原回归119+41=160次，实际日志按完整用例名去重158项；重复2项：tool_request_trace::tests::mcp_gateway_full_trace_does_not_serialize_runner_result、tool_request_trace::tests::mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies。零匹配不计。新增两个独立失败项与原成功项不重叠。初次 run_process 因 shell mode 不被接受而未启动；随后 cmd 双引号写法错误 exit1 未启动 Cargo。Trace 使用隔离TEMP的首次 PowerShell 重定向因 StandardOutputEncoding 启动失败 exit1，改为 cmd 重定向并保留失败记录；这些均为审计执行偏差，不隐藏、不冒充 Rust 断言失败。初次 Trace 使用默认 TEMP 偏离冻结规范；最终隔离 TEMP 修正后实际通过，未变更权限或源码。未执行格式化/全量发布测试，也不声称标准发布构建完成。

原始相关日志 SHA-256：

```text
b41fc38bd14a0fd56ea0d76ab18006e31d3e6011de3b6e01078b93ef4962aac7  independent-regression.log
84a6e28f42d671a1059c93cc60e38e586df7f47df4cdbbe6cee60ca1a06e01ef  independent-counterexamples.log
6b1e1521d6ac6c479f3ddd917894713f76639a7b4b2af79e62ae3b4d0d4d624a  independent-trace.log
72e4d6e647e700d9e4aaed69651c606c92577b26cb5751ee3c5e3a55332bd196  independent-trace-isolated.log
```

日志为本机合成测试输出，不包含主动读取的真实凭据。默认 Temp 失败日志含本机路径，作为受控本机证据保留，不外传原始日志。测试中单调时钟 Q02 两种 idle fixture 使用触发写入前开始计时（严格上界），没有逐次打印数值，不虚构具体毫秒。未做额外实机重复、全时间矩阵或完整测试覆盖统计。新增反证测试是受控状态级模型与公共 Core 校验，而非真实 transport 12 格全覆盖。

## 9. 冻结验收裁决

| ID | 结论 | 理由 |
|---|---|---|
| E04-01 | BLOCKED | 首次/重复发现失败、相关结果收尾原回归通过；全部早退及 terminal 交错仍缺证 |
| E04-02 | BLOCKED | success/isError/历史重连原测试通过；已有成功后的 EOF/timeout/非法结果、替换历史和所有字段未逐条证明 |
| E04-03 | BLOCKED | 两种 idle fixture ≤2s、被动性通过；完整并发快照与实际清理语义缺证，F01 |
| E04-04 | FAIL | R1-F01 同代故障阶段实测漂移；12 格真实传输覆盖不完整，idle timeout 待正式裁决 |
| E04-05 | FAIL | R1-F02 Core接受不可能代次；原 Charter 18 项未全部证实，迁移矩阵缺完整实测 |
| Q01 | BLOCKED | 本轮现有 E01/E02/Trace focused 回归通过，未独立证明全部组合 0 违例；不能以既有测试替代完整门禁 |
| Q02 | FAIL | 两个 idle fixture 时限通过，故障阶段保真实测失败 |
| R1-01 | FAIL | 迁移完整性及代次反证失败 |
| R1-02 | BLOCKED | 完整阶段×故障覆盖未达，idle timeout 无授权 N/A |
| R1-03 | FAIL | 同代次交错首因阶段漂移 |
| R1-04 | FAIL | Core Configured非零代次；其他历史/清理证据缺口 |
| R1-05 | FAIL | 状态不变量反证失败、18项不全 |

开发报告对实际已有覆盖和缺口的描述大体一致；本轮复跑重复得到158个不同成功用例。新增独立反证推翻“只用首个错误种类槽和当前 phase 可确保首因阶段保真”的充分性。不能使用开发报告中的局部 PASS 或本轮的158个成功用例覆盖两项新增失败。冻结矩阵未改。

## 10. 最小整改授权建议及停止

建议另行批准 E04-R2（仅 E04）：(1) 固定代次级终止事件的阶段与原因，统一成功/失败/回收竞态规则；(2) Core 强化零/非零代次、Configured、Retired、成功与历史字段约束并保留明确旧版兼容；(3) 明确清理未确认的 process_alive 语义，补可控清理失败；(4) 用真实合成管道握手补足剩余 R1 矩阵、原 Charter 场景、Q01/Q02，idle timeout 提交负责人合同裁决；(5) 重跑两项保留反证、专项与相邻回归，重新冷审。不扩大 E05–E07，不允许自动重放，不引入第二套权限治理。该建议不是开工授权。

**REJECT。** 已完成可重复阻断反证和部分验收补证，未完成任务卡要求的全部覆盖，不应将本报告称为全项复审通过。所有未关闭项保留；等待负责人对最小整改及后续补证授权。无源码提交、集成或生产许可。
