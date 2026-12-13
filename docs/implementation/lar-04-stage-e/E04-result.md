# E04 专项整改执行与差异审查报告

## 1. 基线、授权与结论

父提交：`c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6`（P0 集成归档）；基准 E00 Manifest v1.1、冻结任务书 E04-01～05、冻结验收矩阵（含 Q02 ≤2s）。独立 Worktree：`E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d`。

结论：E04 代码整改、状态合同、离线专项回归、开发侧差异审查已完成；最终专项回归 PASS。E04-04/05 的完整覆盖门禁仍有证据缺口，不宣称完整验收或独立冷审计通过。本报告不是 E00 冻结矩阵的改写，也不是提交/集成、生产发布授权。

## 2. 根因与实现

- Runner：生命周期粗粒度状态由同一诊断快照派生，删除重复原子生命周期缓存。使用既有 session 锁、诊断锁和每连接终止槽，不增加监督进程或轮询线程。终止槽首因保留且按连接隔离；先发布终止信号再送入有界通道。status 仅被动观测，不发协议请求，不启动、重连或重放；已退出子进程的现有有界回收不等于主动探测。
- 完整工具发现前或重新发现失败后不得 Ready；Listing/Calling 的正常、业务错误及非法结果路径由统一收尾处理。相关非致命结果可保留可复用连接，但不会把工具效果未知改成已完成。初始化失败在同一次快照更新中清除连接事实，故障阶段由真实执行上下文确定，不从错误码反推。
- 成功记录只由合法非业务错误结果更新。连接代次与成功代次分开，显式重连保留历史成功，配置替换新建逻辑实例。Core 对带代次快照的阶段/事实、状态/阶段、成功代次配对、故障字段实施校验；旧无代次形状保留有界兼容。Server 不展示含义不明的旧成功时间，对旧 Ready 未发现降级细化阶段；新增固定错误类 provider_business_error 和阶段 idle，仍使用有限白名单。
- 保持 E01 stderr 不外传、固定安全投影及 Trace 无原始 Runner envelope；保持 E02 精确身份、Schema 预检、请求分发与结果能力校验、OutcomeUnknown、禁止自动重放。不引入新依赖，不改 Cargo.lock。
- 状态表及语义见 [state-contract.md](evidence/E04/state-contract.md)。英文/中文 MCP 文档同步；合成夹具的关闭输出仅作用于该夹具进程。

## 3. 最终测试结果

测试在独立 Windows Worktree，VS x64 开发环境、可写专用 TEMP/TMP、独立 target/e04-tests，CARGO_NET_OFFLINE=true、--locked --offline、--test-threads=1 下运行。首轮 wc_job_-vY_m5K5demz2B0r：159 次通过，exit 0。首轮通过后，复核发现重复生命周期缓存竞争窗口及 initialize 拒绝的瞬态事实不一致；去除缓存、统一失败快照更新，增加 Busy/旧代次终止槽夹具，再运行最终版本。

最终 Job：wc_job_AcvOBO2kMz2upWot，terminal completed，exit 0，FINAL_E04_REGRESSION_PASS。

| 测试集合 | PASS | FAIL | ignored |
|---|---:|---:|---:|
| Server mcp_gateway | 17 | 0 | 0 |
| Core mcp_gateway | 16 | 0 | 0 |
| Runner mcp_gateway | 68 | 0 | 0 |
| Registry mcp_gateway | 18 | 0 | 0 |
| Server tool_request_trace::tests | 41 | 0 | 0 |
| 总执行次数 | 160 | 0 | 0 |

Server 两过滤器用同一最终测试二进制 --list 核对：2 个重复测试（mcp_gateway_full_trace_does_not_serialize_runner_result、mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies），去重 158 项。过滤未选中的测试不计通过；这不是仓库全量测试。Runner 专项 70.44 秒。rustfmt 和 cargo fmt --all -- --check、git diff --check 均通过。编译仍有未使用导入/死代码警告，本轮不扩大范围处理。

复现命令：在上述独立环境执行 `cargo test --locked --offline -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1`；然后执行本次编译得到的 `target/e04-tests/debug/deps/webcodex-84e88ed894cd47d8.exe tool_request_trace::tests --test-threads=1`（重新编译时以 Cargo 实际输出的测试二进制路径为准）。

## 4. 五项验收证据与判定

| 条目 | 本轮证据 | 专项判定 |
|---|---|---|
| E04-01 / AUD-04 | 首次坏工具目录、分页循环、第二次发现失败回到 Initialized；坏结果、未知块、超大结果、RPC 错误退出 Calling，保留 OutcomeUnknown；既有 Gateway 回归 | 本轮 PASS |
| E04-02 / AUD-04 | 合法业务错误不更新成功记录；非法结果不记成功；重连第2代保留第1代历史成功，合法成功才更新代次 | 本轮 PASS；完整真实宿主故障回归未执行 |
| E04-03 / AUD-05 | 活进程关闭 stdout 与活进程发非法帧两个实际合成夹具，断言触发至被动可见 ≤2s；连续 status 结果稳定，无额外启动/初始化/list/call；显式重连、Busy 时终止可见和旧代次隔离通过 | Q02 两个夹具 PASS；不是长时并发实机 SLA |
| E04-04 / AUD-06 | initialize 失败实际阶段断言；list、call、idle 的实际错误断言；EOF/timeout/malformed 在 initialize/list/call/idle 上下文的辅助函数矩阵，退役保留原因的源码审查 | 主路径 PASS；未逐个执行所有错误×阶段的真实 transport 组合，完整覆盖仍需补证 |
| E04-05 / AUD-04~06 | Core 十阶段×16布尔组合及粗粒度状态/代次负向校验；Runner 夹具、Server 新旧投影、E01/E02 相邻回归 | 本轮专项 PASS；未证明所有可达迁移与竞争交错穷尽，完整门禁待复审 |

关键反证名称：diagnostics_discovery_failures_are_not_ready_even_after_prior_success、diagnostics_only_valid_non_error_business_results_update_success、diagnostics_rejected_results_exit_calling_without_success、diagnostics_idle_fault_is_passive_and_next_generation_retains_history、diagnostics_busy_snapshot_preserves_first_terminal_signal_and_generation、provider_failure_stage_distinguishes_context_not_error_code、provider_diagnostics_keep_current_and_historical_generations_distinct。Busy 夹具验证快照与终止槽一致、旧槽不污染新代次；第一原因槽不覆写由源码复核支持，非独立故障注入证明所有线程竞争顺序。

## 5. 专项差异审查与未决风险

修改 7 个已跟踪文件，+980/-249（含夹具格式整理），未暂存。源代码指纹为各实际文件字节 SHA-256：

```text
3aa452f3174c1ae82a50bcf65e3d50db7cf38f5b3f2488a2c319dfeee16c8683  crates/webcodex-core/src/mcp_gateway.rs
1aeb3fe481f17391c2cf51353988376ebac046c4bedc4923f837c87455e03f8f  crates/webcodex-runner/src/webcodex_runner/fake_mcp_gateway.rs
14340178ec0359bcec2a2f0a72851f7db71621a3c58d910340bceceb02d76a88  crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
f6399535e8b84ce1b44d6244fed23503a6ad1594c52a70d32a359202dcb011da  crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs
a31986344fb1c8837042ed19a6780c3c05ea2d09e2ba2a1f77c1b0959deced8a  docs/MCP.md
de3f17af564d0eb655f80ea005fffa241d3a8737e015652e13ec484d9bd4c8bd  docs/MCP.zh-CN.md
48d9a343627b9623f944a2121ac877aea859b0c90e5f21d68dab318d71a414b0  src/mcp_gateway.rs
cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4  Cargo.lock (unchanged)
```

复查范围内未发现 E01/E02 合同退化；这是开发侧专项审查，不是独立审计。剩余边界：
- Busy 的 process_alive 是最后观测，不是实时 OS 探测。逻辑 Retired 的现有有界清理不证明整个进程树已退出；清理失败路径、重启风暴/长期稳定性属于 E07 后续验证。
- Core 快照校验覆盖阶段事实，未建立全历史状态迁移校验；例如 Configured 非零代次未被单独拒绝（本 Runner 不产生该组合）。完整迁移及并发反证需复审补证。
- 新字段可选不等于旧 Server 能接受新 Runner；旧/新二进制组合需 E05 实验，未声称全兼容。
- 未执行真实 Provider、跨平台实机、全量发布测试或冷审计；既有 P0 凭据处置、权限及供应链/真实宿主门禁仍保留，不因本轮通过而关闭。

## 6. 停止点

HEAD 仍为 c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6。独立 Worktree 保留待复核的源码与报告；不提交、不集成、不推送，不操作生产服务，不调用真实 Provider，不访问或变更真实凭据，不启动 E05～E07。下一决策须由负责人授权；生产 NO-GO 不变。

