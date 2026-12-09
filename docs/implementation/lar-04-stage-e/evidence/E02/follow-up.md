# E02 P0 Follow-up 实施及专项复审

2026-12-09；父 Commit a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1。P0-F2 授权仅执行执行语义整改、混合响应与本地离线合成测试。无源码提交、集成、真实 Provider、凭据或生产变更。保留历史 E02-result.md 与 review.md。

## 实施
- Runner mcp_gateway.rs：ProviderFailure::effect_outcome 只在 schema 预检通过、commit_provider_dispatch 之后实际 tools_call 返回错误时将 Completed 改为 OutcomeUnknown；不改 fatal 标志、连接同步事实或正常业务 result。合法 isError=true ToolResult 仍 Completed；确定未分发的 preflight/身份/Schema 错误仍 NotStarted。相关但被拒绝的内容、非法/超限结果、JSON-RPC error 均不能证明业务效果确定；只读 tools/list 相关错误保持原 Completed。
- Registry polling.rs：对于 MCP 请求，CodingAgent/Plugin 混合 envelope 不再被较早的通用分支拒绝并留下 waiter；进入原有 request-aware 专用校验，按 pending.dispatched 返回 canonical NotStarted/OutcomeUnknown，结束 waiter 并拒绝重复结果。其他 operation 的交叉类型拒绝不变。对 legacy Runner 的合法结构 ToolsCall Completed + error 保守映射 OutcomeUnknown，固定说明未知效果不可自动重试；保留可信 preflight NotStarted 与有效业务结果。
- Runner 既有断言中九处错误场景的 Completed 更新为 OutcomeUnknown，仍保留/强化单次 call marker 与不退休同步连接断言；明确保留正常资源结果及工具列表错误 Completed。Registry 新增混合 CodingAgent/Plugin/both × 已/未分发六种情形，1s 内 waiter 必须结束、错误状态准确、无成功 payload、重复完成拒绝且 validated observer 为空；新增旧 Completed error、NotStarted、OutcomeUnknown 三类结果合同。原 Server structured/text unknown 回退不变。

## 实测
Job wc_job_EE-gyrGd0xyws35Q exit0，cargo test --locked --offline -p webcodex-runner-registry -p webcodex-runner -p webcodex-core -p webcodex mcp_gateway -- --test-threads=1。独立 target/e02-tests，专用 TEMP/TMP，VS x64，2 jobs。
Server12、Core15、Runner62、Registry18，共107通过、0失败/0忽略；未匹配的 bin/benchmark/config_preflight 不累计。Runner 62项耗时66.57s。新 mixed_envelopes_finish_mcp_waiter_once_without_redispatch、legacy_completed_tool_error_is_unknown_but_preflight_not_started_is_preserved、correlated_jsonrpc_error_has_unknown_effect_without_retry 通过；原 malformed/oversized resource/image、correlated invalid result、effect marker、schema preflight、断线不重放等专项通过。无删除用例或新增 ignore，已有 warning 不顺带清理。混合测试断言 waiter 及时结束及重复结果被拒绝；与 Runner effect marker 测试分别验证，不称一条真实跨层端到端故障注入已经完成。

## 复审与剩余边界
P0-R03/R04 核心局部 PASS：执行状态与连接生命周期独立、旧 Runner error 映射保守、可信未分发保留；混合类型错误不再绕开 MCP waiter 终结。原合法业务 error 完整结果不被误转成 bridge error。E01 尚在独立 Worktree，E02 通用 telemetry 回调仍接收 envelope，只有获准集成 E01 后才能确认完整 Trace 安全，不能将两卡测试直接相加作为集成证据。
E02-01/02/05 离线合同 PASS；E02-03/04 完整跨层组合故障、正式独立运行时、撤权竞态仍 BLOCKED；G03 未最终关闭。无真实外部副作用验证，不启动 E04–E07。本次为开发上下文专项复审，不冒充 E-REVIEW；尚未执行独立基线变异实验。建议负责人另行批准任务分支本地提交及受控集成、组合离线回归；不得将集成作为发布就绪。
tracked diff SHA256 67fccd902d1a6dfff362545358151f0c8b6f86058cd2f405bbf0f0aee866318b；6 tracked 文件 +416/-44。git diff --check PASS。
