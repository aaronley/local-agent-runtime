# E02 — 请求感知响应校验与执行安全（增量执行结果）

父 Commit a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1，产品基线 b97d89cb。独立 E02 Worktree；源码未提交、未集成。状态 BLOCKED（本卡核心修复和离线合成回归完成；组合/正式运行环境验收仍需后续授权）。没有真实 Provider 或真实副作用、凭据操作、生产服务修改。

## 实现合同

1. Core 新增 validate_response_for_request，保留既有结构/有界校验，并对 ProviderStatus / ToolsList / ToolsCall 只接受相应成功 payload；错误响应仍受原有错误和 dispatch_state 合同约束。诊断、ResourceLink 和 EmbeddedResource 各自检查请求是否协商该能力。
2. Registry 在交付 waiter 和有效结果观察器之前检查 pending.dispatched、实际请求、Runner Instance、Provider ID/Instance 保存栅栏及响应 envelope；未分发的 unsolicited 结果拒绝，保留 NotStarted；可能已分发但错误变体、无协商能力或失配栅栏拒绝并返回 OutcomeUnknown。合法关联的 isError=true 不变为协议失败。既有通用 pre-validation 观察器不等同有效结果认证，未改动其他 telemetry 合同。
3. Server 的 post-dispatch 异常形状/编码失败不再走 GatewayError::local(NotStarted)，保守返回 OutcomeUnknown；structuredContent 与文本回退均强调不可自动重试、先检查目标状态，且不擅自断言连接已退役。确定未分发的 provider_busy 仍允许原合同的有限串行重试。错误优先级避免 schema_changed 文案诱导重放未知操作。
4. 在准确 Runner/Provider 请求、作用域、现有 schema 复检与重放不变量下实施，不改权限策略、不扩展协议支持。仅四个 tracked 文件（+262/-22），最终 tracked diff SHA-256 dfd690b686b7b6f3a3f45adacbd2e50f200056cf974f0a595feb5b833d87f659。

## 实际合成测试与首轮失败处置

| Job | 命令范围 | 实测 |
|---|---|---|
| wc_job_mcoD2sE3KUa7f_Y8 | Server/Core/Registry mcp_gateway | exit101，Server 10 passed/2 failed；后续程序未执行 |
| wc_job_QVVCfsGR8T8_rZWt | Server/Core/Registry mcp_gateway | exit0；Server12/Core15/Registry16，共43通过 |
| wc_job_NCDM2nEjhghkknGx | Registry/Runner mcp_gateway，扩展能力与身份断言 | exit0；Registry16/Runner62，共78通过 |

均使用已安装 VS x64，独立 target/e02-tests 和可写 TEMP/TMP，--locked --offline，2 jobs，--test-threads=1。两次成功执行共121次通过，其中 Registry 16 项重复，不作为独立测试数累加。最终按测试程序范围为 Server12 + Core15 + Registry16 + Runner62 = 105 项通过，0 failed；Server bin、benchmark、config_preflight 的 0 matched 不计入。扩展轮只修改 Registry 专用测试并格式化，无额外产品源码变化。

首轮失败：
- provider_busy_recovery_requires_confirmed_non_dispatch：旧断言要求 OutcomeUnknown 无 recovery 且 fallback 不出现 retry 字样。新合同要求明确禁止自动重试，更新测试断言为必须包含 Do not automatically retry、Inspect target state，并禁止旧 Wait briefly/原参数重试指令；NotStarted 原断言保留。
- webcodex_generated_gateway_results_keep_canonical_data_only_in_structured_content：旧断言要求在 OutcomeUnknown 下仍提示 Describe again before retrying，违反新执行安全合同。修订断言为强制 unknown recovery，保留 canonical error code/message、UTF-8 bounded fallback、不重复结构化 metadata 的原有约束，并要求安全指令位于截断前。未删除用例、未忽略失败、未放宽边界。

关键实际反证：
- request_aware_response_matrix_and_independent_capabilities：3×3 请求/响应矩阵、诊断能力、资源链接与嵌入资源独立 opt-in；保留业务错误。
- invalid_or_non_tool_results_never_reach_validated_observer：混合 stdout、超限、错误变体、未协商 link/resource 与合法 unknown 错误均检查实际 waiter 最终状态；无无效 payload 或有效观察认证。
- missing_or_mismatched_saved_fences_do_not_certify_observation：缺失、错误类型、错误 Runner、Provider、Instance 栅栏均断言 OutcomeUnknown，不能认证结果。
- not_dispatched_wrong_instance_and_late_results_do_not_observe：未分发响应被拒绝为 NotStarted；错实例、晚到结果拒绝。
- wrong_response_and_unknown_fallback_never_say_not_started：结构化与文本均保留不确定状态和禁止自动重试。
- dispatched_bridge_disconnect_is_outcome_unknown_and_not_replayed、crash_is_outcome_unknown_but_later_request_reconnects_without_replay、provider_effect_is_fenced_when_replaced_or_stopped_during_schema_preflight、reconnect_revalidates_schema_before_effectful_dispatch、schema_change_blocks_effectful_call_without_retiring_provider 等实际通过；使用受控 fake provider 及原有 marker/效果计数测试，不代表真实外部写操作验证。

## 验收状态

- E02-01 PASS（离线请求/响应、能力矩阵及实际 Registry 交付反证）；正式混合版本真实运行矩阵待 E05/E06。
- E02-02 PASS（离线分发事实、非法响应与 Server 投影测试）；不能认定真实 Provider/Runner 故障全组合已验证。
- E02-03 BLOCKED（合成断线、重连、替换、效果计数及晚到/重复结果局部实测通过；完整 Runner 重启及跨层组合故障验收需后续正式隔离环境与授权）。
- E02-04 BLOCKED（既有身份栅栏、Schema 预检、内容/能力和合法业务错误回归通过；权限撤销竞态与完整组合需 E05/E06）。
- E02-05 PASS（当前授权明确为无真实写操作的合成等价夹具；真实外部副作用未执行，未声称真实副作用测试通过）。
- AUD-02 核心修复已完成，正式关闭待集成和独立复审。G03 尚未最终通过。E01/E02 共享 Core/Server 源文件，须后续获准合并并重新验证；无源码提交、推送、部署。

rustfmt 针对本卡文件、git diff --check 已通过；历史 warning 未顺带修改。此报告不改写 E00 冻结矩阵或其他 Worktree。
