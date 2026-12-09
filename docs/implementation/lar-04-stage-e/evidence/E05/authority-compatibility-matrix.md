# E05 权限与兼容性矩阵（开发侧）

基线：fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0。纯本地隔离夹具；未使用真实凭据或 Provider。

## 权限矩阵

| 场景 | 预期及实测状态 | 证据 |
|---|---|---|
| 同一受授权 Runner owner | 已有准入与身份栅栏；匹配身份允许 | registry.log |
| 不同 owner / Runner / Project grant group | 拒绝跨组准入，匹配组才准入 | registry.log: e05_runner_and_project_grant_partitions_at_admission（PASS） |
| 无 mcp:local、Project-share OAuth scope、Runner transport scope | 即使已有 Schema 观察，list/status/describe/call 均拒绝 | server.log: e05_shared_schema_observation_is_not_a_scope_grant（PASS） |
| 新请求中失去 mcp:local | 拒绝；测试用合成 AuthContext 移除 scope，非真实凭据撤销 | 同上 |
| 同一 Runner 实例重新注册为另一 owner，旧调用仍在队列 | 必须拒绝且 NotStarted；实测 poll 返回工作，FAIL/P0 | registry.log: e05_queued_owner_revocation_probe |
| 已入队真实凭据撤销、同一 owner 的 grant/scope 变化 | 尚未证明端到端即时撤销；不得以 Runner owner 变更测试代替 | BLOCKED |
| 已分发的效果 | 权限变化不证明效果未发生；保持 E02 不确定语义、不自动重放 | registry.log、runner.log |
| 旧 Provider/Runner 实例与重注册 | 保持既有精确身份约束；不允许跨实例重定向 | registry.log、runner.log |

正式策略说明：Provider 属于 Runner，不属于任意 Project；Project 访问权不是 local MCP 权限。共享 Schema cache 只保存精确 Runner/Provider 实例和工具的观察事实，不授予调用权。Server 检查 scope 及 Runner 权限，Registry 准入再次检查；当前代码在已入队后的 owner 变化上存在漏洞，不能将准入校验描述为已覆盖所有分发时撤权。未更改现有策略或批准任何权限豁免。

## 兼容性矩阵

候选新版本来源：上述 E05 父基线 + 当前未提交源码和测试（候选指纹另附）。历史源对象 3160d547accd0fdeb0008798ec292a02b7387b3c（Stage D feature）及 b97d89cbb04995e39e18579d4f5aca1f27e8000e（Stage D 归档）存在；尚未核准旧版本产物身份、选定旧配对或启动服务。历史证据不作本次 PASS。

| Server | Runner | 实测状态 |
|---|---|---|
| 旧 | 旧 | NOT_RUN：待固定旧产物身份与获准方案 |
| 旧 | 新 | BLOCKED：新 Runner 旧协议请求夹具通过，不是旧二进制联调 |
| 新 | 旧 | BLOCKED：旧 wire 默认值及新 Server 校验夹具通过，不是旧二进制联调 |
| 新 | 新 | 当前版本分层测试已实际运行；未运行真实四组合端到端互操作，且撤权反证失败 |

独立能力证据：core.log 中 request_aware_response_matrix_and_independent_capabilities、resource_link_wire_opt_in_defaults_off_for_older_servers、provider_diagnostics_discard_bounded_legacy_stderr；runner.log 中 old_server_request_never_returns_resource_link_variant_after_dispatch、embedded_text_and_blob_resources_are_preserved_and_capability_gated、provider_diagnostics_report_negotiated_protocol_without_stderr。三类能力独立协商；预期拒绝不是能力支持。不得将这些夹具冒称已获批准的四组合等价 harness。

待负责人批准：固定旧产物版本与只读/离线等价协议 harness（覆盖四组合、身份、能力、结果保真/预期拒绝），或批准限定的独立二进制互操作；不要求真实 Provider 或生产变更。
