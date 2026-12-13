# E01 专项差异审查与补证

审查基线 a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1。仅审查及离线补证，未修改产品源码、未提交、未合并、未访问凭据/真实 Provider。审查者保有开发上下文，不冒充 E-REVIEW 独立冷审计。

## 已确认的正确整改
- Runner mcp_gateway.rs L1490–1524：固定 4096 字节缓冲、饱和计数，stderr 内容不解码、不保留，不再依赖黑名单。仅流关闭记录数值统计。
- Core mcp_gateway.rs L165–189：旧 stderr_tail 入站字段经原有有界约束验证后丢弃，序列化不输出；直接内存构造仍有 legacy public field，不等同完整类型级隔离。
- Server src/mcp_gateway.rs L313–361：模型 status 的诊断版本/阶段/错误码执行有限白名单。保留布尔事实和时间戳；诊断状态真实性属于 E04。
- 本轮直接重新执行此前编译的 E01 Core/Server/Runner 测试二进制中的 provider_diagnostics_discard_bounded_legacy_stderr、provider_model_diagnostics_do_not_reflect_untrusted_identifiers、provider_diagnostics_report_negotiated_protocol_without_stderr、provider_stderr_drain_retains_only_counts。4/4 exit0；这些为已知89项中的重复抽验，不新增独立测试数。上轮 Job wc_job_588WTvt6ZtgkQN2F 仍是完整专项证据。

## 新增审查发现（阻断完整安全验收）
- P0-R01：Core 对 stage/error_code 仅作有界标识符验证，有限白名单在 Server 模型 status 投影才执行。src/runner_http/telemetry.rs L255–257 调用 capture_runner_result；src/tool_request_trace/correlation.rs L218–247、249–252 在 full_trace_enabled 时序列化 payload，对非 ssh_resource 不做特殊安全投影。Registry 的通用接受回调位于专用结果校验前。旧 stderr_tail 字段本身已在 Core 反序列化丢弃；但异常 envelope 的 stdout/stderr/error 或任意符合标识符格式的诊断字段可能进入完整 Trace。需确认该 Trace 的本地访问/导出边界，并建立 MCP 专用安全投影，禁止诊断自由文本跨越未经批准的信任边界。静态可达路径，不是已发生泄露证据；未启用或读取实际 Trace。
- P0-R02：GatewayError 的普通错误消息另有模型回退路径；Core validate_error 仅限制标识符、长度和控制字符。不能把 status 白名单当全部错误路径保护证明。应验证固定错误类别、允许的安全细节，以及旧版/异常 Runner 输入的合成 canary；正常获准的上游业务结果不等同诊断，禁止误删工具数据。
- 本地诊断日志 ACL、保留期、轮换、未经授权读取拒绝缺少正式隔离环境实测；不因不保存 stderr 文本而宣称全部日志有界。历史 PAT 风险处置仍需操作者确认，不获取或使用秘密。

## 结论
E01 方向合理、核心 stderr 路径修复有效，当前专项验收仍 BLOCKED；建议在 E01/E02 受控范围内补充统一诊断与错误投影合同及端到端合成测试。涉及 src/runner_http/telemetry.rs、src/tool_request_trace/correlation.rs 或专用 Trace 测试的写入应单独登记并批准，不能借审查扩大写入白名单。当前不批准作为已完成的 P0 合入；E01-04/G02 不通过。
