# E02 专项差异审查与补证

审查基线 a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1。只读源码及已有隔离合成夹具复验，不修改产品源码、不提交、不合并，不调用真实 Provider。当前审查不代替 E-REVIEW。

## 已确认正确的整改
Core mcp_gateway.rs L523–568 依据原始请求校验成功响应变体、诊断/ResourceLink/EmbeddedResource 独立能力；Registry polling.rs L582–657 在交付 waiter 前检查 pending.dispatched、保存身份栅栏、混合 envelope 和结果合同；无效已分发结果转 OutcomeUnknown，未分发 unsolicited 转 NotStarted。Server src/mcp_gateway.rs L749–789 将 OutcomeUnknown 的恢复建议同步投影到结构化与文本 fallback。合法 isError=true 仍保留。既有精确身份/Schema/无自动重放设计正确，保留两项历史测试失败及修订依据。上轮最终 Server12/Core15/Registry16/Runner62 共105项通过，不把重复执行累计为不同用例。

## P0-R03：Runner 相关但被拒绝的响应，效果确定性与传输完成语义仍混用
证据：Runner mcp_gateway.rs L1118–1151 对无协商内容、非法/超限结果使用 ProviderFailure::completed；L1187 UnexpectedResponse 也映射 Completed；Core request-aware L529 对合法结构的错误 response 无进一步语义审查；Server call 路径保留该 dispatch_state，只有 OutcomeUnknown 强制禁止自动重试。既有测试 mcp_gateway_tests.rs L1429–1471、1474–1494、810–834 明确断言 Completed。

实际复验：直接运行 E02 已编译的 Runner 测试程序中的 correlated_invalid_result_does_not_retire_provider_instance 1/1 和 malformed_and_oversized_resource_links_fail_without_hidden_retry 1/1，均 exit0（0.36s 与 1.20s）。验证旧合同确实要求 Completed，fixture marker_count(call)=1，无隐式重放且连接仍可复用。不能把这两个通过计为新增独立测试；它们是反证现合同歧义的证据。

准确区分：
- 交换完成、合法业务错误、效果确认、连接可复用不是同一事实。已有合法关联 Completed 不能被全局改成失败或重连。
- 错误/无法可靠解释的 effectful tools/call 响应，尤其 UnexpectedResponse，不能让模型将 Completed 误解为效果确定；按 E02-02 冻结保守 OutcomeUnknown 映射，或经负责人批准明确分离交换完成和效果确定性并强制未知效果禁止重试。不得仅换文案，必须实际验证最终结构化/文本及副作用计数。
- Runner 已收到请求不等于 Provider 的 tools/call 已发出。preflight 尚未发出实际工具调用时，可信 NotStarted 应继续保留；不能将所有已分发至 Runner 的合法错误一刀切为 unknown。
- 不将相关但非法的响应必然退休连接；效果不确定和连接是否同步应独立判断。

## P0-R04：混合 envelope 拒绝及通用遥测
Registry polling.rs L542–555 的 CodingAgent/Plugin 混合 envelope 检查早于专用 MCP 结果关联与 waiter 完成，可能先拒绝报错而非立即交付 canonical unknown；需补测已分发混合分支的终态、取消/断线/超时和不重放。现有混合 stdout 反证不覆盖全部 envelope。通用 telemetry L559–560 在专用校验前，见 E01 P0-R01；不能把 validated observer 的通过当全路径证据。尚未复现实际重复执行或越权，权限撤销竞态仍 E05 合同，真实运行组合需另批。

## 结论
E02-01 请求/响应变体与能力修复认可；E02-02 需补齐最终错误状态合同及反证后重审，E02-03/04 仍 BLOCKED。当前不批准作为已完成的 P0 合入。禁止通过放宽测试或移除既有防重放断言实现绿色；需要合成假 Provider 单次效果计数、非法响应、重新显式调用及安全 fallback 验证。G03 尚未关闭。
