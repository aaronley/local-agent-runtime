# E01 P0 Follow-up 实施及专项复审

2026-12-09；父 Commit a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1。负责人本轮批准 P0-F1，允许补充 Trace/错误安全投影及本地合成验证。无源码提交、集成、真实 Provider、凭据访问/轮换、生产变更。保留历史 E01-result.md 与 review.md。

## 实施
- src/tool_request_trace/correlation.rs：按权威请求 correlation.runner_kind == "mcp_gateway" 在 full trace 模式仍走接受元数据分支，在序列化之前截断原始结果体；不持久化尚未通过 MCP 验证的混合 envelope、诊断或桥接错误文本。保留通用 Runner Trace 的原行为；辅助投影同样只给固定 kind/body_omitted。
- src/mcp_gateway.rs：execute_exact 的 Runner/Registry 响应错误统一经过 sanitize_bridge_error；只保留 safe_bridge_error_code 有限类别（包含 stale_runner、runner_unavailable、provider_busy、schema_changed 等实际代码），未知映射 unknown，消息按执行状态使用固定说明；正常成功 payload，包括合法业务 isError，保持原值。status 诊断复用错误码白名单。保留既有 stderr 排空及 legacy 字段丢弃。
- src/tool_request_trace/tests.rs：构造混合 envelope 及未知诊断 canary；实际 full trace 入口使用 CountingSerialize 和临时 trace store，验证序列化计数0、接受事件存在、无 runner_result payload 捕获和 canary。非 MCP 路径回归保留。双语 MCP 文档同步说明。
- 设计权衡：舍弃 MCP raw Runner response 的完整 Trace 正文，降低诊断细节，但保留安全事件元数据、状态字段、合法已授权业务结果；不承诺抑制合法工具业务内容中自身包含的字符串。

## 实测
Job wc_job_95vjSqb682U3HIUH exit0：Gateway 14，Trace 40，重叠1，53 distinct。随后新增实际 full trace 入口测试、补齐实际错误码白名单。
最终 Job wc_job_DQlXM2ls5sAzi8Vj exit0：Gateway 15，Trace 41，重叠2，54 distinct；0 fail/0 ignored。命令分别 cargo test --locked --offline -p webcodex --lib mcp_gateway -- --test-threads=1 和 cargo test --locked --offline -p webcodex --lib tool_request_trace::tests -- --test-threads=1。独立 target/e01-tests、可写 TEMP/TMP、VS x64、2 jobs。新 bridge_errors_never_project_untrusted_diagnostic_text、mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies、mcp_gateway_full_trace_does_not_serialize_runner_result 均通过。Core/Runner 源码与上一轮测试相比未改动，上一轮 Core14/Runner63 保留为历史专项证据，不重复计入本轮。编译既有 dead_code warning，未顺带修改。

## 复审与剩余边界
P0-R01/R02 核心目标局部 PASS：权威相关 kind 决定 Trace 路径；不依赖不可信响应字段；原始响应在序列化前截断，实际合成 trace 证实。桥接错误在统一 execute_exact 返回路径投影，合法业务结果不变。没有已发现的新增局部阻断，但本轮保有开发上下文，不是最终 E-REVIEW；未进行缺陷变异基线运行或全链路混合版本/真实 Provider 验证。E02 与本卡共享 Core/Server/Runner 文件，必须在获准集成后复验组合边界。保留 P0-R01/R02 历史审查记录。
E01-01/02/03 局部通过，完整验收仍 BLOCKED：既有日志 ACL、retention、轮换、模型/Trace 全链路组合、正式混合版本待实测。E01-04 BLOCKED：历史 PAT 确有出现在诊断工具输出的记录，轮换/撤销未获操作者确认；不重新获取/使用秘密。历史 5670 测试使用共享 bootstrap 凭据不能证明最小权限身份；后续必须正式独立授权，不能复用历史测试身份作为安全验收证据。G02 未关闭。
建议允许本卡变更作为受控集成候选（须负责人另行批准本地提交及集成），不宣称 E01 完成或生产就绪。tracked diff SHA256 b09e8bb677008b88ee2f90aa06e79eabe5cd3bab8c0c1bf5baf49816f1584cfa；8 tracked 文件 +334/-233。git diff --check PASS。
