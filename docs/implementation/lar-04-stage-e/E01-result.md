# E01 — 诊断安全隔离与凭据治理（增量执行结果）

父 Commit a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1，产品基线 b97d89cb。独立 E01 Worktree；源码未提交、未集成。状态 BLOCKED（核心修改与本地合成验证完成，完整验收缺证）。仅本地离线合成测试，无真实 Provider、真实凭据操作、服务变更。

## 实现与信任边界

- Runner 继续使用管道持续排空 Provider stderr，但不解码、积累、脱敏后保留任意文本。固定 4096 字节缓冲、饱和计数；只向既有 Runner 日志在流关闭时发送每连接一次的字节数、换行数、读错误事实（Provider id 为配置身份）。不引入额外持久化 stderr 文本库。短秘密、未知格式、跨行、超长和控制字符统一不保留；不再依赖正则识别。
- Core 保留 legacy stderr_tail 入站兼容形状，校验旧有界约束后丢弃，禁止序列化输出。新 Runner 向旧 Server 不发送该字段；新 Server 接收旧 Runner 字段时不留存文本。旧旧组合不在该修复覆盖内。
- Server 模型诊断投影剔除 stderr_tail，对协议版本、失败阶段、错误码采用有限白名单，未知阶段/错误码映射 unknown，未知协议版本省略。保留生命周期、布尔连接事实和成功时间戳；状态机真值属于 E04，不在本卡顺带修改。正常工具业务内容仍是授权的不可信数据，不承诺过滤任意 Provider 工具输出。
- 现有 provider 环境显式映射、env_clear、禁止敏感 Runner 环境映射不变。中英文 MCP 文档同步。
- 范围为 Core、Runner Gateway、Runner 专用测试、Server Gateway、两份 MCP 文档，共六个文件（格式化后 +158/-231），不含其他任务源码。

## 实际验证

Job wc_job_588WTvt6ZtgkQN2F，exit 0；专用可写 TEMP/TMP 和独立 target/e01-tests，VS x64，Cargo.lock locked，offline，2 jobs。

```text
cargo test --locked --offline -p webcodex-core -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1
```

| 测试程序 | 通过 | 失败 | 过滤 |
|---|---:|---:|---:|
| Server lib | 12 | 0 | 3867 |
| Core lib | 14 | 0 | 371 |
| Runner bin | 63 | 0 | 1049 |
| Server bin / benchmark / config_preflight | 0 | 0 | 1 / 1 / 2 |
| 总计实际执行 | 89 | 0 | — |

其中 provider_diagnostics_discard_bounded_legacy_stderr、provider_model_diagnostics_do_not_reflect_untrusted_identifiers、provider_diagnostics_report_negotiated_protocol_without_stderr、provider_stderr_drain_retains_only_counts、provider_execution_context_is_explicit_cleared_and_private、sensitive_runner_env_mapping_is_blocked_before_provider_spawn 实测通过。受控 stderr 使用合成字符串、短值、重复值、未知格式、32 KiB 无换行片段、非法 UTF-8 和控制字符；只返回数值统计。原有字段保留测试被改为明确禁止旧文本留存的反证；未在未修改基线上实际执行新测试，不能宣称独立 mutation test 已完成。rustfmt 针对本卡四个 Rust 文件运行，git diff --check 通过。测试产生历史未使用 import/dead-code 警告，未顺带清理。

## 验收状态与局限

- E01-01 BLOCKED（局部实测通过）：Core/Runner/Server 合成测试通过；运行时混合版本完整矩阵、所有 telemetry/fallback 路径的独立端到端反证仍待 E05/E06/REV-01。
- E01-02 BLOCKED（局部实测通过）：不保存 stderr 文本，固定缓冲与每连接关闭一次统计；既有本地日志 ACL、保留期、轮换和未授权读取拒绝尚未实测，属于剩余门禁。旧版本兼容字段仅接受已限制的输入并立即丢弃。
- E01-03 BLOCKED（局部实测通过）：现有显式环境映射和敏感 Runner env 拒绝合成回归通过；整体凭据治理需继续核验。
- E01-04 BLOCKED：此前 PAT 风险处置和最小权限凭据需操作者确认；本轮不读取、不使用、不签发、不轮换真实密钥。
- AUD-01 核心自由文本路径已整改，尚不最终关闭；G02 保持未通过。未宣称零泄露。独立冷审计、E04～E07、真实 Provider 和生产操作未启动。
