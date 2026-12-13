# E05 SDK ADR — 出站 MCP 的部分采用路线

状态：E05 开发侧建议保留现有决定，待专项验收；不扩充发布支持范围。父基线 fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0。依据冻结 Charter 1.1/1.2、E03 依赖台账、Cargo.lock、Runner Gateway 实际源码及本机缓存 SDK 源码。

| 路线 | 优点 | 代价与风险 | 结论 |
|---|---|---|---|
| 继续全面自研 JSON-RPC/MCP | 完全掌握协议处理 | 需要自行承担关联、协商、通知/取消、分页及协议演进；重复成熟 SDK 能力，维护与反证成本高 | 不选 |
| 部分采用 Rust rmcp | SDK 负责消息类型、请求关联、会话生命周期；项目保留已有进程、权限、身份与资源边界 | 需要清楚区分 SDK 与桥接合同，校验已知初始化版本并保证正确响应关联；跟踪上游变更 | 保留 |
| 全面采用 SDK transport / service | 可能减少适配代码，扩展 native HTTP 等能力 | 需要重新证明 ManagedChild 进程所有权、权限、deadline、消息限额、环境隔离、失效后禁止重放；不能默认 SDK 覆盖这些项目特有合同 | 不选，另立工作线方可评估 |

## 本地证据

Cargo.lock 固定 rmcp 3.12.1，checksum cd5a841e76c67fd1268613d8117baaf6b021019b07bc152b2dca77865865fc2d；Runner 声明精确版本、default-features=false、features=["client"]。本地 Cargo.toml 声明 Apache-2.0、Rust 1.88、edition 2024，E03 Windows 依赖清单对应条目锁匹配1；缓存 LICENSE 实际存在，SHA-256 见 sdk-local-facts.log。清单 license_file_present=False 是 metadata 的 license_file 声明字段，不等于分发包无 LICENSE。本地 SDK 提供 child-process、io、Streamable HTTP client/server 等可选 feature，但当前 Runner 未选择这些 transport feature；使用自有有界 STDIO Transport 及 ManagedChild。SDK 可处理协议请求和通知；Gateway 明确不提供任意 callback 权限、模型可见通用 progress/cancel 或 resources/prompts 代理。协议版本列表包括 2026-07-28，但 has_initialize 对该版本为 false；当前支持四个 initialize 版本，拒绝未知及无 initialize 路线。E05 将版本预检限定到实际 initialize ID，不改 SDK 或生命周期合同。

原生 HTTP、SEP-2567 新生命周期、跨平台真实运行、最新安全公告、上游维护活跃度及完整许可证合规未实测/未联网复核；因此不得声称不存在漏洞或完全符合 MCP。Context7 adapter 历史证据不等于 native HTTP。E03 依赖及供应链未关闭发布门禁保持；必要时另批公开资料核验与明确受支持范围。无需为 E05 引入其他依赖或第二套授权体系。