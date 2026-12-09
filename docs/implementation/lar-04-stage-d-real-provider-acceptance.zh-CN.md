# LAR-04 Stage D — 真实 Provider 集成验收

**状态：** Stage D 独立在线真实 Provider 验收 PASS（限定范围）；生产发布就绪门禁未关闭。

**日期：** 2026-12-08；收尾 2026-12-09
**分支：** fix/lar-04-mcp-gateway
**基线 Commit：** 4b7a62266fc07ee4d5786cdc79284357d9ca1c4c
**发布状态：** 未推送、未部署。本次收尾仅固化独立验收，不代表生产替换获准。

## 1. 验收范围

第 1–7 节为早期候选源码与旧运行环境的历史观测；第 8–9 节为后续在线验收结论。

本阶段验证真实 MCP Provider 互操作、协议协商、结果内容兼容性和显式故障恢复。所有真实 Provider 调用均为只读操作。

候选实现从 Stage C 工作区构建，并通过候选源码中的 McpGatewayManager 启动真实 Provider 进程进行测试。这与将候选二进制部署为当前在线 WebCodex Runner 是两件不同的事。

## 2. 环境与基线

- 当前在线 WebCodex Server 和 Runner 报告版本 0.5.1，构建 Commit 026413dce8a7。
- 当前 Runner 公布了 ResourceLink 能力，但没有公布 mcp_gateway_embedded_resources。
- 原始 Runner 配置包含六个 MCP Provider。
- 原始 GitHub Provider 主动限制为 --tools=get_me，没有开放 get_file_contents。

候选 Runner 已成功构建，但使用新的测试 client_id 注册时，服务端拒绝了请求：现有 Agent Token 绑定于原有 client_id。没有替换或重启当前在线 Runner。

## 3. 真实 Provider 验收结果

### 3.1 GitHub MCP Server 2.3.0

临时只读 Provider 仅开放 get_file_contents，使用官方 GitHub MCP Server 2.3.0 可执行文件。

| 检查项 | 结果 |
|---|---|
| initialize / 协议协商 | 通过 |
| 协商协议版本 | 2025-11-25 |
| tools/list | 通过 |
| 对 github/github-mcp-server:LICENSE 执行 get_file_contents | Stage C 候选实现通过 |
| 返回内容块 | Text + EmbeddedResource（MCP 线协议类型为 resource） |
| EmbeddedResource 转换与保留 | 通过 |
| 主动终止 Provider 连接后的显式重连 | 通过 |
| 重连后的下一次显式文件读取 | 通过 |

测试确认真实 GitHub Server 对该文件返回 EmbeddedResource。Stage C 候选实现成功保留该资源块及其内容。随后主动终止 Provider 连接；下一次显式 tools/list 请求建立了新连接，后续显式文件读取成功。

这验证的是空闲连接终止后的显式重连，不替代 Fake Provider 对“执行中的副作用调用结果不确定时不得自动重放”的专项测试。

### 3.2 Context7 直接 stdio Provider

使用候选实现测试了现有无密钥 Context7 stdio Provider：

- tools/list 成功。
- resolve-library-id 成功。
- query-docs 成功。
- 测试通过 npm_config_cache 将 npm 缓存映射到独立、可写的临时目录。

### 3.3 通过 mcp-remote 接入的 Context7 HTTP

同时使用候选实现测试了现有 mcp-remote 0.16.7 适配器：

- 适配器通过 Runner 的 stdio 边界成功启动。
- resolve-library-id 成功。
- query-docs 成功。
- 这证明通过外部 stdio 适配器访问 HTTP 上游可用，不代表 Gateway 原生支持 Streamable HTTP。

临时测试输出没有记录 Context7 协商后的协议版本。

### 3.4 协议版本兼容性反证

固定版本 rmcp 3.12.1 的源码表明，2025-11-25 是最新的、仍采用 initialize 生命周期的协议版本，同时识别较早的 2025-06-18 和 2025-03-26。

Stage D 版本兼容矩阵验证：

- 真实 GitHub MCP Server 2.3.0 协商版本为 2025-11-25。
- 使用 2025-06-18 的受控 Provider 夹具能够初始化并列出工具。
- 使用旧版 2025-03-26 的受控 Provider 夹具能够初始化并列出工具。
- 未知未来版本 2099-01-01 被拒绝。
- 已知但不再采用 initialize 生命周期的较新版本 2026-07-28 被拒绝。

第一次反证测试发现一个顺序缺陷：rmcp 接受未知版本响应后，会先发送 notifications/initialized，Gateway 才执行初始化后的版本检查。现已将协议版本校验前移到 stdio reader，在响应交给 rmcp 之前完成。对于不支持的版本，初始化阶段直接失败，不发送 notifications/initialized，也不发送 tools/list。原有初始化后的版本检查仍保留，作为纵深防御。

反证矩阵通过。当前完整 MCP Gateway 专项测试为 54 项通过、0 项失败。该协议矩阵属于受控兼容性测试，不代表所有已知 MCP 版本及可选功能均已实现完整互操作。
### 3.5 故障恢复与禁止重放审查

真实 GitHub 测试主动终止了空闲 Provider 连接，随后发起新的显式 tools/list 请求，并再次显式读取文件。重连及后续读取均成功。

故障注入测试另行覆盖风险更高的在途场景：

- tools/call 已分发后 Provider 崩溃，返回 OutcomeUnknown。
- 已分发调用计数保持为 1，Gateway 不会自动重放。
- 后续显式请求可以重新连接，但副作用调用分发前必须重新执行工具 Schema 预检。
- Provider 被替换或 Runner 停止时，会阻止排队/预检中的请求继续向过期实例分发。
- Provider 状态查询保持被动，不会启动 Provider；通知洪泛受到有界控制并使受影响连接退役。

没有故意中断任何真实 Provider 的副作用调用。因此，禁止重放保证的证据来自确定性故障注入测试与代码路径审查，而不是破坏性真实 Provider 实验。
## 4. 环境故障与修正

第一次 Context7 冷启动在 MCP 初始化之前失败：npx 无法写入 Windows 默认 npm 缓存目录，返回 EPERM，随后表现为 provider_eof。

将 npm_config_cache 映射到独立、可写的测试目录后，Context7 直接 stdio Provider 和 mcp-remote 适配器均通过测试。

没有修改持久化 npm 配置或原始 Provider 环境映射。相关运行要求已写入 MCP.md 和 MCP.zh-CN.md。

## 5. 在线 Runner 反证测试

仅为暴露 get_file_contents，曾向在线 Runner 配置临时加入只读 Provider github-stage-d。在线 Runner 完成了 Provider 请求响应交换，但拒绝了返回结果，报为不支持或无效的有界结果。Provider 状态仍保持 Healthy。

这与已观察到的能力不匹配相吻合：在线 Runner 没有公布 mcp_gateway_embedded_resources。候选源码测试则独立确认同一个真实 GitHub Provider 返回了 EmbeddedResource 块。

临时 Provider 条目随后被删除。原始 runner.toml 从经过校验的备份中逐字节恢复，在线配置重新加载至 generation 3，Provider 清单恢复为原来的六项。恢复后，已测试的原始 GitHub 和 Context7 Provider 均报告 Healthy。

## 6. 验证汇总

| 验证项目 | 结果 |
|---|---:|
| 候选 Runner 构建 | 通过 |
| 清理临时测试后的 MCP Gateway 专项 | 54 通过，0 失败 |
| Core / Registry / Config MCP Gateway 专项 | 30 通过，0 失败 |
| cargo fmt --all -- --check | 通过 |
| git diff --check | 通过 |
| Stage C 执行的 Runner 全量测试 | 1,095 通过，9 失败，5 忽略 |

Stage D 第一次 Gateway 复测使用 Windows 默认临时目录，在测试 Fixture 初始化阶段遇到 PermissionDenied（3 项通过、51 项失败）。随后改用 target 下可写的临时目录并串行执行，54/54 全部通过。临时目录已删除，原有 TEMP、TMP、RUSTC 环境值均已恢复。

九项全量测试失败不在 Gateway 专项过滤范围内，Stage D 没有完成其根因分析。因此不能将全量 Runner 测试描述为全部通过。

临时真实 Provider 测试代码、临时 Provider 配置、临时 Runner 配置、npm 缓存和辅助进程均已清理。仓库中不保留临时 Stage D 测试代码。

## 7. 主要发现

1. 候选源码层面的 EmbeddedResource 互操作已得到真实验证。GitHub MCP Server 2.3.0 成功协商 2025-11-25，并返回 Stage C 候选实现能够接收的真实 EmbeddedResource。
2. 当前在线 Runner 不是 Stage C 候选版本。它没有公布 EmbeddedResource 能力，因而拒绝真实文件读取结果。
3. 在控制 npm 缓存权限后，Context7 两种接入路径均可工作。初次 EOF 是环境/缓存故障，不是协议不兼容的证据。
4. 真实 GitHub Provider 的显式重连通过。不确定的在途副作用调用不得重放，仍由 Fake Provider 回归测试提供专项证据；没有中断真实副作用调用。
5. 原生 Streamable HTTP 仍未实现。Context7 HTTP 验收使用的是外部 mcp-remote stdio 适配器。
6. 协议版本反证发现并修复初始化顺序缺陷：现在会在 stdio reader 中先拒绝不支持的版本，再将响应交给 rmcp，避免提前发送 notifications/initialized。

## 8. 退出门禁 — 独立在线验收关闭

**PASS（限定范围）。** 候选源码和三个已配置的真实只读 Provider 路径通过独立测试 Runner，并进一步通过同版本候选 Server/Runner 全链路验收。本结论不代表生产发布获准。

- 被测源码：`3160d547accd0fdeb0008798ec292a02b7387b3c`；Server、Runner 版本均为 0.5.1。
- 独立 Server：仅监听回环地址 `127.0.0.1:5670`；独立数据目录及测试凭据；Runner client ID 为 `lar04-stage-d-isolated-20261208`。
- 在线 Runner 公布 `mcp_gateway_embedded_resources=true`。旧 Server 与候选 Runner 组合的失败保留为与能力不匹配一致的反证，不证明版本差异是唯一可能原因。
- GitHub MCP Server 2.3.0：对公开仓库 `github/github-mcp-server/README.md` 执行 `get_file_contents`，返回两个内容块，其中一个为 EmbeddedResource。收尾复测获得 130,992 个 UTF-16 代码单元（PowerShell String.Length）、131,076 UTF-8 字节，MIME 为 `text/plain; charset=utf-8`，内容摘要见证据索引。摘要仅对应实际返回内容，不代表已与 Git 上游 Blob 独立比对。
- Context7 直接 stdio 与经 mcp-remote 0.16.7 的 HTTP 上游：Runner 恢复后，两条路径的工具发现、`resolve-library-id`、`query-docs` 及健康状态均通过；均解析出 `/tokio-rs/tokio`，返回 3,630 字符的文档并包含 spawn 指引。
- 用户级计划任务 Watchdog 在 Runner 被强制终止后自动恢复：5670 测试 Runner PID 86440 被 PID 65616 替代，重连后重新验证三个 Provider 路径。此前 CMD 包装和直接计划任务启动方式均未满足自动恢复断言，不能仅凭诊断脚本退出码为零判定通过。
- 独立验收期间未替换或重启生产 Server 5669 和生产 Runner 026413dce8a7。收尾时生产 Runner 仍在线，17 个项目。

详见 [Stage D 在线验收证据索引](lar-04-stage-d-live-evidence.md)，其中记录实际观测、证据来源及局限。

## 9. 未关闭的生产发布就绪事项（不得豁免）

| 事项 | 状态 |
|---|---|
| Runner 全量测试 1,095 通过 / 9 失败 / 5 忽略 | 未关闭；须根因分析及干净回归 |
| Windows 原生依赖构建 | 候选使用专用 TEMP/TMP、MSVC C11 参数、预构建 NASM 设置、串行构建及临时归档脚本成功；标准干净构建与归档成员准确性校验仍待完成 |
| Context7 npm 版本 | 待固定版本并验证可复现安装；本轮使用独立可写缓存 |
| 持久化 | 已实测用户登录态 Runner Watchdog 恢复；未实测 Server 自启动、整机重启/注销恢复及 Watchdog 自身故障恢复 |
| 凭据治理 | 5670 使用独立测试凭据；该组合未验证生产级最小权限 Runner Token 签发及身份绑定；此前可能暴露的 GitHub PAT 是否轮换未独立核验 |
| 原生 Streamable HTTP | 未实现/未验收；仅外部适配器路径通过 |
| 在途副作用调用 | 仅夹具与代码路径证据；未中断真实有副作用调用 |
| 独立复审 / 生产发布 | 待执行；未推送、未部署、未授权发布 |

第 1–7 节保留 Stage C/D 初期夹具与运行环境的历史观测。后续在线验收关闭原激活门禁，但不关闭上述生产发布门禁。
