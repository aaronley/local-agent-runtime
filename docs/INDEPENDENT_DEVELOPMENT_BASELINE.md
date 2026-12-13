# Local Agent Runtime 独立开发技术基线

> 文档状态：**基线快照（Baseline Snapshot）**
>
> 本文记录 Fork 独立开发开始时的源码结构、运行时边界、已核验能力、已知技术债与证据限制。它不是产品发布承诺，不代表所有功能均已通过真实环境验收，也不授权 Agent 擅自改变安全策略。
>
> 对当前代码行为有争议时，优先级为：源码与类型契约、对应回归测试、当前维护/安全/协议文档、本文摘要。本文不得覆盖代码和权威契约。

- 对应目标设计：[Local Agent Runtime 目标架构与演进设计书](TARGET_ARCHITECTURE_AND_EVOLUTION.md)
- 源码仓库：**aaronley/local-agent-runtime**
- 本次基线 Commit：**4b7a62266fc07ee4d5786cdc79284357d9ca1c4c**
- Commit 日期：2026-12-06
- 分支：**main**
- 扫描时 Git 工作区：Clean；main 跟踪 origin/main
- 当前 Git remote：origin 指向 https://github.com/aaronley/local-agent-runtime
- 扫描时未配置独立 upstream remote
- 本文形成日期：2026-12-07

---

## 1. 执行摘要

### 1.1 项目真实定位

WebCodex 的核心资产不是一个独立推理模型，也不只是 MCP Server，而是一套可由外部模型宿主驱动的本地开发运行时：

- 云端模型宿主负责理解需求、推理、规划与选择工具。
- WebCodex Server 负责身份认证、授权、工具治理、状态持久化、任务与 Runner 协调。
- WebCodex Runner 在用户控制的机器上执行文件、Git、Shell、进程、构建、测试、Browser、Computer、LSP 和本地 MCP Provider 等操作。
- Project 是本地仓库与权限边界；Workflow Session、Job、Goal、Agent Task 和 Durable Agent 各自保留不同的状态语义。

因此，Fork 的正确方向是**保留并演进成熟的本地执行与治理底座，在其上补足模型互操作、自主 Agent 控制平面、安全隔离和长期运行能力**，而不是重写成另一个 MCP Server、Shell 包装器或微服务集合。

### 1.2 已有基础

- Server / Runner 分离和 Runner 所有权管理。
- 统一 ToolDefinition、工具 Schema、权限与效果治理。
- MCP Server 接口，支持外部模型宿主调用本地工具。
- ACP Coding Agent 接入。
- Runner 本地 STDIO MCP Provider Gateway。
- Native Tool Plugin Gateway。
- Job、Workflow Session、Goal、Agent Task、Durable Agent 等持久化状态对象。
- SQLite Store、状态恢复、Generation/Revision/Identity fences。
- Git、文件编辑、Shell/Process、Browser、Computer、LSP、构建和验证能力。
- 多平台 CI、Workspace 依赖边界检查和大量协议/状态回归测试。

### 1.3 首要技术债判断

当前最值得先处理的不是重写架构，而是恢复关键外部集成的可靠性：

1. Gemini Persistent Linking 与当前单次 Refresh Token 轮换策略存在**已由项目文档明确记录的互操作冲突**。
2. Cloudflare Quick Tunnel 新一轮启动后撤销旧授权，是当前设计明确要求的安全行为；真正的问题是 Quick 的临时域名与长期连接目标不匹配，以及恢复体验不足。
3. GitHub MCP 的仓库配置示例与当前 GitHub 官方 MCP Server 的启动参数、凭据环境变量不一致，属于可直接修正的集成文档债。
4. Context7 可使用远程 Streamable HTTP 或本地 STDIO；当前 WebCodex Runner MCP Provider 只实现本地 STDIO。若用户使用远程 URL，当前配置结构无法承载；若使用 STDIO，还必须核验协议版本、初始化能力、环境变量和工具目录约束。
5. MCP Provider 的初始化失败诊断有限：子进程 stderr 被消费后丢弃，状态接口也不是端到端健康检查。

这些问题应先建立可复现证据，再分项修复。不得通过取消授权绑定、放宽凭据校验、自动重放不确定工具调用或关闭 TLS 校验来“恢复连接”。

---

## 2. 基线范围、方法与证据等级

### 2.1 本次检查范围

本次扫描覆盖：

- Git Commit、分支、Remote、工作区状态。
- 根 Cargo Workspace、23 个 Workspace Package 及依赖分层策略。
- Server 启动、HTTP、MCP、认证、OAuth、工具 Runtime。
- Runner 进程、配置、工具执行、MCP Provider Gateway。
- Workflow Session、Job、Goal、Agent Task、Durable Agent 和 SQLite Store。
- Browser、Computer、LSP、Native Plugin、ACP 集成。
- Web 前端、Tauri Desktop、CLI、Docker/Compose、CI 和发布配置。
- Cloudflare Named / Quick Tunnel、Public Ingress、OAuth Grant 和相关 E2E Harness。
- Gemini Persistent Linking、GitHub MCP、Context7 MCP 的协议和配置边界。
- 安全边界、性能/维护热点和 Fork 身份遗留。

### 2.2 实际执行的验证

本次完成了：

- Git 基线与 Clean 状态核验。
- Workspace 成员与边界策略核验。
- 使用 Cargo Metadata 和仓库自带 Workspace Boundary 检查器执行只读检查。

结果：

| 验证项 | 结果 |
|---|---|
| Workspace Package | 23 |
| Workspace Boundary 策略记录 | 23 |
| 分层依赖违规 | 0 |
| 本次执行的 Workspace Boundary Check | PASS |
| 本次 Cargo 全量构建 | 未执行 |
| 本次 Cargo 全量测试 | 未执行 |
| 本次真实 Google/Gemini 授权 | 未执行 |
| 本次真实 GitHub MCP Provider 启动 | 未执行 |
| 本次真实 Context7 MCP Provider 启动 | 未执行 |
| 本次真实 Cloudflare 账号/ChatGPT/Gemini 联调 | 未执行 |
| 本次原生 Windows/macOS 发布验收 | 未执行 |

因此，本文不能声称完整测试套件通过，也不能声称上述外部连接问题已在真实账户和真实网络中复现或修复。

### 2.3 证据分类

后续 Agent 必须使用以下分类：

- **已核验事实**：本次读取的源码、配置、文档或测试直接支持。
- **已记录行为**：项目文档明确声明，并能找到相应实现或测试。
- **高优先级疑点**：源码约束与用户症状高度相关，但尚未取得现场请求/日志/复现。
- **待验证假设**：合理解释，但目前没有充分证据。
- **未实现能力**：当前源码和配置结构没有对应实现。
- **未验收能力**：存在实现或测试设计，但没有真实环境验收证据。

不得将“未发现”写成“不存在”，不得将“存在测试”写成“测试已经运行并通过”。

---

## 3. 总体架构基线

### 3.1 运行时拓扑

~~~text
Cloud Model Hosts / API Models
  ChatGPT / Gemini / Claude / other MCP clients
                 |
                 | MCP / supported host transport
                 v
        WebCodex Server
  - Authentication / OAuth / scopes
  - Canonical ToolDefinition and schemas
  - ToolRuntime / dispatch / governance
  - Project / Runner ownership
  - Workflow Session / Job / Goal / AgentTask
  - Durable Agent communication / continuation
  - SQLite persistence / audit / evidence
                 |
                 | authenticated Runner protocol
                 v
        WebCodex Runner
  - Files / Git / Shell / Process
  - Build / Test / Validation
  - Browser / Computer / LSP
  - Local STDIO MCP Providers
  - Native Tool Plugins
  - ACP Coding Agents
                 |
                 v
       User-owned Project Workspace
~~~

关键责任边界：

- 模型宿主是推理与工具选择方，不是本地执行权限的所有者。
- Server 是身份、授权、工具治理、状态协调和持久化的权威方。
- Runner 是本地进程、文件和外部本机 Provider 的实际所有者。
- Project 的可见性和权限不能仅由模型提供的 Project 名称决定。
- 工具描述、工具发现结果、历史执行结果和当前执行授权是不同事实。

### 3.2 Server

根包主要负责组合各层并提供协议入口。重点区域：

| 模块 | 主要职责 |
|---|---|
| **src/auth/** | 身份、Token 验证、Scope 和权限上下文 |
| **src/oauth_http/** | OAuth Discovery、Registration、Authorize、Token、Revoke |
| **src/mcp.rs、src/mcp/** | 对外 MCP 请求处理 |
| **src/tool_runtime/** | 工具定义、路由、授权、执行、结果投影 |
| **src/plugin_gateway.rs** | Native Plugin 的 Server 侧治理和 Binding |
| **src/cloudflare_ingress.rs** | Cloudflare 公网入口生命周期和 admission |
| **src/public_ingress_auth.rs** | 公网入口派生的请求授权 |
| **crates/webcodex-store/** | SQLite 持久化与领域 Store |
| **crates/webcodex-workflow-session/** | Workflow Session 生命周期和持久化 |

### 3.3 Runner

Runner 拥有本机执行能力，Server 不应持有其内部进程启动细节、子进程环境或本地凭据。

重点模块：

- **crates/webcodex-runner/**
- **crates/webcodex-runner-registry/**
- **crates/webcodex-process/**
- **crates/webcodex-workspace/**
- **crates/webcodex-browser/**
- **crates/webcodex-computer/**
- **crates/webcodex-lsp/**
- **crates/webcodex-environment/**

Runner 的进程环境默认不应被任意外部 Provider 全量继承。外部 MCP Provider 使用显式 env_from_env 映射；缺少环境变量时应在进程启动前失败。

### 3.4 Cargo Workspace 分层

根 Cargo.toml 定义 23 个 Workspace Package。workspace-boundaries.toml 和 scripts/workspace_boundary_check.py 对包角色、直接依赖和依赖方向施加机器检查。

当前架构按职责划分为：

- leaf：基础类型、进程和底层能力。
- domain：配置、Store、Workspace、Session、Tool Contracts 等领域层。
- runtime：Runner 和运行时组合。
- composition：根 Server 包。
- entrypoint：CLI 等入口程序。

**维护规则：** 新 Crate 或跨层依赖必须同步更新边界策略和检查；不要绕过现有规则另建一套目录约定。

---

## 4. 当前 Agent 与模型接入能力

### 4.1 已有能力

| 能力 | 当前基础 | 重要限制 |
|---|---|---|
| 外部模型宿主调用本地工具 | MCP Server | 推理循环仍由宿主掌握 |
| ACP Coding Agent | Runner ACP 管理器 | 取决于已安装 Agent、配置和授权 |
| 本地 MCP Provider | Runner STDIO Gateway | 不是任意 MCP 传输的透明代理 |
| Native Tool Plugin | Runner 自有 Plugin Protocol | 不等于外部 MCP Server |
| 长期工作状态 | Goal、Agent Task、Durable Agent、Wake 等 | Wake/Continuation 不等于完整自主调度器 |

### 4.2 必须区分的三种协议路径

1. **入站 MCP**：ChatGPT/Gemini/Claude 等作为 MCP Client 调用 WebCodex Server。
2. **Runner 本地 MCP Provider**：WebCodex Runner 以 STDIO MCP Client 身份启动外部本地 Provider，并经由 WebCodex Gateway 暴露其工具。
3. **Native Tool Plugin**：Runner 启动实现 WebCodex 自有 webcodex-plugin-v1 协议的进程。它不要求 Provider 实现 MCP SDK。

不得把这三种路径统称为“WebCodex 插件”，也不得假设某一条路径支持另一条路径的传输协议和能力。

### 4.3 自主 Agent 尚未形成的能力

现有持久化 Agent 资源是后续控制平面的基础，但不能据此宣称已有完整通用自主开发引擎。仍需建设或验证：

- 任务规划和拆分。
- 可恢复的 Plan / Act / Observe / Verify 循环。
- Worker/Agent 并发调度和资源预算。
- 跨任务依赖、优先级和取消。
- 失败分类、重试策略和不确定副作用处理。
- 任务完成门禁与独立验证。
- 长期运行的调度器和宿主失联恢复策略。

---

## 5. 身份、OAuth 与安全基线

### 5.1 当前安全基础

仓库已具备多层身份和授权机制：

- API Token、OAuth2、Runner Token、Project Credential 等身份。
- OAuth Scope、Project Grant、Runner Owner 等授权边界。
- ToolDefinition 的权限和效果声明。
- 文件路径与 Project 根目录检查。
- 编辑操作的 Revision / SHA 保护。
- Job、Runner 和进程的生命周期及恢复状态。
- Public Ingress 的 Host/Origin、Entry、Epoch 和 Generation fences。
- 凭据映射、受限环境和安全结果投影。

### 5.2 重要限制：Runner 不是 OS Sandbox

SECURITY.md 明确说明，Project 注册根目录不构成操作系统级隔离。

Shell、Process、Script 和本地 Provider 在操作系统账户权限范围内运行。超时、输出限制、路径检查和 Project Grant 不能替代：

- 独立 OS 用户或容器。
- 文件系统系统调用级隔离。
- 网络出口策略。
- 进程/资源配额。
- Secret Vault 和短时凭据注入。
- 强制人工审批。

因此，在 OS 级隔离和网络出口控制完成前，不应开放无监督、高权限、长时间自主执行。

### 5.3 OAuth Refresh Token：已核验的 Gemini 互操作问题

**事实：**

- docs/MCP.md 第 93 行明确记录：WebCodex 会轮换 Refresh Token，而 Google 的可选 Persistent Linking 模式要求复用 Refresh Token。
- crates/webcodex-store/src/models.rs 的 DynamicClientRegistration 当前包含认证方法、refresh 开关和 issuer 等信息，没有显式的 Refresh Token 复用/轮换策略。
- src/oauth_http/token.rs 的 Refresh Token Grant 调用 rotate_oauth_refresh_token。
- crates/webcodex-store/src/oauth.rs 中的 rotate_oauth_refresh_token 以 SQLite 事务原子消费旧 Token、创建新 Token，并记录 rotated_from_id。
- src/oauth_http/tests/token.rs 的 valid_refresh_token_grant_returns_new_tokens 验证旧 Token 被撤销并生成新 Token。
- 同文件 refresh_token_cannot_be_reused_after_rotation 验证重复使用旧 Token 返回 invalid_grant。

**判断：**

这是明确的协议互操作债，不是网络故障。当前单次轮换策略对要求轮换的客户端是合理的，但不能满足要求稳定复用 Refresh Token 的 Google Persistent Linking 模式。

**尚未核验：**

- 当前用户所用 Gemini 版本、连接模式和实际 OAuth 请求序列。
- Google/Gemini 的真实刷新重试、并发刷新和失败恢复行为。
- 当前是否所有 Gemini 连接模式都使用相同的持久化策略。

不得将 Gemini 的客户端名称作为唯一策略依据；也不得全局关闭 Refresh Token 轮换。

### 5.4 Cloudflare Quick 与 Named 的授权语义

**Quick：**

- Quick 使用临时公网域名。
- Quick 新一轮启动会轮换 Public Ingress 授权 Epoch。
- 停止/崩溃会关闭 admission；旧 Access/Refresh Grant 失效。
- 新 Quick 域名需要更新 MCP URL 并重新授权。

**Named：**

- 固定域名和 Tunnel 身份。
- 同一 Owner、同一 Origin 的 Named 重启可以保留现有注册和未过期授权。
- Origin、Owner、Profile Incarnation 改变时旧授权必须失效。

证据：

- crates/webcodex-store/src/public_ingress.rs 的 prepare_public_ingress_entry、set_public_ingress_admission。
- src/cloudflare_ingress.rs 的 prepare、activate、stop。
- scripts/e2e_cloudflare_oauth.py 的 Quick Rotation / Fresh OAuth 场景。
- docs/CLOUDFLARE_CONNECTIONS.md 第 109–116 行。
- docs/MCP.md 第 89 行。

**结论：** Quick 重启作废授权是当前安全模型的预期行为，不应通过保留旧 Epoch 或跳过 Origin 检查来修复。长期连接应优先使用 Named；Quick 只用于短期试用和开发验证。

---

## 6. 外部 MCP Provider 互操作基线

### 6.1 当前 WebCodex Runner Provider 契约

配置类型位于 crates/webcodex-runner/src/webcodex_runner/config.rs：

- McpGatewayConfig
- McpGatewayProviderConfig

Provider 配置目前包括：

- id
- name
- executable
- args
- cwd
- env_from_env
- timeout_secs

当前没有远程 URL、HTTP Header、HTTP OAuth、传输类型或远程 Endpoint 字段。

crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs 使用 Command::new 启动本地子进程，调用 env_clear()，仅恢复显式映射的环境变量，并通过 STDIN/STDOUT 建立 JSON-RPC 通道。

这意味着当前配置只支持本地 STDIO Provider，不支持直接填写远程 MCP URL。

### 6.2 GitHub MCP：已发现的配置示例不一致

仓库现有示例：

- docs/RUNNER.md 第 371–388 行。
- docs/RUNNER.zh-CN.md 第 311–328 行。

示例使用 GITHUB_TOKEN，且 args 为空。

当前 GitHub 官方 MCP Server 文档给出的 PAT 配置使用 GITHUB_PERSONAL_ACCESS_TOKEN；原生二进制以 github-mcp-server stdio 启动。官方资料：

- https://github.com/github/github-mcp-server
- https://github.com/github/github-mcp-server/blob/main/README.md

因此，现有仓库示例与当前官方启动方式不一致，属于高优先级可修复问题。实际是否为当前连接失败的唯一原因，仍需根据用户安装的 GitHub MCP Server 版本、实际命令、Provider 状态和握手结果确认。

正确排查必须检查：

1. executable 是否指向真实、可执行的本机二进制。
2. args 是否包含当前 Server 版本所需的 stdio。
3. Runner 进程环境是否具有 Token 源变量。
4. env_from_env 是否映射了正确的环境变量名。
5. Provider 是否通过 initialize。
6. tools/list 是否成功。
7. tools/call 是否在正确 Schema 下成功。

不要把 PAT 明文写入仓库、命令历史或普通诊断输出。使用最小权限 Token。

### 6.3 Context7 MCP：传输差异和协议限制

Context7 官方提供两种主要连接方式：

- 远程 Streamable HTTP：https://mcp.context7.com/mcp，使用 Authorization Header。
- 本地 STDIO：npx -y @upstash/context7-mcp，可使用 CONTEXT7_API_KEY 环境变量。

官方资料：

- https://context7.com/docs/resources/developer
- https://context7.com/docs/resources/all-clients
- https://context7.com/docs/resources/troubleshooting

与当前 WebCodex 对照：

| Context7 方式 | 当前 WebCodex Provider |
|---|---|
| 本地 STDIO | 有基础支持，仍需实际验证 |
| 远程 Streamable HTTP | 当前配置结构不支持 |
| HTTP Authorization Header | 当前 Provider 配置无对应字段 |
| 本地 API Key 环境变量 | 可通过显式环境映射传入 |
| HTTP OAuth | 当前 Provider 无远程 OAuth Client |

此外，当前 Provider Gateway 存在明确的兼容约束：

- MCP_PROTOCOL_VERSION 固定为 2025-06-18。
- validate_initialize_result 要求响应版本精确相同，并要求 capabilities.tools、serverInfo.name、serverInfo.version。
- 只支持 tools/list 和 tools/call 的有限子集。
- tools/list 返回非空 nextCursor 时拒绝分页。
- 不提供端到端 progress/cancellation 转发。
- 单工具 description 默认上限 64 KiB，可配置到有限的更高上限；Server 仍有独立硬上限。
- Provider stderr 当前被读取后丢弃，不进入模型响应或审计记录。

关键源码：

- crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
- crates/webcodex-runner/src/webcodex_runner/config.rs
- crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs

**诊断结论必须分层：**

- 如果配置的是远程 Context7 URL，当前缺少 HTTP Provider 传输能力是直接的架构限制。
- 如果配置的是本地 STDIO，则需要检查可执行文件、Node/npm、PATH、HOME、CONTEXT7_API_KEY、协议版本、初始化响应和工具目录。
- 当前没有证据证明 Context7 的某个特定版本一定返回了不兼容的协议版本；必须取得真实握手证据后才能定根因。

### 6.4 Provider 健康状态不能被误读

docs/RUNNER.md 第 398 行说明：

- mcp_tool(action=list) 只表示路由是否可解析。
- mcp_tool(action=status) 是被动生命周期观察，不会启动、初始化或 ping Provider。
- healthy 只表示保留的子进程仍在运行，不代表端到端 MCP 健康。
- list / describe 才会与 Provider 交互。

因此，不能用单独的 status=healthy 宣称 GitHub/Context7 已连接。诊断必须至少覆盖 initialize、tools/list，并在允许的测试环境中完成只读 tools/call。

---

## 7. 持久化与任务模型

当前系统保留多个语义不同的持久化对象：

| 对象 | 语义 | 不应混同为 |
|---|---|---|
| Workflow Session | 一次有证据、可恢复的工作上下文 | 通用任务队列 |
| Job | 本地命令/执行操作的生命周期 | Agent 目标 |
| Goal | 长期目标、里程碑和计划 | 单次工具调用 |
| Agent Task | 委派给 Agent 的具体任务与尝试 | Workflow Session |
| Durable Agent | Agent 身份、通信和 Continuation | 普通进程 |
| Runner | 本机执行节点及其资源所有权 | 模型 Agent |

SQLite Store、Revision、Generation、Identity 和 Epoch fences 是当前核心可靠性资产。后续不能为了“统一数据模型”而丢失它们的领域语义。

Workflow Session 的实现包含有界持久化、缓存、恢复和写入竞争诊断。应在实测前保留现有设计，不得凭直觉换成无界内存历史或简单 JSON 文件。

---

## 8. 工程治理、测试与性能基线

### 8.1 工程治理

- 根 Cargo Workspace 有显式分层依赖策略。
- CI 覆盖多组 Rust、Runner 真实进程、前端、Desktop 和平台测试。
- MCP Provider 有 fake stdio fixture，覆盖初始化、工具目录、超时、进程退出、并发访问、配置替换和部分不支持协议。
- OAuth 有 Token Exchange、Refresh、Replay、Scope、Revocation 等测试。
- Cloudflare 有 Public Ingress、Generation、Epoch、Owner、Named/Quick 生命周期测试，以及本地 TLS Proxy + fake cloudflared E2E Harness。
- 文档维护规则位于 docs/MAINTENANCE.md。

### 8.2 仍需补齐的验证

本次没有发现足以证明以下场景已经完成真实验收的证据：

- Gemini Persistent Linking 的真实 Refresh Token 重复使用。
- Google/Gemini 客户端并发刷新、刷新响应丢失后的重试行为。
- GitHub 官方当前版本 MCP Server 的真实 STDIO 启动和工具调用。
- Context7 当前版本的 STDIO 和远程 HTTP 双路径。
- 真实 Cloudflare Quick/Named + Gemini/ChatGPT 的完整外网授权与重启。
- 大规模并发 Job、Agent Worker、SQLite 竞争和跨平台长时间运行。
- OS Sandbox 和网络出口隔离。

### 8.3 维护复杂度热点

本次静态统计发现多个较大的 Rust 生产模块。以下数字仅表示文件行数，不代表缺陷：

| 文件 | 行数 |
|---|---:|
| crates/webcodex-browser/src/cdp.rs | 5,833 |
| crates/webcodex-core/src/runner_protocol.rs | 5,465 |
| crates/webcodex-runner/src/webcodex_runner/ssh.rs | 5,262 |
| crates/webcodex-tool-contracts/src/tool_call/canonical_enum.rs | 4,108 |
| crates/webcodex-core/src/runner_operation.rs | 3,848 |
| crates/webcodex-workflow-session/src/store.rs | 3,811 |
| crates/webcodex-browser/src/supervisor.rs | 3,742 |
| crates/webcodex-computer/src/lib.rs | 3,735 |
| src/tool_runtime/coding_agent.rs | 3,672 |
| src/tool_runtime/read_files.rs | 3,470 |
| src/tool_runtime/jobs.rs | 3,192 |
| src/tool_runtime/skills.rs | 3,140 |

优先建立职责图、调用图、数据所有权和测试覆盖，再决定是否拆分。不得仅为了缩短文件而制造大量低价值模块。

### 8.4 Fork 发布身份遗留

当前源码仍有原始 WebCodex 的产品身份和发布地址，包括：

- Cargo Crate 名称与内部模块命名。
- npm SDK 包名。
- Desktop 产品名和 Bundle Identifier。
- GitHub Releases / 更新检查地址。
- Docker / GHCR 镜像默认地址。
- README、安装脚本和示例中的上游链接。

尤其 compose.yaml 默认镜像仍指向原始项目 GHCR；源码构建使用单独的 Compose 覆盖配置。独立发布前必须逐项治理，避免用户以为运行的是 Fork 构建，实际拉取上游镜像。

开发阶段不要求一次性重命名全部内部 Crate；先冻结产品身份，再做兼容和发布迁移。

---

## 9. 后续开发的不可破坏原则

1. Server 是身份、权限、工具治理和持久化状态的权威方。
2. Runner 是本地执行、进程和 Provider 生命周期的权威方。
3. MCP、ACP、Native Plugin 是不同协议，不得混用配置和权限语义。
4. ToolDefinition、Schema、效果标注、Session 证据和授权判断继续使用同一权威定义。
5. 旧 Refresh Token 的重放保护不得被全局关闭；Google 兼容性必须采用显式、按客户端隔离的策略。
6. Quick Tunnel 新一轮授权 Epoch 不得被静默复用；长期连接应使用稳定 Origin。
7. 外部 Provider 的凭据必须最小权限、显式映射、不可写入日志或模型可见错误。
8. 工具调用在发送后遇到连接中断时，必须保留 OutcomeUnknown；不得盲目自动重放。
9. 不把 Runner 的 Project 路径约束宣传成 OS Sandbox。
10. 不因 Agent 自主性需求而绕过既有权限、审核、验证和进程生命周期。
11. 没有压测证据不拆微服务；优先维持模块化单体和 Server/Runner 分离。
12. 任何架构迁移都必须有旧行为回归、数据迁移、失败恢复和回滚方案。

---

## 10. 权威源码与文档索引

### 架构与治理

- AGENTS.md
- docs/ARCHITECTURE.md
- docs/agent/architecture-decisions.md
- docs/MAINTENANCE.md
- docs/TESTING.md
- SECURITY.md
- workspace-boundaries.toml
- scripts/workspace_boundary_check.py

### OAuth / Gemini / Cloudflare

- docs/MCP.md
- docs/MCP.zh-CN.md
- docs/CLOUDFLARE_CONNECTIONS.md
- src/oauth_http/token.rs
- src/oauth_http/registration.rs
- src/oauth_http/tests/token.rs
- src/oauth_http/tests/registration.rs
- crates/webcodex-store/src/oauth.rs
- crates/webcodex-store/src/models.rs
- crates/webcodex-store/src/public_ingress.rs
- src/cloudflare_ingress.rs
- src/cloudflare_ingress/tests.rs
- scripts/e2e_cloudflare_oauth.py

### GitHub / Context7 / MCP Provider

- docs/RUNNER.md
- docs/RUNNER.zh-CN.md
- docs/PLUGINS.md
- crates/webcodex-runner/src/webcodex_runner/config.rs
- crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
- crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs

### 持久化与 Agent

- crates/webcodex-store/
- crates/webcodex-workflow-session/
- src/tool_runtime/jobs.rs
- src/tool_runtime/coding_agent.rs
- docs/SESSION_CONTINUITY.md
- docs/architecture/durable-agent-runtime.md
- docs/architecture/durable-agent-conversation.md
- docs/agent/session-model.md

---

## 11. 基线使用规则

所有后续开发 Agent 必须：

1. 先阅读本基线、目标架构设计书和 AGENTS.md。
2. 再读取所负责工作线的当前源码、Schema、测试与对应权威文档。
3. 把本文件中的事实重新对照当前分支核验；本文件不能代替源码阅读。
4. 明确区分复现结果、根因假设、修复设计和实际执行结果。
5. 一次只负责一个明确工作线，遵循依赖关系与验收门禁。
6. 不得擅自扩大到无关重构、依赖升级、发布配置变更或真实账户操作。
7. 未获授权不得修改凭据、真实 OAuth 授权、Cloudflare 账号、GitHub Token、Context7 API Key 或外部账户状态。
8. 完成后提交证据、测试命令、测试结果、未覆盖项和回滚方式。

本文的作用是固定共同认知和证据入口，不是永久不变的架构合同。每次完成重要阶段后，应通过审查更新基线或新增决策记录，保留历史 Commit 与变更理由。
