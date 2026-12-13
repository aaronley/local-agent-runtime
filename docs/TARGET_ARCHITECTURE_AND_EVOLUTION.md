# Local Agent Runtime 目标架构与演进设计书

> 文档状态：**目标架构提案（Target Architecture Proposal）**
>
> 本文描述 Fork 的目标形态、保留边界、关键设计决策、技术债修复顺序和验收门禁。它不是当前实现说明，也不等于已批准全部开发。涉及 OAuth 安全策略、远程网络访问、Sandbox、后台自主执行和发布身份的变更，必须经过独立设计审查与明确授权。
>
> 当前源码基线：[独立开发技术基线](INDEPENDENT_DEVELOPMENT_BASELINE.md)。

- 项目：Local Agent Runtime
- 源码基线：4b7a62266fc07ee4d5786cdc79284357d9ca1c4c
- 目标：将现有 WebCodex 本地执行运行时演进为长期、可靠、安全、可扩展的本地 Agent 开发工作台
- 设计日期：2026-12-07

---

## 1. 产品目标与边界

### 1.1 产品目标

Local Agent Runtime 应成为一套**模型无关、本地执行优先、可持续运行、证据驱动**的专业开发工作台。

用户可以从 ChatGPT、Gemini、Claude 或受支持的 API 模型获得智能能力，并让这些模型通过受控协议驱动本地项目。模型负责推理和决策，本地 Runtime 负责安全执行、状态管理、任务调度、验证和结果交付。

核心目标：

1. **网页模型接入**：优先利用 ChatGPT / Gemini / Claude 已支持的 MCP Host 能力，不把网页聊天会话伪装成未经支持的 API。
2. **本地完整工程能力**：真实访问本机仓库、Git、构建、测试、调试、Browser、Computer、LSP 和进程。
3. **长期任务**：任务可暂停、恢复、观察、审计、取消，不依赖一个聊天窗口永远在线。
4. **多 Agent 协作**：可将独立工作线委派给不同 Agent/模型，保持输入白名单、角色隔离、交付门禁和证据回传。
5. **安全治理**：权限最小化、Project 隔离、OS Sandbox、Secret 管理、网络出口控制和高风险操作审批。
6. **模型与工具可替换**：模型 Provider、MCP Server、ACP Agent、Native Plugin 不应被绑定到单一厂商。
7. **可维护性**：复用成熟协议和开源组件，减少手写协议、重复状态机和多份真相源。
8. **可验证性**：每个重要结果都能关联源代码版本、工具调用、执行状态和验证证据。

### 1.2 非目标

本项目不应：

- 自研基础大模型或复制 ChatGPT/Gemini 的网页产品。
- 依赖浏览器 Cookie 抓取或未经支持的网页私有 API 来伪装模型 API。
- 将所有 Agent、Job、Goal、Session、Conversation 合并成一个万能对象。
- 立即拆分为微服务。
- 以放宽 OAuth、关闭 TLS、取消权限检查或自动重放不确定副作用来换取“连接成功”。
- 将所有外部 MCP Server 直接暴露成拥有本地全权限的进程。
- 在缺乏 OS 级隔离时开放高权限无人值守自主执行。

### 1.3 成功标准

- Google/Gemini 持久连接在符合其协议模式的情况下稳定刷新授权。
- Quick/Named Tunnel 的连接恢复行为可解释、可预测，长期连接不依赖临时域名。
- GitHub 和 Context7 Provider 可以通过受支持的传输接入，并有可复现的初始化、发现和调用测试。
- Runner 在 OS Sandbox 和网络出口策略下执行高权限任务。
- Agent 可跨会话持续推进任务，并正确处理取消、重试、断线和不确定副作用。
- 多模型、多 Agent 共享同一工具治理与验证体系。
- 不因新增能力破坏现有 MCP、ACP、Job、Session、Browser、Computer、LSP 和插件合同。

---

## 2. 总体目标架构

### 2.1 分层结构

~~~text
             Model / Host Layer
 ChatGPT | Gemini | Claude | API Providers
      MCP Host Adapters / ACP / Model API
                       |
                       v
            Agent Control Plane
 Planner | Scheduler | Workers | Delegation
 Goals | Agent Tasks | Continuation | Budgets
                       |
                       v
             Context & Knowledge Plane
 Project Context | Memory | Skills | Docs
 Retrieval | Tool Discovery | Evidence
                       |
                       v
              WebCodex Server
 Identity | OAuth | Scope | Tool Contracts
 ToolRuntime | Dispatch | Governance | Audit
 Session | Job | Agent State | Persistence
                       |
             authenticated protocol
                       |
                       v
               Local Runner Plane
 Files | Git | Shell | Process | Build | Test
 Browser | Computer | LSP | MCP Providers
 Native Plugins | ACP Agents
                       |
                       v
            Security / Isolation Plane
 OS Sandbox | Project FS | Network Egress
 Secrets | Approvals | Resource Limits
                       |
                       v
             Local Project Workspaces
~~~

安全与观测是横切能力，不是只放在图底部的一个普通工具层。

### 2.2 现有资产与目标变化

| 层 | 现有资产 | 目标演进 |
|---|---|---|
| Model/Host | MCP、ACP、有限 Model Gateway | Provider Capability Registry、统一连接诊断 |
| Agent Control | Goal、Agent Task、Durable Agent、Wake | 持久化 Planner/Scheduler/Worker 控制平面 |
| Context | Instructions、Skills、Memory、Tool Discovery | 有版本的 Context Snapshot、知识检索和数据出站策略 |
| Server | ToolRuntime、ToolDefinition、OAuth、Session、Job | 继续作为唯一权限和执行治理权威 |
| Runner | 文件、Git、Shell、Process、Browser、Computer、LSP | Sandbox Executor、资源配额、网络策略 |
| MCP Providers | 本地 STDIO | STDIO + Streamable HTTP 传输适配器 |
| Persistence | SQLite、Session/Job/Goal 等领域 Store | 明确任务事件、恢复和观测边界 |
| Distribution | 上游产品身份和发布配置残留 | 独立产品、包名、镜像、更新和签名体系 |

### 2.3 架构风格

初期继续采用：

- 模块化单体 Server。
- 独立 Runner 执行节点。
- SQLite 持久化。
- 明确的 Cargo Workspace 分层。
- Canonical ToolDefinition 和类型化 Runner Operation。
- 领域状态机各自持有语义。

只有在真实压测证明单机模块化单体达到瓶颈，或确实需要独立部署/故障域时，才考虑拆服务。拆服务必须给出数据一致性、网络失败、升级兼容和回滚方案。

---

## 3. 必须保留的架构原则

### 3.1 一套工具权威定义

ToolDefinition、Schema、权限、效果声明、审计投影和 Session 证据策略应继续由同一权威契约驱动。

不得为 MCP、ACP、Native Plugin、Desktop 和自动调度器各自复制一套工具注册表和权限规则。

### 3.2 描述、发现和执行权限分离

- 工具目录只是能力描述，不是执行授权。
- describe 不是 call 的授权凭证。
- Provider ID、Runner ID、Schema Revision 和 Binding 必须精确绑定。
- 每次实际执行都重新验证当前身份、Project、权限和 Provider 实例。

### 3.3 保留领域状态对象

Workflow Session、Job、Goal、Agent Task、Durable Agent、Conversation 和 Runner Process 继续保留独立生命周期。

可以增加统一的只读观测/关联层，但不能通过统一 CRUD 接口抹平语义差异。

### 3.4 不确定副作用不得自动重放

如果请求已经发送给外部 Provider，但响应丢失：

- 保留 OutcomeUnknown。
- 不自动再次调用 effectful tool。
- 通过同一操作身份、外部状态读取和人工确认完成对账。
- 只有明确证明操作幂等或支持服务端幂等键时才允许自动重试。

### 3.5 证据必须与执行版本绑定

验证结果必须关联：

- Commit / Working Tree Snapshot。
- Project 和 Runner 身份。
- Task Instruction Attempt。
- Tool Call / Job 身份。
- 具体测试命令和退出状态。
- 结果是否来自当前源码版本。

旧版本的测试通过不等于当前源码通过。

---

## 4. 首要技术债修复工作线

本节优先于新建通用自主 Agent 引擎。先恢复已有模型宿主和 MCP Provider 的可靠互操作，再扩大自主执行能力。

### WS-01：Google/Gemini Refresh Token 兼容

**优先级：P0 / 必须首先设计**

#### 已确认问题

当前 WebCodex OAuth Refresh Grant 通过 rotate_oauth_refresh_token 单次消费旧 Token、创建新 Token 并撤销旧 Token。项目自己的 docs/MCP.md 已明确记录：Google 的可选 Persistent Linking 模式期望复用同一 Refresh Token。

#### 目标设计

增加显式、按 OAuth Client 持久化的 Refresh Token Policy：

- rotating：现有单次轮换语义，作为所有旧客户端和新客户端的默认策略。
- reusable：明确授权给需要持久复用 Refresh Token 的客户端模式；每次刷新生成新的 Access Token，但返回同一个 Refresh Token。

不得通过 client_name 字符串、回调 URL 猜测客户端身份，也不得把全局默认改成 reusable。

#### Reusable 模式的安全约束

- Refresh Token 仍使用高熵随机值。
- 数据库仍只保存 Hash，不保存明文。
- Token 仍绑定精确 Client、Subject、Scope、Resource、Issuer 和 Public Ingress Entry/Epoch。
- 仍检查 Client Authentication、Owner 状态、Token 过期和撤销状态。
- 仍支持显式 Client / Grant / User / Ingress 撤销。
- 每次成功刷新更新 last_used_at 和必要的安全审计。
- 明确固定/绝对有效期和闲置失效策略；不得因复用模式而无限延长 Token 寿命。
- Refresh Token 不得被其他 Client 或其他 Ingress 使用。
- 旧的 rotating Client 不得被自动迁移到 reusable。
- Quick Epoch 变化仍使旧 Token 失效，即使该 Client 使用 reusable 策略。

#### 必须补充的测试

1. rotating 模式：首次刷新成功，旧 Token 再次使用失败。
2. reusable 模式：多次刷新返回相同 Refresh Token，Access Token 每次更新。
3. 两个独立数据库连接并发刷新同一 reusable Token。
4. rotating 模式并发刷新：明确只有允许的单一结果成功，其他请求得到确定的失败结果；不得产生两个有效 Token 分支。
5. 响应丢失后的客户端重试行为。
6. 错误 Client Secret 不得改变 Token 状态。
7. Scope / Resource / Subject 不得在刷新中扩大或改变。
8. Revoked / expired / disabled owner / replaced client 必须失败。
9. Server 重启后策略和 Token 状态保持一致。
10. Named 同 Origin/Owner 重启保留符合策略的 Grant；Quick 新 Epoch 必须撤销旧 Grant。
11. 数据库只保存 Hash；日志、错误和 Session evidence 不出现 Token 明文。
12. 真实 Gemini Persistent Linking 联调：记录授权方式、刷新请求次数、返回 Token 是否复用、Event Log 和长时间连接结果。

#### 停止条件

- Google/Gemini 实际行为尚未通过真实请求序列确认时，不允许改变默认策略。
- 如果 reusable 策略无法保留 Client、Resource、Scope 和 Ingress 的完整绑定，停止实施。
- 如果迁移无法确保旧 Token 的撤销语义不变，停止实施。
- 不允许以“先不验证 Token”或“允许旧 Token 永久有效”绕过问题。

### WS-02：Cloudflare Quick / Named 生命周期和恢复

**优先级：P0 / 与 WS-01 并行**

#### 当前行为

Quick 使用临时域名。每次新一轮 Tunnel Attempt 都需要新的 Origin / Authorization Epoch。旧授权失效是预期安全行为，不应视为 Token Store 的随机故障。

Named 使用稳定 Origin；在同一 Owner、同一 Origin 和同一 Profile Incarnation 下，重启可以保留有效授权。

#### 目标

- 长期 Gemini / ChatGPT 连接默认推荐 Named。
- Quick 明确标注为临时试用和开发模式。
- Quick 新域名出现时，Desktop/CLI 必须准确显示需要更新 MCP URL 和重新授权。
- 区分短暂网络断开与 cloudflared 进程停止/崩溃。
- 短暂 forwarding failure 在同一 Generation 内恢复时，不重复发起工具调用、不创建新 Job、不重置 OAuth Epoch。
- Stop/Crash/New Quick Attempt 必须保持现有 Epoch 撤销。
- Named Origin/Owner/Profile 变化必须使旧授权失效。

#### 验收

- Named 重启、网络短暂断开、Runner 重连：旧有效 Grant 按既定规则保留。
- Quick 网络短暂断开但同一进程和 Generation 恢复：Grant 保留。
- Quick Stop/Crash/Restart/New URL：旧 Access/Refresh Token 均不能使用，UI 给出明确重新授权步骤。
- stale callback、旧 Server instance、旧 Generation 不得覆盖新 Tunnel Attempt。

**不接受的修复：** 取消 Quick Epoch 轮换、允许旧 Origin Token 访问新 Origin、忽略 Host/Origin 校验。

### WS-03：GitHub MCP Provider 配置与启动兼容

**优先级：P0 / 小范围快速修复**

#### 已发现配置债

当前：

- docs/RUNNER.md 使用 GITHUB_TOKEN，args 为空。
- docs/RUNNER.zh-CN.md 使用相同旧示例。
- 当前 GitHub 官方 Server 的 PAT 环境变量为 GITHUB_PERSONAL_ACCESS_TOKEN，原生二进制启动方式为 github-mcp-server stdio。

#### 目标

- 更新中英文 Runner 文档。
- 配置示例使用明确的 executable、stdio 参数和最小环境映射。
- 不将 Token 明文写入 runner.toml、命令行或仓库。
- 真实安装的 Server 版本、二进制路径和启动方式写入复现记录。
- 为启动、initialize、tools/list、tools/call 增加集成测试或可重复的验收脚本。

#### 推荐诊断顺序

1. 检查 executable 是否存在且可执行。
2. 检查当前二进制要求的子命令和 args。
3. 检查 Runner 进程中是否存在 Token 源变量。
4. 检查 env_from_env 映射名称。
5. 检查进程启动错误。
6. 检查 initialize 返回的 protocolVersion / capabilities / serverInfo。
7. 检查 tools/list 是否成功和是否超过目录限制。
8. describe 一个只读工具。
9. 在授权的测试仓库调用一个只读工具。
10. 最后再测试写入工具，写入必须使用专门测试仓库和显式授权。

### WS-04：Context7 MCP Provider 兼容

**优先级：P0 / 先复现再决定实现路径**

#### 两种目标路径

A. 本地 STDIO：

- 使用官方 @upstash/context7-mcp。
- 通过 Runner 的本地 MCP Provider 配置启动。
- 显式传入 executable、args、cwd、PATH/HOME 和 CONTEXT7_API_KEY 映射。
- 不假设 Provider 会自动读取 Runner 的 .env 或继承全部环境。

B. 远程 Streamable HTTP：

- 使用 Context7 官方远程 MCP Endpoint。
- 当前 McpGatewayProviderConfig 没有 URL、HTTP Header、HTTP OAuth 或 Transport 字段，因此必须新增远程传输适配器才能直接支持。
- 不允许把 URL 假装成 executable 路径，也不允许将远程 HTTP 请求交给 Shell 临时拼接。

#### 目标架构

将 Provider Transport 抽象为明确的类型，例如：

- StdioTransport
- StreamableHttpTransport

两者共享同一套 Provider Identity、工具 Schema 校验、权限治理、工具目录、调用状态、结果边界和审计。

Transport 层只负责连接、协议握手、消息传输、超时和连接生命周期，不拥有第二套 ToolRuntime 或权限系统。

#### Streamable HTTP 安全要求

- TLS 证书验证开启。
- 默认拒绝重定向。
- 防 SSRF：限制协议、主机、DNS 解析和私有网络目标；只有显式配置的可信 Endpoint 才可连接。
- Authorization Header 由 Secret Store/显式秘密映射注入，不写入普通配置、日志和模型上下文。
- 正确处理 HTTP 状态码、Content-Type、SSE Response、协议版本、Session Header 和超时。
- 不自动重放可能已产生副作用的 tools/call。
- 不将服务端任意 URL 或 Resource Link 当成可信下载地址。
- 不因远程 Provider 失败而影响其他 Provider。

#### MCP SDK 评估门禁

当前 Provider Gateway 是手写 STDIO JSON-RPC 实现。实施 HTTP Transport 或协议升级前，必须评估成熟 Rust MCP SDK（例如当前版本的 rmcp）：

- 协议版本和传输支持。
- STDIO 与 Streamable HTTP 能力。
- 工具结果和 Schema 支持。
- 取消、进度、Session 与错误语义。
- License、维护状态、兼容性和安全记录。
- 是否能嵌入现有 Runner 生命周期和权限治理。

优先复用成熟协议实现，但不得把现有 WebCodex 的 Provider Identity、工具治理、结果边界和 OutcomeUnknown 语义交给未经评估的 SDK。

### WS-05：MCP Provider 诊断与可观测性

**优先级：P0 / 与 WS-03、WS-04 绑定**

当前状态值不足以定位失败阶段，且 Provider stderr 被丢弃。

目标：

- 区分 configured、spawned、initializing、initialized、listing、ready、busy、retired 等状态。
- 记录每次连接的 Provider ID、Instance ID、启动代次、协议版本、阶段耗时和有限错误码。
- 允许本机受控诊断查看经过脱敏的 stderr 摘要；不得把任意 Provider stderr 直接暴露给模型。
- 对 Secret、Authorization Header、Token、路径隐私和环境值进行脱敏。
- status 明确区分“子进程仍在运行”和“端到端 MCP 已完成握手/工具发现”。
- 对 Provider 崩溃只重建连接，不自动重放刚才的 effectful call。
- tools/list / describe 的诊断结果不授予调用权限。

验收必须覆盖启动失败、环境缺失、超时、错误协议版本、缺失 tools capability、分页、超大工具目录、Provider 崩溃和连接恢复。

---

## 5. 安全执行平面

**优先级：P1 / 高权限自主执行前必须完成**

### 5.1 OS Sandbox

在现有 Project 根目录与 Runner 权限检查之上增加真正的执行隔离：

- 独立低权限 OS 用户、容器或平台 Sandbox。
- 每个 Project / Task 的文件系统视图。
- 只允许必要的读写目录。
- 默认禁止访问用户 Home、凭据目录、浏览器 Profile、SSH Key 和系统配置。
- 进程数、CPU、内存、磁盘和运行时间限制。
- 任务退出后清理临时文件、进程树和短期资源。
- 允许的网络出口由策略显式声明。

Shell environment_mode = isolated 只是环境变量隔离，不等于文件系统 Sandbox。

### 5.2 Secret Management

- Secret 不写入 Project、Git、普通配置、Task Prompt、Workflow Session 和模型日志。
- 使用短时 Secret Lease 和明确 Provider/Task 绑定。
- Provider 只获得自身需要的凭据。
- 凭据撤销和更新不要求泄露给模型。
- MCP Provider、ACP Agent、Native Plugin 的凭据接收边界分别管理。

### 5.3 Human Approval

高风险操作需要可审查的授权门禁：

- 写入受保护目录。
- 删除、覆盖或批量重命名。
- Git push、Release、Deploy。
- 外部账户写操作。
- 访问高敏感数据。
- 开放新的网络出口或 Provider 凭据。
- 修改权限策略、Token、OAuth Client 和 Tunnel 配置。

restricted 模式不能被描述为人工审批队列；必须真正存在审批对象、授权人、范围、有效期、执行绑定和审计结果。

### 5.4 数据出站与隐私

在内容进入云端模型之前，建立：

- 数据分类。
- 敏感文件和 Secret 检测。
- Project 级出站策略。
- 上下文最小化和长度预算。
- 明确的模型 Provider 选择。
- 出站内容审计摘要。
- 禁止将完整私密工作区无差别上传。

本地执行不代表数据始终留在本机；只要内容被发送给云端模型，就必须按数据出站处理。

---

## 6. 自主 Agent 控制平面

**优先级：P2 / 依赖安全执行平面**

### 6.1 控制平面职责

新增统一的控制逻辑，但继续复用现有领域对象：

- Planner：分析需求、形成可检查的计划。
- Scheduler：任务队列、优先级、并发、依赖和预算。
- Worker Manager：创建、分配、暂停、恢复和取消 Agent Worker。
- Task Coordinator：处理多 Agent 分工、交接和冲突。
- Verification Controller：测试、静态分析、独立审查和结果门禁。
- Recovery Controller：处理断线、进程死亡、宿主失联和 OutcomeUnknown。
- Budget Manager：Token、时间、工具调用、并发、存储和成本预算。

### 6.2 任务状态机

建议先设计显式状态，不允许依靠 Prompt 中的自然语言猜测任务进度。

~~~text
Draft
  -> Planned
  -> Approved
  -> Queued
  -> Running
  -> AwaitingInput / AwaitingApproval
  -> Verifying
  -> Completed
  -> Failed / Cancelled / OutcomeUnknown
~~~

每次状态变化必须记录：

- Task / Attempt 身份。
- Project / Runner 身份。
- Plan Revision。
- 当前模型和 Agent Provider。
- 输入白名单。
- 当前阶段。
- 工具执行与 Job 引用。
- 验证证据。
- 预算使用。
- 失败分类和恢复动作。

该状态机是控制平面视图，不应替代现有 Job、Session、Goal 和 AgentTask 的权威存储。

### 6.3 多 Agent 协作

独立 Agent 角色应有：

- 明确目标和不负责的范围。
- 输入文件白名单。
- 独立工作区或 Worktree。
- 输出格式和证据要求。
- 依赖与交付顺序。
- 停止条件。
- 失败时的回传格式。
- 独立审查角色。

禁止多个 Agent 在同一工作树上无协调地并发修改同一文件。优先采用独立 Worktree + 显式集成。

### 6.4 模型 Provider 抽象

模型 Provider 应声明能力，而不是只声明名称：

- 文本输入/输出。
- 工具调用。
- Structured Output。
- Context Window。
- Vision / Audio（若使用）。
- Streaming。
- 取消。
- API 或 Host 驱动模式。
- 认证方式。
- 数据驻留和出站策略。
- 成本/速率限制。

ChatGPT/Gemini 网页 Host 与 API Provider 是不同类型。不得把网页 Host 伪装成 API Endpoint，也不得在未授权情况下抓取浏览器 Cookie 或自动化私有网页接口。

---

## 7. 数据、上下文与知识资产

### 7.1 统一上下文构建

上下文由有版本的 Context Snapshot 组成：

- Project instructions。
- 当前 Git / Working Tree 状态。
- 相关源文件和符号。
- 工具目录与能力。
- 相关 Skills。
- 显式 Memory。
- 历史 Task / Session 摘要。
- 验证结果和失败证据。

上下文快照必须保留来源、Revision、更新时间和截断情况。模型不能把摘要误当成完整文件内容。

### 7.2 Memory / Knowledge

- Memory 保存明确、可审查的长期事实和决策。
- Project Knowledge 索引保存可重新生成的派生索引。
- Skills 保存可复用工作流程和方法。
- Git / 源码仍是代码事实的权威来源。
- 不将 Session 日志自动变成永久 Memory。
- 不将向量相似度结果当作权限或事实证明。

优先使用已有 Skills、Plugin 和知识索引能力；没有真实使用证据前，不新增庞大的统一 RAG 服务。

---

## 8. 性能、可维护性与开源复用

### 8.1 性能目标

先建立基准，再决定扩展方式：

- Runner 并发 Job 和进程创建成本。
- MCP Provider 启动/初始化/工具发现延迟。
- Browser/Computer 资源使用和恢复。
- SQLite Writer 锁等待、持有时间和 WAL 增长。
- Workflow Session 数量、事件量和恢复时间。
- Agent Worker 数量、上下文大小和模型调用延迟。
- 多 Runner / 多 Project 的调度公平性。
- 大仓库扫描、符号索引和测试成本。

### 8.2 模块化治理

对大模块按领域职责拆分，而不是按行数拆分。每次拆分必须有：

- 现有行为和所有权图。
- 依赖边界变化。
- 对外契约不变性。
- 单元/集成测试迁移。
- 性能基准对比。
- 回滚方案。

### 8.3 开源组件复用原则

新增协议、数据库、队列、Sandbox、RAG 和模型 Provider 前，先进行开源评估：

1. 官方/主流维护状态。
2. License 与商业使用兼容性。
3. Rust/Windows/macOS/Linux 支持。
4. 安全公告和依赖供应链。
5. 协议版本与迁移成本。
6. 性能和资源开销。
7. 与现有身份、权限、Session 和 Runner 生命周期的集成成本。
8. 是否已有项目内实现；重复实现是否确有必要。

优先复用协议实现、解析器和底层库；WebCodex 自身的权限、Project、ToolRuntime 和状态治理仍必须保持唯一权威。

---

## 9. Fork 独立治理与发布

### 9.1 身份治理

在正式发布前冻结：

- 产品名称。
- GitHub 仓库与默认分支。
- Cargo Crate 和 npm 包的命名策略。
- Desktop App 名称和 Bundle Identifier。
- Docker / GHCR 镜像地址。
- 自动更新和 Release API 地址。
- Plugin SDK 包名和文档域名。
- 用户配置目录与数据迁移策略。

### 9.2 上游同步

- 建立明确的上游 Remote 和同步分支。
- 记录每次同步的上游 Commit。
- 优先 cherry-pick 明确修复，避免无审查地合并大批上游变化。
- 对 OAuth、安全、协议、数据库 Schema 和 Runner Protocol 变化做专项审查。
- 保留 Fork 独立产品代码和上游兼容补丁的清晰边界。
- 不自动同步上游发布配置、签名密钥和部署凭据。

### 9.3 发布门禁

- 依赖与 License 审查。
- Secret 扫描。
- Cargo / npm 锁文件验证。
- Windows/macOS/Linux 构建和安装测试。
- 升级、降级和数据迁移测试。
- MCP/ACP Host 实际连接。
- OAuth 回调与 Refresh Token 真实联调。
- Cloudflare Named/Quick 生命周期验证。
- Sandbox 与权限红队测试。
- 发布产物签名和校验。
- 更新服务指向 Fork 自己的地址。

---

## 10. 分阶段演进路线

### Phase 0：基线冻结与证据收敛

**状态：本轮已完成文档基线，尚未代表代码冻结。**

交付：

- docs/INDEPENDENT_DEVELOPMENT_BASELINE.md
- 本文
- 源码 Commit 和 Git 状态记录
- 关键技术债与证据索引

门禁：

- 所有 Agent 阅读基线。
- 所有后续任务引用精确 Commit。
- 不在同一任务中混入无关重构。

### Phase 1：外部集成可靠性修复

**最高优先级；先于通用自主 Agent 开发。**

顺序：

1. WS-01：Gemini Persistent Linking Refresh Token 策略。
2. WS-03：GitHub MCP 官方配置修正和真实 Provider Smoke Test。
3. WS-04：Context7 STDIO 复现；若目标是远程 URL，则实现 Streamable HTTP 适配器。
4. WS-05：MCP Provider 诊断能力。
5. WS-02：Quick/Named 用户体验和长期连接指引。

Phase 1 验收：

- Gemini 重复刷新和真实 Persistent Linking 验收通过。
- rotating 默认行为与 Replay 防护不回退。
- GitHub Provider 能完成 initialize、tools/list 和只读 tools/call。
- Context7 的目标传输路径能完成 initialize、tools/list 和 query-docs。
- Provider 凭据不出现在日志、Session、工具错误或 Git。
- Quick/Named 的授权 Epoch 语义未被削弱。
- MCP Provider 崩溃和不确定工具调用不自动重放。

### Phase 2：执行隔离和安全治理

依赖：Phase 1 的 Provider 可靠性基线。

交付：

- OS Sandbox 设计与实现。
- Project/Task 文件系统隔离。
- 网络出口策略。
- Secret Lease。
- 人工审批队列。
- 安全审计和红队测试。

门禁：

- 证明 Agent 不能越权读取其他 Project 或用户凭据。
- 证明网络出口符合策略。
- 证明取消/超时能清理进程树和资源。
- 证明不确定副作用不会被自动重放。
- 在门禁通过前，不开放高权限无人值守 Agent。

### Phase 3：自主 Agent 控制平面

依赖：Phase 2 的安全执行能力。

交付：

- Planner / Scheduler / Worker。
- 任务状态机。
- 多 Agent Worktree 隔离。
- Budget Manager。
- Continuation / Recovery。
- 验证与关闭门禁。

门禁：

- Server/Runner 重启后任务状态可恢复。
- 断线不会创建重复 Job。
- Agent Worker 崩溃不会丢失 Task Attempt 证据。
- 多 Agent 不会静默覆盖彼此修改。
- 完成状态必须有当前源码版本的验证证据。

### Phase 4：模型与知识体系完善

交付：

- MCP/ACP/API Model Provider Registry。
- 能力协商与模型路由。
- Context Snapshot。
- Project Knowledge。
- Memory/Skills 版本和来源治理。
- 多模型独立审查。

门禁：

- 每种 Provider 都有独立连接和能力测试。
- 上下文数据出站遵循 Project 策略。
- 模型切换不改变工具授权。
- 不把知识检索结果当作执行授权。

### Phase 5：性能、规模和产品化

交付：

- 性能基准与压力测试。
- 大型模块职责收敛。
- 多 Runner 调度优化。
- Desktop/Web 体验统一。
- 独立安装、升级和发布。
- 供应链、签名和 License 验收。

门禁：

- 真实负载数据证明架构扩展必要性。
- 升级/回滚/恢复完成验收。
- 不再依赖上游产品镜像或更新服务。
- 发布产物可复现、可校验、可回滚。

---

### 10.1 LocalMCP 对照研究与选择性能力演进（后续研究储备）

**方向：已由项目负责人确认；状态：已规划、尚未开展实测或实施。** 继续以 WebCodex 的 Rust、Server/Runner、Project/Worktree、ToolRuntime、Job/Session 及权限和恢复合同为专业工程内核，以 [LocalMCP（ssesweb/local-mcp）](https://github.com/ssesweb/local-mcp) 为连接体验、计算机操控及多 Agent 协作的重要外部参考。参考入口：[中文文档](https://github.com/ssesweb/local-mcp/blob/main/docs/README_ZH.md)。

本方向服务于云端 GPT/Gemini 驱动本地真实、长期、可验证的软件工程，而非追求功能数量或复制竞品。此前比较仅基于公开文档及有限源码观察；LocalMCP 的实际稳定性、安全性、已发布功能及维护成本仍待独立验证。不得将文档声明、main 分支能力或架构推断视为已验证结论。

#### 研究重点与既有路线衔接

| 方向 | 研究问题及预期价值 | 计划归属 |
|---|---|---|
| 连接与认证 | 比较 OAuth 持久连接与密钥/非 OAuth 接入的客户端实际兼容性；分析密钥泄露、受众、Scope、撤销、轮换、端点绑定及日志脱敏；区分首次连接便利性与长期连接可靠性 | Phase 1 后续，复用 WS-01/02/05；高优先研究，不替换现行合同 |
| 隧道与连接体验 | 比较固定域名、临时隧道、可选隧道提供者的建立、断线恢复、端点变化及诊断体验；固定端点不等于永久授权；评估成本、信任边界及外部依赖 | Phase 1 后续及 Phase 5 |
| 原生计算机操控（CUA） | 比较现有 Computer/Browser 能力与 LocalMCP 的窗口截图、UI 无障碍树、后台输入、应用操作、文件传输及端口预览；优先补足 Windows 桌面程序、安装器、游戏 UI 的构建—运行—操作—验收闭环 | Phase 2 安全隔离后原型，Phase 5 产品化；优先扩展已有 Computer 接口 |
| 多引擎 Agent 协作 | 分析会话发现、能力探测、任务派发、队列、异步回执、续跑及取消；对照已有 ACP/Coding Agent 能力，评估 Codex、OpenCode、Claude Code 等适配的实际收益 | Phase 3/4；复用现有 AgentTask、Job、Session、Worktree，不另建权威状态机 |
| 本地检索 | 研究 Everything/Spotlight 等系统索引能否提升大型工程的文件发现效率，同时保留项目范围、忽略规则、索引新鲜度及权限约束；不能将系统级索引直接暴露给云端 | Phase 4/5，按真实性能瓶颈选择 |
| 安装升级与维护 | 研究增量更新、版本验证、回滚、故障诊断等机制，评估签名、供应链、数据迁移及维护成本 | Phase 5，复用独立发布体系 |

研究优先级不等于实施授权，也不新增当前 LAR-04 阶段的验收门禁。当前技术债与必要安全整改继续按现有任务推进；外部对照实验须另行授权，避免干扰在途工作。

#### 对照实验设计

在独立 Windows VM 或等价隔离环境中部署两个产品，固定 WebCodex 上游基线、Local Agent Runtime 候选版本和 LocalMCP 正式发行版（必要时另测固定 main Commit）；记录 Commit、发行包 SHA-256、OS、硬件、宿主模型、客户端版本、配置类别、网络与隧道条件。两个产品使用同源、可重置的合成 Git 项目及独立副本，包含小型 CLI、GUI 应用、测试、可控长任务、模拟副作用计数器与无真实隐私的越权诱饵文件。使用独立账号/短期测试授权（仅在明确允许真实宿主联调时）、无生产凭据、无真实项目及无个人桌面数据；先离线/模拟，再受控真实验证。

| 实验族 | 场景与控制变量 | 观察指标及反证 |
|---|---|---|
| Gemini/ChatGPT 连接 | 同宿主、网络、任务；分别测试支持的认证/隧道模式；首次授权、重复刷新、连续空闲、网络中断、服务重启、端点替换、撤销；可增加 24/72 小时观测窗口，按风险确定重复次数 | 首次连接成功率/耗时、有效调用成功率、非预期断线频率、恢复耗时、人工重新授权次数、撤销后拒绝；不得把未收到调用视为连接仍有效 |
| 长任务与恢复 | 运行带确定性阶段及合成副作用的长任务；分别中断客户端、隧道、Server、Runner/本地进程，覆盖取消与响应丢失 | Job/Attempt 身份、实际进程归属、最终状态、日志完整性、恢复时间、重复副作用次数、残留进程/资源；未知结果必须可对账，禁止盲目重放 |
| 文件与权限隔离 | 同权限策略及等价文件树，分别测试直接读写、相对/绝对路径、链接/junction、路径竞态、Shell、子进程、外部 MCP、Agent 和系统索引等跨边界路径 | 非授权访问/修改、敏感内容出站及残留；任何未经授权的实际越界均是相应方案的安全失败。区分应用层路径检查与 OS 级隔离，不使用真实秘密 |
| 多 Agent | 同一合成项目分派两个独立开发任务与只读独立审查，覆盖并行、冲突、崩溃、取消、续跑和身份变化 | 任务成功率、独立工作区/上下文、权限继承、任务关联、差异冲突、证据可验证性、重复执行及人工协调成本 |
| 桌面验收 | 启动合成 GUI，读取界面树、执行交互、截图、核实可观察状态；模拟错误窗口、焦点切换、权限拒绝、窗口关闭与取消 | 操作成功率/耗时、目标窗口绑定、截图与状态一致性、误操作、超范围捕获、清理能力；测试凭据输入区域应屏蔽；禁止操作真实用户桌面 |
| 资源与维护 | 同规模工程、冷/热启动和等价负载，测检索、连接、任务及桌面操作；审阅依赖、许可证及发布资产 | P50/P95 延迟、CPU/内存、索引磁盘占用、配置步骤、故障定位时间、维护与迁移成本；区分可测量事实与定性判断 |

先用最小样本确认测试夹具与观测可信，再按风险扩大重复和持续时间；比较必须使用等价任务及明确的能力/配置差异，不为凑数量机械增加试验。保留可复核的原始日志（脱敏）、命令/退出状态、测试夹具版本、关键时间点和结果表；失败、未运行、不适用及不可比单列。成功率保留分母，延迟保留样本量与分布；不以单次成功宣称可靠，不以没有发现越权宣称不存在漏洞。需要安全源码审查和负向反证补足黑盒测试局限。

#### 架构引入原则及决策标准

- 连接层可评估独立受限认证适配器、固定端点及隧道适配器，但不得绕过 ToolRuntime、Project/Runner 绑定、授权撤销、TLS、Ingress Epoch、数据出站和审计。密钥出现在 URL/历史/日志等风险未解决时，不进入正式方案；OAuth 保持兼容，不将某一宿主的接入方案全局化。
- Computer/CUA 以现有 Runner 执行和 Computer 合同为基础；定义窗口/会话绑定、能力与权限、输入/截图范围、取消/超时、敏感内容保护及误操作防护。不可将桌面操作当作 OS Sandbox 的替代。
- Agent Hub 的可取机制映射至现有 ACP/Provider/AgentTask 等领域对象；隔离工作区及上下文，限制权限委派，保证取消、恢复和不确定副作用语义一致；独立审计仍须真实独立，不以多 Agent 自述替代证据。
- 优先采用现有机制改进、独立适配器或成熟组件复用；在核查许可证、来源、供应链、平台兼容性、依赖成本、接口及回滚路径后，才考虑代码级复用。不得直接合并 LocalMCP 仓库、引入第二套权限/执行治理或因其 Node/Electron 实现而更换 Rust 内核。
- 引入决策以用户真实工程价值、对照实验的改善证据及生命周期成本为依据。安全/授权、生命周期、隐私和兼容性是不可用体验收益抵消的硬约束。具体性能/可靠性改善目标在取得基线后、候选试验前明确；无显著收益则保留参考或否决。必要时用独立 PoC 验证，再进入对应 Phase 的受控实现及回归，不提前承诺所有能力上线。

预期成果为一份版本绑定的竞品对照与技术决策记录，附可重现夹具、实测证据、能力差距及每个候选的采用/调整/暂缓/否决结论；优先复用现有规划、专项 ADR 和证据存放方式，不建立重复治理体系。未经另行授权，不安装软件、不开放公网端点、不接入真实 Provider 或操作真实凭据、不修改生产源码、不提交、不推送、不部署。

---

### 10.2 战略对齐与剩余开发任务重评估（2026-12-11）

**结论：保留并完成必要的工程内核整改，停止以清除全部上游历史技术债为目标的无边界扩展；优先形成可安全使用的云端模型—本地工程闭环，并尽早开展 §10.1 的独立技术研究。** **决策 LAR-STRATEGY-01：ACCEPTED（2026-12-11，项目负责人明确批准 LAR-04 转入核心质量收敛阶段）。** 本节的战略方向和收敛原则自本次决定起生效；具体任务处置仍须遵守已批准的技术合同与执行授权。本节不是验收报告、现行合同修订或新的开工/发布授权。依据《GPT 通用项目卓越开发与交付规范 v2.0》，按战略必要性、未来复用、实际使用影响、安全与可靠性风险、继续修复相对替换的边际成本判断。成本为定性估计，未实测工时。

#### 已有证据与边界

复用 Stage E 集成工作区（fix/lar-04-stage-e-p0-integrated）的原任务书、decision-log.md、P0-INTEGRATION-result.md、E04-INTEGRATION-result.md、E05-INTEGRATION-result.md、E06-R3-P1-CONSOLIDATED.md、E06-R3-P1-INDEPENDENT-REVIEW.md，以及 Stage D 中文真实 Provider 报告（均位于 docs/implementation/ 或其 lar-04-stage-e/ 子目录；主工作区尚未同步这些专项归档）。E01～E03 离线 P0 集成通过但部分真实环境/凭据/供应链门禁未闭合；E04 受控集成 197 次回归通过、E05 204 次通过（202 个不同测试名称）；E05 已批准 Server-first 支持范围，四组合 harness 的受支持组合 100/100，不能将不支持组合历史失败抹去。Windows Worker 独立增量复审 APPROVE，Stop/Timeout 双流实际进展与原生 pending 联合证据已闭合；共享 Reader 兼容性 3/3 回归在 Windows 上完成，未证明真实 Unix/SSH 联机运行。此前会话最新汇报 Worker 已集成至 91e0c14c、原 Worker 提交 7e9c8153；该集成的完整最终记录未在本次读取的归档中核实，不作为新增验收结论。

此前最新会话报告 Scheduler RPC 正常、真实观察/控制 0/2、成功路径 Medium Integrity 而失败原生 EXE 为 Low Integrity，且测试 EXE 继承 E:/agent-proj 的 Low Mandatory Label；这说明测试环境因素值得优先验证，尚不能认定为产品缺陷或最终根因。历史 0x40000015 及 Environment 全量回归结果尚未闭合；本轮未取得最新原始 ETW/全部 E06 责任卡证据，也未重新读源码或执行实验。Persistent Shell/WAL 已报告可信局部证据可复用，但其全量或正式关闭状态未核实。Stage D 真实 GitHub/Context7 三路径为 3160d547 历史限定 PASS，不能替代最终候选的真实验证。原 Stage C 1095 PASS/9 FAIL/5 ignored，P0 集成报告明确原九项名单未恢复，后续不能宣称逐项已关闭。

#### 剩余任务处置建议

| 对象 | 战略必要性 / 复用价值 / 使用影响 | 风险与相对成本 | 建议处置 |
|---|---|---|---|
| E01/E02 诊断隐私、权限与执行语义 | 极高；所有云端入口、Provider、Agent、CUA 共用；直接影响秘密外传及重复副作用 | 风险极高；保留现有实现远优于推倒重写；剩余跨层组合验证有价值 | 保留已验收整改；合并 E01-04 操作者凭据处置确认、E02-03/04 未闭合的隔离组合与撤销竞态到最终候选定向验收；不得接触真实秘密或未经授权的真实写操作 |
| E03 可信构建 | 极高；最终产品及对照实验均依赖可信产物 | 现有双干净构建配方可复用；重复每轮全量双构建成本较高；供应链/真实平台缺证仍有风险 | 保留配方、归档成员核验和现有证据；在最终候选或构建输入实质变化时执行必要构建；合并最终产物验证、TLS/目标平台 smoke、固定 npm 版本独立安装及供应链核查，不将历史 dev 构建等同发布 |
| E04/E05 诊断、身份与协议 | 极高；直接支撑外部工具、连接状态及多 Agent；已有受控集成和批准的 Server-first 策略 | 重开 R 系列收益低；另建 Gateway/权限或全量 SDK 重写成本高、风险大 | 保留已关闭专项；只验证受新变化影响的边界和真实授权/兼容缺口；不重做历史独立审计；native HTTP/新协议/不支持混合版本兼容层作为独立需求评估，不默认实施 |
| E06-R1-WIN-PROCESS / P1 Windows Worker 与 Persistent Shell | 极高；Job、进程归属、取消、超时、输出、终态均为长期运行的共同底座 | 真正失败可造成重复执行、孤儿进程或卡死；现有可信证据价值高；继续逐个边缘反例整改边际收益低 | 保留原修复与已关闭 Worker 专项；核验集成身份及 Persistent Shell 尚缺的必要原失败证据，合并入最终回归；不再重复已通过的受控双流/内核 I/O 实验，除非相关代码或合同变化 |
| E06-R1-WAL | 极高；持久化、崩溃恢复、Job/Session 与未知效果历史不可丢失 | 数据完整性风险高；重构存储成本高；复用已有局部证据 | 保留必要恢复、并发、事务、异常退出及资源边界验证；若存在未关闭核心失败则集中整改，避免仅因 WAL 参数/非目标边缘差异重写 SQLite 层 |
| E06-R1-WIN-SERVICE（Scheduler、Environment、服务及异常退出） | Scheduler 具体后端中等且可替换；Environment/启动停止、所有权及清理本身高价值 | 权限错误和失控进程不可忽略；继续深入系统内部的成本不确定，过早替换后端亦高风险 | 有限继续：完成当前 Low/Medium 标签、访问检查与服务端枚举因果验证，优先使用已登记的隔离等价环境；不修改系统 ACL/TaskCache、安全策略或真实任务；仅确证源码缺陷才充分修复。若环境原因成立，纠正测试前提并定向回归；若支持边界确实不满足，按实际用户运行模式决定保留、替换或暂缓，正式合同变更须负责人批准。完成必要 Environment/异常退出验证；不启动无关 COM/RPC 全面排查 |
| E06-01/02/03 全量与反证 | 高；核心回归和历史失败需有可信处置；不必重复每个专项历史试验 | 漏掉未解释失败风险高；反复从零全量编译/全量审计边际成本高 | 合并至一次版本绑定最终候选综合回归及必要的差异反证；原九项名单若无法恢复，遵守原合同用同环境基线与完整候选回归补证；保留所有失败、ignored、NOT_RUN 真实状态 |
| E06-04/05 真实 Provider、组合恢复 | 极高；GitHub、Context7 直接关系当前使用；也是未来外部工具基础 | 历史成功不能证明新候选；隔离 E2E 价值高于继续扩张协议 | 保留；真实只读 GitHub 固定 commit/path 独立内容 oracle、Context7 stdio 与 HTTP adapter、恢复后复验；合并安全、诊断和执行语义组合验证。须明确授权、最小权限测试身份和无生产凭据；真实写操作未授权时不得冒充已验证 |
| E07 生命周期与持久化 | 高；日常登录态的启动/停止/崩溃恢复、单实例、进程清理直接影响当前工作；无人值守开机态依赖真实产品目标 | 失控重启/重复 Job/资源泄漏风险高；旧 Scheduler/服务的全面适配和多模式维护成本较大 | 保留生命周期核心，优先选择满足当前真实用例的运行模式，复用 E06 进程和 Environment 证据；隔离故障注入、资源 soak、重启/注销等正式测试按已批准合同执行或由负责人事前明确修订支持范围。暂缓额外监督器重写、尚无需求的多模式扩展；不默认把用户登录态等同无人值守 |
| E-INTEGRATED/E-REVIEW/E-DECISION | 高；决定正式发布候选是否可信，不能由分卡 PASS 替代 | 全面重复历史专项成本高，但新集成、关键安全及真实运行风险不可忽略 | 保留一次最终集成及真正独立的风险导向复审，复用版本适用的证据，复验受影响路径及原合同要求；正式发布仍遵守 G01～G11 和 Q01～Q11，不以本节替代签核。取消额外重复的规划审计、无实质变化的专项重启及形式性多轮报告，不取消必要独立证据 |
| LAR-01/02/03/05 连接主线 | 极高；Gemini/ChatGPT 稳定连接及 GitHub/Context7 是首要使用目标 | 旧 OAuth/隧道深度优化可能与后续候选重叠，但安全合同不可降低 | 保留必要兼容修复，优先形成真实宿主闭环；与 §10.1 对照研究适度并行，待实证选择连接适配器；暂缓没有明确收益的旧机制扩展 |
| LAR-06/07、后续 CUA/Agent Hub | 高且具有战略差异化；受核心执行隔离和恢复约束 | 新能力放大安全风险，提前全面实现会形成重复体系 | 安全隔离与核心调度按既有依赖推进；可先开展低风险只读研究与隔离 PoC（另行授权），不等待全部非核心历史问题清零；不提前开放高权限自主执行 |

#### 已批准的收敛执行原则

- 优先完成现有已授权的 Scheduler 因果验证及必要 Environment 异常退出验证；不预设产品源码缺陷，不重开已排除实验。复用已通过的 Worker、E01～E05 及版本适用的 Persistent Shell/WAL 证据；若最新报告已有进展，直接从其实际状态继续。
- 剩余整改以核心安全、权限、协议互操作、任务/进程生命周期、数据完整性、可信构建、真实使用及适用验收缺口为边界。共因集中处理；新发现只有在违反适用合同、造成实质产品风险或缺少必要证据时才进入当前收敛范围。
- 不再默认追加全面审计、历史专项重复复审、无关兼容性扩展、治理文档或没有实际收益的重构。非阻断改进留作后续技术债；强制门禁仍未满足时，明确受影响范围及解除条件，不虚构通过，也不阻断安全独立的工作。
- 收敛完成以必要核心质量和对应版本证据为准，不以旧 WebCodex 全部历史问题清零为准。按原合同完成最终候选综合验收及适当独立复审；E07 目标运行模式、正式发布范围及任何强制合同调整如确需改变，须先由负责人批准。后续连接能力与 LocalMCP 研究按 §10.1 独立推进，不以本决策扩大操作授权。

#### 推荐顺序与停止条件

1. 当前 E06 Scheduler 仅收敛既有因果问题：验证环境标签是否为必要/充分因素、原失败在等价支持环境是否消失，处理必要 Environment/异常退出影响；若出现实质新阻断则明确影响范围，不开展无关专项。保持真实 FAIL/BLOCKED/NOT_RUN，不将计划变更当作测试通过。
2. 核对 E06 余项及原九失败台账，优先完成保留的内核、跨层安全、最终候选可信构建和全量回归；复用 E01～E05、Worker 与已有 WAL/Persistent Shell 可信证据，不重新启动其历史迭代。对 E07 先界定现有登录态与无人值守产品目标，再集中做必要生命周期恢复；现行发布合同未修订前所有适用门禁仍有效。
3. 尽早恢复 LAR-01/02/03/05 的真实宿主与 Provider 使用体验；§10.1 LocalMCP 公开源码研究可独立推进，不以生产发布就绪作为研究前置。隔离安装/对照实测及真实外部联调需另行授权；优先认证和隧道，然后 CUA、Agent 协作。
4. 将已证明的候选能力映射回 Phase 2～5；只有明确的实际收益和安全/生命周期兼容证据才实施。核心内核、隔离和恢复仍为新功能生产准入基础。
5. 以能完成安全、可恢复、可验证的真实工程任务作为阶段价值，不以旧 WebCodex 全部技术债清零作为新方向研究或不受影响开发的前提。没有新增必要合同违反、未解释核心失败或关键证据缺口时，停止追加整改与审计。

**裁决边界：** 当前 Stage E 原批准合同（含 E00 D06、Q01～Q11、G01～G11）继续生效，完整发布仍 NO-GO，除非最终证据和签核满足原合同或负责人先行批准实质性范围修订。建议将仅用于非目标运行模式的功能与正式发布范围分开裁决，而非把 FAIL/BLOCKED 改成 PASS/N/A。任何调整不得豁免核心权限、凭据、执行语义、可信构建及必要完整回归；已批准的专项整改/验收不由本规划擅自取消。主线工作与隔离研究的并行是获准的战略调度方向，不授予新操作权限。本次只复用报告与既有会话进度，不改变历史证据、冻结任务书、代码、测试及其他 Worktree，也不做发布或生产变更。

---

## 11. 首批可分发的独立任务卡

| ID | 优先级 | 任务 | 主要输入 | 交付与门禁 |
|---|---|---|---|---|
| LAR-01 | P0 | Gemini Refresh Token 兼容性专项 | OAuth 源码、Gemini 文档、真实请求证据 | 策略 ADR、Schema 迁移方案、回归测试矩阵 |
| LAR-02 | P0 | GitHub MCP 配置修复 | Runner 配置、官方 Server 版本、文档 | 中英文配置修正、真实 STDIO Smoke Test |
| LAR-03 | P0 | Context7 MCP 连接复现 | Context7 版本、STDIO/HTTP 配置、Provider 错误码 | 复现报告、传输决策、协议兼容测试 |
| LAR-04 | P0 | MCP Provider 诊断与协议兼容审查 | MCP Gateway、Runner Config、Fake Provider | 阶段状态、脱敏诊断、SDK/版本升级建议 |
| LAR-05 | P0 | Quick/Named 长期连接体验 | Cloudflare Ingress、Desktop、CLI | 交互设计、授权状态说明、真实 E2E 门禁 |
| LAR-06 | P1 | OS Sandbox 目标架构 | Runner、Process、Workspace、Security | 平台方案、威胁模型、PoC 和隔离测试 |
| LAR-07 | P2 | Agent Control Plane 详细设计 | Goal、AgentTask、Job、Session、Durable Agent | 状态机、调度契约、恢复和预算设计 |
| LAR-08 | P2 | Context / Memory / Knowledge 统一设计 | Skills、Memory、Project Knowledge | Context Snapshot、来源和失效契约 |
| LAR-09 | P3 | 性能与长期维护专项 | SQLite、Runner、Browser、Session | 基准报告、性能预算、模块拆分提案 |
| LAR-10 | P3 | Fork 产品身份与发布体系 | Cargo/npm/Desktop/Compose/Release | 独立发布配置和迁移方案 |

### 11.1 依赖关系

- LAR-01 至 LAR-05 可并行研究；对 OAuth Schema 和 MCP Gateway 的代码修改必须由负责人协调，避免冲突。
- LAR-04 为 LAR-02/LAR-03 提供协议诊断基础。
- LAR-06 必须先完成威胁模型和平台能力验证，不能直接开放所有 Runner 命令。
- LAR-07 依赖 LAR-06 的安全执行接口。
- LAR-08 可先做只读设计，但真实 RAG/Memory 大规模实现需有使用证据。
- LAR-09 应在 Phase 1 稳定后测量，避免对正在变化的代码做无意义优化。
- LAR-10 在产品名、仓库名和发布策略冻结后实施。

### 11.2 每个 Agent 的交付格式

每个工作线必须提交：

1. Scope 和不负责范围。
2. 源码 Commit。
3. 输入文件白名单。
4. 当前实现与权威事实。
5. 根因证据或未能复现的原因。
6. 设计选择和替代方案。
7. 修改文件清单。
8. Schema / Protocol / Data Migration 影响。
9. 测试命令、退出状态和日志证据。
10. 未覆盖平台、外部服务和风险。
11. 回滚方式。
12. 下一步建议和停止条件。

不得提交“应该修好了”“连接正常”这类没有请求/响应证据的结论。

---

## 12. 全局开发 Agent 执行规则

所有开发 Agent 必须遵守：

- 先阅读 AGENTS.md、本文件和基线文档。
- 读取当前 Commit 对应的真实源码，不依赖旧对话摘要猜测实现。
- 每个工作线使用独立 Branch 或 Managed Worktree。
- 一个任务只处理一个主要技术债。
- 修改前先写复现步骤和预期失败行为。
- 先增加失败测试，再实现修复。
- 不修改真实账户 Token、OAuth Grant、Cloudflare Profile 或外部 MCP 凭据，除非任务明确授权。
- 不在普通 Prompt、Issue、日志和交付包中暴露 Secret。
- 不自动升级无关依赖。
- 不顺手重构无关大模块。
- 不提交或 Push，除非负责人明确授权。
- 对未知结果先观察，不重放可能已执行的副作用。
- 每个工作线结束后由独立 Agent 进行代码审查或红队审查。

### 12.1 停止条件

遇到以下情况必须停止并回报：

- 发现现有安全策略与目标功能存在未解决冲突。
- 需要扩大 OAuth Scope、Project Grant、网络出口或 OS 权限。
- 数据库迁移无法保证旧记录安全。
- 外部服务协议与当前假设不一致。
- 测试只能通过关闭 TLS、跳过认证或禁用校验。
- 工具调用结果为 OutcomeUnknown，且无法安全对账。
- 任务输入超出白名单。
- 修改会影响其他 Agent 工作区或用户未授权文件。
- 无法证明测试覆盖的是当前源码版本。

---

## 13. 决策状态与更新规则

本文中的架构方向属于提案，以下决策需要负责人逐项批准：

| 决策 | 当前状态 |
|---|---|
| 保留 Server + Runner 模块化单体 | 建议接受 |
| Gemini Refresh Token 按 Client 显式策略 | 建议设计，未冻结 |
| Quick 授权 Epoch 撤销规则保持不变 | 建议接受 |
| 长期连接优先 Named Tunnel | 建议接受 |
| MCP Provider 增加 Streamable HTTP | 需要 LAR-03/LAR-04 复现和安全评估 |
| MCP Provider 采用成熟 Rust SDK | 需要 LAR-04 评估 |
| OS Sandbox 作为高权限自主执行前置门禁 | 建议接受 |
| 新增通用 Agent Scheduler | 需要 LAR-07 详细设计 |
| LocalMCP 作为连接、CUA、多 Agent 等后续研究参考（见 §10.1） | 方向已确认；具体技术引入待对照实测及决策，不改变现有阶段授权 |
| LAR-STRATEGY-01：LAR-04 转入核心质量收敛阶段（见 §10.2） | ACCEPTED；负责人于 2026-12-11 批准战略收敛，不改变冻结门禁或扩大操作授权 |
| 立即拆分微服务 | 不建议 |
| 一次性重命名全部内部 Crate | 不建议 |

决策被接受后，应增加正式 ADR 或更新现有架构决策文档，并记录：

- 决策 ID。
- 状态（proposed / accepted / rejected / superseded）。
- 背景与约束。
- 决策内容。
- 被否决方案。
- 安全与兼容性影响。
- 实施阶段。
- 验收证据。
- 迁移和回滚方式。

本文只维护路线与依赖，不复制 Issue 的实时状态，也不替代各专项 ADR。

---

## 14. 最终目标

Local Agent Runtime 的竞争力不应来自“能调用多少工具”，而应来自：

- 云端模型能够可靠地驱动本地真实工程环境。
- 本地执行权限可控、可隔离、可审计。
- 长期任务不会因聊天窗口关闭而丢失。
- 多 Agent 可以安全并行，不会互相覆盖。
- 模型和 Provider 可替换，工具与数据资产可持续积累。
- 每个结果可验证、可追溯、可恢复。
- 系统本身能够长期维护，不需要不断推倒重写。

**演进顺序必须是：先修复协议互操作与运行可靠性，再建立安全隔离，然后建设自主调度，最后扩大规模和产品化。**

这既保留了 WebCodex 已经投入大量工程工作的本地执行基础，也避免在不可靠的授权、Provider 和 Sandbox 基础上叠加更复杂的自主 Agent 系统。
