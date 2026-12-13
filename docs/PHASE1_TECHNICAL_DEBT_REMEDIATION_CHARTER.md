# Local Agent Runtime · Phase 1 技术债修复总任务书

> 文档类型：**Phase 1 统一执行任务书（Execution Charter）**
>
> 状态：**待负责人批准启动**
>
> 本文件是 Phase 1 的唯一统一执行任务书。它把目标架构设计书中已经确定的五条工作线编排为一个有依赖、有共同门禁、有统一验收的修复阶段。五条工作线不是五份独立任务书；不得据此再生成五份子任务书、独立开工授权书或相互冲突的项目规划。
>
> 本文件不覆盖源码、类型契约、测试和安全约束，也不代表所有设计决策已经批准。凡涉及 OAuth 安全策略、远程网络访问、外部凭据、真实账户授权或 Cloudflare 真实配置的操作，仍须遵守对应的负责人批准门禁。

- 项目：**Local Agent Runtime**
- 仓库：**aaronley/local-agent-runtime**
- 代码基线 Commit：**4b7a62266fc07ee4d5786cdc79284357d9ca1c4c**
- 项目级技术基线：**docs/INDEPENDENT_DEVELOPMENT_BASELINE.md**
- 项目级目标架构：**docs/TARGET_ARCHITECTURE_AND_EVOLUTION.md**
- 本文件：**docs/PHASE1_TECHNICAL_DEBT_REMEDIATION_CHARTER.md**
- 编制日期：2026-12-07

---

## 1. 任务书目的与项目级依据

### 1.1 任务目的

Phase 1 的唯一目标是：**修复 Local Agent Runtime 现有模型宿主连接、OAuth 持久授权和外部 MCP Provider 接入的关键可靠性问题，使现有本地执行底座能够被 ChatGPT、Gemini 等受支持的模型宿主稳定、安全地驱动。**

本阶段优先处理已经存在的连接和互操作问题，不以增加功能数量、重写架构或提前建设通用自主 Agent 引擎为目标。

必须优先解决的具体问题：

1. Gemini Persistent Linking 与当前 Refresh Token 严格单次轮换策略之间的互操作冲突。
2. GitHub MCP Provider 当前配置示例、可执行文件启动方式和凭据环境变量可能不匹配。
3. Context7 MCP 的 STDIO / Streamable HTTP 传输选择、初始化和工具发现兼容问题。
4. MCP Provider 的初始化诊断、协议兼容性、工具目录和健康状态可观测性不足。
5. Cloudflare Quick Tunnel 的临时 Origin 与长期连接需求不匹配，以及连接恢复和重新授权体验不清晰。

### 1.2 唯一项目级规划依据

Phase 1 的项目级技术和架构依据仅有以下两份文件：

1. **docs/INDEPENDENT_DEVELOPMENT_BASELINE.md**
   - 定义当前代码基线、已有实现、已知技术债、证据等级和不可破坏原则。
   - 用于判断“现在实际是什么”。

2. **docs/TARGET_ARCHITECTURE_AND_EVOLUTION.md**
   - 定义目标架构、演进顺序、五条 Phase 1 工作线和长期边界。
   - 用于判断“应该向什么方向演进”。

本任务书只负责把上述两份文件中的 Phase 1 内容转化为统一执行安排、依赖、验收和停止条件，不新增与其冲突的架构目标。

源码、测试、协议规范、官方 Provider 文档和现有安全文档仍是核验具体技术事实的证据来源，但不得另行引入一套项目级规划路线。

### 1.3 规划依据冲突处理

出现冲突时按以下规则处理：

1. 当前源码、类型契约和真实执行行为优先于文档摘要。
2. 对应回归测试和协议规范用于验证源码行为。
3. 独立开发技术基线用于固定已核验事实和已知限制，不得覆盖源码事实。
4. 目标架构用于约束设计方向，但提案状态的设计不能被当作已经批准的实现。
5. 本任务书不得擅自改变前两份项目级文件中的安全原则和阶段边界。
6. 如果确实需要改变目标架构，必须先提交负责人审查并形成正式 ADR；不得在实施过程中静默改变规划。

### 1.4 本任务书与其他文件的关系

- 本文件是 Phase 1 的唯一统一执行任务书。
- 五条工作线只在本文件中定义，不另行拆分为五份任务书。
- 代码修改、测试和必要的 ADR 可以按工程治理要求产生，但 ADR 只记录具体技术决策，不得成为另一套项目规划。
- 五条工作线的证据最终统一汇总，不要求各自建立独立的项目级报告体系。

---

## 2. Phase 1 范围

### 2.1 纳入范围

| 工作线 | 编号 | 核心目标 | 优先级 |
|---|---|---|---|
| Gemini OAuth Refresh Token 兼容 | LAR-01 | 在保留默认单次轮换安全性的前提下，支持明确授权的 Refresh Token 复用模式 | P0 |
| GitHub MCP Provider | LAR-02 | 修正配置与启动契约，完成真实 STDIO 握手和只读调用 | P0 |
| Context7 MCP Provider | LAR-03 | 查明连接失败阶段，确定并打通所需 STDIO 或 Streamable HTTP 路径 | P0 |
| MCP Provider 诊断与协议兼容 | LAR-04 | 建立可区分、可脱敏、可复现的 Provider 健康诊断 | P0 |
| Cloudflare Quick / Named 连接生命周期 | LAR-05 | 保留授权 Epoch 安全语义，改善长期连接、恢复和重新授权体验 | P0 |

### 2.2 不纳入范围

以下工作不属于 Phase 1，不得以修复连接为由顺带实施：

- OS Sandbox 的完整实现。
- 文件系统系统调用级隔离、网络出口策略和资源配额系统。
- Secret Vault / Secret Lease 的完整产品化。
- 通用 Agent Planner、Scheduler、Worker 和自主执行控制平面。
- 多 Agent Worktree 自动编排。
- 通用 Model Provider Registry 或模型路由系统。
- RAG、Project Knowledge、Memory 的大规模重构。
- Browser、Computer、LSP 的无关重构。
- 大型 Rust 模块的纯结构拆分。
- 微服务拆分。
- 无关依赖升级或全面 MCP SDK 迁移。
- Fork 产品命名、包名、Bundle Identifier、镜像、更新服务和正式发布体系的全面迁移。
- 未经授权的真实账户、凭据、OAuth Grant、Cloudflare Profile 或外部 MCP 账户操作。

如果工作线发现上述事项是解决当前阻塞的必要前置条件，必须停止并提交证据和依赖说明，由负责人决定是否调整阶段范围。

### 2.3 Phase 1 的完成定义

Phase 1 不是“配置文件看起来正确”或“Provider 进程能够启动”。

必须同时证明：

- OAuth 刷新策略与对应客户端模式兼容，且默认安全行为未回退。
- GitHub Provider 完成初始化、工具发现和至少一次授权范围内的只读调用。
- Context7 完成目标传输路径的初始化、工具发现和 query-docs 调用。
- Provider 状态能准确区分进程存活与 MCP 端到端可用。
- Provider 失败时有可定位、可脱敏的诊断证据。
- Cloudflare Quick / Named 的授权生命周期符合既定安全模型。
- 不确定副作用不会因断线、超时或 Provider 重启而被自动重放。
- 相关自动化测试、集成测试和必要的真实环境验收均有可复核记录。
- 独立审查没有发现未关闭的 P0 安全或正确性问题。

---

## 3. 执行基线与证据纪律

### 3.1 源码基线

所有工作线以以下 Commit 为共同代码基线：

~~~text
4b7a62266fc07ee4d5786cdc79284357d9ca1c4c
~~~

每条工作线启动前必须：

1. 核对当前 HEAD 和工作区状态。
2. 核对当前分支与远端关系。
3. 确认基线 Commit 是否仍为当前祖先。
4. 记录实际执行所使用的 Commit。
5. 如果代码已经前进，先审查基线之后的相关变更，再更新工作线的实际起点；不得假设旧结论仍然成立。
6. 不得在存在其他 Agent 未提交改动的共享工作树上直接覆盖或重置文件。

### 3.2 证据等级

每条工作线必须明确标注结论属于哪一种：

- **已核验事实**：源码、类型、配置或测试直接证明。
- **已记录行为**：项目文档有明确记录，并能定位实现或测试。
- **复现根因**：在记录了版本、环境和请求/响应的条件下稳定复现。
- **高优先级疑点**：与现象高度相关，但尚无完整复现。
- **待验证假设**：合理解释，尚无足够证据。
- **未实现能力**：当前代码和配置没有对应实现。
- **未验收能力**：存在实现，但缺少目标环境的实际验证。

禁止：

- 将“可能原因”写成根因。
- 将“进程仍在运行”写成 Provider 已连接。
- 将“存在测试”写成测试已执行通过。
- 将本地 Fake Provider 测试写成真实 GitHub / Context7 / Gemini 联调。
- 将一次成功调用写成长期稳定性已经通过。
- 将文档配置示例正确写成当前用户环境已正确配置。

### 3.3 连接故障统一取证格式

GitHub、Context7 和 Gemini 相关问题至少记录：

- 当前宿主类型和版本。
- 当前连接方式及传输协议。
- Provider / Server 可执行文件及精确版本。
- 操作系统、运行时版本和必要环境信息。
- MCP / OAuth 协议版本。
- 失败发生的阶段。
- 脱敏后的请求方法、协议字段和响应/错误码。
- 时间戳、耗时和重试次数。
- 是否出现进程退出、网络断开或状态代次变化。
- 最小复现步骤。
- 当前证据能排除什么、不能排除什么。

任何日志、测试输出、Issue、任务上下文和交付内容都不得包含 Token、Client Secret、Authorization Header、API Key 或其他秘密值。

---

## 4. 五条统一工作线

### 4.1 LAR-01：Gemini OAuth Refresh Token 兼容

**对应目标架构：WS-01。**

### 目标

解决 Google/Gemini 可选 Persistent Linking 模式与当前 Refresh Token 严格单次轮换策略之间的互操作冲突，同时保留其他 OAuth Client 的单次轮换和旧 Token 重放保护。

### 当前基线事实

基线文档已记录：

- 当前 Refresh Token Grant 通过 rotate_oauth_refresh_token 原子消费旧 Token、创建新 Token 并撤销旧 Token。
- 当前测试明确验证旧 Refresh Token 不能在轮换后再次使用。
- 项目文档记录 Google 的可选 Persistent Linking 模式要求复用 Refresh Token。
- 当前 DynamicClientRegistration 没有显式的 Refresh Token 复用/轮换策略。
- 当前 Gemini 实际版本、连接模式和真实刷新序列尚未在基线中完成验收。

因此，本工作线必须先核验实际客户端模式和请求序列，不得将“Gemini”作为策略判断的唯一条件。

### 工作内容

**A. 真实协议行为核验**

1. 阅读 OAuth Registration、Token Grant、Store、模型类型和现有测试。
2. 核验 Google 官方当前 Persistent Linking 文档及适用的客户端类型。
3. 确认用户当前 Gemini Host 的连接模式，区分 Persistent Linking 与其他 OAuth 连接方式。
4. 在获得授权的测试环境中记录初次授权、首次刷新、重复刷新、并发刷新和响应丢失后的重试行为。
5. 记录客户端是否复用 Refresh Token、是否会并发发送刷新请求，以及刷新响应丢失后的恢复方式。
6. 将“Google 协议要求”和“当前 Gemini 客户端的实际行为”分开陈述。

**B. 策略设计**

目标为按 OAuth Client 显式持久化 Refresh Token Policy：

| 策略 | 行为 | 默认性 |
|---|---|---|
| rotating | 成功刷新后消费旧 Refresh Token 并签发新 Refresh Token | 全局默认及旧 Client 迁移默认 |
| reusable | 成功刷新后签发新的 Access Token，继续返回同一 Refresh Token | 仅对明确批准的 Client 模式启用 |

必须遵守：

- 策略绑定明确的 Client Registration，不根据 client_name、User-Agent、回调 URL 或模糊客户端标识猜测。
- 所有现有 Client 记录迁移后仍为 rotating。
- 新注册 Client 默认仍为 rotating。
- 只有完成协议核验并经负责人批准的 Client 才能使用 reusable。
- 不得把全局默认改为 reusable。
- 不得通过关闭 Refresh Token 校验或撤销逻辑来实现兼容。

**C. Reusable 模式的安全语义**

Reusable 是有意允许同一个 Refresh Token 在有效期内重复使用，不再具有 rotating 模式的一次性消费语义。因此不得宣称 reusable 仍具有相同的一次性 Replay 防护。

必须保留并验证：

- 高熵 Token 生成。
- 数据库仅存 Hash，不保存明文。
- Client、Subject、Scope、Resource、Issuer 和 Public Ingress Entry/Epoch 的绑定。
- 与该 Client 认证方式匹配的客户端认证校验。
- Token 过期、Grant 撤销、Client 撤销、User 撤销和 Ingress 撤销。
- 明确的绝对有效期和闲置失效规则；不得通过持续刷新无限延长 Token 生命周期。
- 对异常刷新频率、异常来源和失败请求保留可用的安全审计。
- Token 不得跨 Client、Project 或 Ingress 使用。
- Quick 新 Epoch 仍必须使旧授权失效。
- 日志、错误、工具结果和 Session evidence 不得泄露 Token 明文。

Reusable 并发刷新必须定义确定语义。建议两个同时通过校验的合法请求均可成功，各自签发新的 Access Token，并返回同一个 Refresh Token；持久化更新必须保持原子性，不得出现策略分叉。若实现需要串行化，也必须保证串行处理后的每个合法请求仍遵循 reusable 语义。不得出现一部分请求意外轮换、一部分请求继续复用的混合状态。

**D. 数据迁移与实现**

- 为 Client Registration 增加显式策略字段或等效类型。
- 提供向后兼容的 SQLite Schema Migration。
- 旧记录默认 rotating。
- 不改变现有 Token Hash 存储约束。
- 不改变现有 Client / Grant / Ingress 撤销语义。
- 对事务边界、并发请求和服务重启行为进行审查。
- 如果迁移不能保证旧记录的原有行为，停止实施。

### 必须覆盖的测试

1. rotating 首次刷新成功，旧 Token 再次使用失败。
2. reusable 多次刷新成功，Refresh Token 保持不变，Access Token 按策略重新签发。
3. reusable 两个独立数据库连接并发刷新。
4. rotating 两个独立数据库连接并发刷新，不产生两个有效 Token 分支。
5. 刷新响应丢失后的重试行为明确且可复现。
6. 错误 Client Authentication 不得改变 Token 状态。
7. Scope、Resource、Subject、Issuer 不得在刷新时被扩大或替换。
8. Expired、Revoked、Disabled Owner、Replaced Client 必须失败。
9. Server 重启后策略与 Token 状态一致。
10. Named 同 Owner / Origin 重启保留符合策略的有效授权。
11. Quick 新 Epoch 使旧 Access Token 和 Refresh Token 失效。
12. 数据库、日志、错误和 Session evidence 中不存在 Token 明文。
13. Schema Migration 对旧数据库和已有 Client 记录完成回归。
14. 真实 Gemini Persistent Linking 联调，记录授权模式、刷新请求、Token 是否复用、事件记录和持续连接结果。

### 验收标准

- rotating 仍是所有旧 Client 和未明确授权 Client 的默认策略。
- reusable 的启用条件、绑定和有效期可从持久化记录中明确判断。
- rotating 与 reusable 的并发和响应丢失语义均有自动化测试。
- Quick Epoch、Client、Grant 和 Scope 的既有安全约束未被削弱。
- 真实 Gemini Persistent Linking 连接在授权的测试环境中通过。
- 独立安全审查确认 reusable 的风险已被准确描述和控制。

### 停止条件

- 无法确认实际 Gemini 使用的 OAuth 模式。
- Google 官方协议要求与当前客户端实际行为相互矛盾，尚无可解释结论。
- 无法维持 Client / Scope / Resource / Ingress 的精确绑定。
- Schema Migration 无法确保旧 Client 继续使用 rotating。
- 需要关闭全局 Replay 防护或无限延长 Token 有效期。
- 需要读取、导出或在任务材料中暴露真实 Token。
- 真实账户联调未获负责人明确授权。

---

### 4.2 LAR-02：GitHub MCP Provider 配置与连接修复

**对应目标架构：WS-03。**

### 目标

让 WebCodex Runner 能按照当前 GitHub 官方 MCP Server 的实际版本和启动契约，完成本地 STDIO Provider 启动、MCP 初始化、工具发现和只读工具调用。

### 当前基线事实

- 仓库中英文 Runner 文档的 GitHub MCP 示例使用 GITHUB_TOKEN，且 args 为空。
- 基线记录的 GitHub 官方 Server PAT 环境变量为 GITHUB_PERSONAL_ACCESS_TOKEN，原生二进制启动方式为 github-mcp-server stdio。
- 当前 Runner Provider 使用 env_clear()，不会自动继承全部父进程环境；只恢复显式映射的环境变量。
- 当前实际安装的 GitHub MCP Server 版本、二进制路径、参数和用户环境变量映射尚未核验。
- 现有配置示例不一致是高优先级问题，但不能仅凭这一点认定它是用户连接失败的唯一根因。

### 工作内容

1. 核验当前 GitHub MCP Server 官方仓库、当前稳定版本和该版本 README / CLI 帮助。
2. 确认用户当前安装的是官方二进制、Node 包、容器还是其他发行形式。
3. 记录真实 executable、args、cwd、Runner 环境和 env_from_env 映射。
4. 确认正确的 STDIO 启动方式和 Token 环境变量名。
5. 检查 Provider 启动失败、initialize、tools/list 和 tools/call 各阶段。
6. 核验工具目录 Schema 是否被 WebCodex 当前 Provider Gateway 正确接受。
7. 修正文档中的中英文配置示例。
8. 如需修正默认配置或配置 Schema，必须先证明当前配置无法表达官方启动契约，并提供向后兼容方案。
9. 增加可重复的 Fake Provider 或集成测试，覆盖配置和启动参数。
10. 在授权的测试仓库或只读公开资源上完成真实 Provider Smoke Test。

### 凭据要求

- 不将 PAT 写入 runner.toml、命令行参数、仓库、Issue 或任务 Prompt。
- 通过 Runner 可用的环境变量和显式映射传递。
- 仅使用完成只读测试所需的最小权限 Token。
- 不输出 Token 值、Authorization Header 或包含秘密的完整环境转储。
- 不以增加权限范围作为排查的默认方案。

### 验收标准

- 官方 Server 的实际版本、可执行文件和启动参数有记录。
- Provider 能完成 initialize。
- tools/list 能返回有效工具目录，工具 Schema 通过验证。
- 至少一个只读工具调用成功，且结果可复核。
- Provider 启动失败时能定位是 executable、args、环境映射、协议握手还是工具目录问题。
- 中英文文档的命令和环境变量与已验证版本一致。
- 凭据不出现在配置文件、Git Diff、日志和模型可见错误中。
- 不需要关闭 TLS、认证或 Runner 环境隔离。

### 停止条件

- 无法确认用户安装的 Server 版本。
- 官方 Server 的当前启动方式与仓库示例不一致，但没有可复现的替代配置。
- 必须将 PAT 明文放入命令行或仓库才能运行。
- 需要扩大 Token 权限但尚未获得负责人批准。
- 工具调用可能产生写入副作用，而测试目标和授权范围不明确。

---

### 4.3 LAR-03：Context7 MCP Provider 连接与传输兼容

**对应目标架构：WS-04。**

### 目标

查明 Context7 当前连接失败发生在哪个环节，并按实际需求打通本地 STDIO 或远程 Streamable HTTP 路径。不得未经复现就认定问题必然来自协议版本，也不得将远程 URL 当作本地 executable。

### 当前基线事实

Context7 官方提供两种主要方式：

- 本地 STDIO：@upstash/context7-mcp，可通过 CONTEXT7_API_KEY 环境变量提供 API Key。
- 远程 Streamable HTTP：官方 MCP Endpoint，使用 Authorization Header。

当前 WebCodex Runner Provider 基线：

- 支持本地 STDIO 子进程。
- 配置没有远程 URL、Transport、HTTP Header 或 HTTP OAuth 字段。
- MCP 协议版本固定为 2025-06-18。
- initialize 响应要求精确版本匹配，并要求 tools capability 和 serverInfo。
- tools/list 不接受非空 nextCursor。
- 不提供端到端 progress / cancellation 转发。
- Provider stderr 被读取后丢弃。
- Context7 当前实际配置方式、客户端版本和失败响应尚未完成真实验收。

### 工作内容

**A. 首先复现用户当前配置**

1. 读取用户当前 Provider 配置，但不得输出秘密值。
2. 明确当前使用 STDIO 还是远程 Streamable HTTP。
3. 明确 Context7 Server 的版本、启动方式、Node/npm 版本和运行路径。
4. 如果是 STDIO，核验 executable、args、cwd、PATH、HOME 和 env_from_env。
5. 如果是远程 HTTP，确认实际 Endpoint、HTTP 认证方式和 Runner 当前是否支持该传输。
6. 记录 initialize、tools/list、query-docs 的请求/响应阶段和错误。
7. 分别记录协议错误、认证错误、网络错误、进程启动错误和工具 Schema 错误。

**B. STDIO 路径**

- 使用官方 @upstash/context7-mcp。
- 通过 Runner 本地 MCP Provider 配置启动。
- 显式配置 Node/npm 启动方式和必要环境映射。
- 不假设 Runner 自动读取 .env 或继承用户完整 Shell 环境。
- CONTEXT7_API_KEY 只通过受控环境映射传递；如果无需 API Key，不应为测试额外引入凭据。
- 通过 initialize、tools/list 和 query-docs 完成验收。

**C. Streamable HTTP 路径**

只有当用户当前使用或明确需要远程 Endpoint 时，才进入远程传输实现。不得为了理论上的“功能完整”而绕过安全门禁。

若实施，必须：

1. 增加明确的 StreamableHttpTransport 类型，不将 URL 填入 executable。
2. 与 STDIO 共用 Provider Identity、ToolDefinition、Schema 校验、权限治理、调用状态、结果边界和审计。
3. 评估并优先采用维护良好、许可兼容的成熟 Rust MCP SDK。
4. 核验协议版本协商、HTTP POST/GET、SSE、Content-Type、Session Header、超时、错误语义和连接关闭。
5. TLS 证书验证必须开启。
6. 默认拒绝 HTTP 重定向。
7. 限制 Endpoint Host、协议和 DNS 解析结果，阻止 SSRF、私网访问和 DNS Rebinding。
8. Authorization Header 只能通过显式秘密映射或受控 Secret 注入传入，不得写入普通配置、日志、工具结果和模型上下文。
9. 不允许任意 Provider 返回的 URL 被自动作为可信下载地址访问。
10. 远程连接失败不能影响其他 Provider。
11. 工具调用发送后遇到断线，必须保留 OutcomeUnknown，不得自动重放可能产生副作用的调用。

如果当前阶段没有安全的 Header Secret 注入方式，必须停止远程 HTTP 实施，先提交依赖和安全设计；不得以明文 Header、关闭 TLS 或任意 URL 放行来完成连接。

**D. 通用协议兼容**

- 评估 initialize 协议版本协商，不得只因 Provider 返回了不同版本就直接认定它错误。
- 评估 tools/list 分页和 nextCursor。
- 评估工具 Schema、description 大小、结果内容类型和上限。
- 评估 progress / cancellation 是否为本次连接所必需。
- 仅实现打通目标 Provider 和保护通用契约所需的最小协议子集；更广泛的 MCP 完整实现另行评估。

### 验收标准

- 用户当前连接方式及失败阶段已被明确复现或明确记录为未能复现。
- STDIO 路径能够完成 initialize、tools/list 和 query-docs。
- 如果用户目标是远程 HTTP，则 Streamable HTTP 路径能够完成同样的初始化、工具发现和 query-docs。
- 版本协商、分页、错误和工具 Schema 的兼容边界有测试。
- API Key / Authorization Header 不出现在日志、配置明文、Git 和模型可见错误中。
- TLS、Host、DNS 和 SSRF 防护测试通过。
- 断线不导致 effectful tools/call 自动重放。
- Context7 的文档查询结果可复核，能够证明请求确实到达 Provider 并返回有效结果。

### 停止条件

- 当前连接方式和用户实际配置尚未确定。
- 无法区分 STDIO 启动失败与远程 HTTP 不支持。
- 需要通过任意 URL、私网目标或关闭 TLS 才能连接。
- 无安全方式注入远程认证信息。
- SDK 的协议行为、License 或维护状态不满足要求。
- 需要改变通用 ToolRuntime 权限语义才能接入 Context7。

---

### 4.4 LAR-04：MCP Provider 诊断与协议兼容治理

**对应目标架构：WS-05。**

### 目标

建立一套能够回答“Provider 是否启动、是否完成 MCP 初始化、是否发现工具、是否能够调用”的分阶段诊断体系，解决当前仅凭子进程存活状态判断连接健康的问题。

本工作线是 GitHub 和 Context7 两条 Provider 工作线的共同技术支撑，但不得把诊断系统变成第二套工具权限系统。

### 当前基线事实

- 当前 Provider Gateway 使用本地 STDIO JSON-RPC。
- Provider stderr 被读取后丢弃。
- status 是被动生命周期观察，不会启动、初始化或 ping Provider。
- healthy 仅表示保留的子进程仍在运行，不代表 MCP 端到端健康。
- list / describe 才会与 Provider 交互。
- 当前固定协议版本、严格 initialize 检查、有限 tools/list 和 tools/call 子集、无分页支持。
- Fake STDIO Provider 测试已覆盖部分初始化、超时、退出、并发和配置替换场景。

### 工作内容

**A. 诊断状态模型**

至少区分：

- configured：配置已加载。
- spawned：子进程或传输连接已建立。
- initializing：正在进行 MCP initialize。
- initialized：initialize 成功。
- listing：正在发现工具。
- ready：初始化和工具发现均成功。
- busy：当前有正在执行的请求。
- failed：启动、握手、工具发现或连接发生失败。
- retired：实例已关闭或被新代次替换。

同时保留可判断的独立事实：

- process_alive。
- transport_connected。
- protocol_initialized。
- tools_discovered。
- last_successful_call_at（如现有架构适合提供）。
- provider_instance_id / generation。
- negotiated_protocol_version。
- failure_stage / bounded_error_code。

不得把所有事实压缩成一个含义不清的 healthy 布尔值。

**B. 错误和日志边界**

- 记录阶段、耗时、有限错误码和可复现的诊断上下文。
- 允许受控本机诊断查看经过脱敏、长度受限的 stderr 摘要。
- 原始 stderr 不得直接进入模型可见响应。
- Secret、Token、Authorization Header、API Key、环境变量值和敏感本地路径必须脱敏。
- stderr 缓冲必须有界，避免 Provider 无限输出造成内存增长。
- 对日志中的换行、控制字符和结构化字段进行安全处理。
- 不把任意 Provider 输出当作可信指令或系统诊断结论。

**C. 协议兼容和 SDK 评估**

评估当前手写 MCP Gateway 与成熟 Rust MCP SDK（例如 rmcp）的差异：

- 协议版本协商。
- STDIO 与 Streamable HTTP。
- initialize / capabilities。
- tools/list 分页。
- tools/call 结果和错误。
- 超时、取消、progress。
- Session / 连接生命周期。
- 安全记录、License、维护状态和跨平台支持。
- 与现有 Runner 生命周期、Provider Identity、ToolRuntime 和 OutcomeUnknown 的集成成本。

必须提交明确的采用、部分采用或继续自研结论及证据。不得只因为“SDK 更标准”就直接替换现有 Gateway。

**D. 工具治理边界**

- Provider 诊断和工具发现不等于执行授权。
- describe 不授予 tools/call 权限。
- 每次调用仍重新校验 Provider Instance、Runner、Project、Schema Revision 和当前权限。
- Provider 退出后不得使用旧实例的工具目录或 Binding 继续执行。
- 工具调用结果不确定时保留 OutcomeUnknown。
- Provider 重启只恢复连接，不自动重放上一个 effectful tools/call。

### 必须覆盖的测试

- executable 不存在。
- 子进程启动失败。
- 环境变量缺失。
- initialize 超时。
- 错误或不支持的协议版本。
- 缺少必要 capabilities。
- serverInfo 字段缺失。
- tools/list 失败。
- tools/list 分页。
- 工具目录过大。
- description / result 超出上限。
- Provider 在 initialize 后退出。
- Provider 在 tools/call 后断线。
- 多请求竞争与 Provider 替换。
- 新旧 Provider Instance 之间的代次隔离。
- stderr 含有模拟 Token / Authorization Header 时脱敏正确。
- 原始 stderr 不会泄露给模型。
- status 不会将单纯进程存活误报为端到端 ready。

### 验收标准

- 能从状态和诊断信息明确判断失败阶段。
- GitHub 和 Context7 的失败可以通过相同诊断机制定位。
- 本机诊断可用但模型响应不包含原始 stderr 和秘密。
- Provider 实例替换、并发、超时和退出不会产生旧 Binding 误用。
- MCP 协议实现的支持范围和不支持能力有明确说明。
- Fake Provider 与真实 Provider 的验收结果分别记录。
- 诊断能力不会改变工具权限、调用授权和结果语义。

### 停止条件

- 诊断实现需要把原始环境变量或原始 stderr 暴露给模型。
- 为显示 ready 而跳过 initialize 或 tools/list。
- 通过弱化 Provider Identity 或 Binding 校验解决旧实例问题。
- SDK 迁移需要一次性重写 ToolRuntime 或权限系统。
- 诊断日志无界增长或无法可靠脱敏。

---

### 4.5 LAR-05：Cloudflare Quick / Named 长期连接与恢复

**对应目标架构：WS-02。**

### 目标

在不削弱 Public Ingress、Origin、Owner、Epoch 和 Generation 安全约束的前提下，明确 Quick / Named 的连接语义，改善长期连接稳定性、用户提示和故障恢复。

### 当前基线事实

Quick：

- 使用临时公网域名。
- 新一轮 Tunnel Attempt 会轮换 Public Ingress Authorization Epoch。
- Stop / Crash 会关闭 admission，旧 Access / Refresh Grant 失效。
- 新 Quick 域名需要更新 MCP URL 并重新授权。

Named：

- 使用固定域名和 Tunnel 身份。
- 同一 Owner、同一 Origin、同一 Profile Incarnation 下重启可以保留未过期授权。
- Origin、Owner 或 Profile Incarnation 变化时，旧授权必须失效。

因此，Quick 在停止或崩溃后重新启动导致重新授权，是当前安全模型的预期结果，不应被直接视为 Token Store 缺陷。

### 工作内容

1. 审查 Public Ingress、Cloudflare 生命周期、OAuth Grant、Generation / Epoch 和现有 E2E Harness。
2. 区分以下事件：
   - 同一 Tunnel 进程和 Generation 内的短暂网络故障。
   - cloudflared 子进程退出。
   - 用户主动 Stop。
   - Quick 新一轮启动并获得新临时域名。
   - Named 同 Origin 的正常重启。
   - Named Origin、Owner 或 Profile Incarnation 改变。
3. 确认同一 Generation 内的短暂 forwarding failure 不会错误地创建新 Epoch。
4. 确认 Stop / Crash / New Quick Attempt 仍然使旧授权失效。
5. 确认 stale callback、旧 Server instance 和旧 Generation 不能覆盖新 Tunnel Attempt。
6. 对长期连接提供明确的 Named Tunnel 推荐路径。
7. 对 Quick 新域名和授权失效提供明确的 UI / CLI / 文档提示，包括更新 MCP URL 和重新授权。
8. 明确 Quick 是短期开发、试用和诊断路径，不作为长期连接的默认方案。
9. 在授权环境中验证 Named / Quick 的真实连接和重启行为。

### 不可改变的安全语义

- 不取消 Quick Epoch 轮换。
- 不允许旧 Origin Token 访问新 Origin。
- 不忽略 Host / Origin 校验。
- 不因用户希望免重新授权而延长已失效的 Grant。
- 不把 Named 稳定 Origin 解释为永久有效授权；Token 过期、撤销和身份变化仍然生效。
- 不在短暂网络故障时重复执行未确认的工具调用。

### 验收标准

| 场景 | 预期结果 |
|---|---|
| Named 同 Owner / Origin 正常重启 | 符合原有效期和撤销规则的 Grant 保留 |
| Named Origin / Owner / Profile Incarnation 改变 | 旧授权失效 |
| Quick 同 Generation 短暂网络中断后恢复 | 不无故轮换 Epoch，不重复创建 Job |
| Quick 主动 Stop 后重新启动 | 旧 Grant 失效 |
| Quick 子进程崩溃后新一轮启动 | 旧 Grant 失效 |
| Quick 获得新临时域名 | UI / CLI 提示更新 MCP URL 并重新授权 |
| 旧 callback / 旧 Generation 延迟返回 | 不得覆盖当前有效 Tunnel 状态 |
| 断线发生在 effectful tools/call 之后 | 保留 OutcomeUnknown，不自动重放 |

### 停止条件

- 修复方案需要保留已停止 Quick Tunnel 的旧 Epoch。
- 需要放宽 Origin、Owner、Generation 或 Host 校验。
- 无法区分同 Generation 的短暂网络故障和新 Tunnel Attempt。
- 真实 Cloudflare 账户操作未获负责人授权。
- 现有 E2E 结果与真实行为不一致且原因未查明。

---

## 5. 五条工作线的依赖与执行顺序

### 5.1 统一编排原则

五条工作线在同一任务书内执行，不代表必须由同一个 Agent 顺序完成，也不代表五个 Agent 可以同时修改共享代码。

允许并行的是只读审查、协议核验、故障复现和测试设计；涉及 OAuth Store、Runner MCP Gateway、Provider Config 和 Cloudflare Ingress 的共享代码修改必须明确唯一负责人，避免并发覆盖。

### 5.2 阶段安排

**Stage A：共同基线核验与故障复现**

- 五条工作线均核对当前 Commit、工作区和相关源码。
- LAR-01 核验 Gemini OAuth 模式与刷新请求序列。
- LAR-02 核验 GitHub Server 版本、启动命令和环境映射。
- LAR-03 核验 Context7 当前 STDIO / HTTP 配置和失败阶段。
- LAR-04 绘制现有 Provider 状态、协议和诊断边界，准备 Fake Provider 覆盖矩阵。
- LAR-05 核验 Quick / Named 生命周期及现有 Epoch 测试。

Stage A 只允许只读调查、测试设计和安全的本地复现，不修改真实账户授权或外部凭据。

**Stage B：设计决策与实施门禁**

- LAR-01 提交 Refresh Token Policy、迁移和并发语义设计。
- LAR-02 提交已核验的 GitHub 配置和最小修复方案。
- LAR-03 提交 STDIO / Streamable HTTP 路径选择及安全设计。
- LAR-04 提交协议兼容矩阵、诊断模型和 SDK 评估。
- LAR-05 提交 Quick / Named 生命周期修复边界和 UX 方案。

涉及 OAuth 策略、数据库 Schema、远程 HTTP、秘密注入和 Epoch 行为的设计，必须先经过负责人批准，再进入对应代码实现。

**Stage C：分域实施**

推荐实施顺序：

1. LAR-01：Gemini OAuth Refresh Token 兼容。
2. LAR-02：GitHub MCP 配置和 STDIO 连接修复。
3. LAR-03：Context7 目标传输路径修复。
4. LAR-04：Provider 通用诊断、协议兼容和必要的公共底层修复。
5. LAR-05：Quick / Named 恢复体验和用户提示。

说明：

- LAR-04 的协议审查、Fake Provider 测试设计可以在 Stage A / B 提前进行，为 LAR-02 和 LAR-03 提供证据。
- LAR-04 的共享 Gateway 代码修改应在 LAR-02 / LAR-03 的真实失败阶段已明确后集中实施，避免多个 Agent 同时修改同一文件。
- LAR-05 的只读生命周期审查可以并行；任何涉及 Epoch / Grant 的代码修改必须单独审查。
- 如果前置工作线发现后续工作线的方案不再必要，应提交证据并由负责人确认，不得为了完成任务列表而制造无必要功能。

**Stage D：统一集成与回归**

- 将五条工作线的改动集成到一个受控分支。
- 运行所有受影响的单元、集成、协议和回归测试。
- 执行真实 GitHub / Context7 Provider 验收。
- 执行授权的 Gemini Persistent Linking 和 Cloudflare Named / Quick E2E。
- 运行独立安全审查和反证检查。
- 形成一份统一的 Phase 1 验收结论。

### 5.3 依赖关系摘要

| 工作线 | 可并行的前期工作 | 主要依赖 | 共享文件冲突控制 |
|---|---|---|---|
| LAR-01 Gemini OAuth | 可独立核验协议和测试 | OAuth 策略批准、Schema Migration 审查 | OAuth Store / Token 文件只允许一个实施负责人 |
| LAR-02 GitHub MCP | 可与其他工作线并行复现 | Provider 诊断基础和当前官方 Server 版本核验 | Runner 文档与 Gateway 变更分别指定负责人 |
| LAR-03 Context7 MCP | 可与 GitHub 并行复现 | STDIO / HTTP 路径决策；HTTP 需 SDK 和安全评估 | Provider Config / Transport / Gateway 公共代码只允许一个集成负责人 |
| LAR-04 MCP 诊断 | 可最先开展协议审查和 Fake Provider 设计 | GitHub / Context7 复现证据 | 统一维护 Gateway 公共状态和协议代码 |
| LAR-05 Cloudflare | 生命周期审查可并行 | OAuth / Ingress 语义审查和真实 E2E 授权 | Ingress Epoch / Grant 代码只允许一个实施负责人 |

---

## 6. 统一安全与工程约束

### 6.1 身份与权限

- Server 继续作为身份、授权、工具治理和持久化状态的唯一权威方。
- Runner 继续作为本地进程、文件和 Provider 生命周期的实际所有者。
- MCP Provider 的工具发现不等于工具调用授权。
- 每次 tools/call 重新验证 Provider Instance、Runner、Project、Schema Revision 和当前权限。
- 不得因连接问题绕过 Scope、Project Grant、Owner 或 Origin 校验。

### 6.2 凭据管理

- 不将 OAuth Token、Client Secret、GitHub PAT、Context7 API Key 或 Cloudflare 凭据写入代码、普通配置、Git、Issue、任务 Prompt 或诊断输出。
- Runner Provider 继续采用显式环境变量映射，不得默认继承全部父进程环境。
- 所有秘密只允许通过当前已支持的受控机制注入。
- 如果某条路径没有安全的秘密注入能力，必须停止该路径的实现，不得临时使用明文配置替代。
- 测试只记录凭据是否存在、是否成功映射，不记录凭据值。

### 6.3 MCP 协议和 Provider 生命周期

- MCP、ACP 和 Native Plugin 是不同协议，不得混用。
- Provider 的进程存活、协议初始化、工具发现和工具调用成功必须分别表示。
- 工具目录和 Schema 不能跨 Provider Instance / Generation 误用。
- 协议不支持的能力必须明确标记，不得静默假装成功。
- 不得把原始 Provider stderr 直接返回给模型。
- Provider 崩溃后只恢复连接，不自动重放上一次可能产生副作用的调用。

### 6.4 不确定副作用

如果请求已经发送给外部 Provider，但响应丢失：

1. 标记 OutcomeUnknown。
2. 保留原始操作身份、Provider Instance 和必要证据。
3. 不自动重新执行 effectful tools/call。
4. 先通过只读外部状态或人工确认进行对账。
5. 只有证明操作幂等，或服务端明确支持幂等键时，才可按经批准的策略重试。

### 6.5 代码修改纪律

- 修改前先建立失败测试或最小复现。
- 优先最小修复，不顺手重构无关模块。
- 不无理由升级依赖。
- 不为了通过测试关闭 TLS、认证、协议检查或权限检查。
- 不降低现有 Workspace Boundary 约束。
- 不改变无关的 Job、Workflow Session、Goal、Agent Task 和 Durable Agent 语义。
- 数据库迁移必须有旧库兼容、失败恢复和回滚方案。
- 所有测试证据必须绑定实际 Commit 或 Working Tree Snapshot。

### 6.6 Git 与发布权限

本任务书本身不授予以下权限：

- Commit。
- Push。
- Merge。
- Release。
- Deploy。
- 修改默认分支保护。
- 更新上游 Remote。
- 修改真实外部账户或生产凭据。

这些操作必须由负责人单独明确授权。

---

## 7. 统一测试与验收策略

### 7.1 测试层级

| 层级 | 内容 | 证明范围 |
|---|---|---|
| T0 静态检查 | 格式、配置 Schema、文档示例、链接、依赖边界 | 基础一致性 |
| T1 单元测试 | OAuth Policy、Token Store、Provider Config、状态转换 | 局部逻辑正确 |
| T2 Fake Integration | Fake OAuth Client、Fake MCP Provider、Fake Tunnel | 协议和生命周期可控复现 |
| T3 本地真实 Provider | 官方 GitHub / Context7 Provider 的本地启动和只读调用 | 实际二进制和协议兼容 |
| T4 真实宿主 / 公网 E2E | Gemini Persistent Linking、ChatGPT/Gemini MCP、Cloudflare Named / Quick | 目标外部环境兼容 |
| T5 独立审查 | 安全审查、反证、回归覆盖检查 | 设计和实现没有明显绕过或遗漏 |

不能用低层测试替代高层测试的结论。例如 Fake Provider 通过不等于 Context7 真实服务通过。

### 7.2 回归范围

至少覆盖：

- OAuth Authorization Code / Token / Refresh / Revoke。
- rotating 和 reusable 两种 Refresh Token Policy。
- Client Registration 迁移和旧记录兼容。
- Client / Grant / User / Owner / Ingress 撤销。
- Public Ingress Host / Origin / Epoch / Generation fences。
- Quick / Named 生命周期和 stale callback。
- Runner MCP Provider 启动、initialize、tools/list、tools/call。
- Provider 超时、退出、并发、替换和恢复。
- Provider 凭据脱敏与日志边界。
- MCP Tool Schema、ToolDefinition、Binding 和权限校验。
- Workspace Boundary 检查。
- 受影响的 Windows / macOS / Linux 构建或测试。

### 7.3 真实环境验收记录

任何真实环境测试必须记录：

- 测试日期。
- 测试 Commit。
- 操作系统和版本。
- 宿主或 Provider 版本。
- 传输方式。
- 脱敏配置摘要。
- 实际执行步骤。
- 请求/响应阶段。
- 退出码和结果。
- 未覆盖的行为。
- 是否使用真实账户。
- 是否经负责人授权。

不得把秘密值作为证据。真实账户授权、Token 更新、Tunnel Stop / Restart 和外部写操作必须在开始前获得明确授权。

### 7.4 失败结果处理

- 测试失败必须保留失败证据，不得通过跳过测试或修改预期结果掩盖。
- 真实服务不可用时，记录阻塞原因和替代证据，不得虚构通过。
- 未完成的跨平台测试必须标记为未验收。
- 测试执行中断、Runner 替换或 Job OutcomeUnknown 时，必须先检查原 Job，不得盲目重新派发。

---

## 8. 统一交付要求

五条工作线最终必须合并为一份统一 Phase 1 交付结果，不建立五份独立任务书。

每条工作线的交付内容必须包括：

1. 工作线编号和负责人。
2. 起始 Commit、最终 Commit 和 Working Tree 状态。
3. 目标、范围和不负责范围。
4. 当前实现与源码证据。
5. 故障复现步骤、请求/响应阶段和根因结论。
6. 设计决策、替代方案和被否决方案。
7. 修改文件清单及修改理由。
8. Schema / Protocol / Data Migration 影响。
9. 测试命令、退出码、关键日志和结果。
10. 真实外部环境验收结果或未验收原因。
11. 安全影响、未关闭风险和停止项。
12. 回滚方案。
13. 独立审查结果。
14. 是否满足该工作线验收标准。

统一交付不得只提供“已修复”“连接正常”或截图。必须提供可以由另一位 Agent 在同一 Commit 上复核的证据。

### 8.1 必须更新的现有技术文档

按实际改动更新，不得为了任务完成而无关扩写：

- GitHub MCP：docs/RUNNER.md、docs/RUNNER.zh-CN.md。
- Context7 / MCP Provider：对应 Runner / MCP 文档。
- Gemini OAuth：对应 MCP / OAuth 文档和必要 ADR。
- Cloudflare：docs/CLOUDFLARE_CONNECTIONS.md、相关 MCP 连接指引。
- MCP Provider 诊断：对应协议和运维说明。

所有中英文文档的命令、参数、环境变量、状态和安全说明必须与实际实现一致。

### 8.2 统一验收报告

Phase 1 结束时形成一份统一验收报告，至少包含：

- 五条工作线逐项结果。
- 全局测试矩阵。
- 真实外部服务验收矩阵。
- 安全和红队结论。
- 未解决问题和明确延期事项。
- 代码 Commit 与回滚位置。
- Phase 1 是否通过。
- 是否允许进入 Phase 2。

Phase 1 未通过时，不得以“主体已完成”名义进入 Phase 2。

---

## 9. 统一验收门禁

### Gate 0：基线与范围确认

通过条件：

- 五条工作线均核对当前源码和基线 Commit。
- 所有工作线均有明确的复现目标和输入白名单。
- 不存在共享工作树冲突。
- 没有未经批准的真实账户操作。

### Gate 1：根因与协议证据

通过条件：

- Gemini 实际 OAuth 模式和 Refresh Token 行为已核验，或明确记录无法获得的证据。
- GitHub Provider 的真实版本、命令、环境映射和失败阶段已核验。
- Context7 当前传输方式和失败阶段已核验。
- MCP Gateway 的协议和诊断限制已定位。
- Quick / Named 的生命周期、Epoch 和授权变化已区分。

任何工作线只有假设而没有证据时，不得进入涉及安全策略或数据库 Schema 的实现。

### Gate 2：设计与安全批准

通过条件：

- Gemini Refresh Token Policy、旧记录迁移和并发语义获得负责人批准。
- Context7 传输选择获得负责人批准。
- 远程 HTTP 的 SSRF、TLS、Endpoint 和 Secret 注入方案通过审查。
- MCP SDK 采用与否有证据支持。
- Cloudflare Epoch / Origin / Owner 规则明确保持不变。
- 不存在通过削弱安全控制换取连接成功的设计。

### Gate 3：实现与自动化回归

通过条件：

- 五条工作线的代码和文档修改均在授权范围内。
- 对应单元、Fake Integration 和回归测试通过。
- OAuth Migration 和旧记录兼容测试通过。
- Provider 生命周期、协议兼容和脱敏测试通过。
- Workspace Boundary 和相关静态检查通过。
- 没有新增未解释的 P0 / P1 安全或正确性问题。

### Gate 4：真实集成验收

通过条件：

- Gemini Persistent Linking 在获授权的真实环境中通过。
- GitHub 官方 Provider 完成 initialize、tools/list 和只读 tools/call。
- Context7 目标传输路径完成 initialize、tools/list 和 query-docs。
- Provider 诊断能定位真实失败阶段且不泄露秘密。
- Cloudflare Named / Quick 的预期授权行为和重新连接体验通过。
- 没有未确认的副作用被自动重放。

若外部环境不可用或授权未提供，Gate 4 必须标记为未通过或部分未验收，不能以 Fake 测试替代。

### Gate 5：独立审查与 Phase 1 签收

通过条件：

- 独立 Agent 完成安全审查和反证审查。
- 全部修改可追溯到基线和工作线。
- 测试证据绑定最终 Commit。
- 回滚方式可执行。
- 未解决问题有明确风险等级和责任人。
- 负责人明确签收 Phase 1。

只有 Gate 0–5 全部通过，Phase 1 才能正式标记为 PASS。

---

## 10. 全局停止条件与升级机制

任何工作线遇到以下情况必须立即停止相关实施并回报：

1. 发现基线中的关键事实与当前源码不一致，且影响安全或方案选择。
2. 需要扩大 OAuth Scope、Project Grant、Runner 权限或网络出口。
3. 需要读取、导出、复制或记录真实 Token / API Key / Client Secret。
4. 需要取消 Refresh Token 撤销、Quick Epoch 轮换或 Origin 校验。
5. 数据库迁移可能破坏旧 Token、Client、Grant 或历史记录。
6. 外部服务协议与当前设计假设不一致。
7. 需要关闭 TLS、跳过认证、放宽 SSRF 或绕过 Schema 校验。
8. Provider 工具调用出现 OutcomeUnknown 且无法安全对账。
9. 多 Agent 正在修改同一共享文件或工作树，无法确定写入所有权。
10. 测试无法证明运行在当前源码版本。
11. 需要超出本任务书范围的 OS 权限、Secret 管理或后台自主执行能力。
12. 发现 P0 / P1 安全问题，继续实施可能扩大风险。

停止回报必须包括：

- 触发条件。
- 已取得的证据。
- 影响范围。
- 已完成和未完成的操作。
- 是否产生外部副作用。
- 推荐的安全下一步。
- 需要负责人批准的具体决策。

不得为了保持进度而自行降低验收标准。

---

## 11. Phase 1 结束后的阶段边界

Phase 1 只负责外部集成可靠性和 Provider 互操作，不代表 Local Agent Runtime 已具备完整自主 Agent 能力。

Phase 1 通过后，才允许依据目标架构设计书另行启动：

- Phase 2：OS Sandbox、网络出口、Secret Lease 和人工审批。
- Phase 3：Planner / Scheduler / Worker、自主任务状态机和多 Agent 调度。
- 后续模型、知识、性能和产品化阶段。

Phase 1 期间不得提前开放高权限无人值守 Agent。当前 Project 根目录限制、Runner 环境隔离和工具授权不等于 OS Sandbox。

---

## 12. 负责人批准项

以下事项需要负责人明确批准。任务书创建本身不代表这些批准已经发生。

| 决策项 | 本任务书建议 | 批准状态 |
|---|---|---|
| Phase 1 总体范围 | 按本任务书五条工作线执行 | 待批准 |
| Gemini Refresh Token Policy | rotating 保持默认；reusable 仅按 Client 显式启用 | 待专项设计审查 |
| OAuth Schema Migration | 旧 Client 默认迁移为 rotating | 待批准 |
| GitHub MCP 配置修复 | 按核验后的官方 Server 版本修正 | 待批准 |
| Context7 STDIO | 优先复现并修复当前本地路径 | 待批准 |
| Context7 Streamable HTTP | 仅在当前需求确实要求时实施，先过安全门禁 | 待批准 |
| MCP SDK | 完成兼容性与 License 评估后决定 | 待评估 |
| MCP Provider 诊断 | 增加分阶段状态、脱敏诊断和端到端健康判断 | 待批准 |
| Cloudflare Quick / Named | 保留现有 Epoch / Origin 安全语义，改善长期连接体验 | 待批准 |
| 真实外部账户联调 | 按测试项单独授权，不自动操作生产授权 | 待批准 |
| Commit / Push / Release | 不在本任务书默认授权范围 | 未授权 |

---

## 13. Phase 1 最终目标

Phase 1 完成后，Local Agent Runtime 应达到：

- Gemini 在明确支持 Persistent Linking 的客户端模式下能够稳定刷新授权，同时其他 OAuth Client 继续使用原有 rotating 默认策略。
- GitHub MCP Provider 能够按照已验证的官方启动契约稳定连接。
- Context7 能够通过实际需要的 STDIO 或 Streamable HTTP 路径稳定工作。
- MCP Provider 的进程、协议、工具目录和调用健康状态可区分、可诊断、可审计。
- Cloudflare Named 适合长期连接；Quick 的临时域名和重新授权行为明确且符合安全设计。
- 任何凭据都不会因诊断、工具发现或错误投影泄露。
- 任何不确定副作用都不会因自动重试而重复执行。
- 所有结论都有与实际 Commit 对应的测试和外部验收证据。

**Phase 1 的完成标准不是让连接状态显示为绿色，而是证明模型宿主、OAuth、MCP Provider、Runner 和 Public Ingress 在真实运行条件下形成了可靠、可解释、可恢复且不削弱安全边界的连接链路。**
