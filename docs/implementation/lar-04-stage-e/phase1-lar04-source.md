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
