# E04-R1 独立冷上下文复审与验收补证任务卡
状态：BLOCKED — 独立执行入口的权限门禁未通过；不得视为审计完成。
基线：c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6
待审 Worktree：E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d

## 1. 执行权限与角色
由未参与 E04 开发的独立 Agent 在新模型会话执行，不引用历史开发对话。使用当前 E04 Worktree；原开发 Agent 停止写入。先只读审查，再对证据缺口增加合成测试与专项证据文档；不修改产品源码、E00 冻结文件、原 E04 报告。发现产品缺陷则提出最小整改任务卡，判 REJECT/BLOCKED，等待负责人批准。禁止暂存、提交、集成、推送、生产操作、凭据访问、真实 MCP Provider、网络检索、安装依赖、E05–E07。禁止绕过运行权限门禁。任何通过不自动授权提交或集成。

## 2. 权威输入与冻结
- AGENTS.md 及适用仓库规则。
- docs/implementation/lar-04-stage-e-remediation-charter.zh-CN.md 的 E04 与通用门禁。
- docs/implementation/lar-04-stage-e/{manifest.md,matrix.csv,decision-log.md,phase1-lar04-source.md,P0-INTEGRATION-result.md}。
- HEAD 至未提交 E04 工作区的实际差异（含未跟踪报告）；先核验 HEAD、git status、输入文件 SHA-256，并完整审查相关调用路径。
- 先独立形成发现和测试预期，再读取 E04-result.md 与 evidence/E04/state-contract.md 作为对照，禁止直接采用开发者结论。

## 3. 审查任务及证据
| ID | 工作与通过门禁 |
|---|---|
| R1-01 | 构建十阶段可达迁移表，逐边给出触发、源/目标、P/T/I/D、generation、故障与成功字段、锁及现有或新增测试映射；覆盖首次/再次发现、所有早退、失败、退役和替换；非法组合必须拒绝或有明确兼容依据。不要将静态布尔组合测试等同于迁移证明。 |
| R1-02 | initialize/list/call/idle × EOF/timeout/invalid response，实际合成传输故障覆盖表；保留真实阶段、首因、退役后诊断和正确分发状态。闲置无在途请求的 timeout 如无可定义事件，标为待合同裁决，禁止为补齐表格增加 ping 或假造故障；不可直接宣布 N/A 获批。 |
| R1-03 | 使用同步屏障/夹具握手而非纯 sleep 推测顺序：初始化拒绝、发现/调用在途、终止信号与 status 交错、死进程、忙状态、重载替换、旧代次迟到、连接回收及新显式请求。每次快照检查 state/phase/P/T/I/D 和代次一致性、首因保持。Q02 ≤2s 单调时钟，从可证实故障起计；状态查询不得启动、ping、list、call、重连或重放。 |
| R1-04 | 成功时间只在合法非业务错误结果更新；超时、EOF、非法结果、isError=true、重连与配置替换的历史/当前代次语义逐条验证。挑战 Configured 非零代次、Retired 代次0及旧诊断兼容；检查 process_alive 的观测/实际清理语义，不把逻辑退役冒充进程树归零。 |
| R1-05 | 原 Phase1 Charter 18 个必测场景逐一映射源码与实际测试，覆盖启动失败、环境、capabilities/serverInfo、版本、分页、界限、并发、替换、stderr 等；保留 E01 安全投影/Trace 与 E02 相关性/OutcomeUnknown/NotStarted/能力/禁止自动重放合同，Q01。不能用 E05/E06 后续工作掩盖本任务的硬门禁。 |

## 4. 测试与停止
只用本 Worktree、已安装标准 MSVC x64 工具链、独立 target/e04-tests 和 target/e04-temp，cargo --locked --offline。不得引入 wrapper、依赖、全量发布测试或真实 Provider。新增反证限定既有 gateway 测试模块及合成夹具，不削弱原断言/阈值；不得通过产品源码修改让测试变绿。记录源码/测试 SHA-256、命令、实际退出码、完整相关日志、测试过滤器与去重统计；零匹配不得计入 PASS。失败或阻断保留，不无授权改产品源码。

交付：evidence/E04/independent-review.md，包含：
1. 基线、执行身份与隔离方式、输入指纹。
2. 每个发现的严重级别、文件行、触发、最小反例、影响、静态/实测证据与建议。
3. 十阶段可达迁移矩阵、故障阶段矩阵、并发交错矩阵、原 Charter 18 项覆盖矩阵。
4. E04-01～05、Q01/Q02 逐项 PASS/FAIL/BLOCKED/NOT_RUN；不适用需明确合同与审批依据。
5. APPROVE/REJECT/BLOCKED 结论及未关闭项。只有全部适用冻结门禁有实证且无阻断缺陷方可 APPROVE；未获负责人批准不得提交或集成。

## 5. 首次调度实际记录（供负责人，不作为复审结论）
2026-12-09：已启动独立 OpenCode ACP Run，未传 context_session_id。
Run ID: wc_agent_run_t7p9TdVouybE4UnyMKldW3HQmb1zvCPGUzX63MVfT30
实际终态 cancelled；执行在初始 git rev-parse HEAD / git status / git diff --stat 权限请求后停止。没有独立审计结果、未完成测试补证。取消的具体权限策略原因未经证实。
取消后直接通过已授权项目工具核验 git status，七个既有源码/文档修改与两份 E04 未跟踪报告路径一致；未观察到新增测试或源码路径。此记录不证明文件字节未变化，复审须重新核验 SHA-256。
后续使用独立新会话读取本任务卡，或在负责人正式解决 OpenCode 所需最小权限后重新授权调度；不要为完成任务扩大通用 Shell 权限、绕过审批或重放原 Run。
