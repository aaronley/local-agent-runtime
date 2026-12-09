# E05 续轮正式结果报告（R1）— E05-F01 整改通过 / E05-03 兼容门禁未通过

日期：2026-12-09。父基线 fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0，独立 Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-e6ad424c。原 E05-result.md 和 evidence/E05/candidate-sha256.txt 保留为历史阶段证据；本报告是续轮权威结论，不冒称原始阶段曾通过。

## 1. 授权与候选身份

仅执行负责人明确批准的 E05-F01 最小整改、dispatch_fence.rs 写入授权、固定源码四组合离线等价 Harness，以及必要的定点反证、组合回归、证据和报告。未修改冻结 Charter/E00、E04 历史报告或 SDK/依赖；未启动真实 Provider、生产服务、真实凭据操作、外部联网依赖、E06/E07、提交、集成或推送。开工核验原22项文件指纹全匹配；结束时19项原内容未变，3项授权更新（Registry 专用测试、双语 MCP 文档），新增3个 Registry 产品文件修改，最终 tracked 差异10文件，HEAD 不变，staged=0。Cargo.lock SHA-256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4。详见 R1/final-verification.log 和新冻结 manifest。

## 2. E05-F01 — 根因修复与定点反证

McpGatewayDispatchFence 增加现有 Option<RunnerAccess> 非秘密授权投影；enqueue_mcp_gateway 保存准入时 auth.cloned()；poll_checked 在 Registry 同一锁内、实际出队分发前以现有 assert_runner_access 对当前 Runner 再检查，沿原 typed MCP 拒绝路径返回 stale_runner / NotStarted（隐藏不可访问目标、无请求交给 Runner）。未增加 wire 字段、权限系统或主动 token/Provider 探测。保留精确 Runner/Provider 实例栅栏；不改变已分发请求的 E02 语义、重放禁止及历史效果处理。仅为测试栅栏构造增加授权字段，原始失败 probe 未减弱；新增效果请求测试验证旧 owner 请求被拒绝、新 owner 请求正常取得、队列不重放。

时序：权限变化在 Registry 当前注册状态中生效，且先于同锁分发点，则旧请求拒绝。已经分发的请求不因后续撤权被改报 NotStarted。每次新 ingress 仍走既有认证与 scope 校验。此处的准入授权投影不是实时 token/grant 撤销观察器；同 owner 的真实 token 撤销若未反映在 Registry，未证明其可以撤回已经入队的请求。不访问真实凭据、不扩大冻结合同；双语 MCP 文档明确该边界。若发布合同要求任何尚未分发的真实凭据即时撤销，尚需正式合同澄清，不能宣告已具备该能力。

原 E05 registry.log 证明同实例 owner 变化的 probe 曾 FAIL。修复后 wc_job_3WirNTwKsUbuPMzT exit0，21 PASS/0 FAIL/0 ignored（R1/registry-after.log）；新增 e05_queued_effect_revocation_does_not_block_new_owner_or_replay、原 e05_queued_owner_revocation_probe 和已分发断线不重放反证均 PASS。E05-F01 在批准的 Registry 访问权变化范围内关闭，仍须独立复审，不声称所有 OAuth 撤权路径已实测。

## 3. E05-03 四组合实际离线验证

旧版固定为 b97d89cbb04995e39e18579d4f5aca1f27e8000e（Stage D 归档），新版为 fc6d1b58 加最终 E05 产品源码（候选指纹）。选择依据：原 E05 历史源对象与 Stage D 语义基线；没有擅自使用另一较新版本掩盖老版本问题。旧与新 Cargo.lock、Runner Cargo.toml、ManagedChild 源目录无差异；直接使用已记录 Cargo 编译产物中精确 rlib，未下载依赖。完整 Gateway/Core 源码实际编译；从对应版本 Server、Registry 中提取实际结果投影/校验/已分发错误归一代码。配置和环境过滤源自对应版本。合成外层 envelope、广告 capability mask 和精确 provider/runner identity；实际运行版本各自 fake stdio 子进程；没有运行完整旧/新 Server 服务或 HTTP/OAuth 路径。Runner capability 词表和 Server 三项 supports 映射已核对；Harness 独立测试八组 capability mask 及 wire 默认值，不宣称完整真实注册握手已运行。真实 Registry identity/旧实例防重定向回归独立通过。

运行入口 R1/compat_harness.py、compat_harness.rs（VS18 MSVC x64 环境，py -3；依赖先前 target/e05-compile.jsonl 的确切 rlib 记录；重新执行需清洁、尚不存在的脚本指定输出目录）。R1/compat-run1.log 首次因测试 Harness 把 wire inputSchema 误读作 input_schema 中止，两版源码已经编译成功；不是产品缺陷。修正测试数据字段后独立输出 target/e05-compat-r1-run2，wc_job_EnxESaFj9wEOydpO terminal exit1；四组合共200项全部执行，181 PASS/19 FAIL。R1/compat-run2.log 保存来源、依赖、实际二进制 SHA-256 和逐项结果，R1/compat-marker-evidence.txt 保留合成 Provider 的计数原始记录。源代码/编译产物身份不同于生产二进制验收。

| Server | Runner | PASS | FAIL | 结论 |
|---|---|---:|---:|---|
| Stage D 旧 | Stage D 旧 | 36 | 14 | 历史缺陷对照，不可作为新合同合格组合 |
| Stage D 旧 | E05 新 | 45 | 5 | 诊断反向兼容失败，旧 Server 仍有 E02 错误语义 |
| E05 新 | Stage D 旧 | 50 | 0 | Harness 范围内通过 |
| E05 新 | E05 新 | 50 | 0 | Harness 范围内通过 |
| 合计 | | 181 | 19 | 四组合已执行；原完整兼容门禁 FAIL |

每组50项：8个 Provider 列表 + 唯一实例清单，八个 capability mask × (ResourceLink、EmbeddedResource 文本、EmbeddedResource blob、diagnostics)，三种常规/图像/业务错误结果保真，RPC/断线效果及各自单次计数，已分发错变体、旧 Provider 身份拒绝。三个增量能力独立；不支持的已分发结果必须保留 OutcomeUnknown，不将拒绝等同支持。旧/旧14项：12个未协商资源类型返回 Completed 错误、1个 RPC 错误 Completed、1个错变体 NotStarted。旧/新5项：4个诊断启用 mask 解码失败、1个错变体 NotStarted。旧 Server 的错变体失败是 E02 历史缺陷，对旧源码无法通过修改候选修复。新 Server 对旧 Runner 的已分发 Completed 错误归一有效；未协商结果拒绝、业务 isError、文本/图像/嵌入式资源/链接保真、旧 Provider 不启动/不重定向、断线不重放等通过本 Harness 的对应断言。

兼容缺陷 E05-C01（旧 Server + 新 Runner）：旧 Core McpGatewayProviderDiagnostics 严格 deny_unknown_fields；E04 新增 connection_generation / last_successful_call_generation。实际新 Runner 成功调用后两字段均存在；旧 Server 解码失败。独立因果控制 R1/compat_diagnosis.py、compat-diagnosis.log：原始响应拒绝，仅去除任一字段仍拒绝，去除二者才接受，新 Server 接收原始响应成功。删字段仅为隔离反证，未用于产品或改变 E04 合同。Harness 的 decode=false 是实际版本化 DTO 反序列化失败；后续合成 envelope 走现有 invalid response 分支，不能等同旧完整 HTTP 服务必定返回相同错误。未对真实旧服务端产生调用。建议固定受支持的升级顺序为先 Server 后 Runner，禁止旧 Server 与新版 Runner 混用；此为待负责人决定的发布兼容范围，不是本轮自动批准。若必须双向兼容，应另行批准最小版本化诊断能力协商；不能移除 E04 历史代次字段或静默放宽语义。旧 Server 既有 E02 缺陷需升级 Server，不能由新版 Runner 单方面修复。

## 4. 当前候选离线组合回归

wc_job_UQKieAE3i3OkMcDB terminal exit0；标准 locked/offline Cargo test --no-run 编译选定四包，执行确定二进制的七个过滤器（单线程），路径和 SHA-256 见 R1/test-artifacts.log。Runner 92、Registry 21、Server 19、Core 18、Trace 41、Plugin 9、Coding Agent 4，共204 PASS /0 FAIL /0 ignored（选定测试执行次数，非全仓）。格式和 Git diff check 均退出0。原 E05 协议缺陷前后对照和 E04 定点回归已保持，未重启 E04 全量审计。四组合失败单独统计，不以204绿色覆盖。未执行 E06 全量或标准发布构建。

## 5. 验收与停止点

| 项 | 本轮状态 |
|---|---|
| E05-01 | E05-F01 定点整改通过，准入/主体分区与 Registry 撤权反证通过；真实凭据撤销即时性仍未实测 |
| E05-02 | 原协议整改及定点回归通过（继承本候选验证） |
| E05-03 | 四组合测试完成，完整双向兼容 FAIL，待负责人批准支持范围/升级顺序或另批最小兼容整改 |
| E05-04 | 原有分层测试通过；真实 ResourceLink 缺口及不支持功能说明保持 |
| E05-05 | 原 SDK ADR 已交付，rmcp 3.12.1 部分采用不变，未联网复核公告/供应链发布门禁 |

**正式结论：本轮两项授权工作已执行并收敛，F01 最小修复完成；E05 尚不能无条件验收通过或发布。** 建议仅处理 E05-03 发布范围决策：在可保证 Server-first 且不回退到旧 Server 的运维合同下，评估是否批准旧 Server 混用不受支持（不抹去历史失败）；否则另批最小兼容整改。真实凭据撤销和既有发布门禁继续明确记录。当前报告、证据和候选均冻结，不提交、不集成、不推送、不执行其他工作线。下一步由负责人批准，不自动开始。
