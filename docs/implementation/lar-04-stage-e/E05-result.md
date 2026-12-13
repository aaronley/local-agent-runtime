# E05 专项整改阶段结果 — BLOCKED / P0

日期：2026-12-09；父基线 fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0。
独立工作区 E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-e6ad424c。
用户授权 E05 开工；本轮不提交、不集成、不推送、不执行 E06/E07、真实 Provider、真实凭据、生产或外部联网。开工时 E00 18/18、R8 31/31、E04 集成证据 13/13 匹配。基于冻结 Charter E05-01～05 与 decision-log 写入上限；未新增其他授权路径。

## 实施与发现

1. AUD-09：Runner 原先将非 initialize 响应中的 result.protocolVersion 误当协商字段。实际先写反证夹具，基线 Job wc_job_sgSV7wakmEQIbNBy 1 PASS/1 FAIL，退出101；失败为正常 list 的业务扩展字段触发 provider_protocol_version_unsupported。仅在现有 STDIO writer/reader 间保存当前连接实际发送的 initialize 请求 ID，在匹配响应时检查版本且消费该关联；数值/字符串 ID 不混同、不消费非响应/其他 ID。SDK 仍负责 JSON-RPC 及生命周期；保留原已知版本、未知版本/无 initialize 路线拒绝与 E04 诊断。修复后 Job wc_job_CTqDbzODhrZGGsXt 2 PASS/0 FAIL，退出0；新增精确关联测试也在最终 Runner 套件通过。三种指定版本实际初始化/列表/调用通过；分页及结果边界由现有独立测试覆盖，未声称每版本完整笛卡尔积。
2. AUD-07：Server 合成 AuthContext 反证表明共享 Schema 不授予权限，Project-share scope、Runner transport scope、无 scope 和合成 scope 移除的 list/status/describe/call 均被拒绝；Registry owner/grant 准入分区测试通过。没有缩减合法观察共享，也未建立第二套权限体系。
3. **E05-F01 / P0**：真实 Registry 代码的隔离反证 e05_queued_owner_revocation_probe 失败。Alice 获准入队，合成 bootstrap 同一实例重新注册 owner Bob；Alice 已失去当前 Runner 访问权，但 poll 返回了旧工作。测试在工作分发处失败，未运行实际 Provider、未证明生产泄露。根因：requests.rs:2005 准入 assert_runner_access；2034 构建 McpGatewayDispatchFence；dispatch_fence.rs:19 的 MCP 栅栏只保存 runner/provider 实例；polling.rs:206–260 取出请求时没有原调用者权限重检。现有实例防重定向不能替代权限失效检查。按 Charter 将已证实分发层越权提升 P0 并阻止发布。
4. E05-F01 的最小根因修复需要新增现有 crates/webcodex-runner-registry/src/dispatch_fence.rs 写入权限（冻结 decision-log:19,27 未列该路径），故不越权修改，不削弱反证。建议授权：栅栏保存最小非秘密现有 RunnerAccess/授权主体快照，入队复用现有权限模型，分发前依据当前 Runner owner/grant 状态重新校验；被拒绝的未分发工作 NotStarted，保持 E02 已分发效果未知、不自动重放。该修复不能冒称解决真实 token 同 owner 撤销；须明确撤销可见性与分发时机合同，并验证必要的合成反证。不得新增独立权限系统或读取凭据。
5. SDK ADR 已形成；继续精确固定 rmcp 3.12.1 client 部分采用，保留 ManagedChild/STDIO/现有权限与期限。双语 MCP 文档同步支持范围。未新增依赖，未宣称 native HTTP 或 2026-07-28 已支持；实时安全维护、公告及完整许可证/跨平台实测仍属未验证。

## 验收状态

| 门禁 | 状态 | 依据 |
|---|---|---|
| E05-01 | FAIL / P0 | E05-F01；准入/共享观察反证通过，已排队权限失效反证失败；真实凭据撤销未实测 |
| E05-02 | 主要协议整改通过，待最终专项验收 | 精确 initialize 关联，三版本列表/调用，未知版本及无 initialize 路线拒绝；缺失 serverInfo/能力与分页/结果边界现有 Runner 测试通过 |
| E05-03 | BLOCKED | 三能力独立夹具通过；旧产物未固定，四组合真实实测或经负责人批准等价 harness 未完成 |
| E05-04 | 分层测试与文档通过，真实边界保留 | 期限、通知洪泛、回调、分页/内容/资源上限；通用 progress/cancel 不对模型提供；真实 ResourceLink 未执行，未批准为发布范围 |
| E05-05 | ADR 已交付，待专项验收 | 三路线比较、锁定 SDK/许可证本地证据；保留 E03 供应链和发布门禁 |

权限与兼容矩阵：evidence/E05/authority-compatibility-matrix.md；SDK：sdk-adr.md、sdk-local-facts.log。

## 离线组合回归（实际）

VS18 BuildTools x64 / cargo test --locked --offline --no-run -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex --message-format=json；隔离 target/e05-tests，单线程执行选定测试过滤器。编译退出0，测试 Job wc_job_ACU9D2Z_9eQc2um0 终态 exit1（预期反证保持红）。七套件合计203次，202 PASS、1 FAIL、0 ignored；不是整体 PASS。测试二进制实际路径及 SHA-256 见 test-artifacts.log。

| 套件 | PASS | FAIL |
|---|---:|---:|
| Registry MCP | 19 | 1 |
| Core MCP | 18 | 0 |
| Server MCP | 19 | 0 |
| Trace | 41 | 0 |
| Plugin | 9 | 0 |
| Coding Agent | 4 | 0 |
| Runner MCP | 92 | 0 |
| 合计 | 202 | 1 |

E04 的197次选定回归与六项新增反证均已执行，其中唯一失败为新 E05-F01。保留原始日志；未掩盖失败。cargo fmt --all -- --check、git diff --check 均0；Cargo.lock SHA-256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4 不变。未运行完整全仓测试或发布可信构建。

## 停止点

HEAD 仍是父基线；7个 tracked 文件发生修改，E05 自己的报告及证据未提交。产品代码修复仅 Runner MCP gateway，另有专用测试/夹具及中英文文档。dispatch_fence.rs、requests.rs、polling.rs、其他 auth 文件均未修改。冻结指纹见 evidence/E05/candidate-sha256.txt。当前 E05 **BLOCKED / NO-GO**，不提交、不集成、不继续 E06/E07。下一步只批准 E05-F01 最小修复涉及的分发栅栏路径及 E05-03 等价协议 harness/旧版本固定方案；原有权限、执行与生命周期合同不变。修复后进行定点反证与必要离线组合回归，不重开全量审计。
