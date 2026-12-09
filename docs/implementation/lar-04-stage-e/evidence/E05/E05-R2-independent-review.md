# E05-R2 独立定点复验报告 — APPROVE / GO（专项本地集成）

日期：2026-12-09。**裁决：E05 在负责人批准的 Server-first 支持范围内专项验收通过；E05-F01 CLOSED。建议结束本专项整改并等待本地提交及受控集成授权。** 不等于生产发布或完整 Stage E 验收。

## 1. 审查范围、身份及证据完整性

用户已明确批准 Server-first 受控升级、旧 Server + 新 Runner 不支持、保留历史失败且不增加旧版本兼容层。本轮仅审查 R1 冻结候选，复验 F01、四组合 Harness 及原安全/执行合同，不重开 E04 或全量审计。

Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-e6ad424c；父 HEAD fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0；独立审查 Session wc_sess_mGijYZRF7AuISen6。审查 Session 独立，但同一对话知悉此前开发上下文，并非完全冷上下文盲审。结论依据实际重跑和独立证据核验，不以开发自述代替。

R1 candidate-sha256.txt SHA-256 611c1a74c4282779c25b81e0794b4d89df9387eb40352f5dd29137a4e148fc17，开工及终局44/44匹配；R1报告SHA-256 f17eb9d6de7859f3fdb6d1eedb8a566a60066a61aa16f8023e63f994455a8b89。E00 18/18、R8 31/31、E04 integration 13/13均按父提交原始Git blob核验。直接以历史R8清单检查当前E05工作树曾在第一个已授权修改的源码处失败；改用父Git blob比对确认原E04全部匹配，工作树相对R8六项差异均属E05范围；不是候选漂移。WebCodex直接Python解释器启动不可用，未执行/未写入，改用已存在py -3本地启动器，无新安装。终局10个tracked路径不变，Cargo.lock SHA-256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4，HEAD不变，staged=0，fmt/diff check=0。原失败日志、报告、合同和候选文件保持原始字节。

## 2. E05-F01 定点源码审查与反证

- Registry dispatch_fence.rs:20–26新增现有 Option<RunnerAccess>，不添加序列化wire字段或凭据。access.rs:5–15为可见性、owner bypass、username、group投影；root runner_http/auth.rs:3–30从现有 AuthContext 构造，保留现有主体与组的策略。
- requests.rs:2005准入 assert_runner_access，2034–2039保存auth.cloned()与精确Runner/Provider实例。root src/mcp_gateway.rs:144–146 authorized 要求mcp:local；共享Schema不是权限。未扩大scope或bootstrap权限。
- polling.rs:70获取Registry锁，206–279核验保存的MCP栅栏，238–250调用相同assert_runner_access；304–314沿原拒绝路径返回stale_runner / NotStarted、移除waiter，不下发；458才标记dispatched。poll与poll_for_connection同经poll_checked，当前transport lease检查不变。同一锁下重检并分发，避免已知owner/group变化后仍下发旧请求。access_control.rs保留既有组匹配、owner检查、隐藏未授权Runner以及管理员/Bootstrap边界，不建第二套权限。返回安全类别，不披露授权细节。
- 原始probe e05_queued_owner_revocation_probe 未削弱，历史registry.log证明FAIL/exit101；本轮重跑PASS。e05_queued_effect_revocation_does_not_block_new_owner_or_replay亦PASS：旧效果请求拒绝、合法新owner正常分发、无旧请求重放。原实例替换、错误栅栏、关联、已分发断线不确定、旧错误归一、观测隔离与共享Schema非授权反证均通过。
- 时序以Registry内可观察权限变化先于分发线性化点为准；同owner的真实OAuth scope/token撤销若未反映到Registry，并非实时撤销监视器，未证明能撤回已经排队的请求。已分发效果不自动变成NotStarted或被撤销；真实凭据、真实撤销/副作用组合仍属发布门禁，不冒称通过。双语MCP既有候选文档明确该限制。

实际新Cargo构建并运行，Job wc_job_cabkNJmtEVDHePQ5 terminal exit0。VS18 x64 MSVC，CARGO_NET_OFFLINE=true，target/e05-tests、TEMP/TMP隔离，cargo test --locked --offline --no-run -p webcodex-runner-registry -p webcodex --message-format=json；依Cargo实际返回的测试产物运行mcp_gateway --test-threads=1 --nocapture。Registry 21/21、Server 19/19，共40 PASS，0 failed、0 ignored；产物身份与命令见R2/targeted-recheck.log。不是重新运行全仓204项。**F01 CLOSED，未发现需要追加整改的已证阻断。**

## 3. E05-03 Harness 独立定点复验

批准的等价协议harness而非完整服务部署。旧源码b97d89cbb04995e39e18579d4f5aca1f27e8000e，当前新版fc6d1b58+R1冻结候选。审查原compat_harness.py及.rs所使用的版本化Core/Runner实际源码及对应Server结果投影/Registry接受表达式，Cargo.lock与进程实现相同；合成外层注册/队列/envelope及capability mask，独立进程通过JSON交换真实DTO，使用真实版本化Runner管理器和各版本fake STDIO子进程。该覆盖不包括完整注册握手、真实HTTP/OAuth或真实Provider。生产版本交叉身份防重定向的其余证据来自Registry真实代码回归，不能将合成外层冒称真实服务。

冻结脚本仅在内存中替换唯一输出目录为target/e05-compat-r2-review；不修改脚本、测试逻辑或oracle，不复用旧输出。Job wc_job_JDZ3eKyIlP0RVjpy terminal exit1，源于保留的19项旧组合失败；不是执行中断。独立核验200个唯一(pair,case)键与R1的完整JSON记录逐项完全相同；每组50项的独立预期case集合及失败集合均匹配，八组mask、启用位与不确定执行状态复核通过；各组合rpc_error/crash marker各恰一次call。18份版本化源指纹与实际Git blob/候选文件匹配，8份依赖rlib与记录的Cargo实际路径及字节匹配；R1和R2各6份产物SHA-256与对应构建日志匹配（不声称跨构建二进制逐字节复现）。见R2/compat-replay.log及compat-oracle.log。

| Server | Runner | R1 | R2 | 经批准的支持范围 |
|---|---|---:|---:|---|
| Stage D旧 | Stage D旧 | 36/50 | 36/50 | 历史缺陷对照 |
| Stage D旧 | E05新 | 45/50 | 45/50 | 不支持 |
| E05新 | Stage D旧 | 50/50 | 50/50 | 支持，PASS |
| E05新 | E05新 | 50/50 | 50/50 | 支持，PASS |

全矩阵181 PASS/19 FAIL，不篡改为200 PASS；已批准受支持路径100/100。旧旧的12个资源未协商Completed错误、RPC错误Completed及错误变体NotStarted共14项；旧新的4个诊断解码失败及错误变体NotStarted共5项均原样复现。R1因果控制确认旧DTO deny_unknown_fields遇E04两项generation字段不兼容，删二者仅为隔离诊断，不进入产品；R2重跑复现4个诊断mask失败，不重做额外审计。E05-C01保留为不支持组合的已知限制，不增加兼容层。新版Server旧Runner的旧Completed错误归一、三能力独立、文本/图片/业务错误/资源保真、实例拒绝与禁止重放均在获准Harness范围通过。

## 4. 负责人批准的支持范围（双语决策记录）

中文：仅支持 Server-first 受控升级：先升级Server，确认新版Server与仍旧版Runner的兼容验证及适用安全门禁，再升级Runner。旧Server与新Runner组合不属于支持范围；不得在仍运行新版Runner时单独回退Server至旧版本。旧/旧为历史基线对照而非本候选质量合格证明。保留历史失败，不为旧Server增加兼容层，不削弱新代次诊断和E02执行语义。实际生产升级、回滚和发布需另获授权及满足原发布门禁；本报告不实施升级/回滚，也不宣称存在自动版本阻断机制。

English: The supported controlled upgrade sequence is Server-first: upgrade the Server, verify the supported new-Server/old-Runner pairing and applicable safety gates, then upgrade the Runner. Old Server/new Runner is unsupported; do not roll back the Server alone while a new Runner remains active. Old/old is a historical control, not a qualified new-candidate configuration. Retain all historical failures; do not add a legacy Server compatibility layer or weaken generation diagnostics or effect semantics. Actual production upgrade, rollback, and release require separate authorization and existing release gates. This record does not implement an automatic version gate or authorize a deployment.

该决策已由负责人批准，作为本轮权威支持范围归档；只读复验不更改冻结产品及双语候选文档。后续本地集成将一并归档本决策；如需面向操作员更新独立运维文档，应在后续授权下进行，不追加验收合同。

## 5. 原适用合同和历史回归证据

独立读取R1七组原始日志及exit0：Registry21、Core18、Server19、Trace41、Plugin9、Coding Agent4、Runner92，共204次PASS，0 failed/ignored。与E04 integration日志按不同测试名比较，E04 195个名称全部保留，R1 202个，恰新增7项E05，无删除。R2实际40次测试与历史204次分别计数；不冒称本轮执行204项。见prior-regression-verification.log。R1协议关联修复及E04不变量、原E01/E02安全与效果约束在适用离线覆盖内维持；Q01/Q02及D-R4-IDLE-A沿已冻结Runner证据，不重新启动E04全审计。

| 门禁 | 结论 |
|---|---|
| E05-01 | PASS（批准的离线/Registry可观察权限边界；真实凭据撤销即时性未实测） |
| E05-02 | PASS维持，R1协议关联、三版本与原回归已核验 |
| E05-03 | PASS（负责人批准的Server-first支持范围，原全矩阵19 FAIL仍保留） |
| E05-04 | 分层离线PASS维持，真实ResourceLink等缺口保留 |
| E05-05 | SDK ADR交付与部分采用决策维持，E03供应链门禁不关闭 |
| E01/E02/E04适用离线合同 | PASS维持；本轮定点复验与历史证据分开 |

不把E01-04真实凭据处置、真实副作用/授权撤销组合、真实Provider、真实ResourceLink、发布供应链或跨平台验证判为完成。未运行E06/E07、全量E-INTEGRATED/发布签核或标准可信构建。本轮无新增已证阻断；不建议再开R系列。

## 6. 终局与停止点

R2目录四份原始日志及final-identity.log；终局身份SHA-256 07aaf9f5eb26c1cf6a6d98a85b7dba402d129039aa8cf26b973eff3a13ba3471。包含R1 44/44及终局状态和四份日志SHA-256。报告自身另行回读/计算hash，避免自引用。

**APPROVE / GO：E05专项开发验收通过，F01关闭，Server-first支持范围成立。** 经负责人另行授权后可精确本地原子提交和受控集成，进行集成差异审查、必要组合回归与标准可信构建。不是生产发布授权。未修改候选源码、测试、冻结合同或历史证据；未暂存、提交、集成、推送、执行E06/E07、操作真实Provider/凭据/生产环境或联网安装依赖。仅新增独立复验证据与本报告，完成后停止。
