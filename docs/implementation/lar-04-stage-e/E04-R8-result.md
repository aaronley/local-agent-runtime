# E04-R8 单点最小整改结果

2026-12-09。开发侧专项整改 PASS，等待 E04-R9 独立定点复验；不构成提交、集成或发布授权。

## 1. 基线与边界

Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d，父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6，本轮 Session wc_sess_6sCEvBIfcH8BUHG3。仅处理 R7-F01。开工 R6 候选19/19、E00 18/18、R7冻结证据11/11匹配；R7报告SHA-256 27f472b428d4dbef716d3f5a876b6605b2d64fe525a9881c5ba3ee00c1a921d9。原R7 REJECT报告及探针保持不变。

## 2. 最小整改

- crates/webcodex-core/src/mcp_gateway.rs:985–992、1174–1187：将 Server 已有四个诊断版本值移至共享函数 is_supported_diagnostic_protocol_version，正代次（存在 connection_generation）只接受该有限版本集合；旧无generation诊断保持原非空、32字节和字符边界。
- src/mcp_gateway.rs:350–352：模型投影复用同一函数，消除原白名单与Core入站校验的不一致。
- src/mcp_gateway.rs:1119起：新增一个跨层回归测试 negotiated_diagnostic_version_survives_validation_and_projection，走 request-aware validator 与实际 Server 响应抽取/投影；覆盖四个合法版本、三个非法或不支持版本在Healthy/Busy/Retired组合中拒绝，以及legacy未知版本兼容并过滤。
- 未改变Runner、SDK握手、状态机、wire字段、依赖、权限、测试夹具或原测试断言。不把现有SDK协议协商与有限诊断版本词汇扩展为新的治理层；未来新协议支持仍按原E05边界处理。

## 3. 实际验证

沿用隔离 target/e04-tests、target/e04-temp，MSVC x64，CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=2、--locked --offline，未安装依赖。

原始 R5/R7 探针源码不改，rustc重新编译链接当前Core，23个观察逐一核对预期全部符合，三条R7-F01反例由ACCEPT转为REJECT，原R5五条反例仍拒绝，合法版本和legacy对照保持。当前Core rlib SHA-256 27dcb7f1b10a4664d64783a0874f8d3bf5aaa5b342bba1ad15a3b84da4672914；Cargo --no-run --message-format=json 核验同一库，probe_rlib_current=true。见 R8-core-probe.log、R8-artifact-identity.log。

主命令 cargo test --locked --offline --no-fail-fast -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture。Job wc_job_t_U2qIhpwkHhvw21，Server 18及Core 18完成并通过，含新增跨层测试；随后Runner执行期间重连/恢复对账终止，Job退出码1073807364，未记录测试断言失败，不把不完整Runner输出计作通过。原始R8-regression.log保留。

确认原Job终止后仅恢复未完成验证，Cargo产物身份确认后直接调用同一轮对应Runner/Registry/Server测试二进制。恢复Job wc_job_iXmzJ8UcCjFLdYBq exit 0，Registry MCP、Trace、Plugin、Coding Agent及完整Runner MCP通过；Runner 134.14s。各日志首行保留命令/目标，退出码0。最终完成套件：

| 测试集 | PASS | FAIL |
|---|---:|---:|
| Server MCP | 18 | 0 |
| Core MCP | 18 | 0 |
| Runner MCP | 89 | 0 |
| Registry MCP | 18 | 0 |
| Trace | 41 | 0 |
| Plugin | 9 | 0 |
| Coding Agent | 4 | 0 |
| 合计 | 197 | 0 |

195个不同测试名称（Trace两名称重叠），0 ignored；未完成第一次Runner的重复输出不重复计数；23项探针不计入libtest总数。首次格式检查仅三条新测试断言换行差异，按rustfmt输出修改后cargo fmt --all -- --check、git diff --check均exit 0。

## 4. 门禁与限制

R7-F01开发整改PASS；新增测试覆盖实际Core校验和Server投影，不宣称真实宿主端到端注入。原四包及相邻回归覆盖E04-01～05、18项Charter、E01/E02、Q01/Q02及D-R4-IDLE-A的既有合成断言；D-R4-IDLE-A本次5041ms/5000ms、101次status、implicit_ping=0；五类setup seam通过。无主动探测、隐式启动、自动重连或重放的原合同不变。R7记录的真实OS极端失败、进程树清理失败、真实Provider、凭据、全调度及E05以后验证仍NOT_RUN/原门禁保留。此处不自行给出独立验收APPROVE。

## 5. 冻结与交接

R6清单17/19字节不变，恰好两份已授权源文件改变；E00 18/18、R7冻结证据11/11、R7报告再次匹配；HEAD不变、暂存区空、原七个tracked变更路径集合不变。完整候选与本轮证据清单 evidence/E04/R8-candidate-sha256.txt，31项，SHA-256 97b157328670a05ac8773973356370104d40067b4dd6dfca1243e7e7b81949bb。该清单以R6十九项为基础，加R7报告、R7终局身份及本轮10份日志；报告自身另行核验，避免循环自引用。见 R8-final-identity.log。

建议R9独立定点复验：验证本清单、复跑原R5/R7探针及新增跨层测试，确认共享规则没有误拒绝合法当前版本、没有改变legacy边界，核对原验收回归证据；按实际风险选择必要回归，不重启无限理论状态枚举或扩大合同。通过后由负责人决定提交及受控集成。

本轮完成后停止。未暂存、提交、集成、推送、修改其他候选源文件、启动E05～E07、操作生产、真实Provider或凭据。
