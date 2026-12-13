# E04-R4 最小缺陷整改与验收合同收敛结果

2026-12-09。父 HEAD `c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6`；Worktree `E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d`；R4 新 WebCodex Session `wc_sess_907CIvgylkTfl3Tw`。本轮是开发整改，不是独立冷审。

**裁决：整改专项 PASS；E04 整体仍 BLOCKED，等待 D-R4-IDLE-A 负责人裁决及下一独立复审。禁止提交、集成、进入 E05、真实 Provider、凭据与生产变更。** 原 R3 REJECT 记录保留，不自行改写为 APPROVE。

## 1. 输入与范围

开工时 E00 Manifest 18/18、R3 报告所列13/13指纹实际一致，暂存区为空。R3-F01/F02 为产品最小整改；F03 为追加证据勘误；F04 为合同候选和静默负向试验；F05 为异常回收/早退可合成补证。只在 Core/Runner gateway、其既有测试模块及 fake fixture 四个文件实施 R4；不改 Server、双语 MCP 文档、Cargo.lock、依赖、权限、安全投影、公开 API 或生产配置。不改原 E00 冻结文件、R1/R2/R3 报告及历史失败日志。

## 2. 实施及反证

R=crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs；C=crates/webcodex-core/src/mcp_gateway.rs；T=crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs。

| 原发现 | 实际整改 | 开发验证 |
|---|---|---|
| R3-F01 | R951–1186、1685–1762：部分构造失败时在既有 observation→terminal slot 锁序内记录真实第一事件并标记 local cleanup；启动 worker 的捕获资源在启动返回 Err 后、首因封存前仍由调用者保有；此前真正远端故障不覆盖。initialize 期间保留 stdin sender 至结果分类，区分本地 receiver 丢失和真实管道 EOF。stdio、writer/stdout/stderr、runtime、peer_info、版本及 capabilities 等失败边界走同一 setup_failure。部分启动和完整退役共用有界 owned-child 清理，仅确认直接子进程退出才清 P。 | PASS（可控 worker 启动失败实测及初始化超时）；实际 OS 资源耗尽未执行 |
| R3-F02 | C1017 起：g0 Configured/Retired 无故障是正常；只有 Retired + idle/provider_unavailable 作为未启动实例的本地 poisoned session 例外。不允许 g0 远端调用/初始化/发现/启动故障，不改变 bounded legacy 无 generation 的兼容。 | PASS：原两个零代非法状态及新48格联合矩阵，真实合成 poison/正常零代退役 |
| R3-F03 | [合同及勘误](evidence/E04/E04-R4-contract-errata.md)：保留原61位声明，实际重算64位；不宣称原历史指纹有效、不覆盖日志。 | PASS（追加勘误） |
| R3-F04 | 提出 D-R4-IDLE-A：静默超过 request timeout 不制造 timeout，实际终止事件仍遵循 Q02≤2s。静默候选用例实测通过；不自动变更原 E00 合同。 | BLOCKED / 待负责人裁决 |
| R3-F05 | R1377–1446：status 与显式恢复共用 child probe 分类。Err→provider_unavailable（保留最后 P），已确认退出→EOF/P=false；故障和 P/T/I/D 一次发布，已有真实终止优先。合成 probe 错误/确认退出、poison、worker 错误/远端先发、取消 handshake 均通过。 | 主要可合成反证 PASS；真实 OS 异常/极罕见分支未穷尽 |

### 原反证保留说明

R3 的 `r3_core_rejects_impossible_zero_generation_call_failure` 原断言未改，PASS。R3 的 `r3_spawn_cleanup_eof_cannot_replace_known_local_setup_failure` 保留名称及原 stage/error_code 预期，注入机制从手动先 drop child 后记录错误改为实际生产私有 `spawn_with_worker_start` 的失败 seam，模拟 OS 销毁传入闭包后返回 Err，真实子进程、管道、启动及清理路径均执行。未放宽 oracle；新增断言 NotStarted、first、retiring、P/T/I/D、代次、无分发、worker 结束、计数。历史原 R3 失败源码行为和日志仍可追溯，但不能称其注入源码字节未变。下一独立 Agent 需挑战此 seam 与真实调用边界的等价性。

实际日志：
- writer 启动失败：spawn/provider_writer_unavailable；
- stdout 和 stderr worker 启动失败：spawn/provider_reader_unavailable；
- 真实 remote EOF 先发生，再注入本地 writer 失败：spawn/provider_eof；
- initialize 等待 stdin 关闭的真实合成 fixture：NotStarted、initialize/provider_timeout，未变为清理 EOF；
- 合成 try_wait PermissionDenied：provider_unavailable，最后 P 保留；已有 malformed event 保留；之后确认退出原子 P=false/T=false；
- g0 实际合成 mutex poison：Retired/idle/provider_unavailable，无启动，无分发；测试故意 panic 被捕获，不是测试失败。

## 3. 离线验证

环境：已安装 VS18 MSVC x64、原隔离 target/e04-tests 与 target/e04-temp，locked/offline，CARGO_BUILD_JOBS=2、--test-threads=1。未安装依赖、未联网、未使用真实 Provider。

首轮 job `wc_job_wp7lL1F6GQJCAgdJ` exit 0，138 PASS，0 fail。两条 R3 失败反证转绿。之后只增加 D-R4-IDLE-A 静默测试、重新格式化测试文件，再执行最终候选全四包及相邻回归。

最终 job `wc_job_G-GP5WHx26_0h-lO` terminal completed，exit 0，R4_FINAL_REGRESSION_PASS。
```text
cargo test --locked --offline --no-fail-fast -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture
# 从同次 Cargo 实际输出识别 Server test exe：tool_request_trace::tests --test-threads=1
# 同次 Registry test exe：plugin_gateway、coding_agent --test-threads=1
cargo fmt --all -- --check
git diff --check
```

| 集合 | PASS | FAIL | ignored |
|---|---:|---:|---:|
| Server mcp_gateway | 17 | 0 | 0 |
| Core mcp_gateway | 17 | 0 | 0 |
| Runner mcp_gateway | 87 | 0 | 0 |
| Registry mcp_gateway | 18 | 0 | 0 |
| Trace | 41 | 0 | 0 |
| Plugin | 9 | 0 | 0 |
| Coding Agent | 4 | 0 | 0 |
| 执行次数 | 193 | 0 | 0 |

按实际日志名称去重 191 个不同测试，全通过。两个重叠 Trace 测试：mcp_gateway_full_trace_does_not_serialize_runner_result、mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies。0匹配 target 不计入，首轮138重复验证不累加进最终独立计数。Runner 113.59s；已有 unused/dead-code 编译 warning 未顺带修改。最终格式和 Git diff 检查 exit0；首次归档时 PowerShell Tee 对空输出未生成 format log，指纹核验脚本因此退出1，不是 Rust 测试失败。重跑两个只读检查实际 exit0，单独记日志。

新增 R4 六项测试（Core一、Runner五，R3两条原反证保留且 writer seam 更新）：
- C1736 r4_zero_generation_failure_fact_matrix：48个 phase/stage/code组合 + legacy PASS。
- T1828 r4_other_worker_failures_and_true_remote_first_are_preserved：三组 PASS。
- T1841 r4_initialize_timeout_is_not_cleanup_eof：PASS。
- T1858 r4_child_probe_failure_is_not_exit_and_preserves_first_event：两组 PASS。
- T1933 r4_poisoned_unstarted_session_is_local_retirement_not_remote_failure：PASS。
- T1964 r4_idle_silence_does_not_manufacture_timeout_or_protocol_traffic：PASS，实际单调观测5042ms，配置5000ms，101次 status；全诊断相等、同实例同代次、历史成功不变、FIFO 屏障 client-ping=0；无隐式启动/初始化/list/call/重连/重放。该观测包括最终显式 list 屏障的少量耗时；测试内部在屏障前独立断言静默已超过5s。不是新合同已签核或生产 SLA。

## 4. 门禁及剩余事项

| 门禁 | R4 开发证据及判断 |
|---|---|
| E04-01 | 原发现、分页、超限、相关结果早退和新增启动失败路径实测 PASS；全稀有边穷尽仍待独立复审 |
| E04-02 | 已测成功时间/历史代次/15类非法结果/业务错误/真实合成 EOF timeout PASS |
| E04-03 | 原两个活进程断链≤2s、busy、恢复、无隐式操作、真实排队响应/终止交错及新增静默 PASS（合成） |
| E04-04 | 原9格 initialize/list/call + idle EOF/invalid=11/12 实测 PASS；新增 F01 反证通过；原 idle timeout 仍 BLOCKED，D-R4-IDLE-A 未签核 |
| E04-05 | 原R1/R3代次反证、48格联合不变量、18 Charter 原场景实测映射、相邻回归 PASS；完整迁移和稀有早退覆盖尚待独立复审 |
| E01/E02 | 原合成安全、效果、无重放、精确身份/权限、Trace 和相邻测试通过；既有未关闭真实宿主/历史凭据处置等保持 |
| Q01 | 已测合成断言 PASS，历史整体门禁不擅自关闭 |
| Q02 | 真实合成故障原阈值≤2s 通过；静默负向试验不替代第12格，不宣称全调度/真实 SLA |

原18项 Charter 场景可沿用 R3 报告第4.3节映射（原测试名全部保留并在最终回归重跑）。未穷尽所有并发调度、实际 OS 资源耗尽/权限错误、真实进程树清理失败；stdio 缺失/runtime builder fail/peer_info None 的真实可达注入未运行，现经同一 setup_failure 静态路径处理。实际工作区 diff 快照 wc_grs_170f9b1395300ca82c920ad7759959aef6afb0a93b00cfd4db4c8bfb33e750cf，父树至工作区的总差异（含 E04/R1–R4）7个 tracked 文件 +2518/-421；部分 diff 分页/截断，针对 R4 实际变更进行了逐路径源码核查，不冒充完整独立全仓审计。

## 5. 最终候选及证据指纹

路径相对仓库根目录，evidence/相对本报告目录。与 R3 输入比较，本轮改变四个 Rust 文件；Server 和 MCP 中英文、Cargo.lock 保持。最终冻结文件：
```text
d4aa914df4b58e8fdaf42a52547863b807fd9b0a926b31f3e8825deba46d088b crates/webcodex-core/src/mcp_gateway.rs
b61c89c9bcfca6215d965083d3c8fc99673c081bed008821d2a1efec5d521e72 crates/webcodex-runner/src/webcodex_runner/fake_mcp_gateway.rs
ae8ab4c500f474af98ee3188387e7ee20a574a3b3167ec1e93fbdfbed16a15bb crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs
0d83bac6381973a13495ad8104e170b900871d42010ef2639b248fc28f3bb7c4 crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs
8824a97e9befbc27b977890a45127be6779343ac77b22109190ca9b656f4e8fc docs/MCP.md
038feed38a0d7ae96a930c521c524e6d4f6fd6e71d62021c7f8378175b142ec7 docs/MCP.zh-CN.md
48d9a343627b9623f944a2121ac877aea859b0c90e5f21d68dab318d71a414b0 src/mcp_gateway.rs
cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4 Cargo.lock
b5b7a14d87ad485cd061a7b4691079a1e8b2a3557ab2efb7431da9718efd7a21 evidence/E04/R4-combined-regression.log
4a91abd9eb292aa007e6f1a85a194ab3e9dbafb5a4459be630f74d863504f04c evidence/E04/R4-final-regression.log
e3a287c247dd142fbd551ec34ef4f94cdab532466a1975955d5c934a19a6d91e evidence/E04/R4-final-trace.log
5b9e0a612a1060a6f219349c583c745229e4c62af301caf84916b16a1061332d evidence/E04/R4-final-plugin.log
94e429b8e1f5a281b0c4ef834860de3ec94b2955ed2270d0d8a57d17756ab9c5 evidence/E04/R4-final-coding-agent.log
6ef7cf9df5162a3863cb7ef1d1ce3612565d1c64128825561c76013b4ff24c3b evidence/E04/R4-final-format.log
807829dc19038a3d45b60038d8eaeeb43e57c4d4b3b8856de2fc18de0667d91d evidence/E04/E04-R4-contract-errata.md
b81ad1de3a254d6d612a38f55db1411781890cbd08a0f523d4f2c2aeacc752d5 evidence/E04/E04-R3-independent-review.md
ade7e71d1201025f25ed12638a1ff30040efe40c23edd00fd2c45539185cb358 docs/implementation/lar-04-stage-e/E04-R2-result.md
ae40319a8ff0673fe0a44a47b4135f2cf3f6afbfe9fee93404b00bd536015b8b evidence/E04/independent-review.md
8079c5dbcc3f595cc2cf9c8a60cc15ac2f967aab73e14d57c0cef6dc02992d8e evidence/E04/R3-final-regression.log
692357825668715aa608be29118e2c321aba81fff2a9d608ef21b3569c061e19 evidence/E04/R3-supplement-regression.log
147343c84e44f303431a1ba233ce45f30c2fcef0e1be731aee129c8fc8c5ebae evidence/E04/R2-final-coding-agent.log
```
E00 18/18 复验一致；HEAD 不变，暂存区空；不提交、不集成、不推送、不启动 E05–E07、不访问真实凭据或 Provider、不操作生产。下一步仅建议负责人批准 D-R4-IDLE-A，之后独立新会话按 R3 冷复审路径审查 R4 具体差异、两原失败反证、六新增测试及原18场景和门禁，单独给 APPROVE/REJECT/BLOCKED。R4 开发 Agent 停止，不自行批准或实施 R5。
