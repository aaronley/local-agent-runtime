# E04-R6 生命周期联合不变量收敛与剩余异常路径补证

日期：2026-12-09。父基线：c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；执行工作区：原 E04 独立 Worktree（local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d）；R6 Session：wc_sess_5U7AMnhX6tcMfp1B。

## 1. 裁决及范围

- R5-F01：开发整改及本轮离线验证 PASS。E04 整体仍 BLOCKED，待 R7 独立冷上下文复审，不作集成或发布授权。
- 开工 E00 18/18、R4 21/21、R5 7/7 指纹一致；结束 E00 18/18、R4 18/21 未变（恰好三份本轮预期源文件改变）、R5 7/7 不变。HEAD 不变、暂存区空、git diff --check 通过。
- 限定 R5-F01 与剩余异常补证；不改状态机定义、公开 API、依赖、后台探测、真实 Provider、凭据、生产配置及 E05～E07；禁止主动探测、隐式启动、自动重连、重放；D-R4-IDLE-A、Q01/Q02 及 E01/E02 合同保持。
- 本报告为开发侧证据，不是独立复审结论，不证明所有并发调度或外部系统故障。

## 2. 联合约束与源文件

权威约束说明见 evidence/E04/E04-R6-joint-invariants.md（不替代原冻结合同）。

| 文件 | 本轮改动 |
|---|---|
| crates/webcodex-core/src/mcp_gateway.rs | generation-bearing 诊断统一校验；保留无 generation 的旧格式兼容路径；测试矩阵。 |
| crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs | 已知 spawn 终止事件不得进入 initialize；test-only setup 注入及实际构造分支等价性验证。 |
| crates/webcodex-runner/src/webcodex_runner/mcp_gateway_tests.rs | 两项异常路径测试；旧 fixture 的协商版本与合法状态一致化，不放松旧断言。 |

主要约束：启动三阶段不具本代成功、协商版本及不可能故障；旧代成功可保留；初始化后可有协商版本；同代重新发现保留真实成功历史；有效同代成功依赖本代协商；致命故障与退役/非致命历史区分；spawn/initialize 故障不得带本代业务成功；结合 stage/reason、P/T/I/D 和 generation 验证；Busy 不绕过一致性检查；守住第一终止事件。握手合法完成与终止交错时允许有真实协商事实，但不允许无依据的本代业务成功。启动前环境/cwd/spawn 失败不允许活进程；部分 setup 失败的清理状态按实际观察。

具体实施选择（R7 需挑战而非默认接受）：Core 的协议版本仍用现有有界语法检查，Runner SDK 负责已知版本成员检查，Server 仍有有限白名单；未新增重复版本表。共享 SDK service_failure 的 pagination 分类在 call 路径保守保留，未证明真实 call 可产生该类错误。无 generation 的既有有界 legacy 路径未升级为新字段合同。这些不是全生产可达性证明。

## 3. 实际执行证据

MSVC x64 已安装工具链，使用既有 target/e04-tests、target/e04-temp；CARGO_NET_OFFLINE=true，CARGO_BUILD_JOBS=2；仅验证子进程清除既有 wrapper/flags。主命令：
```
cargo test --locked --offline --no-fail-fast -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1 --nocapture
```
Job wc_job_efg428xsdxhEUXo4 exit 0。相邻测试使用同一 Cargo 输出中的测试二进制，退出 0。未安装依赖、未访问真实 Provider。

| 测试集 | 通过 | 失败 |
|---|---:|---:|
| Server MCP | 17 | 0 |
| Core MCP | 18 | 0 |
| Runner MCP | 89 | 0 |
| Registry MCP | 18 | 0 |
| Trace | 41 | 0 |
| Plugin | 9 | 0 |
| Coding Agent | 4 | 0 |
| 合计 | 196 | 0 |

0 ignored；194 个不同名称，2 个 Trace 测试重叠，196 为执行次数。零匹配 target 不计入。Runner 116.82s。Core 新联合矩阵 102312 observations，1154 accepts，全部符合开发侧表驱动 oracle；不宣称独立 oracle 或完整运行时可达性证明。

原 R5 独立探针未改源码（SHA-256 e56f0e23aca5219a2820b8b0a853c3a654d3026ddf371095f0dfc0fb66ef3902），按 Cargo --no-run --message-format=json 确认当前 Core rlib 后实际重新编译链接并执行：

| 原观察 | R6 实测 |
|---|---|
| control_zero_call_failure | REJECT |
| control_old_success | ACCEPT |
| spawning_current_success | REJECT |
| spawned_current_success | REJECT |
| initializing_current_success | REJECT |
| spawning_negotiated_version | REJECT |
| spawning_call_failure | REJECT |

五条原反证转绿，两个控制保持。详见 R6-core-probe.log、R6-artifact-identity.log；探针七条不加入 libtest 执行数。

## 4. 稀有异常路径补证

新增 test-only 注入并经实际 production setup 分支运行：
| 注入 | 结果 | fixture start/init/list/call |
|---|---|---|
| MissingStdin | spawn/provider_stdio_unavailable | 0/0/0/0 |
| MissingStdout | spawn/provider_stdio_unavailable | 0/0/0/0 |
| MissingStderr | spawn/provider_stdio_unavailable | 0/0/0/0 |
| RuntimeBuild | spawn/provider_runtime_unavailable | 0/0/0/0 |
| MissingPeerInfo | initialize/provider_initialize_invalid | 1/1/0/0 |

断言 NotStarted、fatal、Failed、P/T/I/D 清理状态、本代 2/旧代成功 1/时间 123、不存在协商版本，适用时首因及 retiring 槽和 worker join。前三类及 RuntimeBuild 的 start=0 是夹具尚未写出 marker，不表示 OS 子进程从未创建。另有真实夹具握手前 EOF 测试，计数 1/0/0/0、首因 spawn/provider_eof、NotStarted、无协商版本、worker join。实际 OS 资源耗尽、真实进程树清理失败未运行；合成注入证明分支处理，不证明任意 OS 失败或完整进程树退出。

原九格 initialize/list/call EOF、timeout、非法响应及原分发状态通过；原 worker 起始错误/远端优先、清理不确定、同代/旧代历史测试保留。D-R4-IDLE-A 观测 5041ms，配置 5000ms，101 次 status 读取，隐式 ping=0。Q01/Q02 相关原回归通过；不外推为生产 SLA。cargo fmt --all -- --check 和 git diff --check exit 0。

## 5. 门禁与交接

R5-F01 整改通过开发回归；R7 必须用独立冷上下文审查候选与原冻结合同，重新构造反证和验证矩阵，核验 test seam 的等价性、相邻回归、全部适用原验收门禁（含 Q01/Q02、D-R4-IDLE-A、E01/E02 安全合同）。不得继承 R6 自评作为独立 oracle；须关注未知协议版本、call pagination、retired/failure/poison 历史、阶段切换和竞争是否仍接受不可能状态或拒绝合法快照。真实 OS 异常 NOT_RUN 如实保留。任何未满足门禁均须明确保留 BLOCKED/FAIL，不因测试数量自动放行。

候选及证据冻结：evidence/E04/R6-candidate-sha256.txt（19 文件）；主回归、Trace、Plugin、Coding Agent、format、原探针、artifact identity 日志均位于 evidence/E04/。R6 报告自身由交接任务卡单独固定 SHA-256。R7 独立报告之前不提交、不集成、不推送、不开始 E05～E07。
