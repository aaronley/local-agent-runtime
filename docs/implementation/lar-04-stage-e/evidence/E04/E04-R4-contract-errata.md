# E04-R4 验收合同收敛候选与历史证据勘误

日期：2026-12-09。父 HEAD `c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6`，执行基线为 E04-R3 独立复审报告（输入 SHA-256 `b81ad1de3a254d6d612a38f55db1411781890cbd08a0f523d4f2c2aeacc752d5`）。本文件为增量记录；不得修改 E00 冻结任务书、Manifest、matrix.csv、decision-log.md 或原 E04/R1/R2/R3 报告。负责人批准 R4 最小整改开工，不自动等同于批准修改冻结验收定义。

## A. R3-F03 历史证据勘误（事实记录）

对象：`../../E04-R2-result.md` 第7节，原声明的 `evidence/E04/R2-final-coding-agent.log` 指纹：

- 历史声明（61位，不是合法 SHA-256）：`147343c84e44f303431a1ba233ce45f30c2fcef0e1be731aee129c8c5ebae`
- R3 与 R4 重新读取原始日志得到的实际64位 SHA-256：`147343c84e44f303431a1ba233ce45f30c2fcef0e1be731aee129c8fc8c5ebae`。
- 保留原文件和原报告，不覆盖，不把拼写勘误当作对历史日志自生成以来完整性的证明。R3 的原始 Coding Agent 回归日志及独立重跑均记录4 PASS。R4 最终回归另立日志与指纹。
- 原 E04-R2-result.md 输入指纹：`ade7e71d1201025f25ed12638a1ff30040efe40c23edd00fd2c45539185cb358`。

## B. R3-F04：idle timeout 合同裁决候选（尚未批准）

### 冻结要求

E04-03：状态查询被动；不得启动、ping、重连、tools/list 或 tools/call。Q02：对可证实的 Fake transport EOF/服务循环终止事件，单调时钟≤2s、阶段保真；不改变 Q01。E04-04：initialize/list/call/idle 各阶段 EOF/timeout/invalid response 的阶段与首因保真。R3 任务卡明确禁止擅自把 idle timeout 定为 N/A，也不得为补齐测试矩阵增加主动探测。

### 问题定义

STDIO 长连接在无在途请求、无已知心跳/租约协议的静默期间，不存在某次 MCP 请求开始、截止时间及超时事件。因此不能只凭静默达到请求 deadline 就推断传输失效。工具操作预算在 initialize 后、下一业务 dispatch 前耗尽，是一次显式操作的 deadline（NotStarted），不等于无请求 idle timeout。活进程关闭 stdout、非法帧、服务循环终止是可被动观测的实质事件，仍应报告故障。

### 推荐决策 D-R4-IDLE-A（待负责人签核）

在 E04 范围内保留所有原有被动观测和失败阶段要求，将四阶段矩阵的 idle/timeout 格明确替换为可检验的**静默负向合同**：

1. 无在途请求的纯 idle，无独立请求 deadline；超过已配置 request timeout 的静默本身不得制造 provider_timeout、Failed 或重连。
2. 合成夹具完成合法调用并进入 Ready，持续静默至少一个配置的 request timeout（单调时钟），期间多次读取 status；快照的逻辑实例、代次、P/T/I/D、历史成功对和首因不得无故变化。
3. status 无隐式启动、initialize、client ping、list、call、重连或自动重放；通过夹具计数和后续显式请求 FIFO 屏障验证。
4. 原 idle EOF/invalid response 及 service termination 仍必须真实注入、在 Q02≤2s 内被动可见；11个原适用真实故障格继续保留，不降低任何阈值。
5. 若将来经正式协议合同明确心跳/租约/keepalive 的 deadline，再单独设计事件与验证，不在 E04 为补齐矩阵引入主动探测。

替代方案 B：保留原第12格，另行定义真实可观测的 passive deadline 事件、触发源、协议义务及阶段后再测试；这需要额外契约，不能凭纯静默实现。当前推荐 A，避免将健康连接误报为故障，并维持既有被动 status 合同。

**当前裁决：PENDING / E04-04 的该格仍 BLOCKED。** R4 可执行静默负向试验作为支持材料，但不能以它自行宣告原第12格通过或 N/A。只有负责人明确批准 D-R4-IDLE-A（或给出替代合同）后，下一独立复审才能据新签核合同评定该格。原 E00 文件保持冻结；批准后另行追加决策记录及增量验收矩阵，勿覆盖历史。

## C. 零代次故障事实的具体实现解释

R4-F02 按现有连接代次语义解释：g=0 表示没有连接尝试；Configured 不能带远端阶段故障；Retired g=0 可由主动未启动退役产生，无故障字段；若本地 session/admission 锁已 poison，可返回既有固定分类 idle/provider_unavailable，表示本地无法继续使用该身份，而不是一次远端 MCP 请求的故障。仅允许这两个零代退役形状，拒绝 spawn/initialize/list/call 或其他不可能的零代故障，保留 bounded legacy 无 generation 的兼容。该实现不引入新 wire 字段、协议行为或权限。
