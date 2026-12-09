# E04-R7 独立冷上下文复审任务卡

负责人已授权在 R6 完成后实施 R7。审计者必须处于未参与 R6 设计、实施和测试的独立模型上下文；新的工具 Session 本身不证明上下文独立。沿用 R3 成功方式，在新独立对话使用 WebCodex 绑定原 E04 Worktree；不由 R6 开发 Agent 自行出具独立通过结论。

## 冻结输入与身份核验

工作区：E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d
父 HEAD：c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6
R6 报告：docs/implementation/lar-04-stage-e/E04-R6-result.md
SHA-256：d0fa6b290729a6ce1b22115372c83f604f814d6c919014e4f2fae7e386eb45f3
候选清单：docs/implementation/lar-04-stage-e/evidence/E04/R6-candidate-sha256.txt
SHA-256：1f55ca9e0e52353023afa6a01065f27a9429df31ddb8fe3dbd406bad7f98f144
逐一验证清单全部 19 项、R6 报告、父基线及空暂存区，检查原 E00、R4、R5 冻结合同与历史证据。任一身份不匹配即 BLOCKED，不用当前未知内容替代冻结候选。

## 工作范围与验收

1. 独立读取原冻结任务书、验收矩阵、E04-R4-result.md、E04-R4-contract-errata.md、R5 独立报告、R5 idle 合同批准记录和候选源代码，重建生命周期事实、阶段转换、诊断生成点及调用关系。R6 联合约束说明仅作为被审计对象，不是独立 oracle。
2. 根据生产路径独立构造 phase/P/T/I/D/generation/历史成功/协议版本/故障阶段与原因联合约束与正负例。重点反证启动三阶段本代成功、版本及 call 错误，未知版本、共享 SDK call pagination、Busy/退役/poison、首因保留、同代发现、旧代历史、并发终止与握手交错、合法快照误拒绝、无 generation legacy 边界；审查不仅限于原五例。
3. 重新执行原 R5 探针（原源码指纹固定，确认链接当前候选 Core），独立新增反例测试；检查 R6 的五类 setup 注入、握手前 EOF、实际生产分支与测试注入等价性、worker 清理与直接子进程观察语义。真实 OS 资源耗尽或真实进程树清理失败不得冒称实测。
4. 在原隔离测试目录及 MSVC x64 离线工具链运行四包 MCP 及相邻 Trace/Plugin/Coding Agent 回归、格式与 diff 检查。按原 18 项 Charter、E01/E02、Q01/Q02 和 D-R4-IDLE-A 逐项给出证据映射；保持禁止主动探测、隐式启动、自动重连、重放。记录命令、退出码、实际日志、测试/反证计数、限制及证据指纹。
5. 形成 E04-R7-independent-review.md，逐项判定 PASS/FAIL/BLOCKED/NOT_RUN，列出新发现、反证、严重度及总裁决。任一适用门禁未满足不得判定整体通过。审计完成后复核冻结指纹及 HEAD、空暂存区；禁止变更候选源码或原证据。独立报告完成即停止。

## 禁止事项

未授权源码整改、暂存、提交、集成、推送、E05～E07、真实 Provider、凭据操作、生产变更、网络依赖安装及任何自动放行。只允许只读审计、隔离离线测试、独立证据与报告写入。不得将 R6 的 196 次 PASS 或开发侧矩阵直接视为 R7 已通过。

