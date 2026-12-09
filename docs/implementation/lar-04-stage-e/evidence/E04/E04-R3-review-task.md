# E04-R3 独立冷上下文复审任务卡

## 1. 角色与边界
由未参与 E04/R2 产品整改的新独立 Agent 执行，不传开发 Session 上下文。精确 Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d；父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6。实施者停写。只读审查及合成反证/证据补证，发现源码缺陷提出最小整改与阻断，不自行修改产品源码、不削弱原断言、不覆盖历史报告。禁止暂存、提交、集成、推送、E05–E07、真实Provider、凭据、生产、联网检索/安装。权限门禁不满足即BLOCKED，不绕过或反复调度。

## 2. 权威输入
AGENTS.md及适用规则、docs/implementation/lar-04-stage-e-remediation-charter.zh-CN.md E04/通用条款；lar-04-stage-e/{manifest.md,matrix.csv,decision-log.md,phase1-lar04-source.md,P0-INTEGRATION-result.md}；evidence/E04/E04-R1-review-task.md。先核验 HEAD、暂存、冻结18个SHA、候选七文件指纹（E04-R2-result.md第7节，仅作为冻结指纹）、审查全部真实差异，形成独立预期，再读 E04-result.md、evidence/E04/state-contract.md、evidence/E04/independent-review.md、E04-R2-result.md及原始日志。不得把开发结论当实证。

## 3. 复审任务
- R3-01：首因事件、锁序、代次隔离、主动退役/本地取消与真实EOF区别；挑战初始化外层、合法响应排队与终止交错、reap/reconnect、旧代迟到、死锁与效果语义。
- R3-02：Core/Runner/Server代次、阶段、历史成功对；零代退役合法形状、Configured非零、旧兼容；已有成功后的各类相关非法结果、业务错误、EOF/timeout、替换及恢复。
- R3-03：清理失败注入是否确经生产helper；最后观察/确认直接子退出/树归零区别，spawn失败、无session、正常退出及并发。不把合成OS返回值冒充真实失败。
- R3-04：独立核对11/12矩阵、18 Charter场景、两原反证、新6测试、最终组合及相邻回归，检验日志去重与SHA；必要时补确定性合成边界反证、罕见早退、Q02≤2s与无隐式ping。idle timeout无在途事件定义，未获负责人裁决必须BLOCKED，不能自行N/A或添加主动探测。
- R3-05：E01/E02、Q01/Q02、E04-01～05逐条按冻结合同评估；区分实际执行、静态、未执行；不把E05/E07或真实宿主未授权当作跳过E04适用硬门禁的理由。

## 4. 执行及交付
仅已安装VS18 MSVC x64、原独立target/e04-tests与target/e04-temp、Cargo --locked --offline。禁止真实Provider、权限/生产修改。复现命令见E04-R2-result.md。独立日志命名R3-*，新增反证限定原合成测试模块/夹具与证据，不改产品。交付 evidence/E04/E04-R3-independent-review.md（不得覆盖R1 independent-review.md）：明确APPROVE/REJECT/BLOCKED、逐项矩阵、发现严重度、代码位置、实际证据、最小整改、未关闭项。idle timeout及其他硬门禁未关闭不得APPROVE。完成停止，等待负责人审批，不自动提交/进入后续阶段。
