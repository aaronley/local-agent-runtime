# E00 冻结 Manifest v1.1

2026-12-09。负责人明确批准 D07/D08/D09，E00-04 PASS；本版为已签核开工合同，不是产品发布 Manifest。仅 E01～E03 限定整改获准；签核时其验收仍 NOT_RUN。前版 v1.0 Manifest SHA-256=c6d4d75edffc276279976a24ef96095cee5fa87e3f05c00355393f6953a6393c。

## Git 锚点

- branch: fix/lar-04-mcp-gateway
- frozen code HEAD (parent of governance-only commit): b97d89cbb04995e39e18579d4f5aca1f27e8000e
- tree: 3a5ac9ab59899e9548537dbc728c9f9c78cf4134
- implementation: 3160d547accd0fdeb0008798ec292a02b7387b3c
- comparison baseline: 4b7a62266fc07ee4d5786cdc79284357d9ca1c4c
- Git diff original baseline → HEAD: 18 files, +2334/-595.
- E00 新增治理文件与先前未跟踪 Stage E 总任务书不在冻结代码树内，使用下列文件 SHA-256 固定；不得把当前 dirty 工作区标为 clean 构建。D08 已批准单独文档提交锚点，产品基线仍为 b97d89cb。治理提交自身 ID 不写入自身内容；验收其父版本及仅七个文档路径。

## Phase 1 源文件

主项目工作区（不是候选工作区），路径 docs/PHASE1_TECHNICAL_DEBT_REMEDIATION_CHARTER.md，工作区 Git blob f2c906e40f28af5ec97e38fcf851adf7e45a8b1c；完整文件 SHA-256 97cd2c43ed7746e98975abb79d219c7990015e055ebd6ba8d9338409c8fcd9f2，50,662 bytes，1053 lines。主项目 HEAD 为 4b7a62266fc07ee4d5786cdc79284357d9ca1c4c；不声称该工作区文件已提交。只复制 456–577 行，UTF-8 LF、末尾单换行，与独立计算的源范围 SHA-256 一致。源章节快照作为 E00 原文输入。完整源文件留原项目，不跨工作区改动。

## 输入白名单与文件 SHA-256

以下 SHA-256 为实际工作区文件字节摘要，不等同 Git blob ID；每行 64 hex + 一个空格 + repo-relative path。前 13 项为直接输入，后 5 项为 E00 产出（含原文摘录）。冻结源码及测试范围由 Git tree 决定；依赖、公共规范及未来测试证据须经任务合同登记。不得直接读取或复制私密日志、真实凭据、生产配置或整个用户目录。

```text
45223b0151e05963980bf6bb74fe58b3a4cf98d0e0520631351142802c481385 AGENTS.md
ed74ec11eb6968c07b843a45fedef96a06fa479b96b5a0d474291cc3935db443 SECURITY.md
cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4 Cargo.lock
43c142ee17e750da2c3ac40820566f64886783794ba048938f89f91ecc27e64e docs/TESTING.md
332590e0cdc81e7e874bf401bb8321066150b0d8d77bee9067212b2a8c80d7e3 docs/MAINTENANCE.md
3236f7a7edbdcac007d69d646117813a74e9368fde5f65990a2ac4e54de27af9 docs/RELEASE_CHECKLIST.md
cd92d23533fc17cb66e9dcdb52f5a2e754e0ea23fcb727c151e72e123fdd0eff docs/agent/release-process.md
6a4ca0397d86ebdde6308871df4db8ffb56d41ff79318245ca5d63bd94d37912 docs/agent/permission-model.md
4b5304b3d2971a3ef9b0099f1778251bd18fb2c2edd47f9977c8d0f17c690a10 docs/compatibility-policy.md
ab74c1fcab441bf0568ffab91b93536851afba8e15d4c7cd9806da83ed6e6735 docs/implementation/lar-04-stage-e-remediation-charter.zh-CN.md
5002b4ec2e91e0f2a8142b8f885a08d01a90f401fca7681c25fd3de941529fb4 docs/implementation/lar-04-stage-d-real-provider-acceptance.md
f86a6badebe7ac28e39f9bb8ddb43b10e22bfa4695697a52a082d9d305a1538d docs/implementation/lar-04-stage-d-real-provider-acceptance.zh-CN.md
6ca3f9f77f05bcfc68558be69dda1e5eba5a4064afc510dc4237cb74126b32e3 docs/implementation/lar-04-stage-d-live-evidence.md
f1136ae11729620eff1637540f8a189ab98557f00ae7e2fd1fe23017ef079de8 docs/implementation/lar-04-stage-e/phase1-lar04-source.md
eec25d3b95a0d87aaeae68b13038fb7cc772ea8bfc4ecda8a43ce8e44226d010 docs/implementation/lar-04-stage-e/decision-log.md
44f4afdc0fe6a4906fab6ff77e26d92f40b94718d85c72c909ec89ffdaf7c5e1 docs/implementation/lar-04-stage-e/historical-evidence.md
85537eaa940a797f58a579f6f4dec749a60aa7889ac50c576db8fb4002634733 docs/implementation/lar-04-stage-e/E00-result.md
32f3b7556148026ec3700ac13a4d985cc54ceda021d5e7d632af936983825bc7 docs/implementation/lar-04-stage-e/matrix.csv
```

本 Manifest 不包含自身摘要以避免自引用。另行向负责人提供其实际 SHA-256；批准、修订或新产物应生成新版本与哈希，不覆盖历史证据。

## 入口及证据

- [总任务书](../lar-04-stage-e-remediation-charter.zh-CN.md)
- [原任务书 LAR-04 摘录](phase1-lar04-source.md)
- [执行结果](E00-result.md)
- [决策和授权边界](decision-log.md)
- [历史证据恢复](historical-evidence.md)
- [验收矩阵](matrix.csv)

## 验证与停止

矩阵 102 行：AUD10、执行验收39（E00–E07）、IN6、REV8、G11、Charter必测18、遗留10。当前 PASS5（E00-01～05）、NOT_RUN97。文件摘要为可复核完整性检查而非电子签名；负责人已批准第一批；治理提交和具体任务登记通过后才执行源码整改。原九项失败名单未恢复，交 E06；PAT 处置未核验；旧 5670 与生产 5669 不触碰。不得把既有真实 Provider 成功当作 Stage E PASS。

复核时逐项重新计算文件 SHA-256，确认冻结代码 HEAD/tree 一致、治理提交父版本及差异限于批准的七个治理文件，确认主项目原文件摘要或登记已归档快照的来源。任一摘要/基线漂移即暂停并请求正式修订。E00-04 已由负责人明确授权关闭，签核原文见 decision-log.md v1.1；其余门禁不得自行标 PASS。
