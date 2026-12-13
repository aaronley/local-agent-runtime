# E00 历史证据恢复及缺口台账

2026-12-09，只读复核，未执行任何新产品测试、真实 Provider 调用或故障注入。Stage D 历史证据见 [冻结索引](../lar-04-stage-d-live-evidence.md)。本表仅记录实际可观察的限定输出及其证据类型。

| ID | 来源 | 本轮可核实结果 | 局限 |
|---|---|---|---|
| H01 | wc_job_KVTX2ntkHG9CGB6x | exit 0；54 passed, 0 failed, 0 ignored, 1057 filtered；68.24s | 历史 Runner 专项，不是 E00 新测试 |
| H02 | wc_job_8CHf3-z-jXlwKVwG | exit 0；14 passed/371 filtered；0 matched/1 filtered；0 matched/28 filtered；16 passed/403 filtered | Core14 + Registry16；Config 0 matched；不能宣称 Config 测试通过 |
| H03 | wc_job_B3X8zD5m9740jbHi 与 wc_job_3DbAttgY23H0UiMw | 历史各 54 passed/0 failed | 非独立新测试，不累计到 84 |
| H04 | wc_job_PrpHl2tl5q9c8iIt | exit101；3 passed/51 failed；默认 TEMP 权限问题见 Stage D 原报告 | Gateway 初次环境失败，不是 Stage C 全量九项 |
| H05 | wc_job_fRTOCI6yhnd7gwlk | exit101；历史更早 2 passed/47 failed；输出含单测试失败复查 | 非全量九项，禁止混同 |
| H06 | wc_job_713P4mea0VYJiVDP | 两个 0 matched 的调用 | 过滤不命中不是通过证明 |
| H07 | wc_job_vlhtPD9_CNFouRWD | exit0；stdio/http 两条 resolve/query OK，3630 字符，healthy=True | 历史 2025-11-25/adapter 路线；未固定 Context7 版本 |
| H08 | wc_job_klvXFC6wA7ARgLAz | exit0；CARGO_BUILD_EXIT=0；dev profile 3m14s | 临时归档 wrapper，不能作可信发布产物 |
| H09 | wc_job_pTulZtnNpc5vPLLR | exit0；OLD_RUNNER_PID=79072；TASK_STATE=Running；Stage D 记录替代 30744 | 历史 Runner watchdog 过程，非整机/Server 恢复 |
| H10 | Stage D 文档记录 | GitHub EmbeddedResource 两块、130992 UTF-16 代码单元、131076 UTF-8 字节及返回摘要 | 历史记录；未重新调用/独立上游比对 |
| H11 | Stage C 全量历史计数 | 1095 pass / 9 fail / 5 ignored | 未找到全量原始 Job 或九项确切名单；见下面 |
| H12 | Stage D 负向及安全事件 | 旧 Server/候选 Runner 互操作失败、两次旧计划任务恢复失败、历史报告的凭据输出风险 | 证据局限见 Stage D；凭据处置未核验；不重新读取敏感日志 |

### 九项全量失败缺口（E06-01）

候选 Project 可见 Job 列表一次有界列表（limit 100，truncated=false），以及冻结 HEAD 的 docs 中检索 1095 / 1,095 / 9 failed / 9 失败。发现历史计数，但未定位与该全量执行一一对应的原始九项名称、断言、环境和 5 ignored 名单。受控读取了已知专项及若干较早失败 Job，仅提取测试汇总与安全测试名；这些失败属于不同过滤范围，不能当作九项的替代证据。未穷尽其他历史会话/已失效日志/外部存档，故不是断言永久丢失。

| 缺口编号 | 原测试名称 | 原失败断言 | 归因 | 状态 |
|---|---|---|---|---|
| LEGACY-F01 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F02 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F03 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F04 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F05 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F06 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F07 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F08 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |
| LEGACY-F09 | UNKNOWN | UNKNOWN | 未归因 | BLOCKED |

这些编号是九个未定位的计数占位，不代表已经发现九个不同的测试名。E06 负责在获准的历史来源中进一步恢复；如果仍无法恢复，必须保存检索范围、承认证据断裂，以同环境原基线和最终集成候选完整回归补证，不得虚构一一对应或豁免实际失败。五项 ignored 同样待识别、解释、确认。E00 可准备合同，E06-01/G07 在证据充分之前不通过。
