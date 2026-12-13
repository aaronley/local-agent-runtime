# E04-R5 负责人签核增量 — D-R4-IDLE-A

2026-12-09；父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6。负责人在当前任务中明确批准 D-R4-IDLE-A 闲置静默负向验证合同，保持 Q01、Q02 及禁止主动探测、隐式启动、自动重连和重放的原有要求。

依据：E04-R4-contract-errata.md SHA-256 807829dc19038a3d45b60038d8eaeeb43e57c4d4b3b8856de2fc18de0667d91d。原 E00 Manifest、matrix.csv、decision-log.md、R4 errata 及历史报告均保留，不覆盖。

增量验收矩阵：

| E04-04 子格 | 原定义 | 批准后的可检验定义 | R5 结果 |
|---|---|---|---|
| idle/timeout | 无在途请求的 timeout 事件，定义待裁决 | 无在途、无心跳/租约协议时，纯静默超过配置 request timeout 不产生 timeout/Failed/重连；连续被动 status 保持实例、代次、P/T/I/D、历史成功、首因不变；夹具计数与后续显式 FIFO 屏障证明无隐式协议操作 | PASS：5043ms/5000ms，101 次 status，隐式 ping=0，start/init/list/call 计数不变至显式 list；见 R5-regression.log |
| 其余11格 | 真实合成 EOF/timeout/invalid（idle仅 EOF/invalid） | 不变；Q02 ≤2s 仍适用可证实故障事件 | 原11格实测 PASS |
| Q01/Q02 | 原冻结阈值与安全合同 | 不变；不因静默批准关闭历史 P0、真实 Provider 或生产门禁 | 见 E04-R5-independent-review.md |

本签核仅解决 R3-F04 的合同歧义；不等于批准 E04 总体验收、提交、集成、推送、E05–E07、真实 Provider、凭据或生产变更。
