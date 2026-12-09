# E04-R6 联合不变量审查基线（开工记录；非验收报告）

父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；R6 Session wc_sess_5U7AMnhX6tcMfp1B。本轮开工实核 E00 18/18、R4 21/21、R5 7/7；暂存区空、git diff --check 通过。冻结输入与历史反证不覆盖。唯一整改发现 R5-F01；其余仅补证。

## 1. 联合可达性表

P/T/I/D 同 state-contract.md；无 generation 的有界旧输入保留原兼容，不从旧成功时间推断本代成功。正代次当前成功对仅在有效工具调用后产生；旧成功对可在所有正代次阶段保留。失败/退役并不抹除已完成的业务事实。

| Phase | P/T/I/D | 代次 | 协议版本 | 本代成功 | 故障事实 |
|---|---|---|---|---|---|
| Configured | 0000 | 0 | 无 | 无 | 无 |
| Spawning | 0000 | >0 | 无 | 无 | 无 |
| Spawned | 1000 | >0 | 无 | 无 | 无 |
| Initializing | 1100 | >0 | 无 | 无 | 无 |
| Initialized | 1110 | >0 | 有 | 可有（同代重新发现失败） | 无或非致命 list |
| Listing | 1110 | >0 | 有 | 可有 | 无或上次非致命 list/call |
| Ready | 1111 | >0 | 有 | 可有 | 无或非致命 call |
| Calling | 1111 | >0 | 有 | 可有 | 无（本次完整发现清除故障） |
| Failed | P000 | >0 | 依故障阶段 | 依故障阶段 | 必须有致命故障 |
| Retired | P000 | 0 或 >0 | 依此前历史 | 依此前历史 | 无、致命或此前非致命故障；g0 保留已批准例外 |

## 2. 阶段/原因边界

- spawn：启动前环境/cwd/启动失败不可能有活子进程；子进程创建后 stdio、worker、runtime 构造失败可保留 P；通道异常可先于本地清理发布。启动阶段不允许本代协商成功和业务成功；在进入 initialize 时若已收到首个终止事件则停止，不开启已知失败的握手。
- initialize：本地握手 timeout/invalid 无协商版本；合法握手响应与终止事件排队竞态可保留实际版本，但本代尚无成功工具调用。
- tools_list/call：已协商版本必有；致命 transport/协议/timeout/cancelled 与相关的非致命响应拒绝区分。共享 SDK service_failure 的 pagination 分类暂保守保留 list/call 入口语义，不声称 call 分页异常实际可达。
- idle：被动静默不生成 timeout；现有显式请求预算耗尽可记录 idle/timeout。已协商连接的真实终止与本地 child probe 错误维持原语义；锁 poison 可在尚未协商时报告 idle/unavailable。禁止后台主动操作。
- Failed 不接受非致命响应拒绝；Retired 可保留该历史。当前代成功必须有本代协商版本；首因在 spawn/initialize 时不得有当前代工具成功。
- 版本字符串仍沿用 Core 有界格式兼容及 Runner SDK 已支持版本验证，Server 保留有限白名单投影；本轮不新增 wire API 或重复 SDK 版本表。
- Busy 只说明锁占用，不放宽联合事实。粗粒度状态匹配沿用 R4 规则。

依据：Runner mcp_gateway.rs 的 with_connection/spawn_with_worker_start/tools_list/tools_call/apply_failure/record_failure_observation/retire_provider_snapshot；Core validate_response/validate_provider_diagnostics；Server model_provider_diagnostics。上述表是实施与测试的验收候选，不能当作实测。

## 3. 验收与停止

保留原 R5 独立探针及七条观察，五反例必须拒绝，两控制组保持原结果。新增联合矩阵验证阶段、版本、代次/历史、故障原因及粗状态；保留既有布尔矩阵、R1/R3/R4 反证及全部 E04/相邻回归。对 stdio 缺失、runtime builder fail、peer_info None、真实 OS 资源耗尽、进程树清理失败，优先在真实生产分支等价注入，不以静态审查冒充实测；不可合成者列 NOT_RUN。R6 完整验证、证据冻结、正式报告后方可开始新的独立冷上下文 R7。禁止提交、暂存、集成、推送、E05–E07、真实 Provider、凭据、生产变更、联网依赖；Q01/Q02/E01/E02/D-R4-IDLE-A 不变。
