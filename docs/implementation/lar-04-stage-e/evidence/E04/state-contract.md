# E04 状态转换合同与证据口径

基线 c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；E00 Manifest v1.1、冻结任务书 E04-01～05、Q02（≤2s）。本轮仅获准独立 Worktree 源码、合成夹具、离线测试及报告，不获准源码提交/集成、E05～E07、真实 Provider、凭据、生产变更或推送。

## 1. 当前连接观察

P/T/I/D 分别为 process_alive / transport_connected / protocol_initialized / tools_discovered。观察不是永久可用承诺；Busy 下进程存活是最后已观测事实，终止信号可独立否定传输健康。工具发现指最近一次当前连接上的完整发现，开始重新发现即失效，部分页或失败不得算成功。Ready 不是工具业务成功或效果确定的同义词。

| Phase | P/T/I/D | 进入或离开 |
|---|---|---|
| Configured | 0000 | 逻辑实例新建，代次0 |
| Spawning | 0000 | 新显式请求，代次递增，环境/工作目录验证与启动 |
| Spawned | 1000 | 子进程创建，管道和 SDK 尚未初始化 |
| Initializing | 1100 | 当前 transport 建立，initialize 在途 |
| Initialized | 1110 | 初始化完成，尚无当前成功发现，或非致命发现失败 |
| Listing | 1110 | 有界重新发现，等待完整分页/验证 |
| Ready | 1111 | 当前发现完成；合法调用、非致命业务错误、相关结果拒绝后可回到 Ready |
| Calling | 1111 | 已完成预检及分发栅栏，实际工具调用在途 |
| Failed | P000 | 当前连接不可用；P 可仍为1（活进程通信失效），有阶段及原因 |
| Retired | P000 | 当前连接已逻辑退役，不能用于调用；已结束的拥有连接通常P=0 |

Configured→Spawning→Spawned→Initializing→Initialized→Listing→Ready；Ready→Listing（每次工具调用重新预检），Ready→Calling→Ready；Listing 非致命错误→Initialized；致命错误→Failed→Retired；后续显式请求才可 Spawning。失败发生阶段由实际上下文决定，固定 spawn/initialize/tools_list/tools_call/idle，不从错误码字符串推断。业务错误记录固定 provider_business_error，合法原业务结果仍按 E02 的 Completed/isError=true 交付；相关异常结果 OutcomeUnknown 与连接可复用互相独立。预检未发出真实 tools/call 仍 NotStarted。连接终止或退役不得清除故障阶段及原因。旧代次线程只能写自己持有的第一终止信号，不能污染新代次。

## 2. 代次及历史

新增有界可选 connection_generation、last_successful_call_generation；0 表示从未尝试启动，1 起计每次显式连接尝试。范围是精确的逻辑 Provider 实例（不是全局 ID 或授权）。成功时间与成功代次成对，只由合法且 isError=false 的工具调用更新。重新连接保留旧成功对，代次不同即历史成功。配置替换产生新逻辑实例，不继承旧成功。Core 对新代次字段验证阶段/当前事实、粗粒度 state 与 phase、历史成功配对以及有限失败阶段；旧无代次诊断保持有界入站兼容，Server 不把旧含义不明确的成功时间投影成已确认成功，旧 Ready 未发现时降级细化 phase。旧 Runner 的被动终止探测能力本身不能由 Server 补造；完整旧新混合矩阵仍属 E05。

## 3. 被动状态与负向验证

status 不启动、ping、list、call、重连或重放。闲置终止的 SDK transport/stdio 信号先发布再进入有界队列；仅允许被动检查已拥有子进程状态、回收已退出连接。活进程通信失效时报告 ConnectionRetired/Failed、P=true、T/I/D=false；新显式调用才负责替换。Busy 返回同一次快照，不等待操作完成；未取得当前进程锁时不声称刚刚探测进程。Healthy 表示已初始化可复用连接（Initialized 或 Ready），不替代 phase。E01 不允许 stderr/任意诊断文本外传，Server 仅有限错误分类与固定说明，完整 Trace 不保存原始 MCP Runner envelope。E02 请求身份、Schema 预检、分发状态、无自动重放合同必须保留。

E04-01 首次/后续发现失败、分页上限、结果拒绝；E04-02 合法业务错误、非法结果和历史代次；E04-03 合成活进程关闭 stdout/非法帧、单调时钟≤2s、调用计数不变、显式恢复；E04-04 同类错误跨真实阶段及退役保留；E04-05 Core 全部 phase×布尔组合与 state 反证、Runner 过程夹具、Server 旧新投影、安全相邻回归。每项按实际结果登记，不将通过夹具冒充真实环境或最终独立冷审计。

测试结果与最终差异证据见 [E04-result.md](../../E04-result.md)。
