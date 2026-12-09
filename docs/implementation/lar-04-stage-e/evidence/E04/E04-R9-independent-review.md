# E04-R9 独立定点复验报告

2026-12-09。**裁决：APPROVE / GO（E04 专项本地提交及受控集成的技术条件；实际操作仍须负责人授权）。** R7-F01 CLOSED；E04-05 由 FAIL 转为 PASS；未发现新的适用阻断。保持原发布门禁。

## 1. 复验边界与身份

用户明确授权定点复验，而非全量系统审计。Worktree E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d，父 HEAD c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6；独立审查 Session wc_sess_Dji5wqlXNC53mpe_。同一模型会话已知R8开发上下文；不是新的盲审Agent，不以Session隔离冒充完全冷上下文。裁决基于本轮实际读取、独立重跑及原始证据复核，不沿用开发自述。

R8候选清单SHA-256 97b157328670a05ac8773973356370104d40067b4dd6dfca1243e7e7b81949bb，开工和终局31/31匹配；R8报告SHA-256 71568563577279654df2117e292f09cf859b1e90634a1e97b8b17419b0ebf86c 前后匹配。开工R7终局清单11/11、E00清单18/18匹配；R6候选19项中17字节不变，恰为Core和Server两份授权文件变化。HEAD及暂存区不变，7个既有tracked变更路径不变，git diff --check通过。冻结候选源码、合同、历史证据未改。

## 2. R7-F01 定点源码审查

- Core crates/webcodex-core/src/mcp_gateway.rs:985–992、1174–1187：存在connection_generation且存在协商版本时，只接受四个有限值；没有generation的旧诊断仍沿用原非空、≤32字节、数字/短横线有界规则。1092–1168 原联合约束仍控制版本存在性、phase及历史/失败事实；不存在以新规则替代其余状态约束的路径。
- Registry crates/webcodex-runner-registry/src/polling.rs:590–625：既有请求关联、Runner实例和provider fence保留；609行调用请求感知校验，非法响应走invalid_runner_response及既有OutcomeUnknown/NotStarted规则。不以静默过滤将非法快照当成功。
- Server src/mcp_gateway.rs:300–321、326–360：复用Core共享版本函数（350–352），合法新代次版本不会因不同白名单被剔除；旧诊断成功时间清除、Ready降级逻辑、stderr和错误标识投影不变。1119–1189新增测试实际调用请求感知校验、响应提取和投影；四个合法版本通过，三个非法版本在Healthy/Busy/Retired拒绝，legacy未知值有界兼容且不对模型外露。
- Runner crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs:1165–1208、1873–1893：仍采用SDK已知版本与has_initialize条件，先拒绝未知握手再写入真实协商事实。独立查阅Cargo.lock锁定rmcp 3.12.1本地model.rs（KNOWN_VERSIONS及has_initialize）：五个已知版本中2026-07-28起不再使用initialize，当前四个握手版本正好与共享规则一致；不应额外支持2026-07-28。保留SDK协议协商与诊断投影各自职责，无需将未来协议演进并入E04。

R7-F01原始三个反例均不再通过入站；正常版本投影不丢版本，旧诊断有界兼容保持。不存在需追加R10的已证阻断。本轮不重开无关理论组合枚举。

## 3. 独立实际执行

沿用隔离target/e04-tests、target/e04-temp，CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=2，清除子进程wrapper/flags，不改变全局配置。首次cargo metadata --locked --offline --format-version 1因未缓存jiff-static v1.1.0退出101，未联网、未安装依赖；该广范围元数据查询不作为目标构建失败。改用Cargo.lock及对应本地SDK源码，执行同四包cargo test --locked --offline --no-run --message-format=json，exit 0，确认实际Core rlib SHA-256 27dcb7f1b10a4664d64783a0874f8d3bf5aaa5b342bba1ad15a3b84da4672914与R8一致。使用本次Cargo明确返回的Core/Server/Registry test exe执行mcp_gateway --test-threads=1 --nocapture，逐一核对日志和退出码；不重新跑未修改的Runner及相邻全套。

Job wc_job_mX3msV5f_h_ENbAR exit 0，Core18、Server18、Registry18，共54 passed，0 failed、0 ignored；新跨层测试明确通过。cargo fmt --all -- --check与git diff --check均0。

原R5/R7探针源码SHA-256分别e56f0e23aca5219a2820b8b0a853c3a654d3026ddf371095f0dfc0fb66ef3902及6e6dd7b207d322f2c01688593c30e3d81e2bbdef9633c3390acd6af693622a09，保持原样。用rustc重新编译链接实际当前Core，两个编译及执行均exit 0；按原R7审计独立预期核对全部23观察：

| 原反例/对照 | R9 |
|---|---|
| ready_unknown_version | REJECT |
| ready_nonversion_hyphens | REJECT |
| busy_unknown_version | REJECT |
| ready_known_control | ACCEPT |
| ready_missing_version_control | REJECT |
| legacy_unknown_version | ACCEPT |
| 原R5五条非法形状 | 全REJECT |
| 其他原R5/R7合法及非法对照 | 符合预期 |

oracle_pass=23；不以probe退出0代替oracle判定。54项与23探针分开计数。

## 4. 原适用门禁的证据复核

R8冻结日志独立核对：Server18、Core18、Runner89、Registry18、Trace41、Plugin9、Coding Agent4，共197次通过，0 fail/ignored。原第一次Runner因WebCodex重连异常终止，不能计作通过；后续恢复日志完整89项、exit 0。通过原R7四份日志和R8六份日志逐一比较成功测试名称，R7的194个不同名称全部保留，R8为195个，唯一新增negotiated_diagnostic_version_survives_validation_and_projection。R9的54个名称均在R8中。R7报告117–160行所列原18项Charter映射及其他门禁证据均沿用已核验原始回归；不把其冒称R9重跑。R8真实合成夹具R4静默5041ms/5000ms、101 status、implicit_ping=0，R6五个setup seam日志均有记录。

| 原门禁 | R9结论及依据 |
|---|---|
| E04-01～04 | PASS维持；R7/R8已验证的合成夹具回归保留 |
| E04-05 | PASS；唯一R7阻断关闭，定点反证及跨层测试实跑 |
| CH-T01～18 | 原适用合成场景PASS维持；R7映射与R8完整测试集合匹配 |
| E01-01～03 | 原适用安全回归PASS维持；Core/Server/Registry本轮实跑 |
| E01-04 | BLOCKED发布门禁维持，操作者真实凭据处置不在授权内 |
| E02-01～04 | PASS维持；原关联、实例/Schema fence、效果状态、重放防护等回归保留 |
| E02-05 | 合成等价PASS维持；真实副作用NOT_RUN |
| Q01/Q02 | 适用合成断言PASS维持，不作为生产SLA或完整安全签核 |
| D-R4-IDLE-A | PASS维持；冻结R8实际静默证据及原合同不变 |

未执行真实Provider、真实凭据、真实OS极端资源耗尽/进程树清理失败、全部并发调度、真实宿主端到端非法快照注入、E05～E07；这些不构成此次单点复验新增硬门禁。保留原发布/真实验证限制。

## 5. 封存证据与裁决

本报告同目录新增证据：
- R9-artifact-and-sdk.log
- R9-core.log
- R9-server.log
- R9-registry.log
- R9-original-probes.log
- R9-final-identity.log（SHA-256 08de02e8b456b6afed8a58b096bd0ef9e1ddc3c1e2028779572498a474f93ff9，含前五份日志指纹和终局验证）

**APPROVE / GO：E04专项开发验收通过，建议结束R系列整改迭代。** R7-F01关闭。经负责人另行授权后，可对精确冻结候选做本地原子提交及受控集成，进行集成差异审查、离线组合回归与标准可信构建。不因本报告提前进入E05或关闭发布门禁。

本轮未修改候选产品/测试源码、依赖、冻结合同或生产配置，未暂存、提交、集成、推送、真实Provider、凭据或联网依赖。仅新增R9证据及本报告。完成后停止，等待负责人授权。
