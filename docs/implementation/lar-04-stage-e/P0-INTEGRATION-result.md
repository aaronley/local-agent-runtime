# LAR-04 Stage E — 第一批 P0 受控集成报告

2026-12-09。仅 E01～E03 第一批 P0 本地提交、独立 Worktree 集成、离线组合回归与标准 Windows dev 构建。本轮不启动 E04～E07，不执行 E-INTEGRATED 全任务综合验收或 E-REVIEW 冷审计，不调用真实 Provider、不读取/使用/签发/轮换凭据、不推送、不部署、不修改生产服务。

## 1. 授权、冻结输入与提交链

冻结治理基线 a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1，E00 Manifest v1.1 SHA256 98f817fcfc44e5630381d47dc01d6fccc01c34665ce0adf4463fc3a0a38f8930；按该 Git tree 重验18/18 摘要。冻结102条矩阵仍为5 PASS、97 NOT_RUN，本报告是增量证据，不覆盖原冻结矩阵。原候选 fix/lar-04-mcp-gateway 保持治理冻结版本。

| 任务 | 独立本地分支 | Commit | Tree | 文件数 |
|---|---|---|---|---:|
| E01 | fix/lar-04-stage-e-e01 | 4adc2b4a0edf2ece617406380ea2a53a3a9c7f5d | e684efb315e7a112ee01a61ae9b25532dd159388 | 11 |
| E02 | fix/lar-04-stage-e-e02 | 9333d63e161da09a103adcc7d2b72ef804a4a964 | ab0278b481fa9e998da4ffb434fbf3b70ffa2fe2 | 9 |
| E03 | fix/lar-04-stage-e-e03 | 11f68d829ede734e740750e8f5181e131e763f3a | 7e8060afaf6a1c089ae589907af8699a1b16d342 | 6 |

三个任务提交前核验上轮 tracked diff SHA256（E01 b09e8bb677008b88ee2f90aa06e79eabe5cd3bab8c0c1bf5baf49816f1584cfa；E02 67fccd902d1a6dfff362545358151f0c8b6f86058cd2f405bbf0f0aee866318b；E03 空差异）、各证据文件已记录摘要、精确文件白名单、git diff --check、凭据特征扫描。扫描0命中不是完整安全证明。三个任务工作区提交后 clean。参考 [E01](evidence/E01/follow-up.md)、[E02](evidence/E02/follow-up.md)、[E03](evidence/E03/follow-up.md)。

集成分支 fix/lar-04-stage-e-p0-integrated，工作区 E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5。E01 快进；E02 merge --no-ff --no-commit 仅 src/mcp_gateway.rs 冲突（同时新增测试），保留双方三个测试；合并提交 030546a7。E03 无冲突 merge --no-ff，提交 07635d409fc7c89ada0e294e1b9ae0d6225d2ecc。首轮 cargo fmt --all -- --check 因属性和函数声明在同一行退出1；不改正在验证的源码，另建最终验证 Worktree 进行单行纯格式修正，style commit 372b093b003e61677c4cc47d20a3a745d1390077，Tree 0c781b70766a7ecbd7559fcbbdf5963a8c4cb374。首轮作业结束后原集成分支快进至该 Commit。最终验证分支 fix/lar-04-stage-e-p0-validated，工作区 E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-72b8edae。

最终产品源码锚点 372b093b003e61677c4cc47d20a3a745d1390077；与 E00 的完整差异 SHA256 0bb228cc25428e9cab51707624fd388c9184009b2ec2ba3879b770874d7c180a（git diff --binary a83d4ebc..HEAD）。后续本报告文档提交不改变已验证的产品源码；二进制应报告上述产品锚点，不宣称报告提交本身已构建。

## 2. 集成差异审查

- 三任务 Commit 均为最终候选祖先，22个变更路径与任务并集完全一致；4个共享文件，其余18个 Blob 与各任务提交相同。共享文件新增非平凡行去空白存在性检查均0遗漏（仅结构性辅助检查，不是语义证明）。
- Core 同时保留 legacy stderr 丢弃、请求感知响应类型/能力验证。Runner 保留 stderr 固定缓冲排空、预检与实际分发区别、effect_outcome 不改变 fatal 标志。Registry 对混合 MCP envelope 完成 canonical waiter，检查保存身份栅栏、能力与分发事实；旧 Completed error 转 OutcomeUnknown。Server 统一桥接错误安全投影，OutcomeUnknown 的 structured/text 回退禁止自动重试；Trace 按权威请求 kind 在序列化前阻断原始 MCP Runner envelope。
- 冲突只涉及新增测试；格式修正的实际 diff 为 #[test] 与 fn 换行，没有功能差异。最终 cargo fmt --all -- --check 和 git diff --check 均通过。Cargo.lock SHA256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4，未改。
- 本次为有开发上下文的集成差异审查，不冒充独立冷审计。离线夹具不是正式真实 Provider 组合故障证明。

## 3. 首轮历史证据与最终离线回归

07635d40 首轮 A job wc_job_5YiZbjuZ0I25EeTQ exit0（标准 build + 组合测试）；B job wc_job_7umNlqcnhLs3UZlM exit0；两套新 target 的三类 PE 归一化一致，8个归档与实参成员字节一致。首轮格式检查失败已明确留痕，不冒充最终提交的验收。首轮测试 Server16/Core15/Runner63/Registry18 =112；Trace41、Plugin9、CodingAgent4；166次执行，2个 Trace 用例重叠，164个不同用例，0失败/0忽略。首轮的相邻 Registry 测试单独 Cargo package 选择导致额外编译；最终测试直接调用同一新编译测试可执行程序，避免改变特性组合。

最终 Job wc_job_3JY8838EkpzY7dwj exit0；HEAD 372b093b003e61677c4cc47d20a3a745d1390077，独立全新 target/p0-final-tests、独立可写 TEMP/TMP、已安装 VS x64，locked/offline，2 jobs。命令 cargo test --locked --offline -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex mcp_gateway -- --test-threads=1，随后直接调用此次新生成的 webcodex-84e88ed894cd47d8.exe 的 tool_request_trace::tests 与 webcodex_runner_registry-ad7278107fb2c522.exe 的 plugin_gateway / coding_agent 过滤；同一 package feature 组合。各过滤结果均 exit0；最后再次核验 HEAD 与 clean 状态。首次准备脚本时有 JS 插值错误，未调用 Runner、未开始作业；改用 PowerShell 子表达式后正常执行，不记作 Rust 测试失败。

| 最终测试程序/过滤 | 通过 | 失败 | 忽略 |
|---|---:|---:|---:|
| Server mcp_gateway | 16 | 0 | 0 |
| Core mcp_gateway | 15 | 0 | 0 |
| Runner mcp_gateway | 63 | 0 | 0 |
| Registry mcp_gateway | 18 | 0 | 0 |
| Server tool_request_trace::tests | 41 | 0 | 0 |
| Registry plugin_gateway | 9 | 0 | 0 |
| Registry coding_agent | 4 | 0 | 0 |
| 执行次数 | 166 | 0 | 0 |

去重后的实际用例164。直接重跑最终 Server mcp_gateway 16/16 exit0，--list 实测 Gateway16、Trace41、重叠2（mcp_gateway_full_trace_does_not_serialize_runner_result / mcp_gateway_runner_result_trace_never_persists_mixed_or_diagnostic_bodies），额外16次重复抽验不计入不同用例数量。0匹配的 Server bin、benchmark、config_preflight 不计入；全量 E06 未执行。组合测试通过并不代表真实跨层故障注入或权限撤销竞态已验证。既有 unused/dead-code 编译 warning 未顺带清理。

**本轮限定验收：PASS（本地提交、受控集成、合并差异与格式审查、164个不同离线测试用例、两套精确最终源码标准干净构建及归档/PE核验）。** 不是 P0 全门禁关闭，不是生产发布就绪。

## 4. 最终提交两套标准可信构建

在最终验证 Worktree（HEAD 372b093b、clean）使用全新 target/p0-final-A 与 B，各自独立 TEMP/TMP。已安装 VS x64（VsDevCmd.bat -no_logo -arch=x64 -host_arch=x64），Rust 1.99.0 b940084d7eb6a299eb4bfeb8e34901bc051e7ac4，LLVM23.1.1，Cargo1.99.0 5f94df478。进程内 CARGO_BUILD_JOBS=2、CARGO_NET_OFFLINE=true、CARGO_TERM_COLOR=never、CC_ENABLE_DEBUG_OUTPUT=1；AR/ARFLAGS/CC/CFLAGS/AWS_LC_SYS_PREBUILT_NASM 未设置，无临时归档 wrapper。构建命令：

```text
cargo build --locked --offline -p webcodex --bin webcodex-server -p webcodex-runner --bin webcodex-runner -p webcodex-cli --bins
```

| 构建 | Job | 退出 | 耗时秒 |
|---|---|---:|---:|
| A | wc_job_vXxZxk-Wnq0oGXLv | 0 | 234.5343009 |
| B | wc_job_aw9eDtzSrjSWH4I8 | 0 | 226.0360482 |

六个二进制 --version 均成功，0.5.1 commit 372b093b003e dirty=false built_at=1796793567。

| 二进制 | A 原始 SHA256 | B 原始 SHA256 | 归一化 SHA256（A=B） |
|---|---|---|---|
| Server | ea9cc5b09fc883157e44bfdb0f35b89eb0c49df93ed497c464ec4ee08e934b01 | 34afa87bf3256951e77abbf5c7204e3a4737f82f261cddd9a2ca2f4842098993 | 96ca628df4232e2cdbad37c41b452d89099bdfe3c2d5fbe43f410ea160d6ba7d |
| Runner | 2ea7311289ebcb9285f235b35e3a5ae16363d349eac343b9815172df14af59a8 | 154f601287523618ada0dc489d78468b8a45fdbbce39ab88e5c2d3312a9cadaa | 07393b53bef9eac7b96ea073561a8b8df2f6fbcbb6eb911890bb0a4895a7559d |
| CLI | 35b448c9fad6db8f47f71c5bb5b6f45c21b93acd0471a7e125b73fd7776f3989 | 33be770f722c24d654b0aaed597b9bcf5a8b6857eadd8843f9a63c8f6acbb75e | 1b1ab236101c39c42f6c2d10332191d275748336d06a40eca6502027cfab51d8 |

标准 E03 复核器在最终验证 Worktree 通过 runpy 加载，仅替换目标目录参数，不执行其历史基线 main 或写入依赖清单：

```python
import runpy
m = runpy.run_path("docs/implementation/lar-04-stage-e/evidence/E03/verify_offline.py")
m["verify_pe"].__globals__["TARGETS"] = ("p0-final-A", "p0-final-B")
m["verify_pe"]()
for tag in ("p0-final-A", "p0-final-B"):
    m["verify_archive_target"](tag)
```

实际 exit0；A/B 分别 AWS-LC .lib/.a 各280成员、zstd .lib/.a 各36成员，全部8归档与实际记录的对象参数名称/字节 SHA256 多重集合一致，无缺失/额外/未解析响应文件。PE32+ 结构感知内存归一化仅明确 COFF timestamp、PE checksum、debug timestamp、RSDS CodeView GUID/age/PDB path，Server/Runner60B、CLI53B；其余 section 哈希及归一化全文件一致。原始 exe 未修改，不称原始字节级可复现。保留构建日志及 build-script output 于独立 Target 目录；无安装、联网、TLS/服务启动。历史依赖清单382条、359 registry、checksum缺失0、声明许可证缺失0、锁匹配歧义0；锁未变，不把清单当完整漏洞/许可证合规审计。

## 5. 门禁及停止点

本次只验证第一批 P0 的集成候选。E01-01/02/03 局部验证，E01-04 仍 BLOCKED（历史 GitHub PAT 确认曾暴露、未确认撤销/轮换；日志 ACL/保留期/轮换、正式隔离组合测试仍缺证）。5670 历史测试使用共享 bootstrap，不能证明独立最小权限 Runner/MCP 身份，真实 ChatGPT/Gemini 宿主端到端未完成。E02-03/04 完整运行时组合故障、授权撤销竞态仍 BLOCKED。E03-01/02 当前最终 Windows dev 源码验证通过；E03-03 TLS、服务/平台 smoke BLOCKED；E03-04 npm独立固定版本安装和外部供应链核验 BLOCKED；E03-05 最终全Stage发布产物 NOT_RUN（本次只是第一批P0产品锚点）。历史 Context7 测试确有 @upstash/context7-mcp@4.9.8、mcp-remote@0.16.7 pin，不应误称未固定。历史 Stage C 1095 pass/9 fail/5 ignored 的9项原始名单未恢复，全量回归不在本轮权限。G01～G11 未获正式发布签核；E04～E07、完整 E-INTEGRATED/E-REVIEW 不启动。生产 NO-GO。

不使用本次合成测试或构建证据替代真实运行验收，禁止部署、推送及凭据操作。完成最终回归核验、报告本地归档后停止，等待负责人后续授权。
