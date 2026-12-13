# E05 本地原子提交及受控集成报告

2026-12-09。**E05 受控集成验收 PASS，E05 整改迭代正式结束。** 依据负责人明确授权与 E05-R2-independent-review.md，在 Server-first 已批准支持范围内合入。本报告不是 E-INTEGRATED 全 Stage 验收或生产发布许可。

## 1. 基线、原子提交及受控合入

- 父基线 fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0；E05 专项分支 fix/lar-04-stage-e-e05，产品锚点 9f88917e630b76f9e9e45c9788100335d6500eb2，tree 5062bab9a6b810400c6b7aec54c5acfe71cc117d。
- 候选工作区 E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-e6ad424c；Session wc_sess_H0F1eZqd8vIizwUe。集成工作区 E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5，分支 fix/lar-04-stage-e-p0-integrated，Session wc_sess_WmCJJbiDZOJsd0Lb。目标开工 clean、精确父基线，git merge --ff-only，Job wc_job_6IBGB3EaUo6eIH2h exit0；无合并冲突，产品候选 clean。
- 原子提交52份文件（10份冻结产品源码、测试及双语文档，41份报告和证据，1份阶段局部 .gitattributes）。+3340/-83；产品10路径+529/-83。局部属性沿用E04归档方案，将 evidence/E05/** 及两份冻结阶段报告设为 -text、允许原始CRLF及末尾空行，保证历史字节哈希；未放宽产品源码检查。暂存与合入后52/52原始字节对应Git Blob一致。
- R1冻结清单 SHA256 611c1a74c4282779c25b81e0794b4d89df9387eb40352f5dd29137a4e148fc17，44/44；R2终局身份 SHA256 07aaf9f5eb26c1cf6a6d98a85b7dba402d129039aa8cf26b973eff3a13ba3471，4/4日志；R2独立报告 SHA256 dcda60b2e07401b4ab55f1e733ffed2493455e4121545ac118ffd911f79b4118。均在提交前、合入后及终局核验通过。Cargo.lock SHA256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4 不变。git diff --check、cargo fmt --all -- --check 退出0。对纳入归档文件的常见凭据特征扫描0命中，不代表完整泄露证明。
- 精确快进未重写或调整R2已验收源码，无新增权限机制、协议字段、依赖、兼容层或验收合同。local main及origin/main均保持4b7a62266fc07ee4d5786cdc79284357d9ca1c4c。E04历史合同和原始证据不变。

## 2. Server-first 策略与兼容性证据

保留 E05-R2 独立复验报告中的负责人批准双语决策。先升级Server，确认新版Server与旧Runner的受支持组合及适用安全门禁，再升级Runner。禁止仍运行新版Runner时单独回退Server至旧版；旧Server+新Runner不支持，旧/旧仅为历史对照。未实施部署或回滚，也未新增自动版本阻断机制。

R1/R2已实际运行四组合等价协议Harness；两次200项记录逐项一致，旧/旧36/50、旧/新45/50、新/旧50/50、新/新50/50。全矩阵181 PASS/19 FAIL；已批准受支持组合100/100。原19项失败、首轮Harness字段名错误日志及两次实际执行证据全部保留。没有为旧Server增加兼容层，没有改变代次诊断或E02执行语义，也不声称完整HTTP/OAuth服务交叉部署已验证。当前集成系精确合入R2候选，不重新执行该专项Harness，不重开E04/E05全量审计。

## 3. 集成后离线组合回归

精确clean集成Commit，独立新 target/e05-integrated-tests 与独立TEMP/TMP，VS18 BuildTools x64、CARGO_NET_OFFLINE=true、CARGO_BUILD_JOBS=1（与A/B并行时限制内存），测试线程数保持1；无联网安装或自定义wrapper。
cargo test --locked --offline --no-run -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex --message-format=json。实际编译exit0，797.3333217s，四份实际Cargo返回测试产物路径及SHA256见test-artifacts.log，分别调用相同过滤器 --test-threads=1 --nocapture。Job wc_job_50QL0mq-1a0pqblR terminal exit0。

| 套件 | PASS | FAIL | IGNORED |
|---|---:|---:|---:|
| Core MCP | 18 | 0 | 0 |
| Server MCP | 19 | 0 | 0 |
| Registry MCP | 21 | 0 | 0 |
| Runner MCP | 92 | 0 | 0 |
| Trace | 41 | 0 | 0 |
| Plugin | 9 | 0 | 0 |
| Coding Agent | 4 | 0 | 0 |
| 合计 | 204 | 0 | 0 |

202个不同测试名称与R1精确集合相同（Trace两项重叠），沿R2核验的E04 195名称完整保留、E05新增7项。Runner耗时127.39s；D-R4-IDLE-A 5041ms/5000ms、101次status、implicit_ping=0，五类R6 setup seam均保留历史成功记录。F01拒绝旧owner排队请求、新owner正常分发、不自动重放，原E01/E02/E04适用离线合同保持，E05协议关联及资源边界通过原选定回归。已有编译警告不扩整改范围；不是全仓测试。

## 4. E03 标准可信构建

同一精确clean产品锚点；A/B全新独立target/e05-integrated-A及B、各自独立TEMP/TMP，标准VS18 x64，CARGO_BUILD_JOBS=2、CARGO_NET_OFFLINE=true、CARGO_TERM_COLOR=never、CC_ENABLE_DEBUG_OUTPUT=1；无AR/ARFLAGS/CC/CFLAGS/AWS_LC_SYS_PREBUILT_NASM覆盖或wrapper。
cargo build --locked --offline -p webcodex --bin webcodex-server -p webcodex-runner --bin webcodex-runner -p webcodex-cli --bins。Job wc_job_xQDlVfXvkPN55lCh terminal exit0；A 221.5077576s，B 232.0446466s。六份产物 --version exit0，0.5.1 commit 9f88917e630b dirty=false built_at=1796827721。

| 二进制 | A/B归一化SHA256 |
|---|---|
| Server | 121c714c6fb3619ed5bdb28d7e22fddd8013dccc9fc77caaae9d875b820092b7 |
| Runner | 8a828a18178753ac2173d0362f6a6aba9bc1d610c65fcbaec6df525e4b869aa8 |
| CLI | d87bd3c6c9d20bb421793d9af4518c74386d34047e85064d34069ff619f952b1 |

沿用E03 verify_offline.py，runpy仅指向本次A/B target，调用verify_pe与两次verify_archive_target；3/3 PE结构归一化全文件及其他section哈希一致（Server/Runner屏蔽60字节，CLI 53字节），原始二进制未修改。两套AWS-LC .lib/.a各280成员、zstd .lib/.a各36成员，8/8归档与实际记录的对象参数名称/字节多重集合完全匹配。原始SHA256与归一化SHA256均在日志，原始二进制并非逐字节相同。E03标准Windows dev可信构建PASS，不等于生产签名产物、跨平台真实运行或供应链发布门禁通过。

## 5. 证据封存及裁决

evidence/E05/integration/ 内12份原始日志及sha256.txt，清单 SHA256 52b76f1d9de917189eddc39b2f14583f6fa966fbc6ce17cb83ad6c32c17fbf76；原始Cargo JSONL保留在隔离target/e05-integration-logs/test-build.jsonl，467928字节，SHA256 2ce4bd2865d1027c6279a11311a407b971440c44b65206287aeba307caf0b4ae。终局证据integration-final-identity.log，原R1/R2及全部历史失败未更改。产品构建/测试锚点9f88917e；后续仅报告与证据归档commit，不宣称该文档commit本身重新构建。

**E05原子本地提交、受控集成、差异审查、204次离线组合回归、标准可信构建全部PASS。E05-F01 CLOSED，E05-03在已批准Server-first范围PASS，正式结束E05整改迭代。** 尚未实测同owner真实OAuth凭据即时撤销、真实副作用/ResourceLink、生产升级/回退、真实Provider及原发布门禁；未关闭原E01-04及E03等真实环境/供应链门禁。未执行E06/E07、完整E-INTEGRATED/E-REVIEW或G01–G11发布签核。未操作真实凭据、真实Provider、生产、远程推送。报告本地归档后停止，等待负责人另行授权。
