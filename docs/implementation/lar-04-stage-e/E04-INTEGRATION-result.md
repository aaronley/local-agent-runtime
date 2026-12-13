# E04 本地原子提交及受控集成报告

2026-12-09。**E04 受控集成验收 PASS；R系列正式结束。** 负责人已批准R9专项验收、原子本地提交、受控集成、集成差异审查、离线组合回归及标准可信构建。不是E-INTEGRATED全Stage验收或生产发布批准。

## 1. 基线、提交与受控集成

- 父基线 c0fa341ed6f0936f4f980d7aee9afff1a9e21bd6，原P0集成分支及工作区 fix/lar-04-stage-e-p0-integrated / E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5，开工时clean且位于精确父基线。
- 候选工作区 E:/agent-proj/.webcodex-worktrees/local-agent-runtime-260c7e6e-203ee2b5-bacd4a6d，新建本地分支 fix/lar-04-stage-e-e04，原子提交 3d665f468969ecb9feff64c92bc6090d594a4bd9，tree 7b90440e86566c847cd8b17c773b5cd5c1c7ac16，父Commit为上述c0fa341e。90文件（7已验收产品/测试/双语文档路径、82原始E04报告及证据、1局部归档属性）；+9126/-433。产品7文件+3183/-433。
- 候选Session wc_sess_CzuPTZNaJOeIGPZC，集成Session wc_sess_pOyykJkOndQmQmFX。两工作区分别验证精确身份；目标执行git merge --ff-only 3d665f468969ecb9feff64c92bc6090d594a4bd9，无冲突、无新产品源码修改。集成候选clean。
- R8清单97b157328670a05ac8773973356370104d40067b4dd6dfca1243e7e7b81949bb，31/31；R9终局日志清单08de02e8b456b6afed8a58b096bd0ef9e1ddc3c1e2028779572498a474f93ff9，5/5；R9独立报告SHA256 547e0cf5c9e0e74061ad961c8ef084c2be845f9f184ef46f0ec567782d2fd239。E00 18/18、R7 11/11保持；集成后90/90变更文件原始字节与Git Blob匹配。原7个产品路径与R8精确相同，Cargo.lock SHA256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4，未变。
- 初次暂存时发现Git CRLF自动归一化改变多份历史证据在暂存区的原始字节（原冻结文件本身未改），且历史日志/报告末尾空行导致全量staged diff check失败；未提交。新增本阶段局部.git属性文件，只对evidence/E04/**保留原始字节及CRLF/末尾空行、对历史E04-result.md末尾空行设置例外。不改源码检查、不改合同、不改历史日志内容。普通git add曾因索引缓存未重取原始字节，经限定evidence目录git add --renormalize后，90/90 raw blob与index一致，完整git diff --cached --check通过，再执行一次实际commit。集成后全量git diff --check与cargo fmt --all -- --check均通过。常见凭据特征扫描0命中，不作完整泄露证明。
- 集成差异审查：精确快进，没有冲突解决或合并重写；Core/Server/Runner/fake/测试/双语文档与R9批准候选字节一致，原P0代码和冻结治理输入未漂移，原E01/E02不变量保持。不是新一轮独立全仓审计。
- local main及origin/main均保持4b7a62266fc07ee4d5786cdc79284357d9ca1c4c；无推送。下述构建对应产品锚点3d665f468969ecb9feff64c92bc6090d594a4bd9；后续报告归档commit只添加报告/证据，不宣称报告commit本身已构建。

## 2. 集成后离线组合回归

精确clean集成Commit，独立全新target/e04-integrated-tests、TEMP/TMP独立；VS 18 BuildTools x64（VsDevCmd.bat -no_logo -arch=x64 -host_arch=x64）；Rust/Cargo 1.99.0。为与A/B可信构建并行而控制内存压力，测试编译CARGO_BUILD_JOBS=1；不改变测试线程数、断言或阈值。CARGO_NET_OFFLINE=true；无wrapper，无联网安装。

cargo test --locked --offline --no-run -p webcodex-core -p webcodex-runner-registry -p webcodex-runner -p webcodex --message-format=json。真实新编译成功，722.4979518s，四包测试二进制身份见test-artifacts.log，按同一feature组合分别直接调用各目标及相邻过滤器 --test-threads=1 --nocapture。Job wc_job_nrSWye6ZRMZQlslz exit0。

| 测试集 | PASS | FAIL | IGNORED |
|---|---:|---:|---:|
| Server MCP | 18 | 0 | 0 |
| Core MCP | 18 | 0 | 0 |
| Runner MCP | 89 | 0 | 0 |
| Registry MCP | 18 | 0 | 0 |
| Trace | 41 | 0 | 0 |
| Plugin | 9 | 0 | 0 |
| Coding Agent | 4 | 0 | 0 |
| 合计 | 197 | 0 | 0 |

Runner耗时115.36s。195个不同测试名，与R8的195个精确集合一致（Trace两项重叠）；原18项Charter场景、Q01/Q02及D-R4-IDLE-A的既有合成断言保持；静默5038ms/5000ms、101次status、implicit_ping=0，五类setup seam日志存在。R9 23项探针已经独立验收，保留其原始证据，不重复启动R系列。已有编译warning保留，不扩整改范围。

## 3. E03 标准可信构建

精确clean集成Commit，A/B分别全新target/e04-integrated-A及B、独立各自TEMP/TMP，标准VS x64，CARGO_BUILD_JOBS=2、CARGO_NET_OFFLINE=true、CARGO_TERM_COLOR=never、CC_ENABLE_DEBUG_OUTPUT=1。未设置AR/ARFLAGS/CC/CFLAGS/AWS_LC_SYS_PREBUILT_NASM覆盖或wrapper。开工定位VS时初次Program Files路径不存在，改用vswhere确认已安装的Program Files (x86)下VS18 BuildTools；没有安装工具或修改系统配置。

cargo build --locked --offline -p webcodex --bin webcodex-server -p webcodex-runner --bin webcodex-runner -p webcodex-cli --bins

Job wc_job_npFYXPgikIwiBTAt exit0（A、B依次执行）。A 219.2808233s；B 208.9378903s。六产物--version全部exit0，均0.5.1 commit 3d665f468969 dirty=false built_at=1796821887。原始SHA256见构建日志；以下为A/B相同的结构感知PE归一化SHA256：

| 二进制 | 归一化SHA256 |
|---|---|
| Server | 24c383cbb39195b982039d5dfdc5061a84651b3cffc35add67e89d7306f1e44e |
| Runner | 01a68d081e319a320935deba904bcab1e51b0d6ed1f335323051845f756bdb89 |
| CLI | 81a3d8a6af60b4e8c2cbce6cb2509b1d5e8d1eb08d3ae445ec0ca1ab145cb2c5 |

沿用已提交E03 verify_offline.py，通过runpy仅将TARGETS指向本轮A/B，调用verify_pe及verify_archive_target，不运行其历史基线main或重写依赖清单。3/3归一化全文件、其他section一致；COFF timestamp、PE checksum、debug timestamp及RSDS GUID/age/PDB路径按原验证器内存归一化（Server/Runner60B、CLI53B），原始二进制未修改，不宣称原始字节级可复现。两套AWS-LC .lib/.a各280成员、zstd .lib/.a各36成员，8/8归档与实际记录的对象参数名称/字节多重集合一致，无缺失、额外或未解析响应文件。标准Windows dev可信构建PASS；不等价于TLS/服务/多平台/供应链全面验证或发布产物。

## 4. 证据封存及停止点

证据目录 evidence/E04/integration/，13份原始日志及sha256.txt（清单SHA256 995c81fd05dcd04a449b983bc4cc085d8b061cf99522d34fa59a17a7d3660346）。完整Cargo JSONL及原生build-script output保留在隔离target；JSONL SHA256 251fac284be088cc6f9d22144ffe7a6926e4a196b523a716729d2235ab862d5c，467928字节。原冻结R8/R9及其他历史证据不改。终局身份见integration-final-identity.log。测试和构建成功后才写入归档文件。

**E04专项本地原子提交、受控集成、差异审查、197次离线组合回归及标准可信构建全部PASS。** R7-F01 CLOSED，R系列结束。E01/E02适用离线合同保持，E01-04操作者凭据处置、真实副作用/授权撤销组合、E03真实平台及供应链等历史门禁仍按原P0报告保留；E05–E07、完整E-INTEGRATED/E-REVIEW及G01～G11发布签核未执行。真实Provider、真实凭据、生产变更、发布/远程推送均未执行。只进行本地文档证据归档，完成后停止，等待负责人下一步授权。
