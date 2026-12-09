# E03 专项差异审查与补证

基线 a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1，独立 E03 Worktree。仅离线构建与审查证据，不修改产品源码、Cargo.lock、生产环境；未提交、未集成。保留 E03-result.md 中 A/B 历史证据，不将本次补证冒充 A/B 的原始 argv。

## 离线供应链补证

Cargo.lock 中 cc 1.2.62、zstd-sys 2.0.16+zstd.1.5.7、aws-lc-sys 0.44.0、rmcp 3.12.1 均有 registry checksum。全平台 cargo metadata --locked --offline 首次失败（101，未取得完整错误原因）；按目标平台 --filter-platform x86_64-pc-windows-msvc 重跑 exit0，解析 382 个 packages。声明许可证：cc MIT OR Apache-2.0；rmcp Apache-2.0；zstd-sys MIT/Apache-2.0；aws-lc-sys ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)。仅为本地 metadata 声明及 lockfile checksum 存在性，不是实际许可证合规、完整 SBOM、registry 内容验真或公开漏洞审计。npm 新建干净缓存的固定版本安装、联网安全公告及其余平台仍未获准验证。

## 第三套干净构建 C：原始归档参数捕获

Job wc_job_RJUHGszIPsYSUAl4，exit0。新建 target/e03-trace-C 和 target/e03-temp-C；同一 Windows x64 VS 工具链、Cargo.lock、--locked --offline、2 jobs、dev profile；过程仅新增 cc-rs 标准 CC_ENABLE_DEBUG_OUTPUT=1，不配置 AR/ARFLAGS/CC/CFLAGS 或替换归档器。原始构建日志保留于该任务私有构建目录，不把全量日志或环境值复制至模型/仓库。

命令合同：cargo build --locked --offline -p webcodex --bin webcodex-server -p webcodex-runner --bin webcodex-runner -p webcodex-cli --bins

三个产物 --version 均 exit0：0.5.1 commit a83d4ebcbffe dirty=false built_at=1796787577。
- Server SHA256 67b3ec798b25b37bfc4ae6b66d2782e26941d55c21a86ba58e825de87228003b
- Runner SHA256 4a5aa4509b3190897164d9fc766563ad43b6c5bd2c4414656206069bd1ce0c88
- CLI SHA256 6a4702f54549c1d56cac9d0f0aba9160a19385a2cb72df4c772f0fc6392fd607

从两个 build-script output 的 cc-rs running 记录提取标准 lib.exe 的实际引号对象参数；仅接受 C 相应 out 目录内存在的文件，解析 Windows 字符串并按对象 basename + SHA256 建立多重集合。标准 ar/COFF 解析归档成员，忽略符号索引与长名表，独立对比成员名与字节摘要，检测缺失/额外成员、无法解析的响应文件和非法路径。不输出全量归档命令/环境值。此处比较每个依赖归档所有含对象调用的合集，标准库文件和其 .a 副本分别比对。

| 依赖 | 含对象归档调用 | 对象实参 | 归档 | 成员 | 缺失/额外 |
|---|---:|---:|---|---:|---|
| aws-lc-sys | 12 | 280 | aws_lc_0_44_0_crypto.lib | 280 | 0/0 |
| aws-lc-sys | 同上 | 同上 | libaws_lc_0_44_0_crypto.a | 280 | 0/0 |
| zstd-sys | 2 | 36 | libzstd.a | 36 | 0/0 |
| zstd-sys | 同上 | 同上 | zstd.lib | 36 | 0/0 |

两个依赖 invalid_paths=0, response_file_args=0；四个归档 EXACT_ARG_MEMBER_MATCH=True。
AWS-LC 实参成员摘要 34884079ecc1f0520fc89981fdaaf678821f9ce02037abd744a07d203e1a9aec；
zstd 实参成员摘要 41545c25bf785a0adfecf00721490fdc9631b297a47aec3d2083cb94257a445d。
A/B 原 build-script output 复核未发现可用归档命令记录；不能用 C 证据追溯代替 A/B 原始实参。

## 结论与门禁

E03-01 PASS（A/B 两套标准干净构建；C 补证同样成功）。
E03-02 BLOCKED（C 的实际归档实参与归档成员名称/字节多重集合完整一致，关键归档输入风险已获得实证；A/B 归档成员字节比对已通过。A/B/C 最终二进制摘要不同，原生对象存在目标路径相关字节，尚未完成受控归一化及全部差异解释；不宣称逐字节可复现）。
E03-03 BLOCKED（三套版本/身份检查通过；TLS 与独立服务启动 smoke、其余支持平台仍未完成）。
E03-04 BLOCKED（关键锁文件记录及 Windows 目标离线 metadata 已取得；npm 独立安装、来源/许可证完整审查、公开安全公告未完成）。
E03-05 NOT_RUN（集成候选未形成）。
不批准生产构建或发布。E03 报告与本补证可作为后续本地文档提交的候选资产，尚未授权提交。E01/E02 仍须各自的专项整改复核；本审查不构成合并或 E04-E07 启动许可。
