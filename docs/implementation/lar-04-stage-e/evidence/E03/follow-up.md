# E03 P0 Follow-up 实施及专项复审

2026-12-09。父 Commit a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1；P0-F3 授权为离线构建证据与依赖清单。产品源码/Cargo.lock 未改，未安装、联网、启动服务、提交、集成或部署。保留 E03-result.md、review.md 作为历史证据。

## 四套构建与精确归档输入

A/B/C 历史均 exit0。本轮另执行 D（wc_job_TI7rbsgu1gDvRAgn，exit0），新建 target/e03-trace-D 及 target/e03-temp-D，已安装 VS x64、locked/offline、2 jobs；与 C 一样只开启标准 CC_ENABLE_DEBUG_OUTPUT=1，不覆盖 AR/ARFLAGS/CC/CFLAGS，不使用 wrapper。三种 --version 均 0.5.1 commit a83d4ebcbffe dirty=false built_at=1796787577。D 实际原始 SHA256：
- Server 575e5462d17301f7b00ba3f0a3b7f1eb3fb0c0db7ba657df5fb0c4ff52ae5d07
- Runner d20b9f6b286c1534c4f170323f512a86538772bc3671c3e9c87b717c89838792
- CLI c537cf11d12408ade3a018db5ce2a3dbdaa2322e7a71ec40d50cd94e210501fd

实际执行 verify_offline.py exit0：C、D 分别取真实 cc-rs lib.exe 记录中的对象参数，验证文件在各自 out 目录内且存在；按名称/字节 SHA256 多重集合比较四个归档。每套 AWS-LC .lib/.a 各280，zstd .lib/.a 各36；C/D 共8归档 exact=true，无缺失、额外对象或未解析响应文件参数。A/B 无原始 argv，不追溯虚构；其历史成员/对象字节检查仍有效。C+D 满足两套独立干净构建精确记录，不使用临时归档脚本。

## PE 格式感知的差异归因

A/B/C/D 三类 exe 原始文件 SHA256 各不相同。PE section 布局相同；.text、.data、.pdata、.reloc 内容逐字节一致（通过 section SHA256 比较）。仅 .rdata 与 PE 元数据存在差异。验证器按真实 PE32+ header/debug directory 解析，在内存清零 COFF timestamp (4B)、PE checksum (4B)、3 个 debug timestamp (12B)、RSDS CodeView GUID/age/PDB path（Server/Runner40B、CLI33B），总60/60/53B；其他内容一律不掩码，保留 CodeView 签名与记录布局，并核对 RVA/文件范围。不修改任何原始 exe。不掩盖 .text 或整块 .rdata。最终四套中每类 exe 的归一化完整文件一致：
- Server f7f3d02dfc16a946632667c069d6d1be55d7e89f55720de0572706d19bcd25dc
- Runner b28884fcb0cd8b7f0fd7d50efff8e01160948e6d5ad0afc2a55e1720ba831d29
- CLI 3b7969114866573bf8dd9b610c73dc6bade1d18d42b79280f4402ef20e1d71f3

这证明当前四套 Windows dev PE 文件的差异完全位于上述明确归一化范围内；不是原始文件逐字节一致、跨平台可复现、PDB 内容一致或最终集成发布产物证明。C/D 的精确归档成员在各自构建内部一致；不要求所有原生对象跨路径字节相同。

## 可复核交付与供应链

- build-recipe.md：独立构建配方与禁止事项。
- verify_offline.py：可实际重跑 PE、C/D 归档输入和依赖清单验证；不读取凭据、不输出原始命令或环境。
- windows-dependency-inventory.csv：382 条 Windows-filtered cargo metadata 包记录；359 registry，registry checksum 缺失0；锁文件歧义匹配0；声明许可证字段缺失0。清单 SHA256 7b99c28ce13b132b3c862205ea2057406a19ab822b38144af677a5d03c238ce3。metadata 是目标平台包记录，不等同最终二进制每个 feature/实际链接依赖、独立内容验真或漏洞审计。

## 复审决定

E03-01 PASS（四套独立干净标准 Windows dev build）。
E03-02 PASS（限定冻结基线 Windows dev 构建，C/D 两套实际归档参数与成员一致、四套 PE 非确定性差异归因闭合，原始二进制身份与校验摘要保留）。
E03-03 BLOCKED：版本 smoke 通过，正式隔离服务/TLS 启动与其他支持平台验证未授权。
E03-04 BLOCKED：Rust 离线依赖清单完成；npm 固定版本干净安装、依赖来源/许可证完整复核、漏洞公告未完成。Stage D 测试配置历史已经固定 Context7 @upstash/context7-mcp@4.9.8 与 mcp-remote@0.16.7，不再误称历史测试未固定版本；正式独立安装可复现仍缺证。
E03-05 NOT_RUN：最终集成 Commit 不存在，必须重新可信构建。

建议将 E03 离线证据作为后续获准任务本地归档与受控集成的输入；完整 AUD-03/G04 仍未最终关闭，不等于生产发布产物。本审查不冒充独立冷上下文 E-REVIEW。
