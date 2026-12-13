# E03 — Windows 可信构建专项执行结果（增量）

父 Commit：a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1（产品源码 b97d89cb）；独立 E03 Worktree。未修改产品代码、锁文件或生产运行环境；不提交、不合并。状态：BLOCKED（E03-01 实测通过，完整发布门禁仍未关闭）。

## 标准构建配方

在已获准隔离开发 Worktree 中执行，使用全新 target/e03-clean-A 或 B，以及各自新建 target/e03-temp-A 或 B。只设置当前构建进程的 TEMP/TMP、CARGO_TARGET_DIR、CARGO_BUILD_JOBS=2、CARGO_NET_OFFLINE=true、CARGO_TERM_COLOR=never。禁止旧 target、目录扫描式 archive wrapper、AR/ARFLAGS/CC/CFLAGS/AWS_LC_SYS_PREBUILT_NASM 自定义覆盖；构建前确认相应进程变量未设置。通过已安装的 VS 18 BuildTools Common7/Tools/VsDevCmd.bat，使用 -no_logo -arch=x64 -host_arch=x64 初始化环境，然后执行：

```text
cargo build --locked --offline -p webcodex --bin webcodex-server -p webcodex-runner --bin webcodex-runner -p webcodex-cli --bins
```

无安装、联网、原生编译脚本替换。工具链实际观测：rustc 1.99.0 b940084d7eb6a299eb4bfeb8e34901bc051e7ac4、LLVM 23.1.1、cargo 1.99.0 5f94df478、x86_64-pc-windows-msvc、MSVC 14.51.36231、Windows SDK 10.0.26100.0、Node v24.20.0/npm 12.2.1。Cargo.lock SHA256 cb059bf96425c025467e1afc5741b901c9667c6fd422be60c95cab2a0fca04b4。默认 TEMP/TMP 此次可写；此前权限和归档故障在标准 VS 环境+专用 TEMP+干净 target+2 jobs 组合下不再复现，未做单变量归因，不能断言唯一根因。

## 实测记录

| 运行 | Job | 退出 | dev build 时间 |
|---|---|---:|---|
| A | wc_job_nAfWIULu4fv94yjv | 0 | 3m37s |
| B | wc_job_RbRVFOBRdQnwumTd | 0 | 3m31s |

两套各自生成 Server、Runner、CLI；全部 --version 成功：0.5.1 commit a83d4ebcbffe dirty=false built_at=1796787577。SHA-256（逐个二进制实际核验）：

| 产物 | A | B |
|---|---|---|
| webcodex-server.exe | cf2615f856c0c42cc6985a68b95c8b2d35db7b6e2cb7564946e2f3f6a53252f9 | 338b61110e8afd6f2812180be4280db81c2410837a85c780b860d731d1e09358 |
| webcodex-runner.exe | 2085712bd611a73a9c4067347856d96e376286cdb01cb9fbae46a209895139c | 43d3c72ebbeaa77582d60dcb9c703b70bd7f752d9ce62c69d671f4485ccd9325 |
| webcodex.exe | 6b689ef073d430dd11337d2e54b9240bcf7c77a30cc6cce1b71cea6817ab075e | e759cca1f3c53c79ec1ea6861dc5b70f1842e1882e8beabe76ad260b98edd2a3 |

原生归档：使用标准 lib.exe /nologo /list 读取两套目录。AWS-LC 的 aws_lc_0_44_0_crypto.lib 和 libaws_lc_0_44_0_crypto.a 各280成员（280对象）；zstd 的 libzstd.a 和 zstd.lib 各36成员（37对象，额外 flag_check.obj 未归档）。两套归档成员名列表摘要一致、缺失/重名均0。进一步以标准 ar/COFF archive header 解析成员，跳过索引和长名表，对每成员 SHA256 与对应唯一对象文件比对，8个归档全部 mismatch=0、ambiguous/missing=0。AWS-LC A/B 成员字节清单 SHA256 分别 ad2693c218e93fc22f9b40c70ef0b2e8aac75278886a3f68ead377f7ae198d58 / a7ce0d05d88d99cb8a94e6d5e0cfe9de77a6086986e085868aa5644664c189d5；zstd A/B 分别 71b62f2107405f0df0a971debca09b7e8fbe038c26041b98f0583340169f89b8 / 73a399947921734cd953a95fd7f505440e167c942bbfe76d395f4184413612b6。成员字节与各自目录对象一致，不代表跨目录字节相同。原始归档调用 argv 未采集，不能把目录清单比对冒充精确请求输入比对。追加路径标记实测：A/B 各自 254/280 AWS-LC 对象、37/37 zstd 对象包含其独立 target 路径标记，说明原生对象存在路径相关字节；三个最终 exe 未直接检出该标记。不能将全部二进制差异归因于路径或调试信息，仍需受控归一化与原始归档输入捕获，不称字节级复现。锁文件确认 cc=1.2.62、zstd-sys=2.0.16+zstd.1.5.7、aws-lc-sys=0.44.0、rmcp=3.12.1。

## 合同状态

- E03-01 PASS（Windows dev profile、两套独立干净 target，非发布产物）。
- E03-02 BLOCKED（局部实测通过）：实测成员/字节、工具链、二进制身份通过；精确归档 argv、非确定性原因尚欠证据。
- E03-03 BLOCKED（局部实测通过）：三个 --version 检查成功；TLS、服务启动 smoke、其他支持平台未实测，服务操作需另批。
- E03-04 BLOCKED：真实 npm 固定版本干净安装、公开安全公告/许可证/依赖来源完整复核尚需获准联网或可信离线资料；不声称无漏洞。
- E03-05 NOT_RUN：最终产物必须对应后续集成冻结 Commit，本轮不合并。
- AUD-03 部分整改；G04 仍未关闭，生产 NO-GO。未将历史 Stage D 产物用于 A/B 构建。

本文件仅为 E03 独立任务证据，不改写 E00 冻结矩阵或其他工作区。
