# E03 离线可信构建配方与补证复现

冻结源码 a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1（治理提交，产品源码 b97d89cb）。Windows x64；VS 18 BuildTools / MSVC 14.51.36231 / Windows SDK 10.0.26100.0；Rust 1.99.0、Cargo 1.99.0。Cargo.lock 摘要见 E03-result.md。仅适用于获准隔离 Worktree；不得用于生产替换。

A/B/C/D 使用不同全新 target、TEMP/TMP，过程环境 CARGO_BUILD_JOBS=2、CARGO_NET_OFFLINE=true、CARGO_TERM_COLOR=never；先确认 AR、ARFLAGS、CC、CFLAGS、AWS_LC_SYS_PREBUILT_NASM 未设置，不使用目录扫描式归档 wrapper。C/D 仅多设 CC_ENABLE_DEBUG_OUTPUT=1，保留 build-script output 作为实际归档参数证据。用已安装 VsDevCmd.bat -no_logo -arch=x64 -host_arch=x64 初始化；执行：

```text
cargo build --locked --offline -p webcodex --bin webcodex-server -p webcodex-runner --bin webcodex-runner -p webcodex-cli --bins
```

实际目录：target/e03-clean-A、target/e03-clean-B、target/e03-trace-C、target/e03-trace-D，对应 e03-temp-A/B/C/D。必须记录实际 toolchain、退出码、产物 SHA256、--version；禁止复用旧对象或把后来的 C trace 冒充 A/B argv。复查：

```text
py -3 -B docs/implementation/lar-04-stage-e/evidence/E03/verify_offline.py
```

脚本对已存在的四个构建做 PE 内存归一化（仅结构化时间戳、PE checksum、CodeView GUID/age/PDB path；不写二进制），验证其他 section 摘要一致，验证 C/D 归档实参与成员字节摘要多重集合，运行 Windows 目标 locked/offline cargo metadata 并生成 windows-dependency-inventory.csv。该清单只保存包名、版本、来源类型、声明许可证、锁文件匹配数及 checksum，不输出路径、URL 或环境值。声明许可证/checksum 不等同实际内容验真、许可证法律评估、漏洞审计。归一化一致不等同原始文件逐字节一致，不能证明全部构建环境或最终集成产物可复现。仍需批准后的 npm 清洁安装、供应链验证、服务/TLS smoke、其他支持平台及最终集成版本重建。
