# Windows 试用安装：安装前备份与回滚操作

本文适用于 `windows-unified-LOCAL-PREVIEW` unsigned Windows x64 试用包。它是操作手册，不是自动数据备份器；安装包构建过程不会运行安装程序，也不会停止本机进程。

## 0. 适用范围与禁止事项

- 首选在一次性 Windows VM 快照或专用 Windows 测试账户中进行全新安装。
- 本地 Preview 的原地迁移合同只覆盖经核实的官方 Windows v0.4.3（Git SHA `b96a59a712ca`）旧版安装，以及无已配置 Environment 的受支持安装形态。
- **不得用此 unsigned Preview 覆盖已有 Environment-backed v0.5.1 安装。** 该路径要求原 Environment 所有者使用正式发布来源验证流程；本地 Preview 会被拒绝。
- 不要在主力开发机上首次验证升级，不要使用静默安装，不要删除或重建 Runner、Project、Tunnel 身份来绕过迁移问题。
- SHA-256 只能验证文件完整性，不能证明发布者身份。只从可信渠道取得安装包；不得把 Preview 宣称为正式发布版。

## 1. 安装包完整性检查

在 PowerShell 中进入包含安装包及其 `.sha256`、`.provenance.json` 的目录，执行：

```powershell
$installer = (Resolve-Path '.\webcodex-unified-LOCAL-PREVIEW-<sha12>-v0.5.1-win32-x64.exe').Path
$sidecar = "$installer.sha256"
$line = (Get-Content -LiteralPath $sidecar -Raw).Trim()
if ($line -notmatch '^(?<hash>[0-9a-fA-F]{64})\s{2}(?<name>.+)$') {
    throw 'Invalid SHA-256 sidecar format'
}
$expectedHash = $Matches.hash.ToLowerInvariant()
$expectedName = $Matches.name
if ($expectedName -ne [IO.Path]::GetFileName($installer)) {
    throw 'SHA-256 sidecar names a different installer'
}
$actualHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $expectedHash) {
    throw "Installer SHA-256 mismatch: expected $expectedHash, got $actualHash"
}
$provenance = Get-Content -LiteralPath "$installer.provenance.json" -Raw | ConvertFrom-Json
if (!$provenance.local_preview -or $provenance.installer_sha256 -ne $actualHash) {
    throw 'Local-preview provenance does not match the installer bytes'
}
Get-AuthenticodeSignature -LiteralPath $installer | Format-List Status,StatusMessage,SignerCertificate
Write-Host "VERIFIED_SHA256=$actualHash"
```

`NotSigned` 是当前 unsigned Preview 的预期状态，不是签名验证通过。还应核对 `source-manifest.json` 中的 `source_sha`、`local_preview=true`，并确认它与交付说明中的源码 Commit 完全一致。

## 2. 安装前备份

### 2.1 首选隔离试用

如果是全新安装，使用一次性 VM 快照或专用 Windows 测试账户。不要让测试安装共享主力账户中的 Runner 身份、Tunnel 凭据或 Server 数据。

### 2.2 对受支持的 v0.4.3 原地迁移

先核实旧安装身份。旧安装目录中的 CLI、Server、Runner 应分别报告官方、干净的 v0.4.3 构建，且 Commit 为 `b96a59a712ca`；同时记录 Desktop 可执行文件的 SHA-256：

```powershell
$installRoot = '<当前 WebCodex 安装目录>'
$runtime = Join-Path $installRoot 'webcodex-runtime'
foreach ($name in @('webcodex','webcodex-server','webcodex-runner')) {
    & (Join-Path $runtime "$name.exe") --build-info-json
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect $name build identity" }
}
Get-FileHash -LiteralPath (Join-Path $installRoot 'WebCodex.exe') -Algorithm SHA256
```

在关闭 Desktop、停止本机所属 Server/Runner/Tunnel 写入者之后，将以下内容备份到**安装目录之外**的独立位置：

| 内容 | Windows 默认位置 / 查找方式 |
|---|---|
| Desktop 状态、偏好及本地 Runtime | `%LOCALAPPDATA%\dev.webcodex.desktop`；若设置 `WEBCODEX_DESKTOP_DATA_DIR`，以该绝对路径为准 |
| Environment、Runner 配置与凭据、项目注册表 | `%APPDATA%\webcodex`，重点包括 `environment\`、`runner.toml`、`project-registry\` |
| Runner 本机状态、检查点与日志 | `%LOCALAPPDATA%\webcodex` |
| Server 数据库 | 读取 Environment 下 `server\webcodex.env` 的 `WEBCODEX_DATA`；相对路径以 `server\` 为基准，未设置时默认 `server\data`。旧版本地 Runtime 则检查 Desktop 数据目录下 `runtime\local\webcodex.env` |
| Tunnel 配置与凭据 | Environment 下 `tunnel.json` 及 `server\tunnels\<profile-id>\webcodex.env` |
| 项目文件 | Runner 项目注册表引用的实际项目目录；特别保留所有未提交修改和未跟踪文件 |

若当前 CLI 支持，可用 `webcodex environment paths --json` 辅助核对 Environment 路径；该命令只输出路径元数据。`webcodex environment backup-manifest` 同样**仅生成元数据清单**，明确不包含文件、不能执行恢复，不能代替真实备份。

Server SQLite 必须做一致性备份：优先使用 SQLite Backup API；否则先确认 Server 写入者已完全退出，再按 SQLite 要求一致保留数据库及可能存在的 `-wal` 文件。不要在 Server 运行时直接复制单个 `.db` 文件，也不要自行删除 `-wal`/`-shm`。

备份还应记录并核对：

1. Runner `client_id`、全部注册 Project ID 与对应路径。
2. Tunnel profile ID、Tunnel 身份及凭据恢复材料。
3. Server 历史记录关键行数/基线、数据库完整性检查结果。
4. 原安装目录及四个受管二进制的 SHA-256。

将备份放在安装目录之外，使用 BitLocker 或仅当前用户可访问的存储位置保护。检查备份文件清单与哈希，并确认恢复材料确实可读。不要把数据库、凭据、Runner 配置或完整备份上传到聊天、Issue 或普通日志。

最后关闭旧 Desktop，并停止**本机所属** Server、Runner、Tunnel。不要停止其他用户或其他安装实例的进程；如果外部客户端共享该 Runner 身份，它们会在升级期间断连，应预先安排独立的恢复通道。

## 3. 安装器自身的程序备份边界

在其支持的 Legacy/Unconfigured 路径中，外层 NSIS 安装器会调用 Windows package transaction：

- 在默认 `%APPDATA%\webcodex\environment` 下写入 `windows-package-upgrade.json`、`windows-package-prepared.json`。
- 在 `upgrade-backups\<operation-id>\` 中备份四个受管程序：CLI、Server、Runner、Desktop。
- 对旧文件和备份副本执行 SHA-256 核对，并绑定当前 Windows 用户、目标路径及操作身份。
- 不会替用户停止服务或杀进程；若旧程序仍在运行/被占用，准备阶段应失败关闭。

这只是**程序文件级**事务备份，不包含 Desktop 状态、Server SQLite、Runner 配置/注册表、Tunnel 凭据、项目文件，也不负责恢复运行中的 Jobs。用户数据必须按第 2 节单独备份。

## 4. 回滚

### 4.1 安装失败或事务尚未提交

安装器在失败路径会尝试执行事务回滚。若安装中断且事务仍处于可回滚阶段，先关闭 Desktop/Server/Runner/Tunnel，再从安装目录运行当前可执行的 CLI：

```powershell
$installRoot = '<当前 WebCodex 安装目录>'
$runtime = Join-Path $installRoot 'webcodex-runtime'
$cli = Join-Path $runtime 'webcodex.exe'
& $cli environment package-upgrade-rollback --expected-runtime-dir $runtime --json
if ($LASTEXITCODE -ne 0) {
    throw 'Package rollback did not complete; preserve the journal and backups for recovery'
}
```

该命令使用默认 Environment 目录 `%APPDATA%\webcodex\environment`。它会检查事务归属、文件所有者、目标占用状态和备份哈希，只恢复四个受管程序。若使用非默认 Environment 目录，必须传入原目录对应的 `--environment-dir`，不得猜测路径。

### 4.2 安装已经提交后

事务进入 `Committed` 后，`package-upgrade-rollback` 会明确拒绝回滚。此时不要反复调用该命令，也不要手工删除 journal/receipt。若需要降级，必须依赖第 2 节的独立完整备份，在隔离恢复环境中按原版本与原数据格式恢复程序和数据；当前本地 Preview 不提供 v0.5.1 Environment-backed 安装的受支持原地降级路径。

### 4.3 回滚失败时

- 保留 `windows-package-upgrade.json`、`windows-package-prepared.json` 和整个 `upgrade-backups\` 目录。
- 保留安装器、`.sha256`、`.provenance.json`、源码 Commit、安装日志及失败阶段信息。
- 不要删除状态文件、重新运行安装器、重新配对 Runner、重新创建 Project/Tunnel 身份，或在程序仍运行时手工覆盖文件。
- 先确认四个程序的身份与哈希，再决定是否恢复独立数据备份。程序回滚不会反向撤销 Desktop 数据导入，也不会恢复中断的 live Jobs。

## 5. 安装后验收

只在备份已验证且旧进程已退出后进行首次交互式安装。启动后核对原 Runner `client_id`、Project ID、Tunnel profile ID、Server 历史基线；重启 Desktop/Server 后再次核对 Runner 在线状态、MCP 工具调用与 Gemini 连接。任何身份或数据差异都应停止进一步迁移并保留现场。

本地构建成功、SHA-256 匹配、单元测试通过或安装器分类通过，都不等于真实 Windows 安装/升级验收通过。当前交付仍是 unsigned trial，不是正式发布。
