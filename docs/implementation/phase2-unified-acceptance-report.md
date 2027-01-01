# Phase 2 Security Execution Plane (`LAR-06`) — Unified Acceptance Report (Gates 1–4)

- **Document Role**: Unified Phase 2 delivery, isolated live-dogfood verification, cold-context independent audit closeout, and Gate 1–4 acceptance report per [Phase 2 Security Execution Plane Charter](../PHASE2_SECURITY_EXECUTION_PLANE_CHARTER.md) (§5–§6) and [Target Architecture & Evolution Roadmap](../TARGET_ARCHITECTURE_AND_EVOLUTION.md) (§5, §10 Phase 2, §11).
- **Report Date**: 2027-01-01 (local project clock, UTC-08:00)
- **Repository / Branch**: `local-agent-runtime` (`main`)
- **Comparison Baseline Commit**: `070da966bb55a0b3e5a26d0ef4d9524073ca7ee3` (post-Phase 1 signed-off baseline; see [Phase 1 Unified Acceptance Report](phase1-unified-acceptance-report.md))
- **Phase 2 Core Implementation Commit**: `a6a0479594145fac8b06f897815e32c88e422772` (`feat(security): implement Phase 2 Security Execution Plane (LAR-06)`, 189 files, +24,716 / -538)
- **Desktop MCP Env Mapping Commit**: `d369dbebfed93cec358b9cb104e077ea19276e6d` (`fix(security): allow Desktop WEBCODEX_DESKTOP_MCP_* sources in explicit MCP env_from_env mappings`, 7 files, +136 / -14)
- **Final Verified Phase 2 Code Anchor**: `3327d83a3766740853db714462cf7468d19e43c2` (`fix(process,runner,server): close P2-RES-02 Windows sandbox pipe deadlock and zero production warnings`, 13 files, +437 / -105; builds on live-dogfood remediation `4fb3ba24dc1aea3d760df6b5e715e50a2f006e57`)
- **Host / Toolchain Environment**: `Microsoft Windows NT 10.0.26300.0` (x64, unprivileged local operator user — zero Admin/UAC/WFP driver), `rustc 1.99.0 (b940084d7 2026-09-28)`, `cargo 1.99.0 (5f94df478 2026-08-27)`, `Node.js v24.20.0`, `Python 3.14.7` (`py.exe`)
- **Production Runtime Isolation**: The user's active local WebCodex installation (`D:\WebCodex Desktop`, `%APPDATA%\webcodex`, `%LOCALAPPDATA%\dev.webcodex.desktop`) was **never** modified, overwritten, or restarted during Phase 2 verification or live dogfood.

---

## 1. Executive Summary & Gate 1–4 Disposition

### 1.1 Final Phase 2 Verdict

| Governance Question (Charter §5–§6 & Roadmap §10) | Verdict | Basis |
|---|---|---|
| **Code Implementation & Automated Regression (Waves 0–3 + Remediation)** | **PASS (Windows x64)** | All 6 Phase 2 security gaps (G1–G6) implemented on `main` (`a6a04795`, `d369dbeb`) and live-dogfood hardened at `4fb3ba24`: Windows AppContainer OS sandbox + Job limits (`webcodex-process` 50/50), Runner Wave 2 security & Streamable HTTP tests (`wave2_security_tests` 21/21, `mcp_gateway_http` 11/11), 4-Gate red-team & Server security suites (`phase2_security_redteam` 24/24, `invocation_envelope` 12/12, `permissions` 20/20, `data_egress` 5/0, `local_operator` 4/0, `specialized_dispatch` 4/0, `security_plane_http` 2/0), Desktop Approvals UI (`tsc` 0 errors, Vite build PASS, Vitest **909/909** with **0 React warnings**), `cargo fmt`, `git diff --check`, `workspace_boundary_check.py` (23/23), and `check_markdown_links.py` (`missing=0`). |
| **Isolated Live Local Dogfood (Server + Runner + Desktop Approvals API + AppContainer + DPAPI Vault + Egress Redaction)** | **PASS (6/6 Suites, `ALL_OK=True`)** | Executed end-to-end against freshly compiled `webcodex-server.exe`, `webcodex-runner.exe`, and `process-tree-helper.exe` in an isolated Medium-Integrity directory on `127.0.0.1:18791` (`WEBCODEX_SECURITY_PROFILE=guarded`, `WEBCODEX_APPROVAL_GATE=high_risk`, `os_sandbox` + `require_os_sandbox=true` + `egress=deny_all`). Initial live dogfood exposed 4 real defects (2 P0/P1 live blockers + 2 test/UI issues); all 4 were fixed and re-verified (`D1`–`D6` **22/22 assertions PASS**, 0 SQLite/log secret bytes). |
| **Independent Cold-Context Audit (OpenCode DeepSeek V4.1 Flash `#max`)** | **PASS (`0 P0 / 0 P1`)** | Cold-context read-only audit (`ctx_9c5e4a5e6f81`, `opencode-go/deepseek-v4.1-flash#max`) over all 9 remediation files returned **`PASS_WITH_P2_NOTES` (0 P0, 0 P1, 2 non-blocking P2 notes)**. Both P2 notes were fixed and re-verified prior to committing `4fb3ba24`. Prior Charter Audits #1 and #2 had already closed all Charter findings before implementation. |
| **Unix (Linux / macOS) Native OS Sandbox** | **EXPLICITLY DEFERRED** | Cross-platform contracts (`#[cfg(unix)]` `rlimit`/`PR_SET_PDEATHSIG`) compile cleanly and report honest fail-closed `SandboxCapabilities { os_sandbox_supported: false }`. Native Linux Landlock/seccomp/cgroups and macOS Seatbelt remain **unverified and explicitly deferred** until tested on native Unix hosts (per Charter header). |
| **Overall Phase 2 Status** | **SIGNED OFF — PASS ON WINDOWS x64 (UNIX OS SANDBOX DEFERRED, 2027-01-01)** | All 4 Windows x64 Exit Gates, isolated live local dogfood (`D1`–`D6` 22/22 PASS), and cold-context `opencode-go/deepseek-v4.1-flash#max` independent audit (`0 P0 / 0 P1`, both P2 notes closed at `4fb3ba24`) passed; **Project Owner formally signed off Phase 2 and authorized `git push origin main` on 2027-01-01** (§8). |

### 1.2 Exit Gate 1–4 Summary Table

| Exit Gate (`TARGET_ARCHITECTURE` §10 / Charter §5) | Scope | Status (Windows x64) | Key Verified Evidence |
|---|---|---|---|
| **Gate 1: Cross-Project & User Credential Isolation** | Windows AppContainer FS containment, reparse rejection, `project_context` sensitive-path exclusion, universal ambient secret scrubbing (incl. `webcodex-lsp`), all 13 spawn surfaces, `require_os_sandbox` fail-closed | **PASS** | `webcodex-process` **50/50** (incl. `sandbox_isolation` 13/13 & `windows_sandbox_poc` 3/3 in Medium Integrity), `webcodex-runner` `wave2_security_tests` **21/21** (incl. cross-crate source-audit & ambient scrubbing), `webcodex-lsp` **72/72**, `webcodex-workspace` `path_policy` + `excluded_path` PASS, live dogfood **D3** (`hello.txt` `OK:31`, sibling canary `ERR:5:PermissionDenied`). |
| **Gate 2: Network Egress Policy Conformance** | AppContainer kernel `DenyAll` (internet + loopback blocked), `OsSandbox + Allowlist` kernel-enforcement fail-closed, `mcp_gateway_http`, `webcodex-browser` egress/redirect gate, `egress_proxy`, `transport/polling.rs` redirect rejection | **PASS** | `sandbox_isolation` AppContainer loopback/external block + `wave2_security_tests` **21/21** + `mcp_gateway_http` **11/11** + `webcodex-browser -- egress` **6/6** + live dogfood **D3** (raw TCP connect to `127.0.0.1` inside AppContainer timed out with `0` accepted connections). |
| **Gate 3: Cancel / Timeout Cleanup & Resource Limits** | Windows Job Object `ActiveProcessLimit`, `JobMemoryLimit`, `JobObjectBasicUIRestrictions`, `JobObjectCpuRateControlInformation`, child+grandchild tree reap, per-task temp dir cleanup & startup orphan sweep | **PASS** | `webcodex-process` `process_tree` **2/2**, `windows_sandbox_poc` **3/3**, `sandbox_isolation` **13/13**, `webcodex-persistent-shell` **3/3**; `CREATE_SUSPENDED` + `AssignProcessToJobObject` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + crash-safe ACL journal & startup sweep verified. |
| **Gate 4: Replay Safety, Approval Binding, Secret Leases & Universal Data Egress** | `OutcomeUnknown` no-replay, `LocalOperatorSession` auth, SHA-256 canonical approval binding & CAS one-shot consumption, `authority_auto_authorized` audit, DPAPI vault & metadata-only leases + live revocation, pre-persistence universal `DataEgressGate`, Desktop Approvals UI | **PASS** | `webcodex` `phase2_security_redteam` **24/24**, `invocation_envelope` **12/12**, `tool_runtime::permissions` **20/20**, `data_egress` **5/5**, `local_operator` **4/4**, `specialized_dispatch` **4/4**, `security_plane_http` **2/2**, `webcodex-store` **353/353**, `webcodex-environment` (`dpapi_poc` 1/1, `secret_vault` 6/6), Desktop Vitest **909/909** (0 warnings), live dogfood **D1, D2, D4, D5, D6** (**19/19** assertions PASS, 0 SQLite/log leaks). |

---

## 2. Pillar-by-Pillar Delivery Summary (Waves 0–3 + Live Dogfood Remediation)

### 2.1 Wave 0 — Windows Capability PoC (`a6a04795`)
- Reused locked `windows-sys 0.61.2` (`Win32_Security_Authorization`, `Win32_Security_Isolation`, `Win32_Security_Cryptography`) with **zero new third-party crates**.
- Proved all 4 Wave 0 PoC criteria (`crates/webcodex-process/tests/windows_sandbox_poc.rs` 3/3 + `crates/webcodex-environment` `dpapi_poc` 1/1):
  - **U-1**: Unprivileged Windows AppContainer (`CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `CREATE_SUSPENDED` + Job Object) captures pipes, grants project/temp RW, blocks sibling/`%USERPROFILE%` reads (`ERROR_ACCESS_DENIED`), kernel-blocks `127.0.0.1` + external sockets when `DenyAll`, and cleans up profiles/ACEs.
  - **U-2**: Verified unprivileged `CreateRestrictedToken` behavior honestly on local non-admin accounts.
  - **U-3**: Verified DPAPI `CryptProtectData` / `CryptUnprotectData` round-trip and tamper rejection.
  - **U-4**: Verified Job Object `ActiveProcessLimit`, memory, UI, and CPU rate limits via `QueryInformationJobObject`.

### 2.2 Wave 1 — Foundation Contracts, Shared Protected Vault & Additive Schema (`a6a04795`)
- **Core Contracts (`crates/webcodex-core`)**: Added `security_plane.rs`, `egress_policy.rs`, upgraded linear-time `sensitive_text.rs` secret scanner with repo corpus false-positive coverage, and added rolling-wire capabilities (`sandbox_policy_v1`, `egress_policy_v1`, `secret_leases_v1`, `ExecutionSecurityContext`, `RevokeSecretLease`, `RevokeSecretLeaseAck`).
- **Shared Protected Secret Vault (`crates/webcodex-environment/src/secret_vault.rs`)**: Single shared implementation used by Server and Runner (`<data_dir>/secret-vault.v1.json`, Windows DPAPI + protected user DACL + reparse rejection; Unix `O_NOFOLLOW` + `0600` + lockfile); zero plaintext secrets ever cross the Server↔Runner network wire.
- **Workspace Sensitive-Path Alignment (`crates/webcodex-workspace`)**: Added `.ssh`, `.aws`, `.pypirc`, `.p12`, `.pfx` to `path_policy::sensitive_path` and unified `project_context::excluded_path` with `sensitive_path`.
- **Additive SQLite Schema (`crates/webcodex-store/src/schema.rs`)**: Added `project_security_policies` (with monotonic `policy_epoch`), `secret_leases`, `human_approvals`, and `data_egress_audit` in one idempotent migration block with bounded retention cleanup.
- **Secure Generated Runner Defaults (`crates/webcodex-runner-config`)**: New `runner.toml` defaults to `shell.environment_mode = "isolated"`, `[policy.sandbox] mode = "os_sandbox"`, `require_os_sandbox = true` on Windows, and `[policy.egress] mode = "deny_all"`, while preserving `0.5.3` deserialization compatibility (see §6.3 for egress upgrade note).

### 2.3 Wave 2 — Execution Isolation, All 13 Spawn Surfaces & Network Egress (`a6a04795`, `d369dbeb`)
- **Windows Sandbox Backend (`crates/webcodex-process/src/windows_sandbox.rs`)**: `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + `HANDLE_LIST` + `CREATE_SUSPENDED` + Job Object + merge-safe `SetEntriesInAclW` + journaled crash-recovery sweep of orphaned `wc_sbx_*` profiles, ACEs, and per-task temp dirs.
- **All 13 Spawn Surfaces Covered**: Sync shell, async shell jobs, persistent shell (`webcodex-persistent-shell`), detached jobs, validation/probes, shell profile init, MCP STDIO providers, native plugins, external tools/ACP coding agents, git catalog probes, local SSH client, **LSP servers (`webcodex-lsp/src/supervisor.rs` ambient env scrubbing + `SpawnPolicy`)**, and managed Chromium (`webcodex-browser/src/cdp.rs` Job limits + egress gate), verified by automated cross-crate source-audit tests.
- **Network Egress & Transport Hardening**: Shared `egress_policy` across `mcp_gateway_http.rs`, `webcodex-browser` (navigation, redirects, popups, metadata IP `169.254.169.254` blocked), `egress_proxy.rs` (`ProxyMediatedAdvisory` for non-AppContainer modes), and `transport/polling.rs` (`.redirect(Policy::none())` preventing bearer-token leak on `302`).
- **Desktop MCP Env Mapping Compatibility (`d369dbeb`)**: Allowed explicit Desktop-managed `WEBCODEX_DESKTOP_MCP_*` `env_from_env` mappings without widening ambient secret inheritance.

### 2.4 Wave 3 — Local Operator Auth, Human Approval Gate, Universal Data Egress & Desktop Approvals UI (`a6a04795`)
- **`AuthKind::LocalOperatorSession` (`src/auth/local_operator.rs`)**: Per-boot protected `local-operator.token` (`wc_op_*`) enforcing loopback peer IP, zero proxy/tunnel forwarding headers (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`, `Tailscale-User-Login`), `X-WebCodex-Operator-Confirm: 1`, and strict local/tauri `Origin` validation; unconditionally rejects `Bootstrap`, Admin `ApiToken`, Admin `OAuth2Token`, `AgentToken`, `SharedKey`, `ProjectCredential`, and `OpenAnonymous` with `403 approval_requires_local_operator`.
- **Human Approval Gate (`src/tool_runtime/permissions/{high_risk.rs, approval_gate.rs}`)**: Orthogonal `WEBCODEX_APPROVAL_GATE` + `WEBCODEX_SECURITY_PROFILE` preserving `WEBCODEX_AUTHORITY_MODE=trusted_agent|restricted`; post-canonical-binding SHA-256 preimage (`webcodex-approval-v2`), atomic `BEGIN IMMEDIATE` CAS consumption, write-once `execution_outcome`, and canonical `authority_auto_authorized` in `action_events.summary_json`.
- **Universal Pre-Persistence `DataEgressGate` (`src/tool_runtime/data_egress.rs`)**: Runs **before** SQLite session/audit persistence and MCP/HTTP emission across `dispatch_canonical`, specialized gateways (`plugin_tool`, `ssh_resource`, browser/computer), `mcp_tool`, `search_mentions`, `resources/read`, and ACP coding-agent prompts, enforcing response/bulk byte caps, provider allowlist fail-closed, and secret redaction.
- **Desktop Approvals Queue UI (`apps/desktop/src/features/approvals/*`)**: Mounted in `App.tsx`/`Sidebar.tsx` with live pending-count badge, local-operator access bridge, `X-WebCodex-Operator-Confirm: 1` header enforcement, 8-locale i18n, and integration/unit Vitest coverage.
- **Canonical Docs Sync**: Updated [permission-model.md](../agent/permission-model.md), [ARCHITECTURE.md](../ARCHITECTURE.md), and [PHASE2_SECURITY_EXECUTION_PLANE_CHARTER.md](../PHASE2_SECURITY_EXECUTION_PLANE_CHARTER.md).

### 2.5 Post-Implementation Live-Dogfood Remediation (`4fb3ba24`)
Isolated live dogfood on `d369dbeb` surfaced 4 concrete real-world defects (2 P0/P1 live blockers + 2 test/UI issues), all fixed, live re-verified, and independently audited before committing `4fb3ba24`:
1. **P0 — Windows `os_sandbox` Verbatim Drive Root, `TrustedInstaller` System Binary ACL, & Isolated AppContainer Env (`crates/webcodex-process/src/windows_sandbox.rs`, `tests/sandbox_isolation.rs`)**:
   - Runner canonicalizes Windows project roots to `Prefix::VerbatimDisk` (`\\?\E:\...`), which `open_pinned_path_no_reparse` previously rejected (`os_sandbox_unavailable`); now accepts `Prefix::Disk` and `Prefix::VerbatimDisk` while still rejecting `UNC`/`VerbatimUNC`/`DeviceNS`/`Verbatim`/relative traversal/reparse points, and strips `\\?\` on standard-length (`<= 259`) `lpCurrentDirectory` for `cmd.exe` compatibility.
   - `spawn_appcontainer` previously failed with `os error 5` when attempting `WRITE_DAC` on `TrustedInstaller`-owned system binaries (`C:\Windows\System32\cmd.exe`, `powershell.exe`); added `path_already_allows_all_app_packages_rx` (`open_pinned_path_no_reparse(READ_CONTROL)` + `GetSecurityInfo` + `GetExplicitEntriesFromAclW` verifying `S-1-15-2-1` RX and zero Deny ACE for `S-1-15-2-1` or `S-1-1-0`) to skip unnecessary `WRITE_DAC`/journal entries on already-readable system binaries while preserving exact ACE + journal behavior for user binaries.
   - Under `shell.environment_mode = "isolated"`, Windows `CreateProcessW(os_sandbox)` failed with `ERROR_ENVVAR_NOT_FOUND (203)` when profile/temp variables were absent; added `PreparedCommand::ensure_appcontainer_env` injecting sandbox-local `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `TEMP`, `TMP` (derived strictly from sandbox `temp_dirs`/`writable_roots`, **never** host operator `%USERPROFILE%`) plus `SystemRoot`.
   - Added deterministic AppContainer regressions `gate1_appcontainer_accepts_canonicalized_verbatim_drive_root_and_rejects_unc` and `gate1_appcontainer_runs_system_cmd_exe_without_write_dac`.
2. **P1 — MCP `_wc.approval_id` on Adaptive Runtime `call_runtime_tool` & 2025-Protocol Clients (`src/mcp/tools/{invocation.rs, call.rs}`, `src/mcp/tools.rs`, `src/mcp_tests/invocation_envelope.rs`)**:
   - `call_runtime_tool` previously rejected `_wc.approval_id` before unwrapping to the consequential target tool, and 2025-protocol MCP clients (`2025-06-18` / `2025-11-25`) had `!stateless_2026 && !cli`, leaving zero valid approval retry wire.
   - Added `approval_retry_admitted_on_outer_surface` and `parse_mcp_invocation_envelope_for_surface(..., stateless_2026 && !cli, !cli)` admitting `_wc.approval_id` on MCP clients while keeping CLI `_wc` prohibited, keeping non-2026 `_wc` fields restricted, and rejecting `Unknown` or read-only `call_runtime_tool` targets carrying `approval_id` fail-closed.
3. **P1/P2 — Streamable HTTP Unit-Test Global Policy Isolation (`crates/webcodex-runner/src/webcodex_runner/{config.rs, mcp_gateway_http.rs}`)**:
   - `#[cfg(test)]` `TestHttpOverrideGuard` now installs a thread-local `ActivePolicyGuard(EgressMode::Unrestricted)` when none is explicitly set, eliminating cross-test pollution from concurrent `RunnerRuntimeConfig::new` tests mutating `GLOBAL_HOT_RUNNER_POLICY` to `DenyAll`.
4. **P2 — Desktop `ApprovalsPanel.tsx` React `setState`-in-Updater & Duplicate Callback Cleanup (`apps/desktop/src/features/approvals/ApprovalsPanel.tsx`)**:
   - Removed `onPendingCount?.(next.length)` from inside `setApprovals(...)` updater and removed the duplicate `onPendingCount?.(rows.length)` in `load`, unifying badge updates into a single `useEffect`.

---

## 3. Reproducible Automated Regression Matrix

All commands below were executed on `Microsoft Windows NT 10.0.26300.0` (x64) using `--locked --profile dogfood`. Commit column records the exact commit verified (crates untouched by `4fb3ba24` were verified at `d369dbeb`; every crate/UI touched by `4fb3ba24` was re-verified at `4fb3ba24`).

| Layer | Suite / Command | Verified Commit | Exit | Passed | Failed | Ignored | Notes |
|---|---|---|---:|---:|---:|---:|---|
| **Hygiene** | `cargo fmt --all -- --check` | `4fb3ba24` | 0 | — | 0 | — | Workspace formatting clean |
| **Hygiene** | `git diff --check` | `4fb3ba24` | 0 | — | 0 | — | Zero whitespace/conflict markers |
| **Hygiene** | `py scripts/workspace_boundary_check.py --root . --metadata <utf8-no-bom>` | `d369dbeb` | 0 | 23 | 0 | 0 | 23/23 workspace packages clean (no `Cargo.toml` edits in `4fb3ba24`) |
| **Hygiene** | `py scripts/check_markdown_links.py` | Post-report docs commit | 0 | — | 0 | — | `missing=0` (verified in final docs check; baseline `d369dbeb`: `files=338 local_links=1623 missing=0`) |
| **Hygiene** | `py scripts/check_production_warnings.py --profile dogfood` | `3327d83a` | 0 | — | 0 | — | **`[production] workspace warnings=0`** across all workspace bins (`webcodex`, `webcodex-runner`, `webcodex-cli`, etc.) |
| **Gate 1–3** | `cargo test --locked --profile dogfood -p webcodex-process` *(Medium Integrity `CARGO_TARGET_DIR`)* | `3327d83a` | 0 | 51 | 0 | 16 | `32 lib + 2 managed_child + 14 sandbox_isolation + 3 windows_sandbox_poc` (incl. `gate1_appcontainer_powershell_streaming_read_and_stdin_pipe_eof` closing `P2-RES-02`) |
| **Gate 1–4** | `cargo test --locked --profile dogfood -p webcodex-core` | `d369dbeb` | 0 | 407 | 0 | 1 | `406 lib + 1 integration` (security plane, egress policy, sensitive text scanner + corpus FP, wire capabilities) |
| **Gate 1** | `cargo test --locked --profile dogfood -p webcodex-runner-config` | `d369dbeb` | 0 | 29 | 0 | 0 | Secure defaults + `0.5.3` config compatibility |
| **Gate 4** | `cargo test --locked --profile dogfood -p webcodex-store` | `d369dbeb` | 0 | 353 | 0 | 4 | `project_security_policies`, `secret_leases`, `human_approvals`, `data_egress_audit`, CAS & purge retention |
| **Gate 1/3** | `cargo test --locked --profile dogfood -p webcodex-persistent-shell` | `d369dbeb` | 0 | 3 | 0 | 8 | Persistent shell `SpawnPolicy` & Job limits |
| **Gate 1** | `cargo test --locked --profile dogfood -p webcodex-lsp` | `d369dbeb` | 0 | 72 | 0 | 0 | LSP supervisor ambient secret scrubbing & `SpawnPolicy` |
| **Gate 4** | `cargo test --locked --profile dogfood -p webcodex-environment -- dpapi_poc` & `-- secret_vault` | `d369dbeb` | 0 | 7 | 0 | 0 | `dpapi_poc` 1/0 + `secret_vault` 6/0 (see §6.4 for non-Phase-2 `E:\tmp` ACL test note) |
| **Gate 1** | `cargo test --locked --profile dogfood -p webcodex-workspace -- path_policy` & `-- excluded_path` | `d369dbeb` | 0 | 2 | 0 | 0 | `.env*`, `*.pem`, `*.key`, `.ssh`, `.aws`, `runner.toml` exclusions |
| **Gate 2** | `cargo test --locked --profile dogfood -p webcodex-browser -- egress` | `d369dbeb` | 0 | 6 | 0 | 4 | Metadata IP, RFC1918, redirect, allowlist & `about:blank` preservation |
| **Gate 1–3** | `cargo test --locked --profile dogfood -p webcodex-runner --test wave2_security_tests` | `d369dbeb` | 0 | 21 | 0 | 0 | All 13 spawn surfaces source-audit, ambient env scrub, egress proxy, `polling.rs` redirect block, lease revocation |
| **Gate 2** | `cargo test --locked --profile dogfood -p webcodex-runner -- mcp_gateway_http` *(+ combined `mcp_gateway` run)* | `4fb3ba24` | 0 | 11 | 0 | 1 | All 11 HTTP tests pass cleanly both standalone and inside concurrent `mcp_gateway` runs |
| **Gate 4** | `cargo test --locked --profile dogfood -p webcodex --test phase2_security_redteam` | `4fb3ba24` | 0 | 24 | 0 | 0 | End-to-end 4-Gate red-team matrix (approval tamper/replay/self-approve, leases, egress redaction, zero raw DB bytes) |
| **Gate 4** | `cargo test --locked --profile dogfood -p webcodex --lib -- invocation_envelope` | `4fb3ba24` | 0 | 12 | 0 | 0 | Includes `call_runtime_tool_admits_approval_id_for_consequential_targets_only` & 2025-MCP `_wc.approval_id` |
| **Gate 4** | `cargo test --locked --profile dogfood -p webcodex --lib` *(focused security modules)* | `d369dbeb` | 0 | 35 | 0 | 0 | `tool_runtime::permissions` (20) + `data_egress` (5) + `local_operator` (4) + `specialized_dispatch` (4) + `security_plane_http` (2) |
| **Desktop** | `cargo test --locked --profile dogfood --manifest-path apps/desktop/src-tauri/Cargo.toml -- workspace::tests` | `d369dbeb` | 0 | 5 | 0 | 0 | Desktop Tauri workspace/local-operator bindings |
| **Desktop** | `apps/desktop`: `npm run typecheck` + `npm run build` + `npm test` | `4fb3ba24` | 0 | 909 | 0 | 0 | `tsc -b` 0 errors; Vite prod build 496ms; **43/43** Vitest files, **909/909** passed, CSS contract PASS, **0 React warnings**; post-P2 cleanup re-verified `tsc` (`0`) + `src/features/approvals/` (**3/3 files, 9/9 passed**) |
| **Total** | **Focused & Cross-Crate Phase 2 Matrix** | **`d369dbeb` / `4fb3ba24`** | **0** | **1,946** | **0** | **34** | **0 Phase 2 failures** |

---

## 4. Isolated Live Local Dogfood Acceptance Evidence (Round 4 — `ALL_OK=True`)

- **Runtime Setup**: Freshly compiled `webcodex-server.exe`, `webcodex-runner.exe`, and `process-tree-helper.exe` (built from `4fb3ba24` code) staged into a clean Medium-Integrity temp directory (`E:\tmp\local-agent-runtime\p2-dogfood\bin`), completely isolated from `D:\WebCodex Desktop` and `%APPDATA%\webcodex`.
- **Active Security Posture**:
  - Server (`127.0.0.1:18791`): `WEBCODEX_SECURITY_PROFILE=guarded`, `WEBCODEX_APPROVAL_GATE=high_risk`, `WEBCODEX_AUTHORITY_MODE=trusted_agent`, isolated SQLite `webcodex.db`, isolated private state dir.
  - Runner: `shell.environment_mode = "isolated"`, `[policy.sandbox] mode = "os_sandbox"`, `require_os_sandbox = true`, `[policy.egress] mode = "deny_all"`.
- **Execution Duration & Exit**: `13s`, `DOGFOOD_EXIT=0`, `ALL_OK=True` (**22/22** live checks PASS).

| Suite | Live Scenario Verified | Result | Observed Evidence |
|---|---|---|---|
| **D1 (5/5)** | `LocalOperatorSession` Auth Matrix | **PASS** | `local-operator.token` (`wc_op_*`) generated on boot; Bootstrap token (`403`), `X-Forwarded-For` (`403`), missing `X-WebCodex-Operator-Confirm: 1` (`403`), and evil `Origin` (`403`) all rejected with `approval_requires_local_operator`; valid `wc_op_*` + confirm header + `Origin: http://localhost:1420` returned `200 []`. |
| **D2 (5/5)** | Security Policy / DPAPI Vault / Secret Lease / Live Revocation | **PASS** | `PUT /api/admin/projects/.../security-policy` persisted `policy_epoch=1`; `PUT /api/admin/secrets/dogfood_api_key` wrote DPAPI-encrypted `secret-vault.v1.json` (**0** plaintext bytes on disk); `POST /api/admin/secret-leases` returned metadata-only lease; `POST /api/admin/secret-leases/{id}/revoke` set `revoked_at` and broadcast live `RevokeSecretLease`. |
| **D3 (3/3)** | Live Windows AppContainer OS Sandbox + Kernel `DenyAll` Egress via MCP `run_process` | **PASS** | (1) Authorized project read `hello.txt` -> `OK:31` (1.17s); (2) Sibling outside canary read -> `ERR:5:PermissionDenied`, `exit_code=1` (0.70s); (3) Raw loopback TCP connect to `127.0.0.1:<listener>` -> `ERR:-1:TimedOut`, `exit_code=1`, **`0` accepted connections** (2.78s). |
| **D4 (6/6)** | Live Human Approval Queue + Adaptive Runtime `call_runtime_tool` (`2025-06-18` MCP) + Desktop API Approve + Retry + Replay Rejection | **PASS** | (1) `write_project_file(.github/workflows/dogfood.yml)` gated with `human_approval_required`, `not_started`, `protected_path_write`, `wc_appr_*`; (2) Desktop API listed pending request; (3) Local-operator approve persisted `approver_kind="local_operator_session"`; (4) Queue cleared; (5) Retry with `_wc.approval_id` executed once (`bytes_written=21`, `sha256=fe9407...`); (6) Replay with same `approval_id` rejected fail-closed (`approval_already_consumed`, `not_started`, `state_changed=false`). |
| **D5 (3/3)** | Pre-Persistence Data Egress Redaction & SQLite Byte Scan | **PASS** | `read_files(notes.txt)` stripped both synthetic AWS + GitHub canaries (`egress_redacted: true`); `/api/admin/egress-audit` recorded 14 secret-free audit rows; post-shutdown raw byte scan across `webcodex.db`, `webcodex.db-wal`, and `webcodex.db-shm` confirmed **0 raw canary bytes**. |
| **D6 (1/1)** | Zero Log Secret Leakage | **PASS** | Post-shutdown scan across all isolated Server & Runner logs confirmed **0** canary, bootstrap-token, or vault-secret hits. |

---

## 5. Independent Cold-Context Audit Ledger

| Audit Stage | Auditor / Model | Scope | Verdict | Disposition |
|---|---|---|---|---|
| **Charter Audit #1 & Re-Audit #2** | Cold-context auditors (per Charter header) | Phase 2 Engineering Charter against `070da966` | Closed 5 P0 / 11 P1 / 5 P2 (#1) and 2 P0 / 4 P1 / 4 P2 (#2) | All findings integrated into `LAR-PHASE2-CHARTER-v3` before Wave 0. |
| **Post-Dogfood Remediation Cold-Context Audit** | `opencode-go/deepseek-v4.1-flash#max` (`taskId: task_6c61185048dc`, `dispatchId: ctx_9c5e4a5e6f81`, strictly read-only) | Full diff & source inspection of all 9 live-dogfood remediation files across 6 security/authority/regression checklists (Windows AppContainer path/prefix/reparse/ACL/env isolation, MCP `_wc.approval_id` surface & target binding, Runner test-only egress policy scoping, Desktop `ApprovalsPanel` React/auth hygiene) | **`PASS_WITH_P2_NOTES` (0 P0, 0 P1, 2 P2)** | **Both P2 notes fixed & re-verified prior to `4fb3ba24`**: (1) updated stale `"on the full MCP surface"` wording at `src/mcp/tools/invocation.rs:239-241` to `"on the MCP surface"`; (2) removed duplicate `onPendingCount` callback at `apps/desktop/src/features/approvals/ApprovalsPanel.tsx:65` so only the single `useEffect` notifies the badge. |
| **Phase 2 Zero-Defect Polish Cold-Context Audit** | `opencode-go/deepseek-v4.1-flash#max` (`taskId: task_1405e2d7faae`, `dispatchId: ctx_35c49ee9e0ad`, strictly read-only) | Full diff & source inspection of all 13 polish files (`windows_sandbox.rs` overlapped child pipes, `sandbox_isolation.rs` PowerShell regression, 11 warning-cleanup files, and `specialized.rs` canonical-project test) | **`PASS_WITH_P2_NOTES` (0 P0, 0 P1, 3 P2)** | **All 3 P2 notes fixed & re-verified prior to `3327d83a`**: (1) upgraded pipe names to 128-bit OS CSPRNG entropy (`RandomState`) + precise safety comment in `windows_sandbox.rs`; (2) resolved `powershell.exe` via `SystemRoot` with hard `assert!(ps_exe.is_file())`; (3) tightened deny-subtest assertions to verify `exit_code == 1` and `UnauthorizedAccessException`/`MethodInvocationException`. |

---

## 6. Open Non-Blocking Residual Risks, Upgrade Notes & Explicit Deferrals

| ID | Severity / Type | Description | Mitigation / Follow-Up |
|---|---|---|---|
| **P2-DEF-01** | **Explicit Platform Deferral** | **Unix (Linux / macOS) Native OS Sandbox**: `#[cfg(unix)]` enforces `rlimit`/`PR_SET_PDEATHSIG` and reports honest fail-closed `SandboxCapabilities { os_sandbox_supported: false }`. Native Linux Landlock/seccomp/cgroups and macOS Seatbelt have **not** been implemented or tested on native Unix hosts. | Explicitly deferred per Charter header; implement & verify on native Linux/macOS CI or hosts before enabling `require_os_sandbox = true` on Unix. |
| **P2-RES-02** | **CLOSED (`3327d83a`)** | **Windows PowerShell 5.1 (`run_shell`) + AppContainer Multi-Chunk Pipe-Drain Deadlock**: Root cause isolated to Rust 1.99's `std::sys::process::windows::child_pipe::ChildPipe` contract (`ReadFileEx`/`WriteFileEx` overlapped APC I/O on parent pipe handles) vs. `windows_sandbox.rs` previously passing synchronous `CreatePipe` handles (not `conhost.exe`). Multi-chunk writes (e.g., PowerShell `Write-Output`) deadlocked on the second `Read::read` call. | **Fixed in `3327d83a`**: Replaced `CreatePipe` with `create_overlapped_child_pipe` (`CreateNamedPipeW` with `FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE`, `nMaxInstances = 1`, `PIPE_REJECT_REMOTE_CLIENTS`, 128-bit CSPRNG random name; synchronous inheritable child end via `CreateFileW` with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`). Locked by `gate1_appcontainer_powershell_streaming_read_and_stdin_pipe_eof` (`51/51` `webcodex-process` PASS). |
| **P2-OPS-03** | **Upgrade / Operations Note (`0.5.3` `runner.toml`)** | **`EgressConfig::default()` Is Intentionally Fail-Closed (`DenyAll`)**: Asserted by `wave2_security_tests.rs:1071`. Existing `0.5.3` `runner.toml` files that omit `[policy.egress]` and configure remote Streamable HTTP MCP providers (e.g., Context7) will have remote HTTP egress blocked until `[policy.egress]` is explicitly configured (`mode = "allowlist"` with `allowed_hosts`, or `"public_only"` / `"unrestricted"`). | Documented here for operator upgrade awareness; zero security weakening. |
| **P2-ENV-04** | **Host Test-Environment Caveats (Non-Phase-2)** | On this Windows dev host: (1) `E:\agent-proj\local-agent-runtime\target` carries `Mandatory Label\Low Mandatory Level`, so Windows AppContainer tests (`webcodex-process`) must run with a Medium-Integrity `CARGO_TARGET_DIR` (e.g., `E:\tmp\...`); (2) when `TEMP` points to `E:\tmp` (inherited `Authenticated Users` ACE), 3 non-Phase-2 `webcodex-environment` private-dir ACL tests and 1 `webcodex-browser` profile-ACL test fail due to inherited temp-dir ACLs; (3) 2 non-Phase-2 `apps/desktop/src-tauri` `workspace_settings`/`projectless` tests observe the live `%APPDATA%\webcodex` environment unless `APPDATA` is isolated. | Purely test-environment constraints on this host; all Phase 2 tests pass cleanly with zero weakened assertions. |

---

## 7. Commit Traceability & Rollback Positions

| Commit SHA | Role | Summary |
|---|---|---|
| `070da966bb55a0b3e5a26d0ef4d9524073ca7ee3` | **Phase 2 Baseline** | Pre-Phase-2 signed-off rollback anchor. |
| `a6a0479594145fac8b06f897815e32c88e422772` | **Phase 2 Waves 0–3 Implementation** | `feat(security): implement Phase 2 Security Execution Plane (LAR-06)` (189 files, +24,716 / -538). |
| `d369dbebfed93cec358b9cb104e077ea19276e6d` | **Desktop MCP Env Compatibility** | `fix(security): allow Desktop WEBCODEX_DESKTOP_MCP_* sources in explicit MCP env_from_env mappings` (7 files, +136 / -14). |
| `4fb3ba24dc1aea3d760df6b5e715e50a2f006e57` | **Live-Dogfood & Audit Remediation Code Anchor** | `fix(security,mcp,desktop): remediate Phase 2 live dogfood AppContainer, MCP approval, test isolation, and UI findings` (9 files, +558 / -42). |
| `3327d83a3766740853db714462cf7468d19e43c2` | **Zero-Defect Polish Anchor (`P2-RES-02` Closed + 0 Warnings)** | `fix(process,runner,server): close P2-RES-02 Windows sandbox pipe deadlock and zero production warnings` (13 files, +437 / -105). |

- **Operational Rollback (Zero-Code)**:
  - Keep `WEBCODEX_SECURITY_PROFILE=standard` and `WEBCODEX_APPROVAL_GATE=off` to preserve interactive `trusted_agent` ergonomics while retaining Data Egress redaction and ambient secret scrubbing; set `[policy.sandbox] mode = "resource_limits_only"` and `require_os_sandbox = false` in `runner.toml` if an environment lacks AppContainer support.
- **Per-Commit Source Rollback**:
  - `git revert 4fb3ba24` (reverts live-dogfood fixes only) or coordinated `git revert 4fb3ba24 d369dbeb a6a04795`.
- **Full Phase 2 Rollback**:
  - Reset/revert to baseline `070da966bb55a0b3e5a26d0ef4d9524073ca7ee3` (note: additive SQLite tables `project_security_policies`, `secret_leases`, `human_approvals`, and `data_egress_audit` do not alter legacy Phase 1 tables).

---

## 8. Owner Sign-Off Checklist

- [x] **Phase 2 Windows x64 Acceptance Sign-Off (`4fb3ba24`)**: Formally signed off by Project Owner on **2027-01-01**, accepting Gates 1–4 automated matrix (**1,946 passed / 0 failed**), isolated live local dogfood (**D1–D6 22/22 PASS**, zero SQLite/log secret leaks), and cold-context `opencode-go/deepseek-v4.1-flash#max` independent audit (`0 P0 / 0 P1`, both P2 notes closed).
- [x] **Explicit Deferral & Residual Risk Acceptance**: Accepted by Project Owner on **2027-01-01** — Unix (Linux/macOS) native OS sandbox deferral (`P2-DEF-01`), Windows PowerShell 5.1 AppContainer `conhost.exe` pipe-drain P2 note (`P2-RES-02`), and `0.5.3` `runner.toml` `[policy.egress]` upgrade note (`P2-OPS-03`).
- [x] **Git Push Authorization**: Explicitly authorized by Project Owner on **2027-01-01** to push `main` commits (`4fb3ba24`, `1c14d29f`, and this sign-off commit) to `origin/main`.
- [ ] **Next-Phase Selection**: Pending owner selection between rebuilding/dogfooding the local Windows Desktop installer vs. starting Phase 3 (Autonomous Agent Runtime & Control Plane).
