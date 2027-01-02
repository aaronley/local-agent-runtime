# Phase 2: Security Execution Plane — Engineering Charter & Implementation Plan

- **Charter ID**: `LAR-PHASE2-CHARTER-v3` (finalized after Charter Audit #1 [5 P0 / 11 P1 / 5 P2] and Re-Audit #2 [2 P0 / 4 P1 / 4 P2], closing every finding against `HEAD` `070da966`; implements `LAR-06` and `docs/TARGET_ARCHITECTURE_AND_EVOLUTION.md` §5, §10 Phase 2, §11.1)
- **Baseline Commit**: `070da966bb55a0b3e5a26d0ef4d9524073ca7ee3` (`main`, clean working tree)
- **Governance Standard**: `docs/DEVELOPMENT_GOVERNANCE.md` v2.0, `AGENTS.md`, `docs/agent/multi-model-dev-workflow.md`, `docs/agent/permission-model.md`, `docs/AUTH_MODEL.md`, `docs/ARCHITECTURE.md`
- **Status**: `SIGNED OFF (2027-01-01, Windows x64 Gates 1–4 PASS; Unix OS Sandbox Deferred) — Waves 0–3 (a6a04795, d369dbeb) + live-dogfood & #max audit remediation (4fb3ba24) complete on main; see unified acceptance report` ([phase2-unified-acceptance-report.md](implementation/phase2-unified-acceptance-report.md))
- **Phase 3 bridge**: Phase 3 (LAR-07, [`PHASE3_AUTONOMOUS_AGENT_CONTROL_PLANE_CHARTER.md`](PHASE3_AUTONOMOUS_AGENT_CONTROL_PLANE_CHARTER.md)) builds additively on this plane without weakening it: `LocalOperatorSession` approval authority extends to `plan_approval`, `budget_topup`, and `acp_permission` origins; autonomous dispatch and sandboxed verification reuse `ProjectSecurityPolicy`, `ExecutionSecurityContext`, `DataEgressGate`, AppContainer/Job limits with `.git` deny hardening, and immutable verification evidence; backend-only Runtime Console control-plane REST/SSE applies pre-emission `DataEgressGate`; and `WEBCODEX_CONTROL_PLANE_SCHEDULER=off|false|0` disables background control-plane ticks without bypassing any Phase 2 security gate. All Phase 2 contracts and invariants remain in force.
- **Primary Verified Host**: Windows 10/11 (`x86_64-pc-windows-msvc`, unprivileged local operator user — **no Admin/UAC/WFP driver required**)
- **Secondary Platform Posture**: Unix (`linux`/`macos`) cross-platform contracts + `rlimit`/`PR_SET_PDEATHSIG` implemented cleanly behind `#[cfg(unix)]`, with honest fail-closed `SandboxCapabilities { os_sandbox_supported: false, .. }` (native Linux Landlock/seccomp/cgroups and macOS Seatbelt remain explicitly **unverified / deferred** until tested on native Unix hosts).

---

## 1. Synthesized Baseline Reconnaissance & Audit Closure Summary

Joint read-only reconnaissance (Gemini Neon High + OpenCode DeepSeek `#max`) and two cold-context Charter audits at `070da966` established:

### 1.1 Existing Strengths to Preserve (Reuse, Do Not Rewrite)
1. **Whole-Tree Process Ownership (`crates/webcodex-process`)**: Windows `CreateJobObjectW` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + `CREATE_SUSPENDED` + `AppExecLink` rejection; Unix `process_group(0)` + Linux `/proc` / Darwin `libproc` liveness (`ManagedChild`).
2. **Typed Uncertain-Outcome & Replay Safety**: `ExecutionState::OutcomeUnknown` across shell, detached jobs (`detached_job/supervisor.rs`), persistent shell, MCP gateway, browser, computer, and workflow sessions.
3. **Single Authoritative Tool Dispatch Gate**: `src/tool_runtime/dispatch/governance.rs` evaluates `PermissionEvaluator` once; hard-denied outputs suppress soft authority attach; legacy `WEBCODEX_PERMISSION_MODE` fails closed.
4. **Pinned Non-Symlink File Primitive**: `crates/webcodex-runner/src/webcodex_runner/file_access.rs` (Unix `openat(O_NOFOLLOW)` & Windows `NtCreateFile(OBJ_DONT_REPARSE)`).
5. **MCP Streamable HTTP SSRF Guard**: `crates/webcodex-runner/src/webcodex_runner/mcp_gateway_http.rs` (HTTPS-only, `ip_is_public`, DNS pinning, `redirect(Policy::none())`).
6. **Hash-Only Server Auth, Protected DACL & Browser Scheme Validation**: `crates/webcodex-store/src/schema.rs` hash-only credential tables; `src/project_entry_windows.rs` protected user DACL + reparse rejection; `crates/webcodex-browser/src/types.rs:625` `validate_navigation_url`.

### 1.2 Verified Security Gaps Closing in Phase 2
| # | Pillar | Verified Gap at `070da966` | Severity |
|---|---|---|---|
| G1 | OS Sandbox & Resource Limits | `ManagedChild` sets only `KILL_ON_JOB_CLOSE`; zero OS filesystem isolation across all 13 production spawn surfaces (including LSP, async jobs, persistent shell, detached jobs, validation/probes, MCP/plugin/ACP); zero process/memory/CPU/UI limits; no per-task temp isolation. | P0 (Gate 1 & 3) |
| G2 | Network Egress Policy | No unified egress policy outside `mcp_gateway_http.rs`; `transport/polling.rs:191` lacks `redirect(Policy::none())`; browser lacks IP/metadata/redirect/allowlist gating; shell/jobs/ACP/plugins lack egress policy. | P0 (Gate 2) |
| G3 | Ambient Secrets & Secret Leases | `SENSITIVE_ENV_KEYS` strips only 5 WebCodex names; `Inherit`, profile init scripts, and `webcodex-lsp/src/supervisor.rs:220` inherit ambient `OPENAI_API_KEY`, `GITHUB_TOKEN`, `AWS_*`, `SSH_AUTH_SOCK`; no `SecretLease` domain, no shared Protected Vault, no target binding or Runner revocation protocol. | P0 (Gate 1 & §5.2) |
| G4 | Human Approval Queue | Only two-mode switch (`trusted_agent` auto / `restricted` deny); no durable approval object, no distinct `LocalOperatorSession` human approver credential (admin PATs could self-approve!), no post-canonical-binding SHA-256 execution binding, no §5.3 7-class risk classifier, `authority_auto_authorized` unemitted. | P0 (§5.3 & Gate 4) |
| G5 | Data Egress & Privacy | Name-based `is_secret_path` only; `project_context.rs::excluded_path` omits `.env*`, `*.pem`, `*.key`, `runner.toml`, `.ssh`, `.aws`; `sensitive_text` not wired into outbound paths; specialized gateways (`kernel.rs:409` / `specialized.rs`), direct MCP routes (`search_mentions`, `resources/read`, artifact stream), and session/audit persistence bypass projection and capture raw outputs. | P0 (§5.4) |
| G6 | Cross-Boundary Wire & Red-Team Verification | No additive Server↔Runner protocol for security policies/leases/revocation; no `project_security_policies` persistence (`policy_epoch`); no 1:1 automated 4-Gate red-team test suite. | P0 (§10 Gates) |

---

## 2. Threat Model, Default Posture & Non-Negotiable Invariants (`LAR-06`)

### 2.1 Assets & Trust Boundaries
- **Protected Host Assets**: Operator `%USERPROFILE%`/`$HOME`, `~/.ssh`, `%APPDATA%`/`%LOCALAPPDATA%`, browser profiles, sibling unrelated projects, system config, Runner/Server tokens, cloud/provider API keys, and local loopback management/Admin services (`127.0.0.1`).
- **Untrusted Inputs**: Repository files, scripts, build hooks, dependencies, prompt-injected tool outputs, MCP/plugin/LSP outputs, external web pages, and model-supplied tool arguments (the cloud model is treated as an **untrusted/semi-trusted caller**).
- **Enforcement Boundaries**:
  - **OS Kernel + `webcodex-process` / Runner** for process/FS/resource/kernel-network containment;
  - **Server ToolRuntime + SQLite Store + Local Operator Channel** for canonical approval binding, secret lease ledger, and pre-persistence/pre-emission data egress governance.

### 2.2 Explicit Security Defaults & Compatibility Contract
1. **New / Generated Runner Configs (`webcodex-runner-config::generated_runner_config_toml`)**:
   - `shell.environment_mode = "isolated"`;
   - `[policy.sandbox]`: `mode = "os_sandbox"`, `require_os_sandbox = true` on Windows (`mode = "resource_limits_only"`, `require_os_sandbox = false` on Unix until native Unix OS sandbox is implemented, failing closed whenever `require_os_sandbox = true`); `max_processes = 64`, `max_memory_mb = 4096`, `restrict_ui = true`;
   - `[policy.egress]`: `mode = "deny_all"` for OS-sandboxed executions.
2. **Existing `0.5.3` `runner.toml` Backward Compatibility**:
   - Existing `runner.toml` files omitting `[policy.sandbox]` / `[policy.egress]` deserialize cleanly, automatically gaining `ResourceLimitsOnly` Job limits (`max_processes = 64`, `restrict_ui = true`), universal ambient secret env scrubbing, and explicit `os_sandbox_active: false` reporting — Server refuses Guarded/Unattended dispatch against any Runner with `os_sandbox_active == false` when policy requires OS sandbox.
3. **Canonical Authority & Approval Relationship (`docs/agent/permission-model.md` & `docs/ARCHITECTURE.md` updated in Wave 3)**:
   - `WEBCODEX_AUTHORITY_MODE=trusted_agent | restricted` + fail-closed rejection of retired `WEBCODEX_PERMISSION_MODE` stay **100% preserved** (`restricted` stays hard-deny and is NEVER described as an approval queue).
   - Orthogonal `WEBCODEX_APPROVAL_GATE=high_risk | all_consequential | off` & `WEBCODEX_SECURITY_PROFILE=standard | guarded`:
     - `WEBCODEX_SECURITY_PROFILE=guarded` requires `high_risk` or `all_consequential` approval gate, `os_sandbox`, `egress=deny_all`, and `data_egress=redact|block` (and is a hard precondition for any unattended/autonomous Phase 3 execution); unknown env values fail closed (`invalid_approval_gate:{value}`, `invalid_security_profile:{value}`).
     - `WEBCODEX_SECURITY_PROFILE=standard` (default for existing single-operator interactive installs) preserves `trusted_agent` ergonomics (`approval_gate = off` unless `WEBCODEX_APPROVAL_GATE` is set), while **ALWAYS enabling Data Egress Secret Redaction (`on_secret_detected = redact`) and universal ambient secret env scrubbing by default**.
     - `docs/ARCHITECTURE.md:174` updated explicitly: `human_approvals` is a bounded one-shot human-authorization ledger linked to `workflow_session_id`, NOT a parallel Task/Run/Result state machine.

### 2.3 Non-Negotiable Invariants
1. **Fail Closed Always**: Invalid sandbox, egress, approval, or data-egress policy refuses execution (`not_started`); `require_os_sandbox = true` NEVER downgrades silently; old Runners missing required `*_v1` capabilities fail closed (`runner_security_capability_missing`).
2. **Honest Network Egress Claims**:
   - On unprivileged Windows AppContainer, **ONLY `EgressMode::DenyAll` (omitting both `S-1-15-3-1` `internetClient` and `S-1-15-3-3` `privateNetworkClientServer`) is kernel-enforced** — blocking BOTH internet AND host loopback (`127.0.0.1`) without Admin/UAC or `CheckNetIsolation`.
   - **Hard Prohibition**: NEVER grant `internetClient` to an AppContainer process while claiming `Allowlist` kernel enforcement, and NEVER enable Windows loopback exemption. `OsSandbox` + `Allowlist` + `require_kernel_egress_enforcement = true` **fails closed** (`kernel_egress_allowlist_unsupported_unprivileged`).
   - `Allowlist` / `PublicOnly` is enforced authoritatively at `mcp_gateway_http.rs` and `webcodex-browser`, and available via `egress_proxy.rs` strictly as `EgressEnforcementLevel::ProxyMediatedAdvisory` for non-AppContainer modes only.
3. **Universal Pre-Persistence & Pre-Emission Data Egress Gate**:
   - `DataEgressGate` executes **BEFORE** SQLite session recording, Action Audit capture, telemetry, projection, and MCP/HTTP emission across: (a) all `dispatch_canonical` calls (including early `PluginTool`/`SshResource` returns in `governance.rs`), (b) ALL specialized gateways in `kernel.rs:409-441` / `specialized.rs` (`plugin_tool`, `ssh_resource`, `observe_browser`, `control_browser`, `observe_computer`, `control_computer`), (c) direct MCP routes (`search_mentions` in `mcp/tools/call.rs`, `resources/read` & artifact streaming in `mcp/resources.rs`), and (d) ACP coding-agent prompts (`tool_runtime/coding_agent.rs`).
4. **Distinct `LocalOperatorSession` Human Approver Credential**:
   - New `AuthKind::LocalOperatorSession` in `src/auth/context.rs` backed by a Server-generated per-boot (or rotated) high-entropy secret written with user-only DACL / `0600` to `local-operator.token` inside the private runtime state dir (read ONLY by local Desktop / local CLI on the same host; NEVER issued via PAT/OAuth/MCP).
   - Endpoints `/api/admin/approvals/{id}/{approve|deny|revoke}`, `/api/admin/secrets*`, `/api/admin/secret-leases*`, and `PUT /api/admin/projects/{project}/security-policy` MUST enforce ALL of:
     1. Loopback socket peer IP (`peer_addr.ip().is_loopback()`) AND **zero** proxy/tunnel forwarding headers (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`, `Tailscale-User-Login`);
     2. `AuthKind::LocalOperatorSession` ONLY — unconditionally rejects `Bootstrap`, `ApiToken` (even admin PAT!), `OAuth2Token` (even admin OAuth!), `AgentToken`, `SharedKey`, `ProjectCredential`, `OpenAnonymous` with `403 approval_requires_local_operator`;
     3. `X-WebCodex-Operator-Confirm: 1` header + strict local/tauri `Origin` validation when `Origin` is present;
     4. Persists `approver_principal` (`local_operator:{session_id}`), `approver_kind` (`local_operator_session`), `approver_channel` (`desktop_local | cli_local`), and `approver_peer_ip` on every decision record.
5. **Zero New Third-Party Crates**: Reuse `windows-sys 0.61.2` already locked in `Cargo.lock` (enabling verified existing features `Win32_Security_Isolation`, `Win32_Security_Authorization`, `Win32_Security_Cryptography`).

---

## 3. Complete Process Spawn Surface Inventory (All 13 Production Surfaces)

Every production process creation across `webcodex-runner`, `webcodex-persistent-shell`, `webcodex-lsp`, and `webcodex-browser` is classified below and guarded by a cross-crate source-audit test forbidding unclassified raw `Command::spawn`:

| # | Spawn Surface | Owning Production Path(s) | Policy Class & Required Enforcement |
|---|---|---|---|
| S1 | Sync shell / structured process / scripts | `runner/shell/execution.rs` | **Untrusted Project Exec**: Full `[policy.sandbox]` (AppContainer / RestrictedToken / Job limits) + scrubbed env + per-task temp dir. |
| S2 | Async shell jobs | `runner/job_manager/shell_worker.rs` | **Untrusted Project Exec**: Identical to S1. |
| S3 | Persistent shell | `crates/webcodex-persistent-shell/src/{windows.rs:280, unix.rs:311}` + `runner/persistent_shell/launch.rs` | **Untrusted Project Exec**: Accepts `SpawnPolicy` from Runner; Windows uses `ManagedChild::spawn_with_policy` (Job limits + sandbox mode); Unix PTY spawn explicitly applies `rlimit`/PDEATHSIG + scrubbed env (documented PTY entry in source-audit allowlist); fails closed if `require_os_sandbox = true` and incompatible. |
| S4 | Detached jobs & supervisor | `runner/detached_job/supervisor.rs:121,138` (handoff), `detached_job/platform/{windows.rs:319, unix.rs}` (payload) | **Untrusted Detached Exec**: Supervisor handoff spawn (`supervisor.rs`) explicitly allowlisted in source-audit test (transfers durable lifetime); payload enforces Job limits + sandbox mode (fails closed `detached_os_sandbox_unsupported` if `require_os_sandbox = true` and incompatible with detached breakaway). |
| S5 | Validation commands & module probes | `runner/validation/execute.rs:53`, `runner/execution_io.rs:594` | **Untrusted Project Exec**: Scrubbed env + Job limits + sandbox policy. |
| S6 | Shell profile init & preparation probes | `runner/shell/preparation.rs:99`, `runner/shell/commands.rs:301,382,451` | **Untrusted Project Exec**: Scrubbed env (`is_ambient_secret_env_key` on `parse_env_payload`) + Job limits + sandbox policy. |
| S7 | MCP STDIO providers | `runner/mcp_gateway.rs:1250` | **Configured Provider Exec**: `env_clear` + verified lease/explicit `env_from_env` + Job limits + optional per-provider sandbox mode. |
| S8 | Native Tool Plugins | `runner/plugin.rs:1327` | **Configured Provider Exec**: Scrubbed env (zero ambient secrets / zero `DESKTOP_MCP_ENV_*`) + verified lease-bound env + Job limits + optional per-provider sandbox mode. |
| S9 | External tools & ACP Coding Agents | `runner/external_tools.rs:1129`, `runner/coding_agent/{run.rs, diagnose.rs}` | **Configured Provider Exec**: `env_clear` + verified lease/explicit `env_from_env` + Job limits. |
| S10 | Git catalog read-only probes | `runner/projects/catalog.rs:380` | **Trusted Host Metadata Probe**: Fixed read-only `git` argv + scrubbed env + Job limits (`KILL_ON_JOB_CLOSE`, `max_processes`, `restrict_ui`). |
| S11 | Local OpenSSH client & remote shell | `runner/job_manager/ssh.rs:129`, `runner/ssh.rs:1035,1166,1213`, `runner/remote_shell.rs:109` | **Trusted SSH Transport Client**: Requires host OpenSSH keys/agent per `[ssh]` contract; Windows routes through `ManagedChild` with Job limits; Unix PTY/piped ssh explicitly allowlisted in source-audit test; gated by approval/egress policy rather than AppContainer. |
| S12 | LSP language servers | `crates/webcodex-lsp/src/supervisor.rs:220-232` | **Untrusted Project Exec**: MUST accept `SpawnPolicy`, apply `env_clear` / universal ambient secret scrubbing (fixes verified ambient secret leak!), Job limits, and configured sandbox mode! |
| S13 | Managed Browser (Chromium) | `crates/webcodex-browser/src/cdp.rs:515-537` | **Managed Browser Sandbox Surface**: Retains Chromium's internal multi-process sandbox + browser-owned protected DACL profile + `ManagedChild::spawn`, adds Job Object limits & `EgressPolicy` navigation/redirect gate (NOT double-wrapped in AppContainer which breaks Chromium's internal sandbox). |

---

## 4. Phased Execution Waves & Disjoint File Ownership

Phase 2 executes in **4 strictly ordered waves** with a **single owner per shared file**:

### Wave 0 — Mandatory Windows Capability PoC Gate (`W0-PoC`)
- **Owned Files**: `crates/webcodex-process/Cargo.toml` (add `Win32_Security_Authorization`, `Win32_Security_Isolation`), `crates/webcodex-environment/Cargo.toml` (add `Win32_Security_Cryptography` on existing `windows-sys 0.61.2`), `crates/webcodex-process/tests/windows_sandbox_poc.rs` (new).
- **Mandatory PoC Proofs & Exit Criteria**:
  1. **U-1 (AppContainer + `DenyAll` + `HANDLE_LIST`)**: Spawn `process-tree-helper.exe` inside an unprivileged ephemeral AppContainer (`CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` for stdin/stdout/stderr pipes + `CREATE_SUSPENDED` + `AssignProcessToJobObject` + `ResumeThread`). Prove: (a) pipe capture succeeds, (b) reading/writing ACL-granted temp project dir succeeds, (c) reading sibling temp dir & `%USERPROFILE%` canary fails with `ERROR_ACCESS_DENIED`, (d) raw TCP connect (with proxy env unset) to BOTH `127.0.0.1` listener AND external IP is kernel-blocked, (e) ephemeral profile & ACE cleanup succeeds cleanly.
  2. **U-2 (Unprivileged `CreateRestrictedToken` + Low Integrity)**: Empirically test `CreateProcessAsUserW(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)` + `S-1-16-4096` + Job Object on this unprivileged user; record exact Win32 outcome (if `ERROR_PRIVILEGE_NOT_HELD`, report `RestrictedToken` unavailable unprivileged and rely on AppContainer + Job limits honestly).
  3. **U-3 (DPAPI User-Scope Vault)**: Prove `CryptProtectData` / `CryptUnprotectData` round-trips cleanly under current local user and fails on tampered ciphertext.
  4. **U-4 (Job Object Extended/UI/CPU Limits + Breakaway)**: Prove `ActiveProcessLimit`, `JobMemoryLimit`, `JobObjectBasicUIRestrictions`, and `JobObjectCpuRateControlInformation` via `SetInformationJobObject` & `QueryInformationJobObject`, and verify interaction with `windows_silent_child_breakaway`.
- **Stop Gate**: If U-1 fails due to OS policy/permissions, STOP and escalate to Owner before proceeding to Wave 1.

---

### Wave 1 — Foundation Contracts, Shared Protected Vault & Unified Schema (`WS-P2-01`)
**Single Owner across `webcodex-core`, `webcodex-workspace`, `webcodex-environment`, `webcodex-store/src/schema.rs`, `webcodex-runner-config`**:
- **Owned Files**:
  - `crates/webcodex-core/src/security_plane.rs` (new), `crates/webcodex-core/src/egress_policy.rs` (new), `crates/webcodex-core/src/sensitive_text.rs` (upgrade), `crates/webcodex-core/src/runner_protocol.rs` (additive `sandbox_policy_v1`, `egress_policy_v1`, `secret_leases_v1`, `ExecutionSecurityContext`, `RevokeSecretLease`, `RevokeSecretLeaseAck`, extended `RunnerPolicySummary`), `crates/webcodex-core/src/lib.rs`
  - `crates/webcodex-environment/src/secret_vault.rs` (new — shared between BOTH Server and Runner!) & `crates/webcodex-environment/src/lib.rs`
  - `crates/webcodex-workspace/src/path_policy.rs` (add `.ssh`, `.aws`, `.pypirc`, `.p12`, `.pfx` to `sensitive_path`), `crates/webcodex-workspace/src/project_context.rs` (`excluded_path` = `path_policy::sensitive_path(path) || is_context_noise_dir(path)`)
  - `crates/webcodex-store/src/schema.rs` (ALL 4 additive Phase 2 tables in ONE deterministic idempotent migration block: `project_security_policies` [with monotonic `policy_epoch`], `secret_leases`, `human_approvals`, `data_egress_audit` + indexes), `crates/webcodex-store/src/lib.rs`
  - `crates/webcodex-runner-config/src/lib.rs` (secure defaults for newly generated `runner.toml` + `*_v1` baseline `false`)
- **Key Contracts**:
  - **Shared Protected Secret Vault Locality Contract (Resolves P1-R2)**:
    - Implemented ONCE in `crates/webcodex-environment/src/secret_vault.rs` (already a direct dependency of BOTH `webcodex` Server and `webcodex-runner`).
    - Default vault path: `<data_dir>/secret-vault.v1.json` (Windows: DPAPI `CryptProtectData` current-user ciphertext per `secret_ref` + protected user-only DACL + `FILE_ATTRIBUTE_REPARSE_POINT` rejection; Unix: atomic `open(O_NOFOLLOW)` + `fstat` `0600` verification on the open FD, parent directory `0700`, SHA-256 integrity envelope with file-permission protection only — **not at-rest confidentiality**; all read-modify-write/read paths serialize through a sidecar `.lock` file with OS shared/exclusive locks). The Server shares one vault instance and zeroizes the plaintext write buffer after storage.
    - **Zero Plaintext Over the Wire**: Server Admin API `PUT /api/admin/secrets/{secret_ref}` writes encrypted blobs to the local host vault; Server `POST /api/admin/secret-leases` stores metadata-only lease records in SQLite and sends ONLY opaque `{ lease_id, secret_ref, target_kind, target_id, expires_at, binding_digest }` in `ExecutionSecurityContext`; Runner verifies the lease binding & revocation set and resolves `secret_ref` strictly in-memory from its local Protected Secret Vault (same host file in local/Desktop mode, or Runner-local provisioned vault / explicit `env:<VAR>` backward-compat source). Remote Runners lacking the local `secret_ref` fail closed (`secret_ref_unavailable_on_runner`) — raw secrets NEVER cross the network wire!
  - **Precision Content Secret Scanner (`sensitive_text.rs`)**: Linear-time deterministic scanner with strict prefix+length+charset rules (`sk-[A-Za-z0-9_-]{20,}`, `sk-ant-[A-Za-z0-9_-]{20,}`, `AKIA[0-9A-Z]{16}`, `ASIA[0-9A-Z]{16}`, `gh[pousr]_[A-Za-z0-9]{30,}`, `github_pat_[A-Za-z0-9_]{20,}`, `AIza[0-9A-Za-z_-]{35}`, `xox[bpoa]-[A-Za-z0-9-]{20,}`, `sk_live_[A-Za-z0-9]{16,}`, `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----` including missing-END body continuation, 3-segment JWT `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, `wc_(pat|agent|acct|oat|ort|csec|pair|boot)_[A-Za-z0-9_-]{8,}`, any-scheme URI `scheme://user:pass@` non-placeholder, `sk-` tokens with a non-alphanumeric left boundary, and `password|secret|api_key|access_token|private_key|token` key-value assignments `>= 12` chars excluding an exact placeholder token list (`example`, `changeme`, `placeholder`, `redacted`, `your_token_here`, `<...>`) — never substring matching `string`, `option`, or `serde`) + **corpus false-positive test** over real repo source files!
  - **Canonical Approval Preimage (`compute_execution_binding_hash`)**: Deterministic SHA-256 over the domain prefix `"webcodex-approval-v2\0"` followed by length-prefixed (`u64` big-endian) tool name, canonical project id, canonical args SHA-256, requester principal, and policy epoch, where `canonical_args_sha256` hashes recursively key-sorted canonical JSON of business tool arguments AFTER stripping `_wc`, top-level `approval_id`, `session_id`, `sync_wait_secs`, and `return_timing` (omitting null optional metadata keys consistently), and `requester_principal` uses canonical `"{kind}:{stable_id}"`; length framing makes NUL delimiter collisions impossible (and NUL inputs carry an explicit marker).

---

### Wave 2 — Execution Isolation, All 13 Spawn Surfaces & Network Egress (`WS-P2-02` + `WS-P2-03`)
**Single Owner across `webcodex-process`, `webcodex-persistent-shell`, `webcodex-lsp`, `webcodex-runner`, `webcodex-browser`**:
- **Owned Files**:
  - `crates/webcodex-process/src/{lib.rs, windows.rs, windows_sandbox.rs (new), unix.rs}` + `crates/webcodex-process/tests/sandbox_isolation.rs` (new)
  - `crates/webcodex-persistent-shell/src/{lib.rs, types.rs, windows.rs, unix.rs, unix/launch.rs}`
  - `crates/webcodex-lsp/src/{lib.rs, supervisor.rs}`
  - `crates/webcodex-runner/src/webcodex_runner/{config.rs, dispatch.rs, shell/environment.rs, shell/profiles.rs, shell/execution.rs, shell/process.rs, shell/run.rs, shell/scripts.rs, shell/preparation.rs, shell/commands.rs, execution_io.rs, job_manager/shell_worker.rs, job_manager/ssh.rs, detached_job/supervisor.rs, detached_job/platform/windows.rs, detached_job/platform/unix.rs, persistent_shell/launch.rs, validation/execute.rs, projects/catalog.rs, ssh.rs, remote_shell.rs, mcp_gateway.rs, mcp_gateway_http.rs, plugin.rs, external_tools.rs, coding_agent/run.rs, coding_agent/diagnose.rs, egress_proxy.rs (new), transport/polling.rs}` + Runner `RevokeSecretLease` & `ExecutionSecurityContext` handler + cross-crate source-audit test
  - `crates/webcodex-browser/src/{types.rs, supervisor.rs, cdp.rs}`
- **Key Contracts**:
  1. **Raw Windows Spawn Backend (`windows_sandbox.rs`)**: `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `CREATE_SUSPENDED` + `AssignProcessToJobObject` + `ResumeThread(pi.hThread)` wrapped cleanly in `ManagedChild`; crash-safe per-project mutex + merge-safe `SetEntriesInAclW` (never overwrites existing DACLs) + reparse rejection + startup sweep of orphaned `wc_sbx_*` profiles, ACEs, and per-task temp dirs; explicit `readonly_roots` rejecting `%USERPROFILE%`/credential dirs.
  2. **All 13 Spawn Surfaces Wired (§3 Table)** including `webcodex-lsp/src/supervisor.rs` (ambient env scrubbing + `SpawnPolicy`!), `execution_io.rs`, `ssh.rs`, `remote_shell.rs`, `detached_job/supervisor.rs`, and `webcodex-browser/src/cdp.rs` + automated source-audit test!
  3. **Universal Ambient Secret Env Scrubbing**: `is_ambient_secret_env_key` enforced across `apply_shell_environment`, `base_shell_env`, `remove_sensitive_env`, `profiles.rs::parse_env_payload`, `plugin.rs`, and `webcodex-lsp/src/supervisor.rs`.
  4. **Egress & Transport Hardening**:
     - AppContainer `DenyAll` omits `S-1-15-3-1` & `S-1-15-3-3` (kernel socket deny); `OsSandbox + Allowlist + require_kernel_egress_enforcement` fails closed.
     - `mcp_gateway_http.rs` refactored to share `webcodex_core::egress_policy` + optional host allowlist.
     - `egress_proxy.rs`: authenticated `127.0.0.1:0` HTTP/HTTPS `CONNECT` proxy with DNS pinning + `EgressPolicy`, explicitly typed as `ProxyMediatedAdvisory` for non-AppContainer modes.
     - `webcodex-browser`: preserves `validate_navigation_url` + internal `about:blank`, adds `EgressPolicy` checks (metadata `169.254.169.254`, RFC1918, host allowlist, explicit `allow_loopback` for dev previews) on initial navigation, post-redirect final URLs, and new targets/popups.
     - **`crates/webcodex-runner/src/webcodex_runner/transport/polling.rs:191-194`** (and any other `reqwest::Client::builder` in `webcodex-runner`) hardened with `.redirect(reqwest::redirect::Policy::none())` + redirect-rejection regression test!
  5. **Runner Lease Resolution & Revocation**: Resolves `secret_ref` from shared `webcodex_environment::secret_vault` / `env:` ONLY after verifying `(lease_id, target_kind, target_id, expires_at, binding_digest, !revoked)`; handles `RevokeSecretLease` by recording revocation + retiring live MCP/Plugin/ACP sessions and returning `RevokeSecretLeaseAck`.

---

### Wave 3 — Store Domains, Local Operator Auth, Human Approval, Universal Data Egress, Desktop UI, Docs & 4-Gate Red-Team Suite (`WS-P2-04` + `WS-P2-05` + `WS-P2-06`)
**Single Cohesive Server + Store + Desktop Track**:
- **Owned Files**:
  - `crates/webcodex-store/src/{project_security_policy.rs (new), secret_leases.rs (new), approvals.rs (new), egress_audit.rs (new), audit_cleanup.rs, schema.rs (purge hooks)}`
  - `src/auth/context.rs`, `src/auth/middleware.rs`, `src/auth/local_operator.rs` (new — `AuthKind::LocalOperatorSession` + protected `local-operator.token` lifecycle + loopback/no-proxy/CSRF guard)
  - `src/security_plane_http.rs` (new) & router mount in `src/lib.rs` / `src/management_http.rs`
  - `src/action_audit_sessions.rs` (canonical `authority_auto_authorized` writer into `action_events.summary_json`)
  - `src/tool_runtime/permissions/{high_risk.rs (new), approval_gate.rs (new), mod.rs, policy.rs, evaluator.rs, model.rs}`
  - `src/tool_runtime/data_egress.rs` (new)
  - `src/tool_runtime/{dispatch.rs, dispatch/governance.rs, kernel.rs, specialized.rs, coding_agent.rs}`
  - `src/mcp/{cli.rs, tools/invocation.rs, tools/call.rs, resources.rs}`
  - `apps/desktop/src/features/approvals/*` (minimal Approval Queue UI + 8-locale i18n + Vitest tests) mounted in `App.tsx`/`Sidebar.tsx` with a pending-count badge, local-operator access bridge for owned-local runtimes, and `X-WebCodex-Operator-Confirm: 1` on all approvals API requests
  - Canonical docs sync: `docs/agent/permission-model.md`, `docs/ARCHITECTURE.md`, `docs/PHASE2_SECURITY_EXECUTION_PLANE_CHARTER.md`
  - Full 4-Gate Red-Team Suite: `src/tool_runtime/tests/phase2_security_redteam.rs`
- **Key Contracts**:
  1. **Project Security Policy & `policy_epoch`**: `project_security_policies` table + `GET/PUT /api/admin/projects/{project}/security-policy` (`LocalOperatorSession`-guarded); every mutation atomically increments `policy_epoch`.
  2. **Secret Provisioning & Leases**: Local-operator-only `/api/admin/secrets*` & `/api/admin/secret-leases*` (uses shared `webcodex_environment::secret_vault`, NEVER returns secret values); revoke marks `revoked_at` in SQLite immediately + pushes `RevokeSecretLease` to every connected streaming Runner session over its live control channel (acknowledged by `RevokeSecretLeaseAck` → `mark_secret_lease_revocation_acked`) + delivers pending un-acked revocations from the durable ledger on Runner registration/reconnect; bounded TTL (default 900s, max 86400s) + cleanup in `purge_stale_auth_rows*`. `verify_active_secret_lease` rechecks revocation and updates `last_used_at` in one `BEGIN IMMEDIATE` transaction; project identifiers are bounded to 1–256 printable non-control bytes.
  3. **Human Approval Gate & Surface-Accurate Retry Wire (Resolves P1-R3, P1-R4, P2-1, P2-2, P2-4)**:
     - Evaluated **AFTER** `canonical_execution_project_binding` and session/scope/hard-safety guards, and **BEFORE** execution, uniformly across ordinary tools, specialized gateways (`plugin_tool`, `manage_ssh_resource`, browser/computer), and the MCP gateway (`mcp_tool` action `call`); supplied `approval_id` is never silently dropped. Runner security capability checks run independently of the approval gate mode and policy-row existence whenever `guarded` is active, policy requires OS sandbox/non-unrestricted egress, or an active secret lease exists (SQL `EXISTS`).
     - **Surface-Accurate Retry Wire**:
       - **Full MCP surface (`full == true`)**: `_wc.approval_id` admitted ONLY for consequential tools (`runtime_tool_requires_permission(tool)` + `plugin_tool`, `ssh_resource`, `control_browser`, `control_computer`), NEVER on read-only or empty-field tools (`read_file`, `search_mentions`, `read_changed_file_diff`, `get_work_result_state`, `read_app_artifact_chunk`, `observe_browser`, `observe_computer`).
       - **Execution-only CLI / non-MCP API surface (`full == false`)**: keeps CLI `_wc` prohibition (`call.rs:288-294`) **100% unchanged**; retries supply top-level `approval_id` (or `X-WebCodex-Approval-Id` header) validated with exact grammar `wc_appr_[0-9A-Za-z_-]{8,64}`; conflicting/duplicate fields or supplying on read-only tools fail closed (`invalid_approval_id_surface`)!
     - Atomic `BEGIN IMMEDIATE` CAS consumption (`rows_affected == 1`) + write-once post-execution `execution_outcome` (`WHERE execution_outcome IS NULL`; `OutcomeUnknown` stays `consumed`, never replayable). Revocation decisions persist full approver metadata.
     - `authority_auto_authorized` recorded canonically inside `action_events.summary_json` via `src/action_audit_sessions.rs` (`mode`, `source`, `resolved_rule`, `action_hash`, `action_summary` `<= 256` bytes, `risk`, `principal`, `project` — zero params/prompts/secrets).
     - Bounded retention: purge expired/consumed/denied/revoked approvals older than 30 days (NEVER purge active unexpired `approved` rows).
  4. **Universal Pre-Persistence & Pre-Emission `DataEgressGate` (Resolves P0-R2 & P2-3)**:
     - Wired at: (a) `dispatch_canonical` BEFORE `record_dispatch_session_result` / `recording.finish` / `canonical_audit_output` (covering ordinary tools & early `governance.rs` gateway returns), (b) `kernel.rs` specialized dispatch (`specialized.rs`) on both success and denial results using the canonical target project, (c) `mcp/tools/call.rs` (workbench adapter and `search_mentions` with canonical target project binding, CLI `_wc` rejected before early return), (d) `mcp/tools/call/specialized.rs` (`plugin_tool`, `ssh_resource`, `local_mcp` on both success and denial paths), (e) `mcp_gateway.rs` (`mcp_tool`), (f) `mcp/resources.rs` (`resources/read` & artifact streaming), and (g) `coding_agent.rs` (ACP prompt dispatch). Redaction scans JSON object keys and string values collision-safely; non-object redacted payloads carry a wrapper notice; plain `enforce_outbound_text` enforces the same per-response/bulk caps and records pre-redaction `bytes_scanned`.
     - Numeric defaults: `max_outbound_bytes_per_response = 512 KiB`, `max_bulk_export_files_per_call = 50`, `max_bulk_export_bytes_per_window = 2 MiB / 60s`.
     - Provider policy: empty `allowed_model_providers` allows all recognized surfaces (still subject to secret redaction & budgets); non-empty `allowed_model_providers` **fails closed (`data_egress_provider_denied`)** on unknown or unlisted `target_provider`.
     - Redaction notice: when `>= 1` secret spans are redacted, sets bounded metadata (`egress_redacted: true`, `egress_redacted_count: N`, zero raw secrets) and writes a bounded `data_egress_audit` row (30-day / row-cap retention in `audit_cleanup.rs`).

---

## 5. Phase 2 Exit Gates & Reproducible Acceptance Matrix

| Exit Gate (`TARGET_ARCHITECTURE` §10) | Required Reproducible Proof (Automated Tests on Final Commit — Zero Weakened Assertions) |
|---|---|
| **Gate 1: Cross-Project & User Credential Isolation** | 1. Real Windows AppContainer tests across **sync shell + async job + persistent shell**: authorized project root & per-task temp dir RW succeeds; sibling project & `%USERPROFILE%` canary fails with OS `ERROR_ACCESS_DENIED`.<br>2. Reparse/junction escape rejected before ACL grant & by pinned-handle IO; crash-recovery sweep removes orphaned `wc_sbx_*` profiles/ACEs without corrupting existing DACLs.<br>3. `project_context.rs` excludes `.env`, `.env.local`, `*.pem`, `*.key`, `runner.toml`, `agent.toml`, `.ssh/id_rsa`, `.aws/credentials` AND `vendor`/`dist`/`build`/`.cache`.<br>4. Universal ambient env scrubbing (`OPENAI_API_KEY`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`) verified across `Inherit`, `Isolated`, profile `init_script`, Native Plugin, AND **`webcodex-lsp` supervisor**.<br>5. Cross-crate source-audit test proves zero unclassified raw `Command::spawn`; `require_os_sandbox = true` fails closed on init failure / unsupported OS / old Runner without `sandbox_policy_v1`. |
| **Gate 2: Network Egress Policy Conformance** | 1. Real Windows AppContainer (`DenyAll`) red-team test: child clears proxy env vars and attempts raw TCP connect to BOTH `127.0.0.1` listener AND external IP → **kernel blocked**.<br>2. `OsSandbox` + `Allowlist` + `require_kernel_egress_enforcement = true` → **fails closed**.<br>3. `mcp_gateway_http` (shared `egress_policy` + allowlist + DNS pin + no redirect), `webcodex-browser` (blocks metadata `169.254.169.254`, unlisted hosts, and redirect-to-blocked-host while preserving internal `about:blank` & `allow_loopback`), `egress_proxy` (`403` unlisted, private IP blocked, DNS pinned), and **`transport/polling.rs`** proves `302` redirect is rejected without leaking Runner bearer token. |
| **Gate 3: Cancel / Timeout Cleanup & Resource Limits** | 1. Windows Job Object `ActiveProcessLimit` fork-bomb capped by kernel across sync shell & async job.<br>2. Memory/CPU/UI limits verified via `QueryInformationJobObject`.<br>3. Cancel & timeout tests prove child + grandchild trees fully reaped (`wait_tree_exit == true`, zero live PIDs via `OpenProcess`) AND per-task temp dir deleted; startup sweep cleans simulated crashed temp dir. |
| **Gate 4: Replay Safety, Approval Binding, Secret Leases & Data Egress** | 1. `OutcomeUnknown` never auto-replays across shell, detached job, MCP gateway, and consumed approval.<br>2. Approval red-team matrix: arg tamper, project selector swap, principal swap, `policy_epoch` bump, expired, concurrent double-retry race (strictly 1 executes), self-approval via `Bootstrap` / Admin `ApiToken` / Admin `OAuth2Token` / `X-Forwarded-For` tunnel / MCP tool (all `403 approval_requires_local_operator`), `_wc.approval_id` rejected on read-only tools, CLI top-level `approval_id` works while CLI `_wc` stays rejected, `restricted` deny-only, `authority_auto_authorized` in `action_events.summary_json` with zero forbidden fields.<br>3. Secret Lease red-team matrix: shared `webcodex-environment` DPAPI vault round-trip + tamper fail + protected DACL; cross-target/cross-provider lease rejected (`lease_binding_mismatch`); immediate revocation + Runner `RevokeSecretLease` session retirement + offline-Runner pending revocation + remote missing-ref fail-closed; zero plaintext secrets on wire/SQLite/logs/errors.<br>4. Universal Data Egress red-team matrix: AWS/GitHub/PEM/`wc_pat_` canary in `notes.txt`, `run_shell` stdout, **specialized gateway (`plugin_tool`/`observe_browser`)**, `search_mentions`, and `resources/read` redacted/blocked **BEFORE** persistence & emission; zero raw secret bytes in MCP response, SQLite `workflow_sessions`, `action_events`, or `data_egress_audit`; corpus false-positive test passes; bulk export cap & provider allowlist fail-closed enforced. |

---

## 6. Two-Way Parallel Independent Audits & Delivery Rules

1. **Final Charter Verification Gate**: Cold-context auditor verifies closure of P0-R1, P0-R2, P1-R1..P1-R4, and P2-1..P2-4 in `LAR-PHASE2-CHARTER-v3`.
2. **Per-Workstream Deliverable Rule (`TARGET_ARCHITECTURE` §11.2)**: Every implementation worker (`OpenCode DeepSeek-V4.1-Flash#max` / `#high`) reports scope, `HEAD`, changed files, schema/protocol impact, exact verification commands + pass/fail/ignored counts, uncovered platforms/risks, and rollback steps.
3. **Two-Way Parallel Independent Cold-Context Audits (Wave 4 — after Waves 0–3 pass)**:
   - **Audit Lane A (`OpenCode DeepSeek-V4.1-Flash#max`, cold-context read-only)**: *OS Sandbox, Windows AppContainer/Job Limits, All 13 Spawn Surfaces (incl. LSP/Browser/SSH/Detached), Crash-Safe ACLs, Network Egress, `polling.rs` Redirects & Replay Safety* (Gates 1, 2, 3).
   - **Audit Lane B (`OpenCode DeepSeek-V4.1-Flash#max`, cold-context read-only)**: *Core Contracts, Secret Scanner, Shared DPAPI Vault, SQLite Schema, Secret Leases/Revocation, `LocalOperatorSession` Approver Auth, Approval Binding, Universal Pre-Persistence Data Egress (incl. Specialized Gateways & Direct MCP), Desktop UI & Canonical Docs* (Gate 4 + docs/UI).
4. **Final Verification Commands**:
   - Focused + cross-crate `cargo test --locked --profile dogfood` across all touched crates + full 4-Gate red-team suite;
   - `cargo fmt --all -- --check`;
   - Desktop `npx tsc --noEmit` & `npm test`;
   - `python scripts/check_markdown_links.py` & `git diff --check`.
5. **Stop Conditions**:
   - Wave 0 PoC U-1 failure on this Windows host;
   - Any regression to `0.5.3` compatibility, `WEBCODEX_AUTHORITY_MODE`, OAuth, SSRF, or hard-deny invariants;
   - Any attempt to touch live installs (`D:\WebCodex Desktop`, `%APPDATA%\webcodex`, `%LOCALAPPDATA%\dev.webcodex.desktop`) or execute `git push` without explicit human confirmation.
