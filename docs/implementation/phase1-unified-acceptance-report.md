# Phase 1 Technical Debt Remediation — Unified Acceptance Report (Gate 0–5)

- **Document Role**: Unified Phase 1 delivery, Gate 5 independent security audit closeout, and Gate 0–5 acceptance report per [Phase 1 Technical Debt Remediation Charter](../PHASE1_TECHNICAL_DEBT_REMEDIATION_CHARTER.md) (§8, §8.2, §9).
- **Report Date**: 2026-12-13 (updated 2026-12-31, local project clock, UTC-08:00)
- **Repository / Branch**: `local-agent-runtime` (`main`)
- **Comparison Baseline Commit**: `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`
- **Original Phase 1 Gate 5 Code Anchor**: `0076bb9688af1aa68f6a884d55ec583efb797d66` (`fix(mcp,oauth): remediate Gate 5 independent review findings`)
- **Latest Verified Mainline & Dogfood Anchor**: `4af4e2a04dc2839773c431162031c5cb98ecae81` (2026-12-31; includes native Tailscale Funnel, per-profile confidential-only `reusable` DCR policy closing `R1-P2-3`, upstream `yyjeqhc/webcodex` `main` `e881bd2b` / `v0.5.2+` sync `a68b56ef`, Desktop UX fixes, and 3-way cold-context security audit)
- **Host / Toolchain Environment**: `Microsoft Windows NT 10.0.26300.0` (x64), `rustc 1.99.0 (b940084d7 2026-09-28)`, `cargo 1.99.0 (5f94df478 2026-08-27)`, `Node.js v22.24.0`, `Python 3.12.13`
- **Production Runtime Isolation**: The user's active local WebCodex installation (`D:\WebCodex Desktop`, `%APPDATA%\webcodex`, `%LOCALAPPDATA%\dev.webcodex.desktop`) was not modified, overwritten, or restarted during Phase 1 verification.

---

## 1. Executive Summary & Gate 0–5 Disposition

### 1.1 Final Phase 1 Verdict

| Governance Question (Charter §8.2 & §9) | Verdict | Basis |
|---|---|---|
| **Code Implementation & Automated Regression (Gate 3)** | **PASS** | All 5 workstreams (`LAR-01`–`LAR-05`) implemented on `main` and verified at `0076bb96`: **1,670 passed / 0 failed / 5 ignored** across Rust & Desktop suites, `cargo fmt`, `git diff --check`, and `scripts/check_markdown_links.py` (`missing=0`). |
| **Independent Cold-Context Security & Counter-Example Audit (Gate 5 Code Gate)** | **PASS (0 P0 / 0 P1)** | Initial dual-auditor cold-context audit at `42c1766c` found **0 P0, 2 P1, 7 P2** (`R2-P1-1`, `R2-P1-2` blocked sign-off). All 2 P1s and 5 P2s were remediated and verified by a third cold-context re-auditor (`0 P0, 0 P1`); the 1 doc-anchor P2 introduced in the diff (`NEW-P2-1`) was fixed before committing `0076bb96`. |
| **Live External Environment Integration (Gate 4)** | **PARTIAL / DEFERRED BY OWNER** | Local Context7 STDIO (`@upstash/context7-mcp@4.9.9`) passed live on `0404f30b`; official `github-mcp-server v2.3.0` live read-only PAT smoke passed on `e7dbeba6` (2026-12-15; `RES-04` confirmed); real Google/Gemini Persistent Linking E2E passed live on `47ab5ab4` (2026-12-19; `client_secret_post` + 9/9 proactive `reusable` refreshes across 9+ hours); **native Tailscale Funnel + per-profile confidential-only `reusable` DCR (`R1-P2-3` closed)** passed live `:8443` E2E (`9d380b20`) and live Windows Desktop (`4af4e2a0`) verification with real Google/Gemini reading all 33 local projects (2026-12-31). **`LAR-05` Cloudflare account Named/Quick live E2E was explicitly waived by project owner (2026-12-31)** (superseded for zero-domain fixed-HTTPS Gemini linking by native Tailscale Funnel, with 8/8 automated lifecycle tests + Quick 429 live proof). Public-DNS Context7 Streamable HTTP (host TUN fake-IP `198.18.0.121` blocked fail-closed) and Linux/macOS CI (`aaronley/local-agent-runtime` fork Actions `runs_total=0`) remain **explicitly deferred** by owner. |
| **Overall Phase 1 Status (Charter §9 line 971)** | **SIGNED OFF (PASS WITH OWNER-DEFERRED EXTERNAL ITEMS — 2026-12-31)** | All 5 code workstreams, Gate 5 independent security audits (`0 P0 / 0 P1` at `0076bb96`, `76986d0d`, and `4af4e2a0`), `R1-P2-3` hardening, `RES-04`, live GitHub MCP, and live Google/Gemini via native Tailscale Funnel are closed; `LAR-05` Cloudflare account live E2E is owner-waived; public-DNS Context7 Streamable HTTP and Linux/macOS CI are explicitly deferred by owner; **Project Owner formally signed off Phase 1 on 2026-12-31**. |
| **Cleared to Enter Phase 2? (Charter §8.2 line 898)** | **YES — OWNER SIGNED OFF (2026-12-31)** | Project Owner formally signed off Phase 1 on 2026-12-31 (accepting the 2 explicitly deferred external Gate 4 items); Phase 2 planning and execution are authorized. |

### 1.2 Gate 0–5 Summary Table

| Gate | Requirement Summary | Status | Evidence & Remaining Blockers |
|---|---|---|---|
| **Gate 0** | Baseline & scope verification, zero dirty conflict, no unauthorized live account changes | **PASS** | Baseline `4b7a6226` audited across all 5 workstreams; single-owner sequential commits on `main`; zero unauthorized external account or production mutations. |
| **Gate 1** | Root-cause & protocol evidence before security/schema edits | **PASS (Local) / OPEN (External Live)** | Source/protocol/lifecycle root causes verified for all 5 workstreams (`oauth_http`, `github-mcp-server` upstream CLI contract, Context7 STDIO/HTTP, Runner MCP Gateway diagnostics/SDK, Cloudflare `observe_forwarding` & Quick/Named epochs). Live Gemini wire capture & current-host `github-mcp-server` version capture defer to Gate 4. |
| **Gate 2** | Security design approval (default `rotating`, SSRF/TLS/no-redirect/secret-only HTTP, SDK ADR, Quick/Named epoch invariants) | **PASS** | Default `rotating` preserved; fail-closed HTTPS/TLS/no-redirect/IPv4+IPv6 allowlist/DNS-pinning + env-only secret injection enforced; [E05 SDK ADR](lar-04-stage-e/evidence/E05/sdk-adr.md) documents partial `rmcp` adoption; Quick/Named epoch/origin/owner/generation invariants unchanged. |
| **Gate 3** | Implementation & full automated regression matrix (T0–T2) bound to final code commit | **PASS** | **1,670 passed / 0 failed** on `0076bb96` (see §3). Zero P0/P1 findings remaining. |
| **Gate 4** | Real external host / provider / network integration (T3–T4) | **OWNER-ACCEPTED (CORE LIVE PASS; LAR-05 WAIVED; 2 DEFERRED)** | Context7 STDIO (`0404f30b`), official `github-mcp-server v2.3.0` read-only smoke (`e7dbeba6`, 2026-12-15), real Google/Gemini Persistent Linking E2E (`47ab5ab4`, 2026-12-19, 9/9 proactive `reusable` refreshes), and native Tailscale Funnel live `:8443` E2E + Windows Desktop 33-project Gemini verification (`4af4e2a0`, 2026-12-31) passed live. `LAR-05` Cloudflare account live E2E is owner-waived; public-DNS Context7 Streamable HTTP and Linux/macOS CI remain owner-deferred (see §4). Fake tests are explicitly **not** substituted for Gate 4. |
| **Gate 5** | Cold-context independent security review, traceability, rollback, residual risk ledger, Owner Sign-Off | **PASS (OWNER SIGNED OFF 2026-12-31)** | Independent cold-context reviews completed (`fe831226`, `16552098`, `248011b2`, plus post-merge 3-way audit on `76986d0d` and `#max` audit on `4af4e2a0`); **0 P0 / 0 P1**; commit traceability & rollback verified (§6); **Project Owner formally signed off Phase 1 on 2026-12-31 (§7)**. |

---

## 2. Workstream-by-Workstream Structured Delivery (Charter §8 Items 1–14)

### 2.1 LAR-01 — Gemini OAuth Refresh Token Policy Compatibility

1. **Workstream & Owner**: `LAR-01` (WS-01) — Execution Agent (integrated on `main` under owner step-by-step authorization).
2. **Commits & Tree State**:
   - Baseline: `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`
   - Primary commits: `d1e3c612` (`feat(oauth): support reusable DCR refresh-token policy`), `42c1766c` (`fix(oauth): enforce active user/client checks, audit refresh grants, and close LAR-01 test matrix`), `0076bb96` (`fix(mcp,oauth): remediate Gate 5 independent review findings`)
   - Working tree state: clean at `0076bb96` (plus this docs-only acceptance report commit).
3. **Goal, In-Scope, Out-of-Scope**:
   - *Goal*: Support explicit opt-in `reusable` refresh-token policy for DCR clients (targeting Gemini Persistent Linking compatibility) while keeping `rotating` as the immutable default for all legacy, manual, and non-opt-in clients.
   - *Out-of-Scope*: Global disablement of refresh rotation, unlimited token lifetime, reading/exporting real user tokens, or changing Quick epoch / Origin / Scope / Project Grant authority boundaries.
4. **Baseline Implementation & Source Evidence**:
   - Prior to `d1e3c612`, `oauth_http::token` unconditionally rotated every refresh token and revoked the old hash; `unbound_grant_subject_is_active` did not exist for private-listener OAuth exchanges/refreshes (`crates/webcodex-store/src/oauth.rs`), and `reuse_oauth_refresh_token` lacked structured `oauth_audit` logging and RFC 8707 resource-narrowing parity.
5. **Repro Steps, Request/Response Stages & Root Cause**:
   - Hosts implementing Persistent Linking that retain a single refresh token across repeated/concurrent `POST /oauth/token` (`grant_type=refresh_token`) calls failed with `invalid_grant` on the second refresh under mandatory rotation.
   - Additionally, audit during `42c1766c` revealed that private-listener OAuth exchange/refresh did not atomically verify `oauth_clients.revoked_at IS NULL` and active user (`disabled = 0 AND disabled_at IS NULL`) inside the SQLite `IMMEDIATE` writer transaction.
   - Gate 5 audit (`R1-P2-1`, `R1-P2-4`) caught two further edge defects: HTTP 500 on valid RFC 8707 `resource` narrowing of a resource-less reusable grant, and SQL active-user predicates omitting `disabled_at IS NULL`.
6. **Design Decisions, Alternatives & Rejected Approaches**:
   - *Chosen*: Explicit `RefreshTokenPolicy::{Rotating, Reusable}` enum persisted inside `oauth_clients.dynamic_registration` JSON (`#[serde(default)]` -> `Rotating`), configured only via Server-side `WEBCODEX_OAUTH2_DCR_REFRESH_TOKEN_POLICY=reusable` (default `rotating`); DCR clients cannot self-escalate via `/oauth/register`; `reusable` enforces both idle TTL and a hard 365-day absolute lifetime cap (`DCR_REFRESH_TOKEN_ABSOLUTE_TTL_SECS`) anchored to immutable `created_at`; concurrent refreshes serialize cleanly inside SQLite `TransactionBehavior::Immediate` (`PRAGMA busy_timeout = 5000`); structured secret-free tracing events emitted under `target: "webcodex::oauth_audit"`.
   - *Rejected*: Globally disabling refresh rotation; accepting a client-supplied policy parameter in `/oauth/register`; extending absolute refresh lifetime indefinitely; mutating `created_at` on reuse.
7. **Modified Files & Rationale**:
   - `src/config.rs`, `src/lib.rs`, `src/oauth_http/registration.rs`, `src/oauth_http/token.rs`: Server opt-in policy config, branch selection on persisted client policy, structured `webcodex::oauth_audit` tracing.
   - `crates/webcodex-store/src/models.rs`, `crates/webcodex-store/src/oauth.rs`, `crates/webcodex-store/src/public_ingress.rs`, `crates/webcodex-store/src/lib.rs`: Persisted `RefreshTokenPolicy`, atomic `reuse_oauth_refresh_token`, atomic active client/user (`disabled = 0 AND disabled_at IS NULL`) enforcement across private and public listeners, RFC 8707 resource-narrowing parity for resource-less grants.
   - `crates/webcodex-store/src/db_tests.rs`, `crates/webcodex-store/src/public_ingress_tests.rs`, `crates/webcodex-store/src/public_ingress_tests/registration.rs`, `src/oauth_http/tests/registration.rs`, `src/oauth_http/tests/token.rs`, `src/oauth_http/tests/scopes.rs`, `src/cloudflare_ingress/tests/lifecycle.rs`, `src/mcp_tests/file_import.rs`: Full Charter §4.1 test matrix items 1–13 plus Gate 5 regression tests.
   - `docs/DEPLOYMENT.md`, `docs/DEPLOYMENT.zh-CN.md`, `docs/MCP.md`, `docs/MCP.zh-CN.md`: Documented `WEBCODEX_OAUTH2_DCR_REFRESH_TOKEN_POLICY` default (`rotating`), opt-in (`reusable`), and operational bounds.
8. **Schema / Protocol / Data Migration Impact**:
   - Backward-compatible additive JSON field `refresh_token_policy` inside existing `oauth_clients.dynamic_registration` TEXT column (`#[serde(default)]` deserializes missing field as `RefreshTokenPolicy::Rotating`). No destructive SQLite schema rewrite; verified against legacy SQLite rows without `refresh_token_policy` (`legacy_dynamic_registration_row_in_sqlite_defaults_to_rotating_and_cannot_reuse`).
9. **Automated Test Evidence (at `0076bb96`)**:
   - `cargo test --locked --profile dogfood -p webcodex-store`: exit `0`, **340 passed / 0 failed / 4 ignored** (covers legacy SQLite migration, `disabled_at IS NOT NULL` revocation, atomic unbound active user/client checks, concurrent SQLite connections).
   - `cargo test --locked --profile dogfood -p webcodex --lib -- oauth_http`: exit `0`, **238 passed / 0 failed / 0 ignored** (covers Charter §4.1 items 1–13, restart policy persistence, response-loss retry, wrong client auth, scope/resource/issuer/subject invariants, RFC 8707 resource narrowing on resource-less reusable grants, zero plaintext token persistence).
   - `cargo test --locked --profile dogfood -p webcodex --lib -- public_ingress_auth`: exit `0`, **6 passed / 0 failed / 0 ignored**.
   - `cargo test --locked --profile dogfood -p webcodex --lib -- cloudflare_ingress`: exit `0`, **22 passed / 0 failed / 0 ignored** (includes `reusable_dcr_survives_named_restart_and_invalidates_on_quick_epoch_rotation`).
10. **Real External Environment Acceptance**:
    - **PASS (verified 2026-12-19 on `47ab5ab4`, isolated `webcodex-server` + `webcodex-runner` behind Tailscale Funnel `https://desktop-iqr8edg.tailcf7ccf.ts.net` -> `http://127.0.0.1:8767`, zero production impact)**:
      - Public HTTPS pre-flight confirmed `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` (`registration_endpoint` + `S256`), unauth `/mcp` `401`, live DCR + PKCE + MCP `tools/list` (30 tools), and 2 sequential + 3 concurrent `reusable` refreshes (`5/5` HTTP `200`, refresh token unchanged, `5` sanitized `webcodex::oauth_audit` `outcome="reused"` events).
      - Real Google/Gemini web UI connected via DCR (`client_name = "Google"`, `oauth-redirect*.googleusercontent.com` redirect URIs), persisting **`token_endpoint_auth_method = "client_secret_post"`** (confirming Google/Gemini is a **confidential** DCR client for `R1-P2-3`), `refresh = true`, and `refresh_token_policy = "reusable"`, and executed live MCP tool calls against the isolated `sample-project`.
      - Protocol behavior & sustained refresh reuse: confirmed Google refreshes proactively based on `expires_in` (prematurely expiring a 3600s token in SQLite returned `401` / `TOOL_AUTHORIZATION_STATUS_NOT_SET` without reactive refresh); under `WEBCODEX_OAUTH2_ACCESS_TOKEN_TTL_SECS=60` + `WEBCODEX_OAUTH2_DCR_REFRESH_TOKEN_POLICY=reusable`, real Google executed **9 consecutive proactive `grant_type=refresh_token` renewals across 9+ hours** (`2026-12-19T02:13:11Z`–`11:25:54Z`, including 8-second back-to-back pairs), **9/9 completed / 0 rejected**, all emitting `webcodex::oauth_audit` `policy="reusable" public_ingress=false outcome="reused"`.
      - Security & cleanup: `0` sensitive token hits across all 8 captured log files (`18,011,934` bytes, `clean=true`); isolated Server/Runner stopped cleanly (`0` orphans) and temp directory removed on 2026-12-24.
11. **Security Impact, Residual Risks & Stop Conditions**:
    - Default `rotating`, PKCE S256, token SHA-256 hashing, Quick epoch invalidation, and zero-plaintext logging/DB storage are preserved.
    - Residual P2 notes tracked in §5.3: `R1-P2-2` (direct store-layer policy recheck inside `reuse_oauth_refresh_token`), `R1-P2-3` (Gate 4 confirmed Google/Gemini uses `client_secret_post`, so restricting `reusable` to confidential DCR clients is now empirically safe as a hardening follow-up), and pre-lookup `oauth_audit` / rate-anomaly telemetry.
    - Stop conditions: No stop condition triggered during implementation or live Gemini verification.
12. **Rollback Plan**:
    - Config-level immediate rollback: unset `WEBCODEX_OAUTH2_DCR_REFRESH_TOKEN_POLICY` (returns all new DCR clients to `rotating`; existing `reusable` clients can be revoked individually).
    - Source rollback: revert `0076bb96` (OAuth hunks), `42c1766c`, `d1e3c612`, or reset to baseline `4b7a6226`.
13. **Independent Review Result**:
    - Reviewer 1 (`fe831226`, at `42c1766c`): `PASS_WITH_P2_NOTES` (0 P0, 0 P1).
    - Reviewer 3 (`248011b2`, re-audit of `0076bb96`): confirmed `R1-P2-1` and `R1-P2-4` **CLOSED** (`0 P0, 0 P1`).
14. **Acceptance Status**: **Code, Automated Matrix (13/13) & Real Google/Gemini Persistent Linking Gate 4 E2E PASS (2026-12-19 on `47ab5ab4`).**

---

### 2.2 LAR-02 — GitHub MCP Provider Configuration & Connection Alignment

1. **Workstream & Owner**: `LAR-02` (WS-03) — Execution Agent.
2. **Commits & Tree State**:
   - Baseline: `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`
   - Primary commits: `8b74dc94` (`docs(runner): align GitHub MCP Server stdio and PAT examples with upstream`), `0076bb96` (docs/tool-contract cleanup).
   - Working tree state: clean at `0076bb96`.
3. **Goal, In-Scope, Out-of-Scope**:
   - *Goal*: Align Runner MCP provider documentation, example configuration, and fake-provider tests with the official `github-mcp-server` native binary startup contract (`args = ["stdio"]`, `GITHUB_PERSONAL_ACCESS_TOKEN` via `env_from_env`, optional `--read-only` / `--tools=get_me`), without placing plaintext PATs in `runner.toml` or CLI arguments.
   - *Out-of-Scope*: Widening PAT scopes, enabling inherited shell env vars, or changing Runner `env_clear()` isolation.
4. **Baseline Implementation & Source Evidence**:
   - Baseline `docs/RUNNER.md` and `docs/RUNNER.zh-CN.md` used `args = []` and `GITHUB_TOKEN`, contradicting upstream `github-mcp-server` (`stdio` subcommand and `GITHUB_PERSONAL_ACCESS_TOKEN`), while `webcodex-runner` already supported arbitrary `args` and explicit `env_from_env` mapping.
5. **Repro Steps, Request/Response Stages & Root Cause**:
   - Launching official `github-mcp-server` without `args = ["stdio"]` or without `GITHUB_PERSONAL_ACCESS_TOKEN` explicitly mapped through `env_from_env` (because Runner executes `command.env_clear()`) fails before or during startup/authentication.
6. **Design Decisions, Alternatives & Rejected Approaches**:
   - *Chosen*: Preserve existing strict `runner.toml` schema and `env_clear()` isolation; update EN/ZH docs (`docs/RUNNER.md`, `docs/RUNNER.zh-CN.md`) and unit/fake-provider tests to verify `args = ["stdio", "--read-only"]` and `GITHUB_PERSONAL_ACCESS_TOKEN` mapping and fail-before-spawn behavior when the source env var is missing.
   - *Rejected*: Inheriting host environment variables implicitly; accepting plaintext PATs in `runner.toml`; adding GitHub-specific special-case logic inside the generic MCP Gateway.
7. **Modified Files & Rationale**:
   - `docs/RUNNER.md`, `docs/RUNNER.zh-CN.md`: Aligned GitHub MCP Server example (`args = ["stdio"]`, `GITHUB_PERSONAL_ACCESS_TOKEN`, `--read-only`, `--tools=get_me`).
   - `crates/webcodex-runner/src/webcodex_runner/config.rs`, `fake_mcp_gateway.rs`, `mcp_gateway_tests.rs`, `main_tests/registration.rs`, `main_tests/runner_config.rs`: Added `github_mcp_stdio_subcommand_and_read_only_flag_are_forwarded` and `missing_github_pat_source_fails_before_provider_spawn`.
8. **Schema / Protocol / Data Migration Impact**:
   - Zero breaking schema or wire changes; existing `[mcp.providers]` config already expresses the full official `github-mcp-server` STDIO contract.
9. **Automated Test Evidence (at `0076bb96`)**:
   - `cargo test --locked --profile dogfood -p webcodex-runner -- mcp_gateway`: exit `0`, **105 passed / 0 failed / 1 ignored** (includes `github_mcp_stdio_subcommand_and_read_only_flag_are_forwarded`, `missing_github_pat_source_fails_before_provider_spawn`, `embedded_text_and_blob_resources_are_preserved_and_capability_gated`).
   - `scripts/check_markdown_links.py`: exit `0`, `missing=0`.
10. **Real External Environment Acceptance**:
    - **PASS (verified 2026-12-15 on `e7dbeba6`, `dirty=false`)**:
      - Official `github-mcp-server v2.3.0` (`commit c6b62954c062b3ad779f4e208716e09cb4a723e0`, Windows x64 archive SHA-256 `15b65817…` matched official `github-mcp-server_2.3.0_checksums.txt`, binary SHA-256 `69f1ad36…`) ran through an isolated ephemeral `webcodex-server` + `webcodex-runner` (`e7dbeba6`) over loopback MCP (`POST /mcp`, negotiated protocol `2025-11-25`) without touching production (`D:\WebCodex Desktop`).
      - Passive `mcp_tool(action="status", server="github")` progressed cleanly from `never_started`/`configured` (pre-spawn) to `healthy`/`ready` (`process_alive=true`, `transport_connected=true`, `protocol_initialized=true`, `tools_discovered=true`, `connection_generation=1`, `last_successful_call_generation=1`) with zero raw stderr or credential leakage across server/runner logs.
      - Live read-only calls succeeded for `args = ["stdio", "--read-only", "--tools=get_me,get_file_contents"]` (`get_me` authenticated `login="aaronley"`, `id=24475451`; `get_file_contents` read `github/github-mcp-server/README.md` as `EmbeddedResource`, `132,237` UTF-8 bytes, SHA-256 `f926c6a7…`) and strict `args = ["stdio", "--read-only", "--tools=get_me"]` (`get_me` passed; `get_file_contents` absent and rejected with `tool_not_found`). All temporary processes stopped cleanly (`0` orphans) and temp artifacts were deleted.
      - Historical Stage D PAT rotation (`RES-04`) confirmed by project owner on 2026-12-15.
11. **Security Impact, Residual Risks & Stop Conditions**:
    - PAT values never appear in `runner.toml`, CLI args, Git diff, logs, or model responses (zero hits in log/output scan on `e7dbeba6`). `env_clear()` isolation intact.
    - Historical Stage D PAT rotation (`RES-04`) confirmed closed by project owner (2026-12-15).
12. **Rollback Plan**:
    - Revert commit `8b74dc94` (docs + fake-provider test updates).
13. **Independent Review Result**:
    - Reviewer 2 (`16552098`, at `42c1766c`): Explicitly verified EN/ZH doc alignment and matching fake-provider tests; flagged Gate 4 live binary version & latest-HEAD live smoke as open external boundaries (closed 2026-12-15 on `e7dbeba6`).
14. **Acceptance Status**: **Code, Docs, Automated Tests & Live Official `github-mcp-server v2.3.0` Gate 4 Smoke PASS (2026-12-15 on `e7dbeba6`).**

---

### 2.3 LAR-03 — Context7 MCP Provider & Native Streamable HTTP Transport

1. **Workstream & Owner**: `LAR-03` (WS-04) — Execution Agent.
2. **Commits & Tree State**:
   - Baseline: `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`
   - Primary commits: `0404f30b` (`feat(runner): add native Streamable HTTP MCP provider transport (LAR-03)`), `0076bb96` (`fix(mcp,oauth): remediate Gate 5 independent review findings`).
   - Working tree state: clean at `0076bb96`.
3. **Goal, In-Scope, Out-of-Scope**:
   - *Goal*: Support both local STDIO (`@upstash/context7-mcp`) and native remote Streamable HTTP (`transport = "streamable_http"`) MCP providers under strict fail-closed network, TLS, SSRF/DNS-pinning, no-redirect, secret-only header injection, and `OutcomeUnknown` no-replay contracts.
   - *Out-of-Scope*: Allowing URLs in `executable`, plaintext secrets in `runner.toml`, HTTP redirects, private-network/loopback targets, automatic fetching of provider-returned `resource_link` URIs, or altering `ToolRuntime` authorization semantics.
4. **Baseline Implementation & Source Evidence**:
   - Baseline Runner supported only local STDIO child processes with no `transport`, `url`, `bearer_token_env`, or `headers_from_env` fields; `docs/MCP.md` and `docs/MCP.zh-CN.md` explicitly recorded native Streamable HTTP as unsupported.
5. **Repro Steps, Request/Response Stages & Root Cause**:
   - Remote Context7 (`https://mcp.context7.com/mcp`) could not be configured natively in `runner.toml` without external `mcp-remote` STDIO adapters.
   - Live STDIO repro on `0404f30b` using `@upstash/context7-mcp@4.9.9` succeeded end-to-end (`initialize` -> `tools/list` -> `resolve-library-id` -> `query-docs` on `/tokio-rs/tokio`).
   - Live HTTP repro on this Windows host resolved `mcp.context7.com` to TUN fake-IP `198.18.0.237` (RFC 2544 `198.18.0.0/15`), which the SSRF guard intentionally blocked fail-closed with `provider_endpoint_blocked`.
   - Gate 5 audit (`R2-P1-1`, `R2-P1-2`, `R2-P2-1`, `R2-P2-2`, `R2-P2-3`) identified Tokio runtime-in-runtime teardown panic during shutdown/reload, spawn-stage DNS timeout diagnostic validation rejection, incomplete IPv6 denylist, hung `getaddrinfo` blocking `Runtime::drop`, and doc/ToolSpec drift — **all remediated and verified in `0076bb96`**.
6. **Design Decisions, Alternatives & Rejected Approaches**:
   - *Chosen*: Explicit `McpGatewayTransportKind::{Stdio, StreamableHttp}` enum; dedicated `mcp_gateway_http.rs` adapter bridging `reqwest 0.12.28` (`rustls` + WebPKI roots, `.no_proxy()`, `.redirect(Policy::none())`, `.retry(reqwest::retry::never())`, `.https_only(true)`, `resolve_to_addrs` pinned public IPv4/IPv6 allowlist) into existing `rmcp::ClientConfig` protocol layer; secret headers resolved solely from Runner process env vars (`bearer_token_env`, `headers_from_env`) with `SENSITIVE_ENV_KEYS` and reserved HTTP transport headers blocked; bounded JSON & SSE parser; `Mcp-Session-Id` tracking + best-effort `DELETE` on retirement offloaded safely from outer Tokio contexts; independent rolling-wire capability `mcp_gateway_remote_diagnostics`.
   - *Rejected*: Placing URLs in `executable`; adopting full `rmcp` HTTP transport feature without WebCodex's SSRF/DNS-pinning/no-redirect/bounded-SSE/no-replay controls; allowing plaintext tokens in `runner.toml`; weakening SSRF blocking for RFC 2544 fake-IPs.
7. **Modified Files & Rationale**:
   - `crates/webcodex-core/src/mcp_gateway.rs`, `crates/webcodex-core/src/runner_protocol.rs`, `crates/webcodex-runner-config/src/lib.rs`, `crates/webcodex-runner/src/webcodex_runner/transport/registration.rs`, `src/mcp_gateway.rs`: `McpGatewayTransportKind`, rolling-wire `mcp_gateway_remote_diagnostics` capability, `validate_provider_diagnostics` remote-HTTP rules (including `spawn` + `provider_timeout`), updated `mcp_tool` `ToolSpec`.
   - `crates/webcodex-runner/Cargo.toml`, `Cargo.lock`: `reqwest 0.12.28` is declared at `crates/webcodex-runner/Cargo.toml:32` with `default-features = false` and features `["blocking", "json", "rustls-tls", "system-proxy"]` (`rustls-tls` enables WebPKI roots; `stream` is enabled transitively through workspace feature unification), plus `rustls` and `rcgen` test TLS fixtures. (Factual correction 2026-12-15: an earlier draft listed `rustls-tls-webpki-roots` and `stream` as declared features and implied `reqwest` was added in this workstream; the `reqwest` declaration predates `0404f30b`, which only added the `rcgen` dev-dependency. See [RES-03 audit & SDK ADR addendum](phase1-res03-supply-chain-and-sdk-adr.md).)
   - `crates/webcodex-runner/src/webcodex_runner/config.rs`, `mcp_gateway.rs`, `mcp_gateway_http.rs`: Config validation, Streamable HTTP client/SSE transport, IPv4/IPv6 public allowlist, DNS pinning, secret header injection, Tokio-safe `close_best_effort_and_shutdown`, `shutdown_background()` on DNS-timeout exits.
   - `crates/webcodex-runner/src/webcodex_runner/mcp_gateway_http_tests.rs`, `mcp_gateway_tests.rs`, `main_tests/config_reload.rs`, `main_tests/registration.rs`, `main_tests/runner_config.rs`: Local HTTPS/TLS, redirect blocking, SSRF/DNS-pinning, IPv6 allowlist, secret non-leakage, SSE/JSON pagination, `OutcomeUnknown` no-replay, peer isolation, and Tokio `block_on` reload/shutdown regression tests.
   - `docs/RUNNER.md`, `docs/RUNNER.zh-CN.md`, `docs/MCP.md`, `docs/MCP.zh-CN.md`: Aligned EN/ZH Streamable HTTP configuration, security bounds, and section anchors.
8. **Schema / Protocol / Data Migration Impact**:
   - Additive Runner config fields (`transport`, `url`, `bearer_token_env`, `headers_from_env`) with `transport` defaulting to `"stdio"`.
   - Additive wire capability `mcp_gateway_remote_diagnostics` (`v2_baseline = false`, `skip_serializing_if = "is_false"`), keeping older Servers and STDIO-only Runners wire-compatible.
9. **Automated Test Evidence (at `0076bb96`)**:
   - `cargo test --locked --profile dogfood -p webcodex-core -- mcp_gateway`: exit `0`, **19 passed / 0 failed / 0 ignored** (includes `remote_http_spawn_timeout_diagnostics_validate_while_stdio_spawn_timeout_stays_rejected`).
   - `cargo test --locked --profile dogfood -p webcodex-runner-config`: exit `0`, **28 passed / 0 failed / 0 ignored**.
   - `cargo test --locked --profile dogfood -p webcodex-runner-registry -- mcp_gateway`: exit `0`, **21 passed / 0 failed / 0 ignored**.
   - `cargo test --locked --profile dogfood -p webcodex-runner -- mcp_gateway`: exit `0`, **105 passed / 0 failed / 1 ignored** (`live_context7_stdio_and_streamable_http_acceptance`).
   - `cargo test --locked --profile dogfood -p webcodex --lib -- mcp_gateway`: exit `0`, **19 passed / 0 failed / 0 ignored**.
10. **Real External Environment Acceptance**:
    - **Context7 STDIO (PASS on `0404f30b`)**: Verified real `@upstash/context7-mcp@4.9.9` via `npx` with isolated `npm_config_cache` (`initialize` -> `tools/list` -> `resolve-library-id` -> `query-docs` returning real Tokio docs).
    - **Context7 Native Streamable HTTP (BLOCKED / OPEN on this host)**: `https://mcp.context7.com/mcp` failed closed with `provider_endpoint_blocked` because the host's local TUN DNS returned RFC 2544 fake-IP `198.18.0.237`. Live public-DNS Streamable HTTP verification from a non-fake-IP network remains an open Gate 4 check.
11. **Security Impact, Residual Risks & Stop Conditions**:
    - Fail-closed HTTPS, `rustls` WebPKI TLS, `.no_proxy()`, `.redirect(Policy::none())`, `.retry(reqwest::retry::never())`, `.https_only(true)`, IPv4+IPv6 public allowlist, DNS pinning, env-only secret headers, bounded SSE/JSON, and `OutcomeUnknown` no-replay all verified.
    - Residual P2 notes tracked in §5.3: mid-SSE server-initiated `ping` serialization (times out safely to `OutcomeUnknown`); `reqwest 0.12.28` + `rmcp 3.12.1` release supply-chain advisory check.
12. **Rollback Plan**:
    - Config rollback: remove `transport = "streamable_http"` entries from `runner.toml` (STDIO path unaffected).
    - Source rollback: revert `0076bb96` (MCP hunks) and `0404f30b`.
13. **Independent Review Result**:
    - Reviewer 2 (`16552098`, at `42c1766c`): `FAIL_P0_P1` (`R2-P1-1`, `R2-P1-2`, `R2-P2-1`, `R2-P2-2`, `R2-P2-3`).
    - Reviewer 3 (`248011b2`, re-audit of `0076bb96`): confirmed `R2-P1-1`, `R2-P1-2`, `R2-P2-1`, `R2-P2-2` **CLOSED** (`0 P0, 0 P1`); `NEW-P2-1` doc anchor defect fixed before committing `0076bb96`.
14. **Acceptance Status**: **Code, Automated Tests & Local STDIO PASS; External Gate 4 OPEN (public-DNS native Streamable HTTP against live Context7 pending).**

---

### 2.4 LAR-04 — MCP Provider Lifecycle Diagnostics, Protocol Compatibility & SDK Governance

1. **Workstream & Owner**: `LAR-04` (WS-05) — Stage D/E Remediation Team + Phase 1 Integration Agent.
2. **Commits & Tree State**:
   - Baseline: `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`
   - Primary commits: `3160d547` (`feat(mcp): add persistent provider gateway`), `4adc2b4a`, `9333d63e`, `3d665f46` (E04 lifecycle diagnostics), `9f88917e` (E05 authority & protocol governance + [sdk-adr.md](lar-04-stage-e/evidence/E05/sdk-adr.md)), `0404f30b` (remote HTTP diagnostic extension), `0076bb96` (Tokio-safe teardown & remote spawn-timeout validation).
   - Working tree state: clean at `0076bb96`.
3. **Goal, In-Scope, Out-of-Scope**:
   - *Goal*: Provide passive, generation-fenced, staged provider diagnostics (`Configured` / `Spawning` / `Spawned` / `Initializing` / `Initialized` / `Listing` / `Ready` / `Calling` / `Failed` / `Retired`) with independent lifecycle facts (`process_alive`, `transport_connected`, `protocol_initialized`, `tools_discovered`, `connection_generation`, `negotiated_protocol_version`, `last_successful_call_unix_ms`, `last_successful_call_generation`, `failure_stage`, bounded `error_code`), bounded/non-leaking stderr handling, protocol version negotiation (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`), `tools/list` pagination, SDK ADR decision, and strict preservation of `ToolRuntime` authority boundaries.
   - *Out-of-Scope*: Exposing raw provider stderr to models, turning `status` into active health probing/reconnection, adding a second authorization mechanism, or exposing arbitrary `resources/*`/`prompts/*` proxying.
4. **Baseline Implementation & Source Evidence**:
   - Baseline gateway had fixed `2025-06-18`, no `nextCursor` pagination, discarded stderr with no staged diagnostic model, and coarse `healthy` boolean only.
5. **Repro Steps, Request/Response Stages & Root Cause**:
   - Operators and models could not distinguish executable/env setup failure from initialize mismatch, tool-list failure, idle process exit, or post-dispatch `OutcomeUnknown`; `stderr` was unmonitored and opaque.
   - Stage E (`E00`–`E05`) + Gate 5 (`R2-P1-1`, `R2-P1-2`) systematically closed diagnostic consistency, stderr isolation, generation fencing, Server-first rolling compatibility, and Tokio teardown safety.
6. **Design Decisions, Alternatives & Rejected Approaches**:
   - *Chosen*: Partial adoption of `rmcp 3.12.1` (`features = ["client"]`, `default-features = false`, Apache-2.0) for protocol types/correlation while retaining WebCodex's `ManagedChild` process-tree ownership and custom bounded STDIO/HTTP adapters ([E05 SDK ADR](lar-04-stage-e/evidence/E05/sdk-adr.md)); passive-only `status` with `implicit_ping = 0`; stderr drained with fixed 4 KiB buffer without retaining text and stripped on wire (`discard_legacy_stderr_tail`); rolling capabilities (`mcp_gateway_provider_diagnostics`, `mcp_gateway_remote_diagnostics`, `mcp_gateway_embedded_resources`, `mcp_gateway_resource_links`).
   - *Rejected*: Full custom JSON-RPC reimplementation; full `rmcp` transport takeover (would weaken `ManagedChild`, deadline, SSRF, and no-replay contracts); exposing raw/redacted stderr strings to model context.
7. **Modified Files & Rationale**:
   - `crates/webcodex-core/src/mcp_gateway.rs`, `crates/webcodex-core/src/runner_protocol.rs`, `crates/webcodex-runner-registry/src/...`, `crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs`, `src/mcp_gateway.rs`, `docs/MCP.md`, `docs/MCP.zh-CN.md`, `docs/RUNNER.md`, `docs/RUNNER.zh-CN.md`, plus Stage E archive under `docs/implementation/lar-04-stage-e/`.
8. **Schema / Protocol / Data Migration Impact**:
   - Server-first rolling upgrade contract verified in [E05-INTEGRATION-result.md](lar-04-stage-e/E05-INTEGRATION-result.md) (`New Server + Old Runner` and `New Server + New Runner` 100/100 PASS; `Old Server + New Runner` unsupported); extended in `0404f30b` with independent `mcp_gateway_remote_diagnostics` capability bit.
9. **Automated Test Evidence (at `0076bb96`)**:
   - `webcodex-core -- mcp_gateway`: **19 passed / 0 failed**.
   - `webcodex-runner-registry -- mcp_gateway`: **21 passed / 0 failed**.
   - `webcodex-runner -- mcp_gateway`: **105 passed / 0 failed / 1 ignored** (all 18 Charter §4.4 failure/lifecycle/pagination/bounds/concurrency/replacement/stderr-non-leak/passive-status tests plus Tokio shutdown/reload tests).
   - `webcodex --lib -- mcp_gateway`: **19 passed / 0 failed**.
   - Historical Stage E offline clean build & 204-test integration matrix preserved in [E05-INTEGRATION-result.md](lar-04-stage-e/E05-INTEGRATION-result.md) (at `9f88917e`).
10. **Real External Environment Acceptance**:
    - **PARTIAL / OPEN**: Fake-provider coverage is 100% passing at `0076bb96`. Live Context7 STDIO passed on `0404f30b`; historical Stage D live GitHub/Context7 probes ran at `3160d547`. Cross-platform (Linux/macOS) verification and latest-HEAD real provider diagnostic confirmation remain open Gate 4 items.
11. **Security Impact, Residual Risks & Stop Conditions**:
    - Raw stderr never enters wire or model context; `status`/`list`/`describe` never grant `tools/call` authority; stale `provider_instance_id` and `runner_instance_id` fail closed; `OutcomeUnknown` never auto-replays.
    - Residual risk: [E05 SDK ADR](lar-04-stage-e/evidence/E05/sdk-adr.md) predates `0404f30b`'s native Streamable HTTP transport and explicitly leaves upstream security advisory / license / supply-chain review for `rmcp 3.12.1` (+ `reqwest 0.12.28`) as a pre-release gate.
12. **Rollback Plan**:
    - Server-first rollback rule: do not downgrade Server while running newer Runner; revert to baseline `4b7a6226` as a coordinated Server+Runner pair if full LAR-04 rollback is needed, or revert `0076bb96` / `0404f30b` incrementally.
13. **Independent Review Result**:
    - Stage E E05 independent review (`E05-INTEGRATION-result.md`): PASS for scoped Server-first STDIO contract.
    - Gate 5 Reviewer 2 (`16552098`) + Reviewer 3 (`248011b2`): confirmed all P0/P1 findings (`R2-P1-1`, `R2-P1-2`) and doc/contract issues (`R2-P2-3`, `NEW-P2-1`) **CLOSED** at `0076bb96`.
14. **Acceptance Status**: **Code, Diagnostics, Protocol Matrix & Gate 5 Security Audit PASS; External Gate 4 & Pre-Release Supply-Chain Review OPEN.**

---

### 2.5 LAR-05 — Cloudflare Quick / Named Long-Lived Connection & Recovery

1. **Workstream & Owner**: `LAR-05` (WS-02) — Execution Agent.
2. **Commits & Tree State**:
   - Baseline: `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`
   - Primary commits: `09835624` (`feat(cloudflare): clarify Quick/Named lifecycle recovery and harden ingress tests (LAR-05)`), `42c1766c` (reusable DCR + Named/Quick epoch lifecycle test), `0076bb96` (`disabled_at IS NULL` SQL alignment in `public_ingress.rs`).
   - Working tree state: clean at `0076bb96`.
3. **Goal, In-Scope, Out-of-Scope**:
   - *Goal*: Preserve all Public Ingress `Origin` / `Owner` / `Epoch` / `Generation` security invariants while fixing transient disconnect recovery stalls, covering all 8 Charter §4.5 lifecycle scenarios with deterministic cross-platform tests, and clarifying Named (recommended for long-lived connections) vs. Quick (short-term dev/trial/diagnostics) guidance across Desktop UI, CLI, and EN/ZH docs.
   - *Out-of-Scope*: Preserving Quick epochs across Stop/Crash/New Attempt, relaxing Host/Origin/Generation checks, or replaying unconfirmed tool calls after disconnect.
4. **Baseline Implementation & Source Evidence**:
   - `src/cloudflare_ingress.rs` (`Attempt::observe_forwarding`) skipped re-arming `discovery_check_in_flight` / scheduling a fresh discovery probe after transient `forwarding: true -> false -> true` transitions unless a separate event triggered it, causing Quick/Named sessions to remain stuck in `cloudflare_discovery_pending` after transient disconnect recovery.
   - `src/cloudflare_ingress/tests.rs` was previously Unix-only (`#[cfg(unix)]`), leaving Windows builds without automated Cloudflare lifecycle coverage.
5. **Repro Steps, Request/Response Stages & Root Cause**:
   - During an active Tunnel generation, transient `cloudflared` disconnection (`forwarding=false`) clears verified discovery state; upon reconnection (`forwarding=true`) within the same generation, `observe_forwarding` needed to clear `discovery_checked_at` and re-verify discovery without rotating `auth_epoch` or recreating Jobs.
6. **Design Decisions, Alternatives & Rejected Approaches**:
   - *Chosen*: Minimal root-cause fix in `Attempt::observe_forwarding` (reset `discovery_checked_at = None` on `forwarding` drop/recovery so bounded single-flight discovery probe re-runs without touching `auth_epoch` or grants); enabled `src/cloudflare_ingress/tests.rs` cross-platform on Windows and added `src/cloudflare_ingress/tests/lifecycle.rs` covering all 8 Charter §4.5 scenarios; updated Desktop UI (`CloudflareConnectionCard.tsx`, `ConnectionEditor.tsx`, `GeminiConnections.tsx`, 7-locale `connections-tools.ts`), CLI (`crates/webcodex-cli/src/environment/cloudflare.rs`), and EN/ZH docs (`docs/CLOUDFLARE_CONNECTIONS.md`, `docs/MCP.md`, `docs/MCP.zh-CN.md`).
   - *Rejected*: Skipping discovery re-verification after disconnect; keeping Quick epoch alive across Stop/Crash; introducing automatic tool-call replay after disconnect.
7. **Modified Files & Rationale**:
   - `src/cloudflare_ingress.rs`: Fixed `observe_forwarding` transient disconnect/recovery discovery recheck without epoch rotation.
   - `src/cloudflare_ingress/tests.rs`, `src/cloudflare_ingress/tests/lifecycle.rs`, `src/cloudflare_ingress/tests/registration.rs`: Cross-platform test enablement + all 8 Charter §4.5 scenarios (Named restart preservation, Named origin/owner/incarnation invalidation, Quick transient disconnect recovery, Quick stop/crash invalidation, stale callback fencing, `OutcomeUnknown` no-replay, reusable DCR across Named restart & Quick epoch rotation).
   - `crates/webcodex-store/src/public_ingress.rs`: Aligned SQL active-user predicates with `disabled_at IS NULL` (`0076bb96`).
   - `crates/webcodex-cli/src/environment/cloudflare.rs`, `crates/webcodex-cli/src/environment/cloudflare/tests.rs`: Human-readable Named vs Quick guidance while preserving `--json` machine contracts.
   - `apps/desktop/src/features/connection/CloudflareConnectionCard.tsx`, `ConnectionEditor.tsx`, `GeminiConnections.tsx`, `CloudflareConnections.test.tsx`, `apps/desktop/src/i18n/connections-tools.ts`: Clear Named/Quick UX guidance across all 7 locales.
   - `docs/CLOUDFLARE_CONNECTIONS.md`, `docs/MCP.md`, `docs/MCP.zh-CN.md`: Documented Quick vs Named lifecycle and re-authorization semantics.
8. **Schema / Protocol / Data Migration Impact**:
   - Zero breaking schema, wire, or CLI `--json` contract changes.
9. **Automated Test Evidence (at `0076bb96`)**:
   - `cargo test --locked --profile dogfood -p webcodex --lib -- cloudflare_ingress`: exit `0`, **22 passed / 0 failed / 0 ignored** (all 8 Charter §4.5 scenarios verified).
   - `cargo test --locked --profile dogfood -p webcodex-environment -- cloudflare`: exit `0`, **20 passed / 0 failed / 0 ignored**.
   - `cargo test --locked --profile dogfood -p webcodex-cli -- cloudflare`: exit `0`, **11 passed / 0 failed / 0 ignored**.
   - `apps/desktop`: `npx tsc --noEmit` exit `0` (**0 errors**); `npx vitest run` exit `0` (**38/38 test files, 841 passed / 0 failed / 0 skipped**, including `CloudflareConnections.test.tsx` 38/38 and `ConnectionsTools.test.tsx` 61/61).
10. **Real External Environment Acceptance**:
    - **WAIVED BY PROJECT OWNER (2026-12-31)**: Live Quick Tunnel probe on 2026-12-16 (`47ab5ab4`, `cloudflared 2026.8.3`) exercised the real Server control path and hit `cloudflare_quick_rate_limited` (`trycloudflare.com` HTTP 429, validating `71f8cbf2` rate-limit guidance). On 2026-12-31 the project owner explicitly waived live Cloudflare account Named/Quick E2E because all 8 Cloudflare lifecycle scenarios are covered deterministically in automated tests (`cloudflare_ingress` 30/30 after upstream `v0.5.2+` merge) and zero-domain fixed-HTTPS Gemini linking is now natively delivered and live-verified via **Tailscale Funnel** (`4f61e5b5..4af4e2a0`).
11. **Security Impact, Residual Risks & Stop Conditions**:
    - Quick epoch rotation on Stop/Crash/New Attempt, Named origin/owner/incarnation invalidation, stale `server_instance_id` / `process_generation` rejection, single-flight bounded discovery probes (≥4s interval, 3s timeout, 16 KiB cap), and `OutcomeUnknown` no-replay are all verified intact.
12. **Rollback Plan**:
    - Revert commit `09835624` (plus `public_ingress.rs` hunk in `0076bb96` if rolling back to baseline `4b7a6226`).
13. **Independent Review Result**:
    - Reviewer 1 (`fe831226`, at `42c1766c`): `PASS_WITH_P2_NOTES` (0 P0, 0 P1; explicitly verified `observe_forwarding` probe rate bounds, epoch/origin/owner/incarnation fences, CLI `--json` hygiene, and 7-locale Desktop UI).
    - Reviewer 3 (`248011b2`, re-audit of `0076bb96`): confirmed `R1-P2-4` (`public_ingress.rs` `disabled_at IS NULL`) **CLOSED**.
14. **Acceptance Status**: **Code, UI/CLI/Docs & 8/8 Lifecycle Automated Matrix PASS; Live Cloudflare Account Named/Quick E2E Owner-Waived (2026-12-31; superseded for fixed-HTTPS Gemini by native Tailscale Funnel live E2E).**

---

## 3. Global Automated Regression Matrix (Bound to Code Commit `0076bb96`)

All commands below ran cleanly against `0076bb9688af1aa68f6a884d55ec583efb797d66` on `Microsoft Windows NT 10.0.26300.0` (x64) with `--locked --profile dogfood`:

| Layer | Suite / Command | Exit | Passed | Failed | Ignored | Notes |
|---|---|---:|---:|---:|---:|---|
| **T0** | `cargo fmt --all -- --check` | 0 | — | 0 | — | Clean formatting across workspace |
| **T0** | `git diff --check` | 0 | — | 0 | — | Zero whitespace/conflict markers |
| **T0** | `python scripts/check_markdown_links.py` | 0 | — | 0 | — | `files=334 local_links=1589 missing=0` (+ post-report re-check) |
| **T0** | `apps/desktop`: `npx tsc --noEmit` | 0 | — | 0 | — | Zero TypeScript errors |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-core -- mcp_gateway` | 0 | 19 | 0 | 0 | Includes remote HTTP vs STDIO `spawn` timeout validation |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-store` | 0 | 340 | 0 | 4 | Full store crate (OAuth migration, atomic active user/client, `disabled_at`, public ingress, sessions, activity) |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-runner-config` | 0 | 28 | 0 | 0 | Full runner-config crate |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-runner-registry -- mcp_gateway` | 0 | 21 | 0 | 0 | Registry routing, authority, and rolling-wire capability checks |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-runner -- mcp_gateway` | 0 | 105 | 0 | 1 | 1 `#[ignore]` = `live_context7_stdio_and_streamable_http_acceptance`; includes IPv6 allowlist + Tokio `block_on` HTTP & STDIO shutdown/reload tests |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-environment -- cloudflare` | 0 | 20 | 0 | 0 | Tunnel profile, credentials, retirement & lock fences |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex-cli -- cloudflare` | 0 | 11 | 0 | 0 | CLI human guidance + `--json` projection hygiene |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex --lib -- oauth_http` | 0 | 238 | 0 | 0 | Full OAuth HTTP matrix incl. RFC 8707 resource narrowing on resource-less reusable grants |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex --lib -- mcp_gateway` | 0 | 19 | 0 | 0 | Server gateway projection, ToolSpec, authority & trace bounds |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex --lib -- cloudflare_ingress` | 0 | 22 | 0 | 0 | All 8 Charter §4.5 lifecycle scenarios + reusable DCR Named/Quick test |
| **T1/T2** | `cargo test --locked --profile dogfood -p webcodex --lib -- public_ingress_auth` | 0 | 6 | 0 | 0 | Listener isolation, audience & browser session epoch checks |
| **T1/T2** | `apps/desktop`: `npx vitest run` | 0 | 841 | 0 | 0 | Full Desktop suite (`38/38` test files) |
| **Total** | **All automated suites at `0076bb96`** | **0** | **1,670** | **0** | **5** | **0 failures** |

> **Scope honesty note**: The matrix above covers Windows x64 (`dogfood` profile) across all crates affected by Phase 1. Linux and macOS builds/tests and full release-profile signing/packaging were not executed in this environment and remain unverified cross-platform items.

---

## 4. Real External Service Acceptance Matrix (Gate 4 — Honest Status)

Per Charter §3.2, §7.3, and §9, T1/T2 automated tests **never** substitute for Gate 4 live acceptance:

| Gate 4 Item | Workstream | Status at `0076bb96` | Observed Evidence / Blocking Reason | Required Action to Close |
|---|---|---|---|---|
| **Context7 Local STDIO** (`@upstash/context7-mcp@4.9.9`) | LAR-03 / LAR-04 | **PASS (at `0404f30b`)** | Real `npx` launch with isolated `npm_config_cache`; `initialize`, `tools/list`, `resolve-library-id`, and `query-docs` (`/tokio-rs/tokio`) succeeded on Windows x64 without extra credentials. | Optional quick re-smoke on `0076bb96` during Gate 4 window. |
| **Context7 Native Streamable HTTP** (`https://mcp.context7.com/mcp`) | LAR-03 | **DEFERRED (2026-12-31)** | Host TUN fake-IP DNS still resolved `mcp.context7.com` to `198.18.0.121` (RFC 2544, re-probed 2026-12-31), intentionally blocked fail-closed with `provider_endpoint_blocked`. Historical Stage D E03 (`3160d547`) used `mcp-remote`, not native HTTP. | Deferred by owner (2026-12-31); run `live_context7_stdio_and_streamable_http_acceptance --ignored` when off TUN fake-IP DNS. |
| **GitHub Official MCP Server (`github-mcp-server`)** | LAR-02 / LAR-04 | **PASS (2026-12-15 on `e7dbeba6`)** | Official `github-mcp-server v2.3.0` (`c6b62954…`, binary SHA-256 `69f1ad36…`) passed live read-only smoke on isolated `e7dbeba6` Server + Runner (`get_me` + `get_file_contents` `README.md` `132,237` UTF-8 bytes + strict `--tools=get_me` rejection of `get_file_contents`), passive Gateway `configured` -> `ready` (`2025-11-25`, `connection_generation=1`), zero stderr/secret leaks, clean process teardown, and owner confirmed historical Stage D PAT rotation (`RES-04`). | **Closed.** |
| **Gemini Persistent Linking Live OAuth** | LAR-01 | **PASS (2026-12-19 on `47ab5ab4`)** | Verified live against real Google/Gemini via Tailscale Funnel (`https://desktop-iqr8edg.tailcf7ccf.ts.net` -> isolated `127.0.0.1:8767`, `WEBCODEX_OAUTH2_DCR_REFRESH_TOKEN_POLICY=reusable`): Google DCR registered `client_name="Google"` with **`token_endpoint_auth_method="client_secret_post"`** (answering `R1-P2-3`), executed live MCP tool calls, and under `WEBCODEX_OAUTH2_ACCESS_TOKEN_TTL_SECS=60` completed **9/9 proactive `grant_type=refresh_token` renewals across 9+ hours** (`02:13Z`–`11:25Z`, `0` rejected, all `webcodex::oauth_audit` `policy="reusable" outcome="reused"`, `0` secret hits across 18 MB logs); isolated stack stopped and deleted cleanly. | **Closed.** |
| **Native Tailscale Funnel + Per-Profile DCR (`R1-P2-3`) & Real Desktop Gemini** | LAR-01 / LAR-05 Follow-Up | **PASS (2026-12-29–31 on `9d380b20` / `4af4e2a0`)** | Isolated live `tailscale.exe 1.106.6` port `8443` E2E (without `WEBCODEX_OAUTH2_DCR_REFRESH_TOKEN_POLICY` env var) proved WebCodex's own `TailscaleFunnelTransport` foreground coexistence with `:443`, confidential DCR (`client_secret_post`) 2x sequential + 2x concurrent reuse + MCP `tools/list` (30 tools), public DCR (`none`) forced `rotating` (`400 invalid_grant` on replay — closing `R1-P2-3`), stop/restart `auth_epoch=1` & grant retention, and `0` secret hits across 19 checked values. Installed Windows Desktop dogfood build (`4af4e2a04dc2`) subsequently connected live on port `443` with real Google/Gemini reading all 33 real local projects. | **Closed.** |
| **Cloudflare Account Named & Quick Live E2E** | LAR-05 | **WAIVED BY OWNER (2026-12-31)** | Live Quick Tunnel attempt on 2026-12-16 (`47ab5ab4`, `cloudflared 2026.8.3`) exercised the real Server API and hit `cloudflare_quick_rate_limited` (`trycloudflare.com` HTTP 429, validating `71f8cbf2` error mapping; stopped by 2-attempt circuit breaker). Automated 8-scenario lifecycle matrix passes (`cloudflare_ingress` 30/30 after `a68b56ef`), and zero-domain fixed-HTTPS Gemini linking is natively delivered and live-verified via Tailscale Funnel. | **Waived by project owner (2026-12-31).** |
| **Cross-Platform (Linux / macOS) Validation** | LAR-01–05 | **DEFERRED (2026-12-31)** | Local WSL2 lacks Rust/C toolchains (kept off `C:\` VHDX). On `aaronley/local-agent-runtime`, 9 workflows incl. `ci.yml` and `extended-native.yml` are `active` with `runs_total=0` (re-probed 2026-12-31) until fork Actions are enabled in GitHub UI. | Deferred by owner (2026-12-31); enable Actions on fork UI and trigger `extended-native.yml` / `ci.yml` when ready. |

---

## 5. Gate 5 Independent Security & Counter-Example Review Ledger

### 5.1 Independent Reviewers & Verdicts

| Review Round | Auditor Role (Cold-Context `research` Subagent) | Audited Snapshot | Verdict | Findings Summary |
|---|---|---|---|---|
| **Round 1A** | `OAuth & Cloudflare Security Auditor` (`fe831226-0741-49d1-a032-8f98b9a42a6c`) | `42c1766c` (LAR-01, LAR-05) | **`PASS_WITH_P2_NOTES`** | 0 P0, 0 P1, 4 P2 (`R1-P2-1`..`R1-P2-4`) |
| **Round 1B** | `MCP Provider & Transport Security Auditor` (`16552098-9f6a-46b3-b00b-cda84f9ad82e`) | `42c1766c` (LAR-02, LAR-03, LAR-04) | **`FAIL_P0_P1`** | 0 P0, **2 P1** (`R2-P1-1`, `R2-P1-2`), 3 P2 (`R2-P2-1`..`R2-P2-3`) |
| **Round 2 (Re-Audit)** | `Gate 5 Remediation Re-Auditor` (`248011b2-5ef1-4065-bda8-5eb9a7c617e8`) | Remediation diff over `42c1766c` -> committed at `0076bb96` | **`PASS_WITH_P2_NOTES` -> `0 P0 / 0 P1`** | Confirmed **all 2 P1s and 4 code P2s CLOSED**; identified 1 doc anchor P2 (`NEW-P2-1`) + 1 doc phrasing nit, both fixed prior to committing `0076bb96`. |
| **Post-Gate-5 Audits (Tailscale Funnel + Upstream `v0.5.2+` Merge)** | 3-Way Cold-Context Auditors (`Gemini Neon High`, `Gemini Helium High`, `OpenCode DeepSeek-V4.1-Flash Max`) | `eae95dcf..a9f319e7`, merge `a68b56ef`, post-fix `76986d0d`, UX fixes `4af4e2a0` | **3/3 `PASS_WITH_P2_NOTES` (`0 P0 / 0 P1`)** | Caught and closed Desktop Tailscale `NamedRoute` details leak (`76986d0d`), P2 backend/UI robustness items (`1da53ebe`), and live-tested Desktop UX fixes (`4af4e2a0`); confirmed `R1-P2-3`, `#1494` scope narrowing, `#1493`/`#1510` Windows safety, and 7-locale i18n parity. |

### 5.2 Complete Finding Disposition Ledger

| ID | Severity | Area / Location | Root Finding | Disposition | Resolution Evidence |
|---|---|---|---|---|---|
| **R2-P1-1** | **P1** | `crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs`, `mcp_gateway_http.rs` | Runner shutdown/reload (`listeners.rs`, `websocket.rs`) invoked `McpGatewayManager::shutdown()` / `apply_config_candidate()` inside outer Tokio `block_on`, causing panic on `StreamableHttpHandle::close_best_effort` nested `block_on` and `Runtime::drop` inside async context. | **CLOSED (`0076bb96`)** | Wrapped `client`/`runtime` in `Option`, offloaded HTTP `DELETE` + `shutdown_timeout(1s)` to dedicated OS thread via `Arc<Mutex<Option<Runtime>>>` with `shutdown_background()` fallback, added `shutdown_owned_runtime` for STDIO, and added `block_on` reload+shutdown tests for both transports. Re-auditor verified Tokio `1.52.3` `Handle::try_current()` semantics and all call sites. |
| **R2-P1-2** | **P1** | `crates/webcodex-core/src/mcp_gateway.rs:1159-1184` | `connect_streamable_http` emitted `(failure_stage="spawn", error_code="provider_timeout")` on DNS/connect budget expiry, which `validate_provider_diagnostics` rejected, turning passive `status` into `invalid_runner_response` / `outcome_unknown`. | **CLOSED (`0076bb96`)** | Allowed `is_remote_http && code == Some("provider_timeout")` at `stage == Some("spawn")` while keeping STDIO `spawn` timeout rejected; audited every `connect_streamable_http` spawn error code; added `remote_http_spawn_timeout_diagnostics_validate_while_stdio_spawn_timeout_stays_rejected`. |
| **R1-P2-1** | **P2** | `crates/webcodex-store/src/oauth.rs:941-948` | `reuse_oauth_refresh_token` returned HTTP 500 `server_error` when a resource-less reusable grant (`old.resource == None`) passed a valid RFC 8707 `resource` on refresh. | **CLOSED (`0076bb96`)** | Changed invariant to `old.resource.is_some() && access_token_record.resource != old.resource`, matching `rotate_oauth_refresh_token`; added `reusable_dcr_resource_less_grant_allows_valid_rfc8707_resource_narrowing`. |
| **R1-P2-4** | **P2** | `crates/webcodex-store/src/oauth.rs`, `public_ingress.rs` | SQL active-user predicates checked `disabled = 0` without `AND disabled_at IS NULL`, diverging from `UserRecord::is_disabled()`. | **CLOSED (`0076bb96`)** | Added `AND disabled_at IS NULL` across all OAuth and public-ingress SQL queries and added regression coverage in `db_tests.rs`. |
| **R2-P2-1** | **P2** | `crates/webcodex-runner/src/webcodex_runner/mcp_gateway_http.rs:321-352, 593-600` | `ipv6_is_public` used an incomplete denylist permitting SIIT (`::ffff:0:0/96`), deprecated IPv4-compatible (`::/96`), SRv6 (`5f00::/16`), and unallocated ranges; HTTP client lacked explicit `.retry(never()).https_only(true)`. | **CLOSED (`0076bb96`)** | Switched `ipv6_is_public` to fail-closed allowlist (`::ffff:<public_ipv4>` or `2000::/3` minus `2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20`), added `.retry(reqwest::retry::never()).https_only(true)`, and added `ipv6_public_allowlist_blocks_siit_ipv4_compatible_srv6_and_unallocated_ranges`. |
| **R2-P2-2** | **P2** | `crates/webcodex-runner/src/webcodex_runner/mcp_gateway.rs:1020, 1034, 1046` | Hung OS `getaddrinfo` blocked `Runtime::drop` indefinitely past `DNS_RESOLUTION_TIMEOUT_CAP` (10s). | **CLOSED (`0076bb96`)** | Called `runtime.shutdown_background()` on every early error exit in `connect_streamable_http`. |
| **R2-P2-3** | **P2** | `src/mcp_gateway.rs`, `docs/MCP.md`, `docs/MCP.zh-CN.md`, `docs/RUNNER.md`, `docs/RUNNER.zh-CN.md` | Stale "no native Streamable HTTP" text, missing `2024-11-05`, imprecise `WEBCODEX_*` sensitive key description, and STDIO-only `healthy` wording. | **CLOSED (`0076bb96`)** | Aligned ToolSpec and all four EN/ZH docs symmetrically. |
| **NEW-P2-1** | **P2** | `docs/MCP.md:583,1118`, `docs/MCP.zh-CN.md:481,900` | Re-auditor caught broken `#mcp-providers` heading fragment in `MCP.md`/`MCP.zh-CN.md` (not detected by file-only link checker) plus minor STDIO-only intro sentence. | **CLOSED (`0076bb96`)** | Updated fragments to `#local-and-remote-mcp-providers` and `#本地与远程-mcp-provider` and updated intro phrasing symmetrically before committing `0076bb96`. |

### 5.3 Open Non-Blocking Residual Items (Explicitly Deferred — Risk & Owner)

| ID | Risk Level | Description | Owner | Target Gate / Follow-Up |
|---|---|---|---|---|
| **R1-P2-2** | Low (P2) | `Database::reuse_oauth_refresh_token` relies on HTTP-layer (`src/oauth_http/token.rs`) policy branching rather than re-verifying `dynamic_registration.refresh_token_policy == 'reusable'` inside the SQLite transaction. | Server / Store Maintainer | Optional defense-in-depth hardening in follow-up cleanup (requires updating direct-store unit fixtures). |
| **R1-P2-3** | **Closed** (`4f61e5b5`) | Public (`token_endpoint_auth_method: "none"`) DCR clients previously inherited `Reusable`. **Closed 2026-12-29 in `4f61e5b5` (`src/config.rs`, `src/oauth_http/token.rs`)**: enforced confidential-only (`client_secret_basic` / `client_secret_post`) `Reusable` at both registration and token layers; public (`none`) DCR clients always fail closed to `Rotating` (verified in unit tests and live Tailscale Funnel `:8443` E2E returning `400 invalid_grant` on replay). | Project Owner / Server Maintainer | **Closed (2026-12-29 on `4f61e5b5`, live-verified `9d380b20`).** |
| **RES-01** | Low (P2) | `webcodex::oauth_audit` omits pre-lookup `invalid_request` rejections (`token.rs:123, 391`) and caller IP / rate-anomaly counters. | Server Maintainer | Observability follow-up outside Phase 1 scope. |
| **RES-02** | Low (P2) | `streamable_http_worker` serializes `outgoing`; a remote MCP server that blocks an active SSE response awaiting a client POST reply to a server-initiated `ping` will fail safely with `OutcomeUnknown` after timeout. | Runner Maintainer | Track if any target remote HTTP MCP provider uses blocking mid-SSE server-initiated requests. |
| **RES-03** | Medium (Release Gate) | [E05 SDK ADR](lar-04-stage-e/evidence/E05/sdk-adr.md) predates native Streamable HTTP (`0404f30b`). **Completed 2026-12-15** in [Phase 1 RES-03 Supply-Chain, License & Advisory Audit + SDK ADR Addendum](phase1-res03-supply-chain-and-sdk-adr.md): lock/cache/license verification plus crates.io, OSV, and RustSec advisory checks for `rmcp 3.12.1`, `reqwest 0.12.28`, and key TLS/HTTP transitive crates found no affecting advisories; includes the post-`0404f30b` SDK ADR addendum retaining the custom `reqwest` adapter. **Remaining:** inspected build scripts include the `61796a0f`/`71f8cbf2` integrity fixes, but no installer exists from `71f8cbf2`/current `HEAD` (`target/windows-trial-delivery` is built from `61796a0f`); rebuild a release-grade Windows trial installer from reviewed `main` before distributing to trial users. | Release Owner | Supply-chain/license/advisory and SDK ADR addendum portion complete; Windows trial installer rebuild remains conditional on distributing to trial users; complete before formal release / Phase 2 kickoff. |
| **RES-04** | Medium (Ops) | Rotation of the historical potentially exposed GitHub PAT noted in Stage D E06 ([lar-04-stage-d-live-evidence.md](lar-04-stage-d-live-evidence.md)). **Confirmed rotated by Project Owner on 2026-12-15** alongside live `github-mcp-server v2.3.0` read-only smoke on `e7dbeba6`. | Project Owner | **Closed (2026-12-15).** |

---

## 6. Commit Traceability & Rollback Positions

| Commit SHA | Workstream / Role | Summary |
|---|---|---|
| `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c` | **Phase 1 Baseline** | Full pre-Phase-1 comparison & rollback anchor. |
| `3160d547` .. `e2a03f14` | **LAR-04 (Stage D–E)** | Persistent MCP provider gateway, E04 lifecycle diagnostics, E05 authority/protocol governance, [E05 SDK ADR](lar-04-stage-e/evidence/E05/sdk-adr.md). |
| `d1e3c612` | **LAR-01** | Opt-in `reusable` DCR refresh-token policy with `rotating` default and 365-day absolute TTL cap. |
| `8b74dc94` | **LAR-02** | Aligned GitHub MCP Server `stdio` subcommand and `GITHUB_PERSONAL_ACCESS_TOKEN` docs & fake-provider tests. |
| `0404f30b` | **LAR-03** | Native Streamable HTTP MCP provider transport with SSRF/DNS-pinning, no-redirect, TLS, secret-only headers, rolling diagnostics. |
| `09835624` | **LAR-05** | Fixed `observe_forwarding` disconnect recovery, cross-platform 8-scenario Cloudflare lifecycle tests, Desktop/CLI/docs Quick vs Named guidance. |
| `42c1766c` | **LAR-01 / Stage D** | Atomic active user/client checks for unbound OAuth grants, `webcodex::oauth_audit`, closed LAR-01 Charter §4.1 test matrix. |
| `0076bb9688af1aa68f6a884d55ec583efb797d66` | **Gate 5 Remediation** | Closed `R2-P1-1`, `R2-P1-2`, `R1-P2-1`, `R1-P2-4`, `R2-P2-1`, `R2-P2-2`, `R2-P2-3`, `NEW-P2-1` — original Phase 1 Gate 5 code anchor. |
| `e7dbeba6` .. `eae95dcf` | **RES-03 & Gate 4 Evidence** | Completed `RES-03` supply-chain/license/advisory audit & SDK ADR addendum, live `github-mcp-server v2.3.0` smoke (`LAR-02` / `RES-04`), and live Google/Gemini Persistent Linking 9+ hour E2E (`LAR-01`). |
| `4f61e5b5` .. `966251e2` | **R1-P2-3 & Native Tailscale Funnel** | Per-profile confidential-only `reusable` DCR policy (closing `R1-P2-3`), native `TailscaleFunnel` provider/preflight/foreground transport/CLI, Desktop UX & 7-locale i18n, EN/ZH docs, live `:8443` E2E PASS. |
| `a68b56ef` .. `4af4e2a0` | **Upstream `v0.5.2+` Sync & 3-Way Audit Polish** | Merged upstream `yyjeqhc/webcodex` `main` (`e881bd2b`, incl. `v0.5.2` + 5 fixes), resolved 3-way cold-context audit findings (`76986d0d`, `1da53ebe`) and live Windows Desktop Gemini UX findings (`4af4e2a0`); rebuilt & live-verified local dogfood installer `4af4e2a04dc2`. |

- **Per-workstream rollback**: Standard `git revert` on the corresponding commit(s) above (observing Server-first compatibility rule for `LAR-04`/`LAR-03` wire capabilities).
- **Full Phase 1 rollback**: Reset/revert to baseline `4b7a62266fc07ee4d5786cdc79284357d9ca1c4c`.

---

## 7. Owner Sign-Off Checklist (Required Before Marking Phase 1 `PASS` or Starting Phase 2)

- [x] **Git Push Authorization**: Local `main` commits through `2d51818f` pushed to `origin/main` under owner authorization (2026-12-31).
- [x] **`R1-P2-3` Confidential-Only Reusable DCR & Native Tailscale Funnel**: Implemented (`4f61e5b5..4af4e2a0`), 3-way cold-context audited (`0 P0 / 0 P1`), and live-verified on `:8443` E2E and installed Windows Desktop (`4af4e2a04dc2`) with real Google/Gemini reading 33 local projects (2026-12-31).
- [x] **Gate 4 Live External Acceptance** *(owner-accepted 2026-12-31: core external items passed live, `LAR-05` waived, 2 items explicitly deferred)*:
  - [x] Live Gemini Persistent Linking E2E (`LAR-01`, 2026-12-19 on `47ab5ab4`, 9/9 proactive `reusable` refreshes) + real Windows Desktop Gemini via native Tailscale Funnel (2026-12-31 on `4af4e2a0`, 33 local projects live).
  - [x] Live official `github-mcp-server v2.3.0` read-only PAT smoke passed on `e7dbeba6` (2026-12-15; exact binary version & hashes recorded; historical PAT rotation `RES-04` confirmed by owner).
  - [x] Live Cloudflare Named & Quick E2E (`LAR-05`) **waived by project owner (2026-12-31)** (covered by 8/8 automated lifecycle tests + Quick 429 live proof; fixed-HTTPS Gemini superseded by native Tailscale Funnel).
  - [ ] *(Deferred by owner 2026-12-31)* Live public-DNS native Streamable HTTP Context7 test (`https://mcp.context7.com/mcp`) off TUN fake-IP DNS (`198.18.0.121`).
  - [ ] *(Deferred by owner 2026-12-31)* Linux / macOS build & test verification (enable GitHub Actions on the `aaronley/local-agent-runtime` fork to run `ci.yml` / `extended-native.yml`).
- [ ] **Pre-Release Supply-Chain & Packaging Check (`RES-03`)**: Supply-chain/license/advisory audit and SDK ADR addendum **completed** (2026-12-15; [phase1-res03-supply-chain-and-sdk-adr.md](phase1-res03-supply-chain-and-sdk-adr.md)), and local Windows dogfood NSIS installer rebuilt from `4af4e2a04dc2` (`dirty=false`, Medium integrity, SHA-256 `3253119c…`) and live-verified on Windows x64 (2026-12-31). **Remaining for formal release/distribution:** rebuild signed/release-grade installer on a Node 22 + Python 3.12 compliant toolchain (fork version bump to `0.5.3` & updater isolation to `aaronley/local-agent-runtime` tracked in follow-up commit).
- [x] **Owner Phase 1 Sign-Off**: Formally signed off by Project Owner on **2026-12-31** (closing Gate 5 with the 2 explicitly deferred external Gate 4 items recorded above, and authorizing Phase 2 kickoff).
