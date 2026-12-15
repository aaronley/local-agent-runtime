# Multi-Model Collaborative Development Workflow (Neon High + OpenCode DeepSeek-V4.1-Flash Max)

- **Document Role**: Active repository development workflow for `local-agent-runtime` (subordinate to [`AGENTS.md`](../../AGENTS.md) and [`docs/DEVELOPMENT_GOVERNANCE.md`](../DEVELOPMENT_GOVERNANCE.md)).
- **Status**: Current maintainer/agent workflow contract.
- **Applies To**: Coordinator sessions running **Gemini 4 Neon (High)** orchestrating **OpenCode + DeepSeek-V4.1-Flash (Max)** worker agents (via Orca orchestration or direct local OpenCode sessions).

---

## 1. Design Goal: `1 + 1 > 2` Without Bureaucracy

This workflow pairs two complementary models to maximize engineering throughput and architectural/security rigor while obeying [`docs/DEVELOPMENT_GOVERNANCE.md`](../DEVELOPMENT_GOVERNANCE.md) (no approval recursion, no fake governance paperwork, risk-calibrated verification):

| Role & Model | Core Strengths | Known Failure Modes to Guard Against |
|---|---|---|
| **Coordinator / Architect / Final Reviewer**<br>`Gemini 4 Neon (High)` | Frontier global reasoning & long-horizon consistency; system architecture & state-machine modeling; authority, security, replay-safety & compatibility invariants; root-cause arbitration; critical diff review. | Higher latency/cost per step; wasteful if used for repetitive compile-fix loops, massive boilerplate edits, or raw log/repo trawling that pollutes main context. |
| **High-Throughput Executor / Context Grinder / Cross-Reviewer**<br>`OpenCode + DeepSeek-V4.1-Flash (Max)` | 552B asymmetric MoE (~8B input / ~16B output active); top-tier terminal/SWE execution; **1M context window** + compressed KV Cache (near-zero cache-hit cost); 200+ tok/s throughput; `Max` reasoning depth for hard local coding/debugging; native multimodality (UI/screenshots/logs). | Long-horizon drift or repetitive self-correction loops when stuck deeply; overly aggressive terminal/code edits under loose boundaries (risk of weakening assertions or touching out-of-scope files); weaker cross-domain strategic arbitration than frontier general reasoners. |

**Core principle**:
- **Neon High owns**: direction, architectural contracts, authority/security invariants, deadlock arbitration, final diff review, and merge/closeout authority.
- **DeepSeek-V4.1-Flash Max owns**: large-context codebase reconnaissance, contract-driven heavy implementation, high-frequency build/test/fix loops, parallel independent workstreams, adversarial edge-test generation, and UI/multimodal triage.

---

## 2. Task Routing Matrix for `local-agent-runtime`

| Task Type in `local-agent-runtime` | Primary Owner | Secondary / Verifier | Rationale |
|---|---|---|---|
| **Architecture, Security & Authority Design**<br>(e.g., Phase 2 OS Sandbox, Network Egress, Secret Lease, Human Approval, OAuth/Ingress invariants, wire-compat ADRs) | **Neon High** | DeepSeek Flash Max (counter-example & attack-surface review) | High failure cost, irreversible boundaries; requires global state-machine & threat-model rigor. |
| **Large-Repo Reconnaissance & Triage**<br>(tracing callers across `webcodex`, `webcodex-core`, `webcodex-store`, `webcodex-runner`, `apps/desktop`; parsing huge logs/CI traces) | **DeepSeek Flash Max** | Neon High (spot-checks cited lines & makes decisions) | 1M context + low input cost keeps Coordinator context clean and focused on decisions. |
| **Cross-Crate Rust Implementation & Refactoring**<br>(enum/schema/registry/adapter/persistence/projection completion + `cargo test --locked --profile dogfood`) | **DeepSeek Flash Max** (under Neon High Spec) | **Neon High** (final diff & invariant review) | High-speed multi-turn edit → compile → test → fix loops are DeepSeek Flash Max's peak advantage. |
| **Desktop UI, 7-Locale i18n & Vitest Suites**<br>(`apps/desktop` React/TS, `npx tsc --noEmit`, `npx vitest run`, screenshot/UI bug triage) | **DeepSeek Flash Max** | **Neon High** (UX/contract consistency check) | Native multimodality + fast bulk edits across 7 locale bundles and component tests. |
| **Test Matrix Expansion & Adversarial Fuzz/Boundary Tests**<br>(deterministic negative cases, SQLite concurrency, SSRF/TLS/timeout/stale-fence fixtures) | **DeepSeek Flash Max** | **Neon High** (verifies tests prove real semantics, not tautologies) | Fast generation and iteration of comprehensive test suites without weakening production contracts. |
| **EN/ZH Documentation Alignment & Link Checks**<br>(`docs/*.md` + `docs/*.zh-CN.md`, `python scripts/check_markdown_links.py`, `git diff --check`) | **DeepSeek Flash Max** | **Neon High** (normative accuracy & anchor review) | Mechanical bilingual parity and link verification at high speed. |
| **High-Sensitivity Micro-Edits & Deadlock Takeover**<br>(core auth/crypto/permission guards < ~50 lines; or when worker fails to converge in 2–3 attempts) | **Neon High** | DeepSeek Flash Max (independent regression/edge-case pass) | Avoids cross-agent latency on tiny critical fixes and breaks local repair loops immediately. |
| **Independent Security / Gate 5 Cold-Context Audit** | **Cold-Context Reviewer** (fresh context: Neon High or isolated OpenCode DeepSeek Flash Max, never the implementing session) | Coordinator consolidates root-cause fixes | Per [`docs/DEVELOPMENT_GOVERNANCE.md`](../DEVELOPMENT_GOVERNANCE.md) §8.2, independence requires clean context and evidence, not mere model count. |

---

## 3. Standard Four-Stage Execution Loop

Scale effort to task complexity (trivial edits do not need all 4 stages):

### Stage 1 — Recon (DeepSeek Leads, Neon Filters)
- For unfamiliar or cross-crate areas, dispatch OpenCode DeepSeek Flash Max with an explicit question list (prefer `xerj` symbol/code search before broad scans).
- Require a compact evidence brief with exact file paths, line numbers, owning structs/functions, and open risks.
- Neon High reads only the authoritative core files to verify facts before designing.

### Stage 2 — Execution Contract (Neon High Leads)
- Neon High writes a tight, self-contained **Execution Spec** before any heavy code edits:
  1. **Target & Root Cause**: What is being solved and why.
  2. **Exact Contract**: Types, schemas, wire capabilities, error codes, or behavioral invariants.
  3. **Scope Whitelist & Non-Goals (Guardrails)**: Exact crates/files allowed to change; explicit prohibitions (e.g., never weaken auth/SSRF/sandbox/test assertions, never touch production install or push git).
  4. **Verification Commands**: Exact focused commands (`--locked --profile dogfood`, `npx tsc --noEmit`, `npx vitest run`, `scripts/check_markdown_links.py`).
  5. **Circuit-Breaker Rule**: Stop and escalate after **2–3 failed attempts** on the same root cause.

### Stage 3 — High-Throughput Execution & Parallel Fan-Out (DeepSeek Flash Max Leads)
- Execute the entire local loop inside OpenCode: edit → compile → run focused tests → fix compiler/test failures → `cargo fmt` only after source stabilizes.
- **Parallelism**: When a feature splits cleanly across non-overlapping slices (e.g., Runner crate vs. Store/Server crate vs. Desktop UI + i18n), fan out independent OpenCode workers in isolated Git worktrees (`--worktree new-child`) up to ~3–4 concurrent workers.
- **Never** let two parallel write workers edit the same working tree simultaneously.

### Stage 4 — Final Review, Integration & Closeout (Neon High Owns)
- Neon High inspects `git diff` and real command output against:
  - Architectural fit, scope discipline, and zero unintended side effects.
  - Preservation of [`AGENTS.md`](../../AGENTS.md) §1 invariants (authority, credentials, process-tree ownership, replay-safety, boundedness).
  - Test integrity (no weakened assertions, no fake passes masking real failures).
- Send mechanical/localized rework straight back to the same module-scoped OpenCode worker (leveraging warm KV Cache); apply tiny final security/authority tweaks directly in Neon High if faster and safer.

---

## 4. Orca Dispatch & KV Cache Reuse Practices

When dispatching OpenCode workers through Orca on this host:

1. **Standard Dispatch Form**:
   - Write the multiline spec to a file (avoid shell heredocs), then run:
     ```powershell
     & $env:ORCA_CLI_COMMAND orchestration worker-start `
       --environment local `
       --agent opencode `
       --worktree <current|new-child> `
       --task-title "<concise title>" `
       --spec-file "<path-to-spec-file>"
     ```
   - **OpenCode CLI Note**: In Orca, OpenCode model selection (`--model`) applies on an existing worktree with an available model, and `--effort` is not passed through Orca (`effort is unsupported`). Ensure OpenCode's default/selected profile is pinned to **DeepSeek-V4.1-Flash (Max)** (e.g., `deepseek-v4.1-flash` with max reasoning configured in OpenCode).
2. **Exploit 1M Context & KV Cache Locality**:
   - DeepSeek-V4.1-Flash's biggest economic and speed moat is ultra-cheap **KV Cache hits** over a 1M context window.
   - Group sequential work by subsystem (**module-scoped workers**):
     - `worker-server-oauth`: `src/`, `crates/webcodex-store/`, `crates/webcodex-core/`
     - `worker-runner-mcp`: `crates/webcodex-runner/`, `crates/webcodex-runner-config/`, `crates/webcodex-runner-registry/`
     - `worker-desktop-cli`: `apps/desktop/`, `crates/webcodex-cli/`, `crates/webcodex-environment/`
   - Keep a module worker open (`--keep-open` or follow-up `send`) across related edits/fixes in the same milestone rather than spawning cold sessions for every micro-fix.
   - Exception: **Cold-context independent security audits** MUST always use a fresh, uncontaminated session.
3. **Hard Guardrails in Every Worker Spec**:
   - Never print, log, or commit secrets, tokens, PATs, or private keys.
   - Never modify the user's live production installation (`D:\WebCodex Desktop`, `%APPDATA%\webcodex`, `%LOCALAPPDATA%\dev.webcodex.desktop`).
   - Never run `git push`, tag, release, or mutate external accounts/services without explicit user authorization passed through the Coordinator.
   - Never weaken assertions, skip failing tests, or claim unverified checks as passed.

---

## 5. Copy-Paste Worker Dispatch Spec Template

Use this compact template for `--spec-file` when assigning a work package to OpenCode DeepSeek-V4.1-Flash Max:

```markdown
# Task: <Short imperative title>

## 1. Objective & Context
- Root cause / feature goal: <1-3 sentences>
- Relevant design/contract docs: <exact repo-relative paths>

## 2. Authoritative Contract & Invariants
- Exact types / wire fields / behavior required:
  - <bullet list>
- Non-negotiable invariants (`AGENTS.md` §1):
  - <credential / authority / replay-safety / boundedness / compat constraints>

## 3. Scope Whitelist & Guardrails
- Allowed paths: `<exact crate/file paths>`
- Out of scope (DO NOT MODIFY): `<paths / unrelated refactors / production install>`
- Forbidden actions:
  - Do NOT weaken tests, assertions, auth, SSRF, or schema checks to get green results.
  - Do NOT run `git push`, publish, or access live external accounts unless explicitly authorized above.
- Circuit breaker: If the same failure class persists after 2–3 fix attempts, STOP and report the exact failure + hypothesis rather than looping.

## 4. Required Validation
Run and report exact commands + real pass/fail/ignored counts:
- `<e.g. cargo test --locked --profile dogfood -p webcodex-runner -- mcp_gateway>`
- `<e.g. cargo fmt --all -- --check>` (only after source stabilizes)
- `<e.g. python scripts/check_markdown_links.py>` (if docs changed)

## 5. Required Return Format (4 Items Only)
1. **Changes**: Modified files and why each changed.
2. **Verification**: Exact commands run, exit codes, and pass/fail/ignored counts.
3. **Risks & Assumptions**: Unverified edges, deferred items, or blockers encountered.
4. **Diff Summary**: Short summary of behavioral impact for Coordinator review.
```
