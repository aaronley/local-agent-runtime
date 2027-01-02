# Authority Model — Decision Layer for Tool Execution

Canonical contract for the WebCodex **authority mode**: how consequential tool
invocations are authorized, recorded, and bounded on a self-hosted deployment.

This document describes the authority contract and current runtime behavior.
Neither existing code nor historical design text proves that a policy is still
needed. Resolve disagreements using current callers, deployment requirements,
and Git history; update implementation, tests, and documentation together while
preserving the explicit authority boundaries below.

**Audience:** agents and maintainers working on self-hosted WebCodex.

**Related docs (link, do not duplicate):**

| Doc | Relationship |
|---|---|
| [`AGENTS.md`](../../AGENTS.md) | Executable trusted-agent contract and hard boundaries |
| [`SECURITY.md`](../../SECURITY.md) | Security model and redaction expectations |
| [`session-model.md`](session-model.md) | Workflow Session vs Action Audit Session |
| [`architecture-decisions.md`](architecture-decisions.md) | Standing authority / observation / API-evolution decisions |
| [`DEPLOYMENT.md`](../DEPLOYMENT.md) | Operator-facing authority configuration and smoke checks |
| [`AUTH_MODEL.md`](../AUTH_MODEL.md) | Authn / tokens / scopes (orthogonal to this decision layer) |
| [`PHASE3_AUTONOMOUS_AGENT_CONTROL_PLANE_CHARTER.md`](../PHASE3_AUTONOMOUS_AGENT_CONTROL_PLANE_CHARTER.md) | Phase 3 control-plane authority, approval-origin, and worktree/verification boundaries |

---

## 1. Canonical configuration

```text
WEBCODEX_AUTHORITY_MODE = trusted_agent | restricted
```

| Rule | Behavior |
|---|---|
| Env var | `WEBCODEX_AUTHORITY_MODE` |
| Unset / empty / whitespace | **`trusted_agent`** (self-hosted single-operator product default), source reported as `default` |
| Explicit known value | `trusted_agent` or `restricted`, source `env:WEBCODEX_AUTHORITY_MODE` |
| Unknown non-empty value | Invalid configuration → consequential tools **fail closed** with reason `invalid_authority_mode:{value}` |
| Retired configuration | v0.5 does not migrate `WEBCODEX_PERMISSION_MODE` or accept `dev_auto_approve` / `require_approval`. Any set retired variable, including empty, is invalid. Unset it and explicitly select `WEBCODEX_AUTHORITY_MODE=trusted_agent` or `restricted`; the rejection guard never falls back to automatic authorization. |

The resolved mode and source are projected on `get_runtime_status` and on internal
full startup diagnostics as the `authority` object. The canonical external
`work_on_project` response intentionally keeps that full diagnostic block out of
its sparse model-facing projection:

```json
{
  "mode": "trusted_agent",
  "source": "default",
  "project_write": true,
  "shell": true,
  "git": true,
  "network": true,
  "package_install": true,
  "service_control": true,
  "release": "user_task_scoped",
  "human_approval_required": false
}
```

The former `permissions` profile object
(`policy` / `auto_approve` / `release_recommended_policy`) no longer exists on
those payloads. The per-session permission decision **summary** (counters) in
`finish_coding_task` / `read_session_handoff` is unchanged except that it
carries the new policy names.

---

## 2. Mode semantics

Both modes share the same tool implementations, schemas, session model,
evidence contract, and audit records. The mode changes only the authorization
decision for consequential tools.

### `trusted_agent` (default)

- Project read/write, shell, async jobs, Git operations, script/build
  execution, dependency install, and local service control **auto-execute
  after hard safety checks**. There are no human approval interruptions.
- Push, tag, publish, release, and deploy actions execute only when the
  user's task **explicitly includes that action and target**
  (`release: "user_task_scoped"` in the authority projection). This is an
  agent-contract rule, not an approval queue.
- Every permission-bearing call still records an **auditable decision** on the
  session ledger: `policy=trusted_agent`, `status=auto_approved`,
  `reason=trusted_agent_authority`, plus risk class and project.

### `restricted`

- Consequential runtime tools are **denied** with `reason=restricted_requires_human_authorization`.
- There is no separate Connector command-approval queue or host-side task approval namespace.

### Invalid configuration

- Unknown authority/legacy values and conflicting current/legacy settings are rejected: consequential tools fail closed
  (`policy=invalid`, `status=denied`, `reason=invalid_authority_mode:...`).
  Invalid configuration never falls back to allow.

## 2.1 Orthogonal security profile and human approval gate (Phase 2)

`WEBCODEX_AUTHORITY_MODE=restricted` remains a hard deny-only mode and is never
an approval queue. The optional human approval gate is configured orthogonally:

```text
WEBCODEX_SECURITY_PROFILE = standard | guarded
WEBCODEX_APPROVAL_GATE    = off | high_risk | all_consequential
```

| Rule | Behavior |
|---|---|
| Unset / empty profile | `standard` |
| Unset / empty gate | `high_risk` when `guarded`; `off` when `standard` |
| Unknown profile | Fail closed: `invalid_security_profile:{value}` |
| Unknown gate | Fail closed: `invalid_approval_gate:{value}` |
| `guarded` + explicit `off` | Fail closed |

When the gate is active, governance evaluates an argument-bound seven-class
classifier **after** canonical project binding and all session/scope/hard-safety
checks and **before** tool execution. This applies uniformly to ordinary tools,
specialized gateways (`plugin_tool`, `manage_ssh_resource`, `observe_browser`,
`control_browser`, `observe_computer`, `control_computer`), the MCP gateway
(`mcp_tool` action `call`), and the Workbench adapters
(`update_workbench_settings`, `submit_workbench_work`). A supplied `approval_id`
is never silently dropped: it is validated and consumed authoritatively even
when the active gate would not otherwise require approval. `mcp_tool` and
consequential Workbench calls also record the write-once execution outcome after
execution (`completed`, `failed`, or `outcome_unknown`) and emit the bounded
`authority_auto_authorized` event when `trusted_agent` auto-authorizes them.

- `protected_path_write`
- `destructive_mutation`
- `release_or_external_push`
- `external_account_write`
- `sensitive_data_access`
- `network_or_credential_expansion`
- `security_policy_mutation`

A required approval returns `success=false`, `execution_state="not_started"`,
`failure_kind="human_approval_required"` with a bounded pending `wc_appr_*`
identifier, risk class, expiry, and a single next action. Permission state is
`requested` (never `auto_approved`). The execution binding hash includes tool
name, canonical project, canonicalized business arguments, requester principal,
and the project `policy_epoch`. The v2 preimage uses length-prefixed fields over
a distinct `webcodex-approval-v2` domain so embedded NUL bytes cannot collide
two different bindings; any tamper, project swap, principal swap, epoch bump,
expiry, replay, or concurrent second retry fails closed.

Retry admission is surface-specific:

- Full MCP admits `_wc.approval_id` only for consequential tools; read-only and
  empty-field tools reject it with `invalid_approval_id_surface`.
- Execution-only CLI keeps `_wc` prohibited and accepts a top-level
  `approval_id` field or `X-WebCodex-Approval-Id` header, stripped before
  canonical hashing.

Approval consumption is a one-shot `BEGIN IMMEDIATE` transition. Execution
outcomes are recorded write-once as `completed`, `failed`, `outcome_unknown`,
or `cancelled`; `outcome_unknown` leaves the row consumed and non-replayable.
Revocations persist `approver_principal`, `approver_kind`, `approver_channel`,
and `approver_peer_ip` exactly like approve/deny decisions.

### Distinct local human approver credential

The security-plane admin API (`/api/admin/projects/{project}/security-policy`,
`/api/admin/secrets*`, `/api/admin/secret-leases*`, `/api/admin/approvals*`,
`/api/admin/egress-audit`) requires a per-boot local operator session:

1. Loopback peer IP and zero proxy/tunnel forwarding headers
   (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`,
   `Tailscale-User-Login`);
2. `AuthKind::LocalOperatorSession` only (never Bootstrap, even admin API/OAuth
   tokens, agent tokens, shared keys, project credentials, or anonymous);
3. `X-WebCodex-Operator-Confirm: 1` and a local/desktop `Origin` when present;
   `Origin` is parsed with a URL parser and only exact
   `http(s)://localhost[:port]`, `http(s)://127.0.0.1[:port]`,
   `http(s)://[::1][:port]`, `http(s)://tauri.localhost`, and
   `tauri://localhost` origins are accepted (arbitrary bracketed hosts, paths,
   queries, fragments, and userinfo are rejected);
4. A random per-boot `wc_op_*` token whose SHA-256 digest lives in memory and
   whose plaintext file is protected under the state directory.

Failures return HTTP 403 with code `approval_requires_local_operator`.

### Secret leases, vault, and universal data egress

Secrets live only in the shared `webcodex-environment` protected vault at the
canonical `<data_dir>/secret-vault.v1.json` path, shared by Server and Runner.
The Server holds one shared vault instance and zeroizes the incoming plaintext
write buffer after storage. On Windows the vault uses current-user DPAPI
ciphertext, a protected DACL, and reparse-point rejection. On Unix the vault file
is atomically replaced with `O_NOFOLLOW` open, `fstat` regular-file and `0600`
mode checks, and its parent directory is created/verified `0700`; Unix uses a
versioned SHA-256 integrity envelope plus file-permission protection and **does
not provide at-rest confidentiality** (no plaintext encryption on Unix). All
read-modify-write and read operations also serialize through a sidecar `.lock`
file with OS-level shared/exclusive locking, in addition to the in-process
mutex. SQLite stores metadata-only `secret_leases` bound to secret ref, target
kind/id, and project; verification runs in one `BEGIN IMMEDIATE` transaction
that rechecks revocation before updating `last_used_at` and rejects
cross-target or cross-provider use with `lease_binding_mismatch`. Revocation is
immediate in SQLite: the Server pushes `RevokeSecretLease` to every connected
streaming Runner, marks the Rust-side revocation state when the Runner
acknowledges with `RevokeSecretLeaseAck`, and delivers un-acked pending
revocations from the durable ledger on Runner registration/reconnect. Polling
Runners receive revocations in `RunnerPollResponse.pending_secret_lease_revocations`
(processed immediately on poll), and in-memory per-`client_id` delivery/ack
tracking ensures one Runner's acknowledgement never suppresses delivery to a
different disconnected Runner. Leases are attached and validated against the
exact decoded operation target (`McpProvider`, `NativePlugin`, `AcpAgent`, or
`Task`) and canonical project; cross-target leases fail closed with
`lease_binding_mismatch`. A project identifier is bounded to 1–256 printable
non-control bytes across the security-plane store tables.

All outbound tool results, resource reads, specialized gateway results, MCP
gateway results, workbench adapter results, and ACP prompt instructions pass
through the universal `DataEgressGate` before SQLite session recording, Action
Audit, telemetry, projection, or MCP/HTTP emission (including error/denial
paths). Redaction scans both JSON object keys and string values; a secret-like
key is replaced with a collision-safe redacted key, and non-object payloads
that were redacted receive a wrapper carrying `egress_redacted: true` and
`egress_redacted_count`. Default policy redacts detected secret spans; block
policy returns `data_egress_blocked`. Per-response byte limits, bulk export
file/byte sliding-window caps, provider allowlists, and the same caps for plain
outbound text fail closed. `data_egress_audit` records pre-redaction
`bytes_scanned`, emitted bytes, and match counts without raw secret material.

The secret scanner also redacts a PEM private key whose `END` marker is missing
through its consecutive key/header body lines, matches URI credentials for any
scheme (`scheme://user:pass@`), recognizes standalone `token` key-value
assignments, uses an exact placeholder token list (never substring matching
`string`, `option`, or `serde`), and requires a non-alphanumeric left boundary
for `sk-` tokens. High-risk path classification parses `apply_patch`,
`apply_unified_diff`, and `git diff` target headers and uses the shared
`webcodex_workspace::path_policy::sensitive_path` vocabulary.

Server→Runner capability checks run independently of the approval gate mode and
fail closed with `failure_kind="runner_security_capability_missing"`
(`not_started`) whenever the `guarded` profile is active, or an active project
security policy requires `OsSandbox` or non-unrestricted egress, or a SQL
`EXISTS` query finds any active secret lease for the canonical project, and the
connected Runner does not advertise `sandbox_policy_v1`, `egress_policy_v1`, or
`secret_leases_v1`. The Desktop shell mounts the Approvals panel under its own
navigation item with a live pending count badge; it obtains the local operator
token for owned-local runtimes through the native desktop bridge and sends
`X-WebCodex-Operator-Confirm: 1` on every approvals API request.

### Phase 3 autonomous control-plane authority boundaries

Phase 3 adds no new model-visible approval authority and reuses the Phase 2 security plane:

- **Operator-only decisions across approval origins.** `human_approvals.approval_origin` is closed over `tool_gate | plan_approval | acp_permission | budget_topup`. Both decide and revoke paths enforce `approver_kind == "local_operator_session"` at the Store boundary and recompute the domain-separated origin binding hash from `origin_binding_json`; non-`tool_gate` origins reject missing bindings fail-closed. `consume_approved_execution` remains the single one-shot CAS path and requires `approval_origin == 'tool_gate'`, so control-plane approvals can never be consumed as tool-execution approval. `plan_approval` binds `{plan_id, goal_id, goal_revision, plan_spec_sha256, project_bindings}`; approval atomically rechecks active Goal revision and current project `policy_epoch` values before materializing tasks; deny/expire leaves the plan planned; revoke or `revise_goal_plan` cancels unstarted tasks and marks active tasks for cancellation. `acp_permission` binds the exact run/provider/session/RPC request/tool-call/option/attempt fence, never permits `allow_always`, and expire/late-approval/disconnect fails closed `cancelled`. `budget_topup` binds budget/scope/attempt/delta and expected exhausted status, and applies only on operator approval.
- **No model-visible decision tool.** Model tools may call `submit_control_plan`, `request_control_plan_approval`, and `request_budget_topup` only to create Draft/Planned plans or pending approval rows; they can never approve, deny, or revoke. Runtime Console control-plane HTTP is read-only and has no approval-decision mutation route; decisions remain on `LocalOperatorSession`-authenticated `/api/admin/approvals*` routes.
- **ControlPlan is not execution authorization.** Draft/Planned task nodes live only inside `wc_control_plans.plan_spec_json` and are invisible to AgentTask APIs. Materialized `wc_agent_tasks` with `plan_id` still pass the ordinary Project/Runner policy, `ProjectSecurityPolicy`, `DataEgressGate`, secret lease, and applicable `HumanApprovalGate` checks; task-node `role` never participates in authorization. Approval/revocation is rechecked on every attempt, endpoint-continuation, and coding-run start; `policy_epoch` drift fails closed. Model-facing and Console lookups are principal-scoped and existence-hiding.
- **Autonomous execution isolation and verification.** Autonomous workers dispatch only into managed worktrees under durable write leases. Windows AppContainer denies `.git` access (with fail-closed `<source>/.git` broad-package ACE isolation) and denies parent `FILE_DELETE_CHILD`; Runner Git runs with `env_clear()` and hardened flags. `verify_agent_task` accepts only closed declarative validation adapters within the same OS sandbox/Job, propagates `ExecutionSecurityContext`, applies `DataEgressGate`, and fails closed when `verification_snapshot_v1`, `managed_worktree_lifecycle_v1`, or required sandbox capability is missing. Immutable `wc_task_verification_evidence` requires matching complete `wc-verify-tree-v1` snapshots under a `verifying_quiesced` lease, plus independent-reviewer inequality when required; Store gates block `Completed` and verification-gated Goal completion otherwise. Budget caps and exact-decimal USD / cumulative-token telemetry fail closed when unsupported.
- **Kill switch is not an authority bypass.** `WEBCODEX_CONTROL_PLANE_SCHEDULER=off`, `false`, or `0` disables background Scheduler, recovery, and retention ticks only; explicit APIs, approvals, sandbox, egress, and capability gates remain enforced.

---

## 3. Hard boundaries not relaxed by `trusted_agent`

Authority mode is a decision layer above hard safety, never a replacement for
it. The following are enforced independently and are **not** overridable by
any authority mode:

| Hard rule | Enforcement home (examples) |
|---|---|
| OAuth scopes / token classes | Scope check, agent authorization |
| Project boundary / allowed roots | Model requests cannot extend roots. Explicit local operator project selection can persist the exact canonical root; path/namespace/escape checks remain. |
| Explicitly read-only sessions deny writes and shell/jobs | Session guard **before** mutation |
| Unknown explicit `session_id` → `unknown_session_id` | Session resolution |
| Owning principal of a retention-expired Closed Session → `session_retention_expired` with `RecoveryKind::NoAction`; any other principal receives `unknown_session_id` | Session resolution |
| Path and sensitive-path policy | File tools + `policy_rejected` / hard-deny detection |
| Concurrent-overwrite guards (stale SHA / guarded edits) | Transactional edit tools |
| Credential redaction | Logging / evidence rules |
| Job cancel / reclaim semantics | Job lifecycle |
| Immutable release targets (no moving published tags) | Release process rules |

`trusted_agent` only means "no extra human gate after hard safety allows
execution." A hard-denied tool outcome suppresses the soft authority attach so
auto-authorization metadata is never claimed on policy/session/path hard
denies.

---

## 4. Execution chain and decision shape

Authoritative gate is ToolRuntime dispatch, evaluated **once** per
permission-bearing request, before mutation:

```text
request / project resolution / explicit Session + recorder authorization
  → business/recorder Session existence + project-mismatch guards
  → explicit business Session guard (e.g. read_only) before mutation
  → agent authorization / scopes
  → authority evaluation (exactly once)
        trusted_agent → auto_approved (reason trusted_agent_authority)
        restricted    → denied (reason restricted_requires_human_authorization)
        invalid       → denied (reason invalid_authority_mode:...)
  → tool execution only on allow
  → hard tool-internal safety checks remain effective
  → hard-denied output suppresses the soft authority attach
  → else attach the same decision + optional ledger record
```

Decision wire shape (stable for ledger / handoff consumers):

| Field | Meaning |
|---|---|
| `required` | `true` when a decision is emitted |
| `policy` | `trusted_agent`, `restricted`, or `invalid` |
| `request_id` | `wc_perm_*` UUID, one per decision |
| `status` | `auto_approved` or `denied` |
| `reason` | `trusted_agent_authority`, `restricted_requires_human_authorization`, `invalid_authority_mode:...` |
| `risk` | Coarse risk label from tool metadata (`write`, `patch`, `shell`, `job`, `destructive`, …) |
| `tool_name` | Runtime tool name |
| `project` | Optional project id from the call |

Read-only / non-permission-bearing tools emit **no** decision object — no fake
approval records. They remain subject to hard safety.

---

## 5. Invariants (must hold)

1. **One authority decision per request** that reaches the gate for a
   permission-bearing tool; one `wc_perm_*` id per decision; the kernel reuses
   the attached decision and never re-evaluates.
2. **Invalid configuration fails closed** — unknown or conflicting legacy settings
   never fall back to allow.
3. **Hard safety is never bypassed by authority mode.**
4. **`restricted` never silently auto-approves** runtime tools.
5. **Read-only / not-required tools never invent approval records.**
6. **Hard-denied tool outcomes suppress the soft authority attach.**
7. **Every trusted-agent auto-execution remains auditable** through the canonical runtime/session evidence path; no parallel Connector approval/event ledger is required.
8. **External release actions stay user-task-scoped** under `trusted_agent`;
   they are not blanket-authorized by the mode.

---

## 6. Layering model

```text
┌─────────────────────────────────────────────────────────────┐
│ AuthN / Scopes / Agent capability  (who may call tools)     │
├─────────────────────────────────────────────────────────────┤
│ Hard safety rules  (path, secrets, session guard, project)  │
│   — not overridable by authority mode                       │
├─────────────────────────────────────────────────────────────┤
│ Authority decision  (trusted_agent | restricted)            │
├─────────────────────────────────────────────────────────────┤
│ ToolRuntime mutation / shell / job execution                │
├─────────────────────────────────────────────────────────────┤
│ Evidence sinks: Workflow ledger, Action Audit, task events  │
│ — record, do not decide                                     │
└─────────────────────────────────────────────────────────────┘
```

**Auth** answers identity and coarse tool scopes.
**Hard safety** answers absolute product/agent safety.
**Authority** answers whether consequential work auto-executes or requires a
human.
**Sessions / Audit / Trace** answer continuity and observability.

Authority never creates, switches, or closes a Workflow Session, and audit
never reverse-controls authority decisions.

---

## 7. Observability

Safe decision fields: `wc_perm_*` id, policy, status, reason, risk, tool name,
project, workflow session id (via ledger context), and for
`authority_auto_authorized` events the mode, source, resolved rule, action
hash/summary, risk, principal, and project.

Forbidden in decision records and task events: full tool parameters, file
contents/patches, secrets/tokens/credentials, user prompts, and large tool
results or stdout/stderr.

---

## 8. Non-goals

- No approval UI or notification system for `trusted_agent`; the Desktop
  Approvals panel applies only to explicit opt-in `guarded`/approval-gate
  requests approved by the local operator.
- No multi-person approval, RBAC, or distributed policy engine.
- No per-tool authority overrides in env; one global mode plus tool metadata.
- No restoration of the former permission system; only the unambiguous
  configuration aliases in section 1 migrate to the current authority modes.
