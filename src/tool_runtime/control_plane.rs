//! Canonical model-facing Control-Plane tool handlers.
//!
//! No approval-decision (`approve_*`, `deny_*`, `revoke_*`) tool exists here
//! or anywhere in the model-visible tool surface. Models may only submit
//! plans, request pending approvals/top-ups, read scoped status, verify,
//! integrate, and park/resume input waits. Every decision belongs exclusively
//! to an authenticated `LocalOperatorSession` on the security plane HTTP API.

use super::{RecoveryKind, ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use crate::control_plane::state_projection::{project_plan_state, project_task_state};
use crate::runner_http::RunnerFeature;
use serde_json::{json, Value};
use std::time::Duration;
use webcodex_core::control_plane::{
    BudgetCapDimension, ControlPlanApprovalStatus, ControlPlanSpec, ReviewerVerdict,
    VerificationIgnoredPolicy, VerificationSnapshotAlgorithm, VerificationSnapshotCompleteness,
    VerificationVerdict, WorktreeLeaseState,
};
use webcodex_core::runner_protocol::{
    RUNNER_CAPABILITY_MANAGED_WORKTREE_LIFECYCLE_V1, RUNNER_CAPABILITY_VERIFICATION_SNAPSHOT_V1,
};
use webcodex_core::validation_bridge::{
    parse_validation_bridge_result_envelope, ValidationBridgeRequest,
    VALIDATION_BRIDGE_PROTOCOL_VERSION,
};
use webcodex_core::validation_source::ValidationFreshness;
use webcodex_store::{Database, NewVerificationEvidence};

fn principal(
    auth: Option<&AuthContext>,
) -> Result<webcodex_store::CommunicationPrincipal, ToolResult> {
    super::communication::communication_principal(auth)
}

fn emit_plan_projection(runtime: &ToolRuntime, plan_id: &str) {
    if let Some(cp) = runtime
        .control_plane
        .clone()
        .or_else(crate::control_plane::active_runtime)
    {
        cp.emit_plan_projection(plan_id);
    }
}

fn emit_task_projection(runtime: &ToolRuntime, task_id: &str) {
    if let Some(cp) = runtime
        .control_plane
        .clone()
        .or_else(crate::control_plane::active_runtime)
    {
        cp.emit_task_projection(task_id, crate::control_plane::unix_ms_now());
    }
}

fn emit_approval_changed(
    runtime: &ToolRuntime,
    approval_id: &str,
    approval_origin: &str,
    owner: Option<(String, String)>,
) {
    if let Some(cp) = runtime
        .control_plane
        .clone()
        .or_else(crate::control_plane::active_runtime)
    {
        cp.emit_approval_changed(approval_id, approval_origin, owner);
    }
}

fn control_db(runtime: &ToolRuntime) -> Option<&std::sync::Arc<Database>> {
    runtime
        .communication_db
        .as_ref()
        .or(runtime.security_db.as_ref())
}

fn store_unavailable() -> ToolResult {
    ToolResult::err_with_output(
        "Control-plane storage is unavailable in this runtime",
        json!({"error_kind": "control_plane_store_unavailable", "state_changed": false}),
    )
    .with_recovery(RecoveryKind::UserAction)
}

fn fail(code: &str, message: impl Into<String>) -> ToolResult {
    ToolResult::err_with_output(message, json!({"error_kind": code, "state_changed": false}))
        .with_recovery(RecoveryKind::FixInput)
}

fn ok_json(value: Value) -> ToolResult {
    ToolResult::ok(value)
}

fn ensure_task_owned(
    db: &Database,
    principal: &webcodex_store::CommunicationPrincipal,
    task_id: &str,
) -> Result<webcodex_store::AgentTaskDetail, ToolResult> {
    db.read_agent_task(principal, task_id)
        .map_err(|_| fail("agent_task_not_found", "AgentTask not found"))
}

fn ensure_plan_owned(
    db: &Database,
    principal: &webcodex_store::CommunicationPrincipal,
    plan_id: &str,
) -> Result<webcodex_store::ControlPlanRecord, ToolResult> {
    db.get_control_plan_for_principal(principal, plan_id)
        .ok()
        .flatten()
        .ok_or_else(|| fail("control_plan_not_found", "Control plan not found"))
}

fn ensure_budget_owned(
    db: &Database,
    principal: &webcodex_store::CommunicationPrincipal,
    budget_id: &str,
) -> Result<webcodex_store::TaskBudgetRecord, ToolResult> {
    let accessible = db
        .control_plane_budget_accessible_for_principal(budget_id, principal)
        .unwrap_or(false);
    if !accessible {
        return Err(fail("budget_not_found", "Task budget not found"));
    }
    db.get_budget(budget_id)
        .ok()
        .flatten()
        .ok_or_else(|| fail("budget_not_found", "Task budget not found"))
}

fn adapter_dimensions(raw: &str) -> (String, String, String) {
    let lower = raw.to_ascii_lowercase();
    if lower == "pyright" {
        return (
            "pyright".to_string(),
            "python".to_string(),
            "typecheck".to_string(),
        );
    }
    let language =
        if lower.contains("python") || lower.starts_with("py_") || lower.starts_with("py:") {
            "python"
        } else if lower.contains("node") || lower.contains("npm") || lower.contains("javascript") {
            "node"
        } else {
            "rust"
        };
    let validation_kind = if lower.contains("lint") || lower.contains("clippy") {
        "lint"
    } else if lower.contains("build") {
        "build"
    } else if lower.contains("typecheck") || lower.contains("pyright") {
        "typecheck"
    } else {
        "test"
    };
    (
        raw.to_string(),
        language.to_string(),
        validation_kind.to_string(),
    )
}

fn valid_adapter_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':' | b'.'))
}

struct BoundRunner {
    client_id: String,
    runner_instance_id: String,
    local_project_id: String,
    runtime_project_id: String,
}

async fn resolve_bound_runner(
    runtime: &ToolRuntime,
    db: &Database,
    auth: Option<&AuthContext>,
    project_ref: &str,
    verification_snapshot: bool,
    managed_worktree_lifecycle: bool,
) -> Result<BoundRunner, ToolResult> {
    let project_ref = project_ref.trim();
    if project_ref.is_empty() {
        return Err(fail(
            "runner_security_capability_missing",
            "Task has no authoritative bound Runner Project",
        ));
    }
    let resolved = runtime
        .resolve_project_input_for_auth(project_ref, auth)
        .await
        .map_err(|_| {
            fail(
                "runner_security_capability_missing",
                "Authoritative bound Runner Project could not be resolved for this principal",
            )
        })?;
    if !resolved.runner_connected {
        return Err(fail(
            "runner_security_capability_missing",
            "Authoritative bound Runner is offline",
        ));
    }
    let client_id = resolved.config.client_id.clone();
    let prefix = format!("agent:{client_id}:");
    let local_project_id = resolved
        .resolved_id
        .strip_prefix(&prefix)
        .unwrap_or(&resolved.resolved_id)
        .to_string();
    if local_project_id.trim().is_empty() || local_project_id.contains(':') {
        return Err(fail(
            "runner_security_capability_missing",
            "Bound Project identity is not a Runner-local project id",
        ));
    }
    let access = crate::runner_http::runner_access_from_auth(auth);
    let Some(view) = runtime
        .runner_registry
        .get_runner_semantic_view_for_auth(&client_id, access.as_ref())
        .await
    else {
        return Err(fail(
            "runner_security_capability_missing",
            "Authoritative bound Runner is unavailable for this principal",
        ));
    };
    if !view.view.connected || view.view.runner_instance_id != resolved.runner_instance_id {
        return Err(fail(
            "runner_security_capability_missing",
            "Authoritative bound Runner instance is disconnected or replaced",
        ));
    }
    if verification_snapshot && !view.supports(RunnerFeature::VerificationSnapshotV1) {
        return Err(fail(
            "runner_security_capability_missing",
            format!("Bound Runner lacks capability {RUNNER_CAPABILITY_VERIFICATION_SNAPSHOT_V1}"),
        ));
    }
    if managed_worktree_lifecycle && !view.supports(RunnerFeature::ManagedWorktreeLifecycleV1) {
        return Err(fail(
            "runner_security_capability_missing",
            format!(
                "Bound Runner lacks capability {RUNNER_CAPABILITY_MANAGED_WORKTREE_LIFECYCLE_V1}"
            ),
        ));
    }
    let policy = db
        .get_project_security_policy(&resolved.resolved_id)
        .ok()
        .flatten()
        .unwrap_or_default();
    if matches!(
        policy.sandbox_override,
        Some(webcodex_core::security_plane::SandboxMode::OsSandbox)
    ) && !view.supports(RunnerFeature::SandboxPolicyV1)
    {
        return Err(fail(
            "runner_security_capability_missing",
            "Bound Runner lacks required capability sandbox_policy_v1",
        ));
    }
    Ok(BoundRunner {
        client_id,
        runner_instance_id: view.view.runner_instance_id.clone(),
        local_project_id,
        runtime_project_id: resolved.resolved_id,
    })
}

fn resolve_verification_adapters(
    db: &Database,
    snapshot: &webcodex_store::ControlPlaneTaskSnapshot,
    requested: Option<Vec<String>>,
) -> Result<Vec<String>, ToolResult> {
    let invalid = |message: &str| fail("invalid_verification_profile", message);
    let allowed: Vec<String>;
    let has_plan = snapshot.plan_id.is_some();
    if let Some(plan_id) = snapshot.plan_id.as_deref() {
        let plan = db
            .get_control_plan(plan_id)
            .ok()
            .flatten()
            .ok_or_else(|| invalid("Approved control plan is unavailable"))?;
        if plan.approval_status != ControlPlanApprovalStatus::Approved {
            return Err(invalid("Task control plan is not approved"));
        }
        let spec: ControlPlanSpec = serde_json::from_str(&plan.plan_spec_json)
            .map_err(|_| invalid("Approved control plan specification is corrupt"))?;
        let step_id = snapshot
            .goal_step_id
            .as_deref()
            .ok_or_else(|| invalid("Task has no control-plan step binding"))?;
        let step = spec
            .steps
            .into_iter()
            .find(|step| step.step_id == step_id)
            .ok_or_else(|| invalid("Task control-plan step no longer exists"))?;
        allowed = step.validation_adapter_ids;
    } else {
        // Legacy non-plan tasks only accept the closed built-in adapter set.
        allowed = vec!["pyright".to_string()];
        if requested.is_none() {
            return Err(invalid(
                "Verification requires an explicit validation adapter profile",
            ));
        }
    }
    if allowed.is_empty()
        || allowed.len() > 16
        || allowed.iter().any(|id| !valid_adapter_id(id))
        || allowed
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != allowed.len()
    {
        return Err(invalid(
            "Verification adapter profile is empty, duplicate, or invalid",
        ));
    }
    let selected = requested.unwrap_or_else(|| allowed.clone());
    if selected.is_empty()
        || selected.len() > 16
        || selected.iter().any(|id| !valid_adapter_id(id))
        || selected
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != selected.len()
    {
        return Err(invalid(
            "Requested validation_adapter_ids are empty, duplicate, or invalid",
        ));
    }
    let allowed_set: std::collections::BTreeSet<&str> =
        allowed.iter().map(String::as_str).collect();
    if selected.iter().any(|id| !allowed_set.contains(id.as_str())) {
        return Err(invalid(
            "Requested validation adapter is not allowlisted by the task plan",
        ));
    }
    if has_plan
        && allowed
            .iter()
            .any(|id| !selected.iter().any(|selected| selected == id))
    {
        return Err(invalid(
            "Every required plan validation adapter must be executed",
        ));
    }
    Ok(allowed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IntegrationFailureOutcome {
    uncertain: bool,
    detail: String,
}

fn classify_integration_failure(
    response: &webcodex_core::runner_protocol::ShellRunResponse,
) -> IntegrationFailureOutcome {
    let parsed = response
        .stdout
        .as_deref()
        .and_then(|stdout| serde_json::from_str::<Value>(stdout).ok());
    let state_changed = parsed
        .as_ref()
        .and_then(|value| value.get("state_changed"))
        .and_then(Value::as_bool);
    let error_code = parsed
        .as_ref()
        .and_then(|value| {
            value
                .get("error_code")
                .or_else(|| value.get("code"))
                .or_else(|| value.get("failure_kind"))
        })
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let message = parsed
        .as_ref()
        .and_then(|value| {
            value
                .get("message")
                .or_else(|| value.get("detail"))
                .or_else(|| value.get("error"))
        })
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let combined = format!(
        "{} {} {} {} {}",
        response.error.as_deref().unwrap_or(""),
        response.stderr.as_deref().unwrap_or(""),
        response.stdout.as_deref().unwrap_or(""),
        error_code,
        message
    )
    .to_ascii_lowercase();
    let code_lower = error_code.to_ascii_lowercase();
    let uncertain = state_changed != Some(false)
        || code_lower.contains("rollback_failed")
        || code_lower.contains("integration_unverified")
        || code_lower.contains("removal_failed")
        || code_lower.contains("cleanup")
        || code_lower.contains("post_merge")
        || combined.contains("managed_worktree_merge_rollback_failed")
        || combined.contains("managed_worktree_integration_unverified")
        || combined.contains("managed_worktree_removal_failed")
        || combined.contains("outcome_unknown")
        || combined.contains("timeout")
        || combined.contains("transport")
        || combined.contains("disconnected")
        || (response.success && response.exit_code.is_none());
    let pick = |value: Option<&str>| {
        value
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    let detail = pick(response.error.as_deref())
        .or_else(|| pick(response.stderr.as_deref()))
        .or_else(|| {
            let joined = [
                (!error_code.trim().is_empty()).then_some(error_code.trim()),
                (!message.trim().is_empty()).then_some(message.trim()),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(": ");
            (!joined.is_empty()).then_some(joined)
        })
        .or_else(|| pick(response.stdout.as_deref()))
        .unwrap_or_else(|| "Runner managed worktree integration failed".to_string());
    IntegrationFailureOutcome { uncertain, detail }
}

fn parse_replayed_idempotency(response_json: &str) -> Result<Value, ToolResult> {
    let mut value: Value = serde_json::from_str(response_json)
        .map_err(|error| fail("idempotency_record_invalid", error.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        object.insert("replayed".to_string(), json!(true));
    }
    Ok(value)
}

fn claim_runner_idempotency(
    db: &Database,
    principal: &webcodex_store::CommunicationPrincipal,
    operation: &str,
    key: &str,
    request: &Value,
    now_ms: i64,
) -> Result<Option<Value>, ToolResult> {
    webcodex_store::validate_control_plane_idempotency_key(key)
        .map_err(|error| fail("invalid_idempotency_key", error.to_string()))?;
    match db.claim_control_plane_idempotent_operation(
        &principal.digest,
        operation,
        key,
        request,
        now_ms,
    ) {
        Ok(webcodex_store::ControlPlaneIdempotencyClaim::Claimed) => Ok(None),
        Ok(webcodex_store::ControlPlaneIdempotencyClaim::Replayed { response_json, .. }) => {
            Ok(Some(parse_replayed_idempotency(&response_json)?))
        }
        Ok(webcodex_store::ControlPlaneIdempotencyClaim::InProgress) => Err(fail(
            "idempotency_in_progress",
            "An identical idempotent operation is already in progress",
        )),
        Err(error) if error.to_string().contains("idempotency_key_conflict") => Err(fail(
            "idempotency_key_conflict",
            "idempotency key was already used with a different request",
        )),
        Err(error) => Err(fail("idempotency_lookup_failed", error.to_string())),
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_runner_idempotency(
    db: &Database,
    principal: &webcodex_store::CommunicationPrincipal,
    operation: &str,
    key: &str,
    request: &Value,
    resource_id: &str,
    value: &Value,
    now_ms: i64,
) -> ToolResult {
    let response_json = match serde_json::to_string(value) {
        Ok(value) => value,
        Err(error) => return fail("idempotency_response_invalid", error.to_string()),
    };
    match db.complete_control_plane_idempotent_claim(
        &principal.digest,
        operation,
        key,
        request,
        resource_id,
        &response_json,
        now_ms,
    ) {
        Ok(outcome) => match parse_replayed_idempotency(&outcome.response_json) {
            Ok(mut stored) => {
                if let Some(object) = stored.as_object_mut() {
                    object.insert("replayed".to_string(), json!(outcome.replayed));
                }
                ok_json(stored)
            }
            Err(result) => result,
        },
        Err(error) => fail("idempotency_record_failed", error.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn perform_control_plane_verify(
    runtime: &ToolRuntime,
    db: &Database,
    principal: &webcodex_store::CommunicationPrincipal,
    auth: Option<&AuthContext>,
    detail: webcodex_store::AgentTaskDetail,
    task_id: String,
    attempt_id: String,
    validation_adapter_ids: Option<Vec<String>>,
    now_ms: i64,
) -> Result<Value, ToolResult> {
    let snapshot = match db.load_control_plane_task_snapshot(&task_id, now_ms) {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return Err(fail("agent_task_not_found", "AgentTask not found")),
        Err(error) => return Err(fail("control_plane_store_error", error.to_string())),
    };
    let Some(attempt) = snapshot.latest_attempt_id.as_deref() else {
        return Err(fail(
            "verification_attempt_required",
            "Task has no fenced attempt",
        ));
    };
    if attempt != attempt_id {
        return Err(fail(
            "verification_attempt_stale",
            "attempt_id is not the latest fenced attempt",
        ));
    }
    if snapshot.latest_attempt_state.as_deref() != Some("active")
        || snapshot
            .latest_attempt_lease_expires_at_unix_ms
            .is_none_or(|lease| lease <= now_ms)
    {
        return Err(fail(
            "verification_attempt_stale",
            "Verification requires an active unexpired attempt",
        ));
    }
    let Some(fence) = snapshot
        .latest_attempt_fence
        .clone()
        .filter(|fence| !fence.trim().is_empty())
    else {
        return Err(fail(
            "verification_attempt_stale",
            "Attempt fence is unavailable",
        ));
    };
    let generation = snapshot
        .latest_attempt_controller_generation
        .filter(|value| *value >= 1)
        .unwrap_or(0);
    if generation < 1 {
        return Err(fail(
            "invalid_attempt_controller_generation",
            "Attempt controller generation is unavailable",
        ));
    }
    let Some(assignee_agent_id) = snapshot.assignee_agent_id.as_deref() else {
        return Err(fail(
            "agent_task_assignee_missing",
            "AgentTask has no assignee; verification cannot bind completion",
        ));
    };
    let required_adapters = resolve_verification_adapters(db, &snapshot, validation_adapter_ids)?;
    if db
        .control_plane_attempt_has_active_coding_run(&task_id, &attempt_id)
        .unwrap_or(true)
    {
        return Err(fail(
            "verification_worker_still_running",
            "An active CodingAgentRun is still running for this attempt",
        ));
    }
    let leases = match db.list_worktree_leases_for_task(&task_id, 16) {
        Ok(leases) => leases,
        Err(error) => return Err(fail("worktree_lease_unavailable", error.to_string())),
    };
    let matching_lease = leases
        .iter()
        .find(|lease| lease.attempt_id == attempt_id && lease.state == WorktreeLeaseState::Active)
        .or_else(|| {
            leases.iter().find(|lease| {
                lease.attempt_id == attempt_id
                    && lease.state == WorktreeLeaseState::VerifyingQuiesced
            })
        });
    let lease_id = matching_lease.map(|lease| lease.lease_id.clone());
    let project_ref = matching_lease
        .map(|lease| lease.worktree_project_id.clone())
        .or_else(|| detail.summary.referenced_project_id.clone())
        .unwrap_or_default();
    let bound = resolve_bound_runner(runtime, db, auth, &project_ref, true, false).await?;
    if let Some(lease) = matching_lease {
        if lease.state == WorktreeLeaseState::Active {
            if let Err(error) = crate::control_plane::worktree_coordinator::quiesce_for_verification(
                db,
                &lease.lease_id,
                now_ms,
            ) {
                return Err(fail("worktree_quiesce_failed", error.to_string()));
            }
        }
    }
    if !db
        .set_control_plane_attempt_verification_phase(
            &task_id,
            &attempt_id,
            &fence,
            "verifying",
            now_ms,
        )
        .unwrap_or(false)
    {
        return Err(fail(
            "verification_attempt_stale",
            "Attempt is no longer active",
        ));
    }
    let requested_policy = VerificationIgnoredPolicy::ExcludeBuildCachesOnly;
    let mut shared_snapshot: Option<(
        webcodex_core::control_plane::VerificationTreeSnapshot,
        webcodex_core::control_plane::VerificationTreeSnapshot,
    )> = None;
    let mut request_ids = Vec::with_capacity(required_adapters.len());
    let mut diff_sha256: Option<String> = None;
    for adapter in &required_adapters {
        let (adapter_id, language, validation_kind) = adapter_dimensions(adapter);
        let bridge_request = ValidationBridgeRequest {
            protocol_version: VALIDATION_BRIDGE_PROTOCOL_VERSION,
            adapter_id,
            language,
            validation_kind,
            project_id: bound.local_project_id.clone(),
            cwd: None,
            targets: Vec::new(),
            timeout_secs: 120,
            capture_verification_snapshot: Some(true),
            ignored_policy: Some(requested_policy),
        };
        let enqueue = runtime
            .runner_registry
            .enqueue_validation_bridge_for_project(
                &bound.client_id,
                bridge_request,
                Some(&bound.runtime_project_id),
                "control_plane".to_string(),
            )
            .await;
        let (request_id, rx) = match enqueue {
            Ok(value) => value,
            Err(error) => {
                let _ = db.set_control_plane_attempt_verification_phase(
                    &task_id,
                    &attempt_id,
                    &fence,
                    "failed",
                    now_ms,
                );
                return Err(fail("verification_runner_rejected", error));
            }
        };
        request_ids.push(request_id.clone());
        let response = match tokio::time::timeout(Duration::from_secs(125), rx).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => {
                let _ = db.set_control_plane_attempt_verification_phase(
                    &task_id,
                    &attempt_id,
                    &fence,
                    "failed",
                    now_ms,
                );
                return Err(fail(
                    "verification_runner_disconnected",
                    "Runner validation response channel closed",
                ));
            }
            Err(_) => {
                let _ = db.set_control_plane_attempt_verification_phase(
                    &task_id,
                    &attempt_id,
                    &fence,
                    "failed",
                    now_ms,
                );
                return Err(fail(
                    "verification_runner_timeout",
                    "Runner validation timed out",
                ));
            }
        };
        let Some(stdout) = response.stdout.as_deref() else {
            let _ = db.set_control_plane_attempt_verification_phase(
                &task_id,
                &attempt_id,
                &fence,
                "failed",
                now_ms,
            );
            return Err(fail(
                "verification_runner_invalid_response",
                "Runner validation returned no result envelope",
            ));
        };
        let envelope = match parse_validation_bridge_result_envelope(stdout) {
            Ok(envelope) => envelope,
            Err(error) => {
                let _ = db.set_control_plane_attempt_verification_phase(
                    &task_id,
                    &attempt_id,
                    &fence,
                    "failed",
                    now_ms,
                );
                return Err(fail("verification_runner_invalid_response", error));
            }
        };
        let Some(result) = envelope.result.as_ref() else {
            let _ = db.set_control_plane_attempt_verification_phase(
                &task_id,
                &attempt_id,
                &fence,
                "failed",
                now_ms,
            );
            let message = envelope
                .error
                .as_ref()
                .map(|error| format!("{}: {}", error.code, error.message))
                .unwrap_or_else(|| "Runner validation failed".to_string());
            return Err(fail("verification_runner_failed", message));
        };
        if !envelope.success || !result.success {
            let _ = db.set_control_plane_attempt_verification_phase(
                &task_id,
                &attempt_id,
                &fence,
                "failed",
                now_ms,
            );
            return Err(fail(
                "verification_runner_failed",
                result
                    .failure_kind
                    .clone()
                    .unwrap_or_else(|| "Runner validation reported failure".to_string()),
            ));
        }
        let (Some(pre), Some(post)) = (result.pre_snapshot.as_ref(), result.post_snapshot.as_ref())
        else {
            let _ = db.set_control_plane_attempt_verification_phase(
                &task_id,
                &attempt_id,
                &fence,
                "failed",
                now_ms,
            );
            return Err(fail(
                "verification_snapshot_incomplete",
                "Runner validation returned incomplete snapshots",
            ));
        };
        let freshness = ValidationFreshness::from_verification_snapshots(Some(pre), Some(post));
        if !pre.is_complete()
            || !post.is_complete()
            || !pre.same_complete_tree(post)
            || !freshness.is_current()
            || pre.ignored_policy != post.ignored_policy
        {
            let _ = db.set_control_plane_attempt_verification_phase(
                &task_id,
                &attempt_id,
                &fence,
                "failed",
                now_ms,
            );
            return Err(fail(
                "verification_snapshot_incomplete",
                "Verification requires complete matching pre and post tree snapshots",
            ));
        }
        if let Some((first_pre, first_post)) = &shared_snapshot {
            if first_pre.head_sha != pre.head_sha
                || first_post.head_sha != post.head_sha
                || first_pre.head_tree_sha != pre.head_tree_sha
                || first_post.head_tree_sha != post.head_tree_sha
                || first_pre.index_sha256 != pre.index_sha256
                || first_post.index_sha256 != post.index_sha256
                || first_pre.tree_snapshot_sha256 != pre.tree_snapshot_sha256
                || first_post.tree_snapshot_sha256 != post.tree_snapshot_sha256
                || first_pre.ignored_policy != pre.ignored_policy
                || first_post.ignored_policy != post.ignored_policy
            {
                let _ = db.set_control_plane_attempt_verification_phase(
                    &task_id,
                    &attempt_id,
                    &fence,
                    "failed",
                    now_ms,
                );
                return Err(fail(
                    "verification_snapshot_mismatch",
                    "All required adapters must observe the exact same complete tree snapshot",
                ));
            }
        } else {
            diff_sha256 = result
                .diff_sha256
                .clone()
                .or_else(|| post.diff_sha256.clone());
            shared_snapshot = Some((pre.clone(), post.clone()));
        }
    }
    let Some((pre, post)) = shared_snapshot else {
        return Err(fail(
            "invalid_verification_profile",
            "No verification adapter was executed",
        ));
    };
    let pre_json = serde_json::to_string(&pre)
        .map_err(|error| fail("verification_evidence_rejected", error.to_string()))?;
    let post_json = serde_json::to_string(&post)
        .map_err(|error| fail("verification_evidence_rejected", error.to_string()))?;
    let evidence_input = NewVerificationEvidence {
        task_id: task_id.clone(),
        attempt_id: attempt_id.clone(),
        attempt_fence: fence.clone(),
        run_id: None,
        lease_id: lease_id.clone(),
        runner_id: bound.runner_instance_id.clone(),
        snapshot_algorithm: VerificationSnapshotAlgorithm::WcVerifyTreeV1,
        completeness: VerificationSnapshotCompleteness::Complete,
        ignored_policy: post.ignored_policy,
        pre_head_sha: pre.head_sha.clone(),
        post_head_sha: post.head_sha.clone(),
        live_head_sha: Some(post.head_sha.clone()),
        pre_tree_snapshot_sha256: pre.tree_snapshot_sha256.clone(),
        post_tree_snapshot_sha256: post.tree_snapshot_sha256.clone(),
        live_tree_snapshot_sha256: Some(post.tree_snapshot_sha256.clone()),
        pre_snapshot_json: Some(pre_json),
        post_snapshot_json: Some(post_json.clone()),
        live_snapshot_json: Some(post_json),
        diff_sha256,
        validation_summary_json: Some(
            json!({
                "adapters": required_adapters,
                "request_ids": request_ids,
                "all_adapters_same_snapshot": true,
                "freshness_current": true,
            })
            .to_string(),
        ),
        verdict: VerificationVerdict::Passed,
        reviewer_agent_id: None,
        reviewer_verdict: if snapshot.require_independent_review {
            ReviewerVerdict::Pending
        } else {
            ReviewerVerdict::None
        },
    };
    let evidence = match db.record_verification_evidence(&evidence_input, now_ms) {
        Ok(evidence) => evidence,
        Err(error) => {
            let _ = db.set_control_plane_attempt_verification_phase(
                &task_id,
                &attempt_id,
                &fence,
                "failed",
                now_ms,
            );
            return Err(fail("verification_evidence_rejected", error.to_string()));
        }
    };
    if snapshot.require_independent_review {
        let _ = db.set_control_plane_attempt_verification_phase(
            &task_id,
            &attempt_id,
            &fence,
            "verifying",
            now_ms,
        );
        return Ok(json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "evidence_id": evidence.evidence_id,
            "verdict": evidence.verdict.as_str(),
            "completeness": evidence.completeness.as_str(),
            "lease_id": evidence.lease_id,
            "runner_id": evidence.runner_id,
            "awaiting_independent_review": true,
            "reviewer_verdict": "pending",
            "verification_phase": "verifying",
            "replayed": false,
        }));
    }
    if !db
        .set_control_plane_attempt_verification_phase(
            &task_id,
            &attempt_id,
            &fence,
            "verified",
            now_ms,
        )
        .unwrap_or(false)
    {
        return Err(fail(
            "verification_attempt_stale",
            "Attempt became stale while recording verification",
        ));
    }
    if let Err(error) = db.attach_agent_task_verification_evidence(
        principal,
        &task_id,
        &attempt_id,
        assignee_agent_id,
        &fence,
        generation,
        &evidence.evidence_id,
        Some(now_ms),
    ) {
        return Err(fail(
            "verification_evidence_attach_rejected",
            error.to_string(),
        ));
    }
    Ok(json!({
        "task_id": task_id,
        "attempt_id": attempt_id,
        "evidence_id": evidence.evidence_id,
        "verdict": evidence.verdict.as_str(),
        "completeness": evidence.completeness.as_str(),
        "lease_id": evidence.lease_id,
        "runner_id": evidence.runner_id,
        "awaiting_independent_review": false,
        "verification_phase": "verified",
        "replayed": false,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn perform_control_plane_integrate(
    runtime: &ToolRuntime,
    db: &Database,
    _principal: &webcodex_store::CommunicationPrincipal,
    auth: Option<&AuthContext>,
    detail: webcodex_store::AgentTaskDetail,
    task_id: String,
    attempt_id: String,
    expected_tree_snapshot_sha256: String,
    ignored_policy: Option<String>,
    now_ms: i64,
) -> Result<Value, ToolResult> {
    let snapshot = match db.load_control_plane_task_snapshot(&task_id, now_ms) {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return Err(fail("agent_task_not_found", "AgentTask not found")),
        Err(error) => return Err(fail("control_plane_store_error", error.to_string())),
    };
    if snapshot.latest_attempt_id.as_deref() != Some(attempt_id.as_str()) {
        return Err(fail(
            "integration_attempt_stale",
            "attempt_id is not the latest fenced attempt",
        ));
    }
    let leases = match db.list_worktree_leases_for_task(&task_id, 16) {
        Ok(leases) => leases,
        Err(error) => return Err(fail("worktree_lease_unavailable", error.to_string())),
    };
    let Some(lease) = leases.into_iter().find(|lease| {
        lease.attempt_id == attempt_id && lease.state == WorktreeLeaseState::VerifyingQuiesced
    }) else {
        return Err(fail(
            "worktree_quiescence_required",
            "Integration requires a verifying_quiesced managed worktree lease",
        ));
    };
    let evidence = match db.latest_verification_evidence_for_attempt(&attempt_id) {
        Ok(Some(evidence)) => evidence,
        _ => {
            return Err(fail(
                "verification_evidence_required",
                "Integration requires immutable verification evidence for this attempt",
            ))
        }
    };
    let evidence_policy = evidence.ignored_policy.as_str().to_string();
    if evidence.verdict != VerificationVerdict::Passed
        || evidence.completeness != VerificationSnapshotCompleteness::Complete
        || evidence.lease_id.as_deref() != Some(lease.lease_id.as_str())
        || evidence.pre_head_sha != evidence.post_head_sha
        || evidence.pre_tree_snapshot_sha256 != evidence.post_tree_snapshot_sha256
        || evidence.live_head_sha.as_deref() != Some(evidence.post_head_sha.as_str())
        || evidence.live_tree_snapshot_sha256.as_deref()
            != Some(evidence.post_tree_snapshot_sha256.as_str())
        || evidence.post_tree_snapshot_sha256 != expected_tree_snapshot_sha256
    {
        return Err(fail(
            "verification_evidence_mismatch",
            "Verification evidence is incomplete, failed, mismatched, or not bound to this lease",
        ));
    }
    if let Some(requested) = ignored_policy.as_deref() {
        if evidence_policy != requested {
            return Err(fail(
                "ignored_policy_mismatch",
                "ignored_policy must match the immutable verification snapshot policy",
            ));
        }
    }
    let project_ref = if lease.worktree_project_id.trim().is_empty() {
        detail
            .summary
            .referenced_project_id
            .clone()
            .unwrap_or_default()
    } else {
        lease.worktree_project_id.clone()
    };
    let bound = resolve_bound_runner(runtime, db, auth, &project_ref, false, true).await?;
    if evidence.runner_id != bound.runner_instance_id {
        return Err(fail(
            "worktree_integration_evidence_mismatch",
            "Verification evidence was not produced by the authoritative bound Runner instance",
        ));
    }
    if let Err(error) = crate::control_plane::worktree_coordinator::open_integration_checked(
        db,
        &lease.lease_id,
        &expected_tree_snapshot_sha256,
        &evidence_policy,
        Some(&bound.runner_instance_id),
        now_ms,
    ) {
        return Err(fail("worktree_integration_rejected", error.to_string()));
    }
    let integrate_payload = json!({
        "project_id": bound.local_project_id,
        "path": lease.worktree_path,
        "expected_base_sha": evidence.pre_head_sha,
        "lease_state": "integrating",
        "expected_tree_snapshot_sha256": expected_tree_snapshot_sha256,
        "ignored_policy": evidence.ignored_policy,
    });
    let enqueued = runtime
        .runner_registry
        .enqueue_project_op(
            bound.client_id.clone(),
            "integrate_managed_worktree",
            integrate_payload.to_string(),
            "control_plane".to_string(),
        )
        .await;
    let (_request_id, rx) = match enqueued {
        Ok(value) => value,
        Err(error) => {
            let _ = db.transition_worktree_lease(
                &lease.lease_id,
                WorktreeLeaseState::VerifyingQuiesced,
                now_ms,
            );
            return Err(fail("worktree_integration_runner_rejected", error));
        }
    };
    let response = match tokio::time::timeout(Duration::from_secs(125), rx).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => {
            let _ =
                db.transition_worktree_lease(&lease.lease_id, WorktreeLeaseState::Orphaned, now_ms);
            return Err(fail(
                "worktree_integration_runner_disconnected",
                "Runner integration response channel closed after dispatch may have occurred",
            ));
        }
        Err(_) => {
            let _ =
                db.transition_worktree_lease(&lease.lease_id, WorktreeLeaseState::Orphaned, now_ms);
            return Err(fail(
                "worktree_integration_runner_timeout",
                "Runner integration timed out after dispatch may have occurred",
            ));
        }
    };
    let integrated = response.success && response.exit_code == Some(0);
    if !integrated {
        let failure = classify_integration_failure(&response);
        let target = if failure.uncertain {
            WorktreeLeaseState::Orphaned
        } else {
            WorktreeLeaseState::VerifyingQuiesced
        };
        let _ = db.transition_worktree_lease(&lease.lease_id, target, now_ms);
        return Err(fail("worktree_integration_runner_failed", failure.detail));
    }
    let mut cleanup_removed = false;
    if let Some(path) = lease.worktree_path.clone() {
        let remove_payload = json!({
            "project_id": bound.local_project_id,
            "path": path,
            "lease_state": "integrating",
        });
        if let Ok((_, remove_rx)) = runtime
            .runner_registry
            .enqueue_project_op(
                bound.client_id.clone(),
                "remove_managed_worktree",
                remove_payload.to_string(),
                "control_plane".to_string(),
            )
            .await
        {
            if let Ok(Ok(remove_response)) =
                tokio::time::timeout(Duration::from_secs(2), remove_rx).await
            {
                cleanup_removed = remove_response.success && remove_response.exit_code == Some(0);
            }
        }
    }
    let released = match crate::control_plane::worktree_coordinator::finish_integration(
        db,
        &lease.lease_id,
        chrono::Utc::now().timestamp_millis(),
    ) {
        Ok(record) => record,
        Err(error) => {
            return Err(fail(
                "worktree_integration_release_failed",
                error.to_string(),
            ))
        }
    };
    Ok(json!({
        "task_id": task_id,
        "attempt_id": attempt_id,
        "lease_id": released.lease_id,
        "expected_tree_snapshot_sha256": expected_tree_snapshot_sha256,
        "lease_state": released.state.as_str(),
        "verified": true,
        "cleanup_removed": cleanup_removed,
        "replayed": false,
    }))
}

impl ToolRuntime {
    pub(crate) async fn dispatch_control_plane_tool(
        &self,
        call: webcodex_tool_contracts::ToolCall,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        use webcodex_tool_contracts::ToolCall;
        match call {
            ToolCall::SubmitControlPlan {
                goal_id,
                goal_revision,
                spec,
                save_as_draft,
                idempotency_key,
            } => {
                if goal_revision < 1 {
                    return fail(
                        "control_plan_goal_revision_invalid",
                        "goal_revision must be >= 1",
                    );
                }
                self.control_plane_submit_plan(
                    auth,
                    goal_id,
                    goal_revision,
                    spec,
                    save_as_draft,
                    idempotency_key,
                )
                .await
            }
            ToolCall::RequestControlPlanApproval {
                plan_id,
                expires_at_unix_secs,
                idempotency_key,
            } => {
                self.control_plane_request_plan_approval(
                    auth,
                    plan_id,
                    expires_at_unix_secs,
                    idempotency_key,
                )
                .await
            }
            ToolCall::GetControlPlaneStatus { limit, cursor } => {
                self.control_plane_status(auth, limit, cursor)
            }
            ToolCall::VerifyAgentTask {
                task_id,
                attempt_id,
                idempotency_key,
                validation_adapter_ids,
            } => {
                self.control_plane_verify_task(
                    auth,
                    task_id,
                    attempt_id,
                    idempotency_key,
                    validation_adapter_ids,
                )
                .await
            }
            ToolCall::IntegrateTaskWorktree {
                task_id,
                attempt_id,
                expected_tree_snapshot_sha256,
                ignored_policy,
                idempotency_key,
            } => {
                self.control_plane_integrate_worktree(
                    auth,
                    task_id,
                    attempt_id,
                    expected_tree_snapshot_sha256,
                    ignored_policy,
                    idempotency_key,
                )
                .await
            }
            ToolCall::RequestBudgetTopup {
                budget_id,
                cap_delta,
                dimension,
                idempotency_key,
            } => {
                if cap_delta < 1 {
                    return fail("budget_topup_delta_invalid", "cap_delta must be >= 1");
                }
                self.control_plane_request_budget_topup(
                    auth,
                    budget_id,
                    cap_delta,
                    dimension,
                    idempotency_key,
                )
                .await
            }
            ToolCall::ParkAgentTaskForInput {
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
                input_wait_message_id,
            } => {
                if attempt_controller_generation < 1 {
                    return fail(
                        "invalid_attempt_controller_generation",
                        "attempt_controller_generation must be >= 1",
                    );
                }
                self.control_plane_park_for_input(
                    auth,
                    task_id,
                    attempt_id,
                    assignee_agent_id,
                    attempt_fence,
                    attempt_controller_generation,
                    input_wait_message_id,
                )
            }
            ToolCall::ResumeAgentTaskFromInput {
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            } => {
                if attempt_controller_generation < 1 {
                    return fail(
                        "invalid_attempt_controller_generation",
                        "attempt_controller_generation must be >= 1",
                    );
                }
                self.control_plane_resume_from_input(
                    auth,
                    task_id,
                    attempt_id,
                    assignee_agent_id,
                    attempt_fence,
                    attempt_controller_generation,
                )
            }
            _ => fail(
                "control_plane_wrong_dispatch",
                "Tool is not a control-plane operation",
            ),
        }
    }

    async fn control_plane_submit_plan(
        &self,
        auth: Option<&AuthContext>,
        goal_id: String,
        goal_revision: i64,
        spec: Value,
        save_as_draft: bool,
        idempotency_key: String,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        let parsed_spec: ControlPlanSpec = match serde_json::from_value(spec.clone()) {
            Ok(value) => value,
            Err(error) => {
                return fail(
                    "control_plan_spec_invalid",
                    format!("Invalid control plan specification: {error}"),
                )
            }
        };
        let request = json!({
            "goal_id": goal_id,
            "goal_revision": goal_revision,
            "spec": spec,
            "save_as_draft": save_as_draft,
        });
        let now = chrono::Utc::now().timestamp_millis();
        let status = if save_as_draft {
            ControlPlanApprovalStatus::Draft
        } else {
            ControlPlanApprovalStatus::Planned
        };
        let input = webcodex_store::NewControlPlan {
            goal_id,
            goal_revision,
            spec: parsed_spec,
        };
        match db.submit_control_plan_idempotent(
            &principal,
            &input,
            status,
            &idempotency_key,
            &request,
            now,
        ) {
            Ok(outcome) => match parse_replayed_idempotency(&outcome.response_json) {
                Ok(mut value) => {
                    let plan_id = value
                        .get("plan_id")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(object) = value.as_object_mut() {
                        object.insert("replayed".to_string(), json!(outcome.replayed));
                    }
                    if !outcome.replayed {
                        if let Some(plan_id) = plan_id {
                            emit_plan_projection(self, &plan_id);
                        }
                    }
                    ok_json(value)
                }
                Err(result) => result,
            },
            Err(error) if error.to_string().contains("idempotency_key_conflict") => fail(
                "idempotency_key_conflict",
                "idempotency key was already used with a different request",
            ),
            Err(error) => fail("control_plan_submission_rejected", error.to_string()),
        }
    }

    async fn control_plane_request_plan_approval(
        &self,
        auth: Option<&AuthContext>,
        plan_id: String,
        expires_at_unix_secs: Option<i64>,
        idempotency_key: String,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        if let Err(result) = ensure_plan_owned(db, &principal, &plan_id) {
            return result;
        }
        let request = json!({
            "plan_id": plan_id,
            "expires_at_unix_secs": expires_at_unix_secs,
        });
        let now = chrono::Utc::now().timestamp();
        let expires = expires_at_unix_secs.unwrap_or(now + 900);
        match db.request_control_plan_approval_idempotent(
            &principal,
            &plan_id,
            expires,
            &idempotency_key,
            &request,
            now,
        ) {
            Ok(outcome) => match parse_replayed_idempotency(&outcome.response_json) {
                Ok(mut value) => {
                    if let Some(object) = value.as_object_mut() {
                        object.insert("replayed".to_string(), json!(outcome.replayed));
                    }
                    if !outcome.replayed {
                        emit_plan_projection(self, &plan_id);
                        let approval_id = value
                            .get("pending_approval_id")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .or_else(|| {
                                value
                                    .get("approval_id")
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            })
                            .or_else(|| {
                                db.get_control_plan_for_principal(&principal, &plan_id)
                                    .ok()
                                    .flatten()
                                    .and_then(|record| record.pending_approval_id)
                            });
                        if let Some(approval_id) = approval_id {
                            emit_approval_changed(
                                self,
                                &approval_id,
                                "plan_approval",
                                Some((principal.kind.clone(), principal.digest.clone())),
                            );
                        }
                    }
                    ok_json(value)
                }
                Err(result) => result,
            },
            Err(error) if error.to_string().contains("idempotency_key_conflict") => fail(
                "idempotency_key_conflict",
                "idempotency key was already used with a different request",
            ),
            Err(error) => fail("control_plan_approval_request_rejected", error.to_string()),
        }
    }

    fn control_plane_status(
        &self,
        auth: Option<&AuthContext>,
        limit: Option<usize>,
        cursor: Option<String>,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        let limit = limit.unwrap_or(20).clamp(1, 50);
        let offset = match cursor.as_deref() {
            None => 0usize,
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(value) => value,
                Err(_) => return fail("control_plane_status_invalid_cursor", "Invalid cursor"),
            },
        };
        let now = chrono::Utc::now().timestamp_millis();
        let rows =
            match db.list_control_plane_status_for_principal_page(&principal, limit, offset, now) {
                Ok(rows) => rows,
                Err(error) => return fail("control_plane_status_unavailable", error.to_string()),
            };
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let state = if row.resource_kind == "task" {
                match db.load_control_plane_task_snapshot(&row.resource_id, now) {
                    Ok(Some(snapshot)) => project_task_state(&snapshot, now).as_str(),
                    Ok(None) => "outcome_unknown",
                    Err(error) => {
                        return fail("control_plane_status_unavailable", error.to_string())
                    }
                }
            } else {
                match db.load_control_plane_plan_snapshot(&row.resource_id) {
                    Ok(Some(snapshot)) => project_plan_state(&snapshot).as_str(),
                    Ok(None) => "outcome_unknown",
                    Err(error) => {
                        return fail("control_plane_status_unavailable", error.to_string())
                    }
                }
            };
            items.push(json!({
                "resource_kind": row.resource_kind,
                "resource_id": row.resource_id,
                "goal_id": row.goal_id,
                "projected_state": state,
                "updated_at_unix_ms": row.updated_at_unix_ms,
            }));
        }
        let next_cursor =
            (items.len() == limit).then(|| (offset.saturating_add(limit)).to_string());
        ok_json(json!({
            "items": items,
            "limit": limit,
            "next_cursor": next_cursor,
            "principal_scoped": true,
        }))
    }

    async fn control_plane_verify_task(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        idempotency_key: String,
        validation_adapter_ids: Option<Vec<String>>,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        let detail = match ensure_task_owned(db, &principal, &task_id) {
            Ok(detail) => detail,
            Err(result) => return result,
        };
        let now_ms = chrono::Utc::now().timestamp_millis();
        let request = json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "validation_adapter_ids": validation_adapter_ids,
        });
        match claim_runner_idempotency(
            db,
            &principal,
            "verify_agent_task",
            &idempotency_key,
            &request,
            now_ms,
        ) {
            Ok(Some(replayed)) => return ok_json(replayed),
            Ok(None) => {}
            Err(result) => return result,
        }
        let value = match perform_control_plane_verify(
            self,
            db,
            &principal,
            auth,
            detail,
            task_id.clone(),
            attempt_id,
            validation_adapter_ids,
            now_ms,
        )
        .await
        {
            Ok(value) => value,
            Err(result) => {
                let _ = db.abort_control_plane_idempotent_claim(
                    &principal.digest,
                    "verify_agent_task",
                    &idempotency_key,
                    &request,
                );
                return result;
            }
        };
        emit_task_projection(self, &task_id);
        finish_runner_idempotency(
            db,
            &principal,
            "verify_agent_task",
            &idempotency_key,
            &request,
            value["evidence_id"].as_str().unwrap_or("verification"),
            &value,
            now_ms,
        )
    }

    async fn control_plane_integrate_worktree(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        expected_tree_snapshot_sha256: String,
        ignored_policy: Option<String>,
        idempotency_key: String,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        let detail = match ensure_task_owned(db, &principal, &task_id) {
            Ok(detail) => detail,
            Err(result) => return result,
        };
        if expected_tree_snapshot_sha256.len() != 64
            || !expected_tree_snapshot_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return fail(
                "integration_expected_snapshot_invalid",
                "expected_tree_snapshot_sha256 must be a 64-character hex digest",
            );
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        let request = json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "expected_tree_snapshot_sha256": expected_tree_snapshot_sha256,
            "ignored_policy": ignored_policy,
        });
        match claim_runner_idempotency(
            db,
            &principal,
            "integrate_task_worktree",
            &idempotency_key,
            &request,
            now_ms,
        ) {
            Ok(Some(replayed)) => return ok_json(replayed),
            Ok(None) => {}
            Err(result) => return result,
        }
        let value = match perform_control_plane_integrate(
            self,
            db,
            &principal,
            auth,
            detail,
            task_id.clone(),
            attempt_id,
            expected_tree_snapshot_sha256,
            ignored_policy,
            now_ms,
        )
        .await
        {
            Ok(value) => value,
            Err(result) => {
                let _ = db.abort_control_plane_idempotent_claim(
                    &principal.digest,
                    "integrate_task_worktree",
                    &idempotency_key,
                    &request,
                );
                return result;
            }
        };
        emit_task_projection(self, &task_id);
        finish_runner_idempotency(
            db,
            &principal,
            "integrate_task_worktree",
            &idempotency_key,
            &request,
            value["lease_id"].as_str().unwrap_or("lease"),
            &value,
            chrono::Utc::now().timestamp_millis(),
        )
    }

    async fn control_plane_request_budget_topup(
        &self,
        auth: Option<&AuthContext>,
        budget_id: String,
        cap_delta: i64,
        dimension: Option<String>,
        idempotency_key: String,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        let budget = match ensure_budget_owned(db, &principal, &budget_id) {
            Ok(budget) => budget,
            Err(result) => return result,
        };
        let dimension = match dimension.as_deref() {
            None => None,
            Some(raw) => {
                match serde_json::from_value::<BudgetCapDimension>(Value::String(raw.to_string())) {
                    Ok(value) => Some(value),
                    Err(_) => {
                        return fail(
                            "budget_topup_dimension_invalid",
                            "Unknown budget cap dimension",
                        )
                    }
                }
            }
        };
        if let Err(error) = crate::control_plane::budget_manager::validate_topup_delta(cap_delta) {
            return fail("budget_topup_delta_invalid", error.to_string());
        }
        let request = json!({
            "budget_id": budget_id,
            "cap_delta": cap_delta,
            "dimension": dimension,
        });
        let now = chrono::Utc::now().timestamp();
        match crate::control_plane::budget_manager::request_budget_topup_idempotent(
            db,
            &budget,
            principal.digest.clone(),
            cap_delta,
            dimension,
            now + 900,
            &idempotency_key,
            &request,
            now,
        ) {
            Ok(outcome) => match parse_replayed_idempotency(&outcome.response_json) {
                Ok(mut value) => {
                    let approval_id = value
                        .get("approval_id")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(object) = value.as_object_mut() {
                        object.insert("replayed".to_string(), json!(outcome.replayed));
                    }
                    if !outcome.replayed {
                        if let Some(approval_id) = approval_id {
                            emit_approval_changed(
                                self,
                                &approval_id,
                                "budget_topup",
                                Some((principal.kind.clone(), principal.digest.clone())),
                            );
                        }
                    }
                    ok_json(value)
                }
                Err(result) => result,
            },
            Err(error) if error.to_string().contains("idempotency_key_conflict") => fail(
                "idempotency_key_conflict",
                "idempotency key was already used with a different request",
            ),
            Err(error) => fail("budget_topup_request_rejected", error.to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn control_plane_park_for_input(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        assignee_agent_id: String,
        attempt_fence: String,
        attempt_controller_generation: i64,
        input_wait_message_id: String,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        if let Err(result) = ensure_task_owned(db, &principal, &task_id) {
            return result;
        }
        match db.park_agent_task_for_input(
            &principal,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_controller_generation,
            &input_wait_message_id,
            None,
        ) {
            Ok(_) => {
                emit_task_projection(self, &task_id);
                ok_json(json!({
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "projected_state": "awaiting_input",
                    "input_wait_message_id": input_wait_message_id,
                }))
            }
            Err(error) => fail("park_for_input_rejected", error.to_string()),
        }
    }

    fn control_plane_resume_from_input(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        assignee_agent_id: String,
        attempt_fence: String,
        attempt_controller_generation: i64,
    ) -> ToolResult {
        let principal = match principal(auth) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let Some(db) = control_db(self) else {
            return store_unavailable();
        };
        if let Err(result) = ensure_task_owned(db, &principal, &task_id) {
            return result;
        }
        match db.resume_agent_task_from_input(
            &principal,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_controller_generation,
            None,
        ) {
            Ok(_) => {
                emit_task_projection(self, &task_id);
                ok_json(json!({
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "projected_state": "running",
                }))
            }
            Err(error) => fail("resume_from_input_rejected", error.to_string()),
        }
    }
}

/// Fail-closed check used by contract tests: the model-visible surface must
/// never expose approval-decision tools.
#[allow(dead_code)]
pub fn is_model_visible_approval_decision_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("approve_")
        || lower.starts_with("deny_")
        || lower.starts_with("revoke_")
        || lower.ends_with("_approve")
        || lower.ends_with("_deny")
        || lower.ends_with("_revoke")
}

#[cfg(test)]
mod integration_failure_classification_tests {
    use super::*;

    fn response(
        stdout: Option<Value>,
        error: Option<&str>,
        success: bool,
        exit: Option<i32>,
    ) -> webcodex_core::runner_protocol::ShellRunResponse {
        webcodex_core::runner_protocol::ShellRunResponse {
            success,
            request_id: "req-1".to_string(),
            client_id: "client-1".to_string(),
            cwd: None,
            command_preview: String::new(),
            exit_code: exit,
            stdout: stdout.map(|value| value.to_string()),
            stderr: None,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: None,
            error: error.map(str::to_string),
            request_dispatched: Some(true),
            command_execution_state: None,
        }
    }

    #[test]
    fn state_changed_or_post_merge_codes_are_uncertain_orphan_outcomes() {
        let rollback = classify_integration_failure(&response(
            Some(json!({
                "error_code": "managed_worktree_merge_rollback_failed",
                "message": "rollback incomplete",
                "state_changed": true
            })),
            None,
            false,
            Some(1),
        ));
        assert!(rollback.uncertain);
        assert!(!rollback.detail.is_empty());
        assert!(rollback
            .detail
            .contains("managed_worktree_merge_rollback_failed"));

        let unverified = classify_integration_failure(&response(
            Some(json!({
                "error_code": "managed_worktree_integration_unverified",
                "message": "post merge verification unavailable",
                "state_changed": true
            })),
            None,
            false,
            Some(1),
        ));
        assert!(unverified.uncertain);
        assert!(!unverified.detail.is_empty());

        let removal = classify_integration_failure(&response(
            Some(json!({
                "error_code": "managed_worktree_removal_failed",
                "message": "worktree remove failed after merge",
                "state_changed": false
            })),
            None,
            false,
            Some(1),
        ));
        assert!(removal.uncertain);
        assert!(removal.detail.contains("managed_worktree_removal_failed"));

        let missing_state_changed = classify_integration_failure(&response(
            None,
            Some("unstructured runner crash"),
            false,
            Some(1),
        ));
        assert!(missing_state_changed.uncertain);
        assert_eq!(missing_state_changed.detail, "unstructured runner crash");
    }

    #[test]
    fn clean_pre_mutation_rejection_is_confirmed_rollback_with_structured_detail() {
        let rejected = classify_integration_failure(&response(
            Some(json!({
                "error_code": "verification_snapshot_mismatch",
                "message": "tree snapshot differs from expected",
                "state_changed": false
            })),
            None,
            false,
            Some(1),
        ));
        assert!(!rejected.uncertain);
        assert!(rejected.detail.contains("verification_snapshot_mismatch"));
        assert!(rejected.detail.contains("tree snapshot differs"));
    }
}
