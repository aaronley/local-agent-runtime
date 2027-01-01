//! Human approval gate: argument-bound one-shot approval lifecycle and
//! Server->Runner security-capability fail-closed checks.

use serde_json::json;
use webcodex_core::egress_policy::EgressMode;
use webcodex_core::security_plane::{
    compute_execution_binding_hash, is_valid_approval_id, DataClassification, HighRiskClass,
    HumanApprovalGateMode, ProjectSecurityPolicy, SandboxMode,
};

use super::high_risk::{classify, consequential_risk_class};
use super::model::new_permission_decision;
use super::{PermissionDecision, PermissionOutcome};
use crate::auth::AuthContext;
use crate::tool_runtime::{ToolCall, ToolResult, ToolRuntime};

pub(crate) enum ApprovalGateOutcome {
    Continue {
        permission: Option<PermissionDecision>,
        consumed_approval_id: Option<String>,
    },
    Stop {
        result: ToolResult,
        permission: Option<PermissionDecision>,
    },
}

fn stop_with_permission(
    result: ToolResult,
    permission: Option<PermissionDecision>,
) -> ApprovalGateOutcome {
    let mut result = result;
    if let Some(permission) = permission.as_ref() {
        crate::tool_runtime::permissions::add_permission_to_result(&mut result, permission);
    }
    ApprovalGateOutcome::Stop { result, permission }
}

fn policy_requires_runner_security_capability(policy: &ProjectSecurityPolicy) -> Vec<&'static str> {
    let mut required = Vec::new();
    if matches!(policy.sandbox_override, Some(SandboxMode::OsSandbox)) {
        required.push("sandbox_policy_v1");
    }
    if !matches!(policy.egress_policy.mode, EgressMode::Unrestricted) {
        required.push("egress_policy_v1");
    }
    required
}

fn approval_required(
    gate: HumanApprovalGateMode,
    call: &ToolCall,
    canonical_project: Option<&str>,
    protected_dirs: &[String],
) -> Option<HighRiskClass> {
    match gate {
        HumanApprovalGateMode::Off => None,
        HumanApprovalGateMode::HighRisk => classify(call, canonical_project, protected_dirs),
        HumanApprovalGateMode::AllConsequential => {
            let tool = call.tool_name();
            let consequential = super::risk::tool_requires_permission(tool)
                || matches!(
                    tool,
                    "plugin_tool"
                        | "mcp_tool"
                        | "manage_ssh_resource"
                        | "control_browser"
                        | "control_computer"
                );
            if !consequential {
                return None;
            }
            Some(
                classify(call, canonical_project, protected_dirs)
                    .unwrap_or_else(|| consequential_risk_class(call)),
            )
        }
    }
}

impl ToolRuntime {
    pub(crate) async fn enforce_human_approval_gate(
        &self,
        call: &ToolCall,
        auth: Option<&AuthContext>,
        approval_id: Option<&str>,
        canonical_project: Option<&str>,
        runner_client_id: Option<&str>,
        transport: &str,
        permission: Option<PermissionDecision>,
    ) -> ApprovalGateOutcome {
        let protected_dirs = self
            .security_db
            .as_ref()
            .and_then(|db| {
                canonical_project
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|project| (db, project))
            })
            .and_then(|(db, project)| db.get_project_security_policy(project).ok().flatten())
            .map(|policy| policy.protected_dirs)
            .unwrap_or_default();
        let gate = self.permission_evaluator.security_gate().gate();
        let risk_required =
            gate.and_then(|gate| approval_required(gate, call, canonical_project, &protected_dirs));
        let risk_fallback = classify(call, canonical_project, &protected_dirs)
            .unwrap_or_else(|| consequential_risk_class(call));
        self.enforce_human_approval_gate_inner(
            call.tool_name(),
            business_args(call),
            call.project(),
            call.session_id(),
            auth,
            approval_id,
            canonical_project,
            runner_client_id,
            transport,
            permission,
            risk_required,
            risk_fallback,
        )
        .await
    }

    pub(crate) async fn enforce_gateway_approval_gate(
        &self,
        tool_name: &str,
        canonical_business_args: serde_json::Value,
        auth: Option<&AuthContext>,
        approval_id: Option<&str>,
        canonical_project: Option<&str>,
        runner_client_id: Option<&str>,
        transport: &str,
        permission: Option<PermissionDecision>,
        consequential: bool,
    ) -> ApprovalGateOutcome {
        let gate = self.permission_evaluator.security_gate().gate();
        let risk_required = if consequential {
            gate.and_then(|gate| match gate {
                HumanApprovalGateMode::Off => None,
                _ => Some(HighRiskClass::ExternalAccountWrite),
            })
        } else {
            None
        };
        self.enforce_human_approval_gate_inner(
            tool_name,
            canonical_business_args,
            None,
            None,
            auth,
            approval_id,
            canonical_project,
            runner_client_id,
            transport,
            permission,
            risk_required,
            HighRiskClass::ExternalAccountWrite,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn enforce_human_approval_gate_inner(
        &self,
        tool_name: &str,
        canonical_business_args: serde_json::Value,
        project_fallback: Option<&str>,
        workflow_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        approval_id: Option<&str>,
        canonical_project: Option<&str>,
        runner_client_id: Option<&str>,
        _transport: &str,
        permission: Option<PermissionDecision>,
        risk_required: Option<HighRiskClass>,
        risk_fallback: HighRiskClass,
    ) -> ApprovalGateOutcome {
        let project_for_permission = canonical_project.or(project_fallback);
        let gate_config = self.permission_evaluator.security_gate();
        if let Some(reason) = gate_config.invalid_reason() {
            let decision = new_permission_decision(
                "human_approval",
                PermissionOutcome::Denied,
                reason.to_string(),
                super::risk::classify_tool_risk(tool_name),
                tool_name,
                project_for_permission,
            );
            let result = ToolResult::err_with_output(
                format!("permission denied: {reason}"),
                json!({
                    "error": format!("permission denied: {reason}"),
                    "error_kind": "permission_denied",
                    "failure_kind": "permission_denied",
                    "permission_reason": reason,
                    "execution_state": "not_started",
                    "state_changed": false,
                }),
            );
            return stop_with_permission(result, Some(decision));
        }
        let policy = self
            .security_db
            .as_ref()
            .and_then(|db| {
                canonical_project
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|project| (db, project))
            })
            .and_then(|(db, project)| db.get_project_security_policy(project).ok().flatten());
        let policy_epoch = policy.as_ref().map(|p| p.policy_epoch).unwrap_or(0);

        // Runner security capabilities are checked independently of the approval
        // gate mode and independently of whether a project policy row exists.
        if let Some(client_id) = runner_client_id {
            let mut required = Vec::new();
            if gate_config.profile_name() == "guarded" {
                required.extend(["sandbox_policy_v1", "egress_policy_v1", "secret_leases_v1"]);
            }
            if let Some(policy) = policy.as_ref() {
                required.extend(policy_requires_runner_security_capability(policy));
            }
            let active_lease_check = self.security_db.as_ref().and_then(|db| {
                canonical_project
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|project| {
                        db.has_active_secret_lease_for_project(
                            project,
                            chrono::Utc::now().timestamp(),
                        )
                    })
            });
            let has_active_lease = match active_lease_check {
                Some(Ok(value)) => value,
                Some(Err(_)) => {
                    let decision = new_permission_decision(
                        "human_approval",
                        PermissionOutcome::Denied,
                        "runner_security_capability_check_failed",
                        super::risk::classify_tool_risk(tool_name),
                        tool_name,
                        project_for_permission,
                    );
                    let result = ToolResult::err_with_output(
                        "runner_security_capability_check_failed: unable to verify active project secret leases",
                        json!({
                            "error": "runner_security_capability_check_failed",
                            "error_kind": "runner_security_capability_check_failed",
                            "failure_kind": "runner_security_capability_check_failed",
                            "execution_state": "not_started",
                            "state_changed": false,
                        }),
                    );
                    return stop_with_permission(result, Some(decision));
                }
                None => false,
            };
            if has_active_lease {
                required.push("secret_leases_v1");
            }
            if matches!(
                tool_name,
                "start_coding_agent" | "start_agent_task_coding_run"
            ) && (gate_config.profile_name() == "guarded"
                || policy.is_some()
                || has_active_lease)
            {
                required.push("coding_agent_security_context_v1");
            }
            required.sort_unstable();
            required.dedup();
            if !required.is_empty() {
                let features = self.runner_registry.get_runner_feature_set(client_id).await;
                let missing = match features {
                    Ok(features) => required
                        .iter()
                        .copied()
                        .find(|name| !features.supports_wire_name(name)),
                    Err(_) => Some(required[0]),
                };
                if let Some(missing) = missing {
                    let decision = new_permission_decision(
                        "human_approval",
                        PermissionOutcome::Denied,
                        "runner_security_capability_missing",
                        super::risk::classify_tool_risk(tool_name),
                        tool_name,
                        project_for_permission,
                    );
                    let result = ToolResult::err_with_output(
                        "runner_security_capability_missing: connected Runner does not advertise the required security capability",
                        json!({
                            "error": "runner_security_capability_missing",
                            "error_kind": "runner_security_capability_missing",
                            "failure_kind": "runner_security_capability_missing",
                            "missing_capability": missing,
                            "execution_state": "not_started",
                            "state_changed": false,
                        }),
                    );
                    return stop_with_permission(result, Some(decision));
                }
            }
        }

        let risk_class = match risk_required {
            Some(risk_class) => risk_class,
            None if approval_id.is_some() => {
                // A supplied approval_id is never silently dropped: validate and
                // consume it authoritatively even when this call would not
                // otherwise require approval under the active gate mode.
                risk_fallback
            }
            None => {
                return ApprovalGateOutcome::Continue {
                    permission,
                    consumed_approval_id: None,
                };
            }
        };
        let _ = DataClassification::Confidential;

        if let Some(raw_approval_id) = approval_id {
            let raw_approval_id = raw_approval_id.trim();
            if !is_valid_approval_id(raw_approval_id) {
                let decision = new_permission_decision(
                    "human_approval",
                    PermissionOutcome::Denied,
                    "invalid_approval_id_surface",
                    risk_class.as_str(),
                    tool_name,
                    project_for_permission,
                );
                let result = ToolResult::err_with_output(
                    "invalid_approval_id_surface: malformed approval_id",
                    json!({
                        "error": "invalid_approval_id_surface",
                        "error_kind": "invalid_approval_id_surface",
                        "failure_kind": "invalid_approval_id_surface",
                        "execution_state": "not_started",
                        "state_changed": false,
                    }),
                );
                return stop_with_permission(result, Some(decision));
            }
            let Some(db) = self.security_db.as_ref() else {
                let decision = new_permission_decision(
                    "human_approval",
                    PermissionOutcome::Denied,
                    "approval_store_unavailable",
                    risk_class.as_str(),
                    tool_name,
                    project_for_permission,
                );
                let result = ToolResult::err_with_output(
                    "approval_store_unavailable: durable approval store is unavailable",
                    json!({
                        "error": "approval_store_unavailable",
                        "error_kind": "approval_store_unavailable",
                        "failure_kind": "approval_store_unavailable",
                        "execution_state": "not_started",
                        "state_changed": false,
                    }),
                );
                return stop_with_permission(result, Some(decision));
            };
            let requester = requester_principal(auth);
            let binding_hash = compute_execution_binding_hash(
                tool_name,
                canonical_project.unwrap_or(""),
                &canonical_business_args,
                &requester,
                policy_epoch,
            );
            let now = chrono::Utc::now().timestamp();
            match db.consume_approved_execution(raw_approval_id, &binding_hash, &requester, now) {
                Ok(record) => {
                    let decision = new_permission_decision(
                        "human_approval",
                        PermissionOutcome::Approved,
                        "human_approval_approved",
                        record.risk_class.as_str(),
                        tool_name,
                        project_for_permission,
                    );
                    return ApprovalGateOutcome::Continue {
                        permission: Some(decision),
                        consumed_approval_id: Some(record.approval_id),
                    };
                }
                Err(error) => {
                    let code = error.code();
                    let decision = new_permission_decision(
                        "human_approval",
                        PermissionOutcome::Denied,
                        code,
                        risk_class.as_str(),
                        tool_name,
                        project_for_permission,
                    );
                    let result = ToolResult::err_with_output(
                        format!("human approval rejected: {code}"),
                        json!({
                            "error": code,
                            "error_kind": code,
                            "failure_kind": code,
                            "approval_id": raw_approval_id,
                            "execution_state": "not_started",
                            "state_changed": false,
                        }),
                    );
                    return stop_with_permission(result, Some(decision));
                }
            }
        }

        let Some(db) = self.security_db.as_ref() else {
            let decision = new_permission_decision(
                "human_approval",
                PermissionOutcome::Pending,
                "human_approval_required",
                risk_class.as_str(),
                tool_name,
                project_for_permission,
            );
            let result = ToolResult::err_with_output(
                "human_approval_required: durable approval store is unavailable",
                json!({
                    "error": "human_approval_required",
                    "error_kind": "human_approval_required",
                    "failure_kind": "human_approval_required",
                    "risk_class": risk_class.as_str(),
                    "execution_state": "not_started",
                    "state_changed": false,
                }),
            );
            return stop_with_permission(result, Some(decision));
        };
        let requester = requester_principal(auth);
        let binding_hash = compute_execution_binding_hash(
            tool_name,
            canonical_project.unwrap_or(""),
            &canonical_business_args,
            &requester,
            policy_epoch,
        );
        let now = chrono::Utc::now().timestamp();
        let summary = format!(
            "{} {}",
            tool_name,
            canonical_project.unwrap_or("unscoped project")
        );
        let workflow_session_id = workflow_session_id.map(str::to_string);
        match db.create_or_reuse_pending_approval(
            &webcodex_store::NewPendingApproval {
                requester_principal: requester,
                project: canonical_project.map(str::to_string),
                tool_name: tool_name.to_string(),
                risk_class,
                action_summary: summary,
                execution_binding_hash: binding_hash,
                policy_epoch,
                workflow_session_id,
                ttl_secs: None,
            },
            now,
        ) {
            Ok(record) => {
                let decision = new_permission_decision(
                    "human_approval",
                    PermissionOutcome::Pending,
                    "human_approval_required",
                    risk_class.as_str(),
                    tool_name,
                    project_for_permission,
                );
                let result = ToolResult::err_with_output(
                    "human_approval_required: local operator approval is required before execution",
                    json!({
                        "error": "human_approval_required",
                        "error_kind": "human_approval_required",
                        "failure_kind": "human_approval_required",
                        "approval_id": record.approval_id,
                        "risk_class": record.risk_class.as_str(),
                        "expires_at": record.expires_at,
                        "execution_state": "not_started",
                        "state_changed": false,
                        "next_action": "Approve the request in the local WebCodex Desktop Approvals panel, then retry the identical call with the returned approval_id.",
                    }),
                );
                stop_with_permission(result, Some(decision))
            }
            Err(_) => {
                let decision = new_permission_decision(
                    "human_approval",
                    PermissionOutcome::Denied,
                    "approval_store_unavailable",
                    risk_class.as_str(),
                    tool_name,
                    project_for_permission,
                );
                let result = ToolResult::err_with_output(
                    "approval_store_unavailable: could not persist approval request",
                    json!({
                        "error": "approval_store_unavailable",
                        "error_kind": "approval_store_unavailable",
                        "failure_kind": "approval_store_unavailable",
                        "execution_state": "not_started",
                        "state_changed": false,
                    }),
                );
                stop_with_permission(result, Some(decision))
            }
        }
    }

    pub(crate) fn record_approval_execution_outcome_from_result(
        &self,
        approval_id: Option<&str>,
        result: &ToolResult,
    ) {
        let Some(approval_id) = approval_id else {
            return;
        };
        let Some(db) = self.security_db.as_ref() else {
            return;
        };
        let output = &result.output;
        let state = output
            .get("execution_state")
            .and_then(serde_json::Value::as_str);
        let outcome = if state == Some("outcome_unknown") {
            "outcome_unknown"
        } else if output.get("cancelled").and_then(serde_json::Value::as_bool) == Some(true) {
            "cancelled"
        } else if result.success {
            "completed"
        } else {
            "failed"
        };
        let _ = db.record_approval_execution_outcome(approval_id, outcome);
    }
}

fn requester_principal(auth: Option<&AuthContext>) -> String {
    auth.map(AuthContext::canonical_principal_key)
        .unwrap_or_else(|| "anonymous:unauthenticated".to_string())
}

fn business_args(call: &ToolCall) -> serde_json::Value {
    serde_json::to_value(call)
        .ok()
        .and_then(|value| value.get("params").cloned())
        .unwrap_or(serde_json::Value::Null)
}
