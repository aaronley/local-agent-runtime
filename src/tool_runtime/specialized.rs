//! Server-owned governance for canonical gateway tools whose exact action policy
//! cannot be represented by one static ToolDefinition contract.
//!
//! Plugin and managed SSH gateways keep their native execution protocols. This
//! layer owns only the authority facts that must be resolved before any effect:
//! exact scope, Workflow Session authority/guards, permission policy, and a
//! bounded ledger lifecycle.

use serde_json::{json, Value};

use super::permissions::{
    add_permission_to_result, permission_execution_denied_result, PermissionDecision,
};
use super::session_context::{session_guard_denied_result, session_lifecycle_denied_result};
use super::sessions::{
    SessionPathHint, SessionToolContract, SessionTransport, ToolCallRecorderMetadata, ToolCallStart,
};
use super::{ToolResult, ToolRuntime};
use crate::auth::AuthContext;

/// Shared Browser/Computer terminal diagnostics. Missing state keeps the
/// established success-dependent default; it is not a general retry proof.
pub(super) fn specialized_terminal(result: &ToolResult) -> (&str, Option<&str>) {
    let facts = super::execution_outcome::ExecutionOutcomeFacts::from_result(result);
    (
        facts.execution_state_name().unwrap_or(if result.success {
            "completed"
        } else {
            "not_started"
        }),
        facts.preferred_failure_kind(),
    )
}

#[cfg(test)]
#[path = "tests/specialized_terminal.rs"]
mod terminal_tests;

/// The closed heterogeneous gateway boundary. `None` leaves ordinary tools
/// untouched for the kernel's generic lifecycle. Recognized gateways never fall
/// through, including on parse or governance denial.
///
/// Reuse the canonical typed ToolCall parser; action policy and native result
/// conversion remain gateway-owned. Only trusted recorder/auth/transport context
/// crosses this boundary: generic InvocationMetadata has no specialized meaning.
pub(crate) async fn try_dispatch_specialized_gateway(
    runtime: &ToolRuntime,
    request: &super::kernel::ToolCallRequest,
    context: super::kernel::ToolCallContext<'_>,
    approval_id: Option<&str>,
) -> Option<super::kernel::ToolCallOutcome> {
    use super::kernel::{ToolCallErrorStatus, ToolCallOutcome};
    use super::sessions::strip_tool_call_expectation_metadata;
    use super::ToolCall;

    if !matches!(
        request.tool_name.as_str(),
        crate::plugin_gateway::PLUGIN_TOOL_NAME
            | crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME
            | "observe_browser"
            | "control_browser"
            | "observe_computer"
            | "control_computer"
    ) {
        return None;
    }

    let arguments = strip_tool_call_expectation_metadata(request.arguments.clone());
    let call = match ToolCall::from_tool_name(&request.tool_name, arguments) {
        Ok(call) => call,
        Err(message) => {
            return Some(ToolCallOutcome {
                success: false,
                result: None,
                error_status: Some(ToolCallErrorStatus::InvalidArguments { message }),
                project: None,
                model_ergonomics: None,
                canonical_audit_output: None,
                canonical_state_changed: None,
                correlation: Default::default(),
            });
        }
    };
    let invocation: Result<SpecializedGatewayMeta, SpecializedGovernanceDenial> = match call {
        ToolCall::PluginTool(call) => crate::plugin_gateway::invoke(
            runtime,
            call,
            context.session_id,
            context.auth,
            context.transport.into(),
            approval_id,
        )
        .await
        .map(|invocation| invocation.into_tool_result_with_meta()),
        ToolCall::SshResource(call) => crate::ssh_resource_gateway::invoke(
            runtime,
            call,
            context.session_id,
            context.auth,
            context.transport.into(),
            approval_id,
        )
        .await
        .map(|invocation| invocation.into_tool_result_with_meta()),
        ToolCall::BrowserObserve(call) => runtime
            .invoke_browser_observe_gateway(
                call,
                context.session_id,
                context.auth,
                context.transport.into(),
                approval_id,
            )
            .await
            .map(|(result, meta)| SpecializedGatewayMeta { result, ..meta }),
        ToolCall::BrowserAct(call) => runtime
            .invoke_browser_act_gateway(
                call,
                context.session_id,
                context.auth,
                context.transport.into(),
                approval_id,
            )
            .await
            .map(|(result, meta)| SpecializedGatewayMeta { result, ..meta }),
        ToolCall::ComputerObserve(call) => runtime
            .invoke_computer_observe_gateway(
                call,
                context.session_id,
                context.auth,
                context.transport.into(),
                approval_id,
            )
            .await
            .map(|(result, meta)| SpecializedGatewayMeta { result, ..meta }),
        ToolCall::ComputerControl(call) => runtime
            .invoke_computer_control_gateway(
                call,
                context.session_id,
                context.auth,
                context.transport.into(),
                approval_id,
            )
            .await
            .map(|(result, meta)| SpecializedGatewayMeta { result, ..meta }),
        _ => unreachable!("specialized gateway name must parse to its canonical ToolCall"),
    };
    let transport = match context.transport {
        super::kernel::ToolTransport::Mcp => "mcp",
        _ => "api",
    };
    Some(match invocation {
        Ok(mut meta) => {
            runtime.data_egress.enforce_tool_result(
                runtime.security_db.as_ref(),
                meta.canonical_project.as_deref(),
                &request.tool_name,
                transport,
                "local",
                &mut meta.result,
            );
            let mut correlation = super::window_activity::ToolCallCorrelation::default();
            if let Some(session_id) = context.session_id {
                correlation.add_workflow_session(
                    super::window_activity::WorkflowSessionCorrelation {
                        session_id: session_id.to_string(),
                        project: runtime.sessions.session_project(session_id).flatten(),
                        relation:
                            super::window_activity::WorkflowSessionCorrelationRelation::Recording,
                    },
                );
            }
            if let Some(authority_event) = meta.authority_event.take() {
                correlation.authority_event = Some(authority_event);
            }
            ToolCallOutcome {
                success: meta.result.success,
                result: Some(meta.result),
                error_status: None,
                project: None,
                model_ergonomics: None,
                canonical_audit_output: None,
                canonical_state_changed: None,
                correlation,
            }
        }
        Err(SpecializedGovernanceDenial::Tool {
            mut result,
            canonical_project,
        }) => {
            runtime.data_egress.enforce_tool_result(
                runtime.security_db.as_ref(),
                canonical_project.as_deref(),
                &request.tool_name,
                transport,
                "local",
                &mut result,
            );
            let mut correlation = super::window_activity::ToolCallCorrelation::default();
            if let Some(session_id) = context.session_id {
                correlation.add_workflow_session(
                    super::window_activity::WorkflowSessionCorrelation {
                        session_id: session_id.to_string(),
                        project: runtime.sessions.session_project(session_id).flatten(),
                        relation:
                            super::window_activity::WorkflowSessionCorrelationRelation::Recording,
                    },
                );
            }
            ToolCallOutcome {
                success: result.success,
                result: Some(result),
                error_status: None,
                project: None,
                model_ergonomics: None,
                canonical_audit_output: None,
                canonical_state_changed: None,
                correlation,
            }
        }
        Err(SpecializedGovernanceDenial::Scope {
            required_scope,
            description,
        }) => ToolCallOutcome {
            success: false,
            result: None,
            error_status: Some(ToolCallErrorStatus::InsufficientScope {
                required_scope: Some(required_scope),
                description,
            }),
            project: None,
            model_ergonomics: None,
            canonical_audit_output: None,
            canonical_state_changed: None,
            correlation: Default::default(),
        },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecializedSource {
    Plugin,
    SshResource,
    Browser,
    Computer,
}

impl SpecializedSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Plugin => "plugin",
            Self::SshResource => "ssh-resource",
            Self::Browser => "browser",
            Self::Computer => "computer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecializedEffect {
    Read,
    LocalExecution,
    Management,
}

impl SpecializedEffect {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::LocalExecution => "local_execution",
            Self::Management => "management",
        }
    }

    fn consequential(self) -> bool {
        !matches!(self, Self::Read)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecializedAuthorityRequirement {
    Scope(&'static str),
    All(&'static [&'static str]),
}

impl SpecializedAuthorityRequirement {
    pub(crate) fn first_missing(self, auth: Option<&AuthContext>) -> Option<&'static str> {
        let scope_missing = |scope: &'static str| match auth {
            Some(auth) => !auth.has_scope(scope),
            None => crate::auth::scopes::scope_requires_explicit_unauthenticated_authority(scope),
        };
        match self {
            Self::Scope(scope) => scope_missing(scope).then_some(scope),
            Self::All(scopes) => scopes.iter().copied().find(|scope| scope_missing(scope)),
        }
    }

    fn audit_projection(self) -> Value {
        match self {
            Self::Scope(scope) => json!({"policy": "require", "scopes": [scope]}),
            Self::All(scopes) => json!({"policy": "require_all", "scopes": scopes}),
        }
    }

    fn description(self) -> String {
        match self {
            Self::Scope(scope) => scope.to_string(),
            Self::All(scopes) => scopes.join(", "),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SpecializedOperationPolicy {
    pub(crate) source: SpecializedSource,
    pub(crate) operation: &'static str,
    pub(crate) authority: SpecializedAuthorityRequirement,
    pub(crate) effect: SpecializedEffect,
    pub(crate) risk: &'static str,
    /// Management operations which mutate durable/local state are write-like.
    pub(crate) write_like: bool,
    /// Operations that start or invoke local executable code are shell-like for
    /// Workflow Session guard purposes, irrespective of provider annotations.
    pub(crate) shell_like: bool,
}

impl SpecializedOperationPolicy {
    pub(crate) fn read(
        source: SpecializedSource,
        operation: &'static str,
        required_scope: &'static str,
    ) -> Self {
        Self::read_with_authority(
            source,
            operation,
            SpecializedAuthorityRequirement::Scope(required_scope),
        )
    }

    pub(crate) fn read_all(
        source: SpecializedSource,
        operation: &'static str,
        required_scopes: &'static [&'static str],
    ) -> Self {
        Self::read_with_authority(
            source,
            operation,
            SpecializedAuthorityRequirement::All(required_scopes),
        )
    }

    fn read_with_authority(
        source: SpecializedSource,
        operation: &'static str,
        authority: SpecializedAuthorityRequirement,
    ) -> Self {
        Self {
            source,
            operation,
            authority,
            effect: SpecializedEffect::Read,
            risk: "specialized_read",
            write_like: false,
            shell_like: false,
        }
    }

    pub(crate) fn local_execution(
        source: SpecializedSource,
        operation: &'static str,
        required_scope: &'static str,
    ) -> Self {
        Self {
            source,
            operation,
            authority: SpecializedAuthorityRequirement::Scope(required_scope),
            effect: SpecializedEffect::LocalExecution,
            risk: "specialized_local_execution",
            write_like: false,
            shell_like: true,
        }
    }

    pub(crate) fn management(
        source: SpecializedSource,
        operation: &'static str,
        required_scope: &'static str,
        write_like: bool,
        shell_like: bool,
    ) -> Self {
        Self {
            source,
            operation,
            authority: SpecializedAuthorityRequirement::Scope(required_scope),
            effect: SpecializedEffect::Management,
            risk: "specialized_management",
            write_like,
            shell_like,
        }
    }

    pub(crate) fn consequential_all(
        source: SpecializedSource,
        operation: &'static str,
        required_scopes: &'static [&'static str],
        risk: &'static str,
    ) -> Self {
        Self {
            source,
            operation,
            authority: SpecializedAuthorityRequirement::All(required_scopes),
            effect: SpecializedEffect::Management,
            risk,
            write_like: true,
            shell_like: false,
        }
    }

    pub(crate) fn consequential(
        source: SpecializedSource,
        operation: &'static str,
        required_scope: &'static str,
        risk: &'static str,
    ) -> Self {
        Self {
            source,
            operation,
            authority: SpecializedAuthorityRequirement::Scope(required_scope),
            effect: SpecializedEffect::Management,
            risk,
            write_like: true,
            shell_like: false,
        }
    }

    fn session_contract(self) -> SessionToolContract {
        SessionToolContract {
            risk_class: self.risk,
            read_like: self.effect == SpecializedEffect::Read,
            write_like: self.write_like,
            shell_like: self.shell_like,
            git_like: false,
            change_summary_like: false,
            project_write: false,
            path_hint: SessionPathHint::None,
        }
    }

    pub(crate) fn audit_projection(self) -> Value {
        json!({
            "source": self.source.as_str(),
            "operation": self.operation,
            "effect": self.effect.as_str(),
            "risk": self.risk,
            "authority": self.authority.audit_projection(),
            "permission_required": self.effect.consequential(),
        })
    }
}

#[derive(Debug)]
pub(crate) enum SpecializedGovernanceDenial {
    Scope {
        required_scope: &'static str,
        description: String,
    },
    Tool {
        result: ToolResult,
        canonical_project: Option<String>,
    },
}

#[derive(Debug)]
pub(crate) struct SpecializedGatewayMeta {
    pub(crate) result: ToolResult,
    pub(crate) canonical_project: Option<String>,
    pub(crate) authority_event: Option<Value>,
}

#[derive(Debug)]
pub(crate) struct SpecializedInvocationPermit {
    policy: SpecializedOperationPolicy,
    session_start: Option<ToolCallStart>,
    permission: Option<PermissionDecision>,
    canonical_project: Option<String>,
    consumed_approval_id: Option<String>,
    authority_event: Option<Value>,
}

impl SpecializedInvocationPermit {
    pub(crate) fn canonical_project(&self) -> Option<&str> {
        self.canonical_project.as_deref()
    }
}

fn bounded_ledger_arguments(policy: SpecializedOperationPolicy, identity: &Value) -> Value {
    json!({
        "specialized": policy.audit_projection(),
        "identity": identity,
    })
}

fn denial_terminal_projection(policy: SpecializedOperationPolicy, kind: &str) -> Value {
    json!({
        "specialized": policy.audit_projection(),
        "dispatch_certainty": "not_started",
        "success": false,
        "failure_kind": kind,
    })
}

impl ToolRuntime {
    /// Resolve the shared authority boundary for one already-classified
    /// specialized operation. Transport is explicit provenance only; it never
    /// changes authority or infers a Workflow Session.
    #[cfg(test)]
    pub(crate) async fn govern_specialized_invocation(
        &self,
        external_tool_name: &str,
        policy: SpecializedOperationPolicy,
        transport: SessionTransport,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        identity: &Value,
    ) -> Result<SpecializedInvocationPermit, SpecializedGovernanceDenial> {
        self.govern_specialized_invocation_on_project_with_approval(
            external_tool_name,
            policy,
            transport,
            recording_session_id,
            auth,
            identity,
            None,
            None,
            identity,
        )
        .await
    }

    /// An already-authorized business target selects Project permission policy.
    /// A recording Session remains provenance/guard context, never target authority.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn govern_specialized_invocation_on_project(
        &self,
        external_tool_name: &str,
        policy: SpecializedOperationPolicy,
        transport: SessionTransport,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        identity: &Value,
        target_project: Option<&str>,
    ) -> Result<SpecializedInvocationPermit, SpecializedGovernanceDenial> {
        self.govern_specialized_invocation_on_project_with_approval(
            external_tool_name,
            policy,
            transport,
            recording_session_id,
            auth,
            identity,
            target_project,
            None,
            identity,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn govern_specialized_invocation_on_project_with_approval(
        &self,
        external_tool_name: &str,
        policy: SpecializedOperationPolicy,
        transport: SessionTransport,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        identity: &Value,
        target_project: Option<&str>,
        approval_id: Option<&str>,
        business_args: &Value,
    ) -> Result<SpecializedInvocationPermit, SpecializedGovernanceDenial> {
        if let Some(required_scope) = policy.authority.first_missing(auth) {
            return Err(SpecializedGovernanceDenial::Scope {
                required_scope,
                description: format!(
                    "{} operation '{}' requires scopes: {}",
                    policy.source.as_str(),
                    policy.operation,
                    policy.authority.description()
                ),
            });
        }

        let mut resolved_session_project = None;
        if let Some(session_id) = recording_session_id {
            match self
                .authorize_session_target(session_id, external_tool_name, target_project, auth)
                .await
            {
                Ok(resolved) => {
                    resolved_session_project = resolved.map(|project| project.resolved_id);
                }
                Err(mut result) => {
                    result.output["dispatch_certainty"] = Value::String("not_started".to_string());
                    return Err(SpecializedGovernanceDenial::Tool {
                        result,
                        canonical_project: target_project.map(str::to_string),
                    });
                }
            }
        }

        let requested_project = target_project
            .map(str::to_string)
            .or_else(|| resolved_session_project.clone());
        let mut canonical_project = None;
        let mut runner_client_id = None;
        if let Some(project) = requested_project.as_deref() {
            match self.resolve_project_input_for_auth(project, auth).await {
                Ok(resolved) => {
                    canonical_project = Some(resolved.resolved_id);
                    runner_client_id = Some(resolved.config.client_id);
                }
                Err(error) => {
                    let mut result = error.into_tool_result();
                    result.output["dispatch_certainty"] = Value::String("not_started".to_string());
                    return Err(SpecializedGovernanceDenial::Tool {
                        result,
                        canonical_project: None,
                    });
                }
            }
        }
        let business_project = canonical_project.clone().or(requested_project);
        let contract = policy.session_contract();
        let recorder_metadata = ToolCallRecorderMetadata {
            recording_session_id: recording_session_id.map(str::to_string),
            recording_session_project: resolved_session_project.clone(),
            recording_session_authorized: recording_session_id.is_some(),
            ..Default::default()
        };
        let mut session_start = self.sessions.record_tool_call_started_with_metadata(
            recording_session_id,
            transport,
            external_tool_name,
            &bounded_ledger_arguments(policy, identity),
            business_project.clone(),
            recorder_metadata,
            contract,
        );

        if let Some(session_id) = recording_session_id {
            if let Some(denial) =
                self.sessions
                    .lifecycle_denial(session_id, external_tool_name, contract)
            {
                let mut result =
                    session_lifecycle_denied_result(session_id, external_tool_name, denial);
                result.output["dispatch_certainty"] = Value::String("not_started".to_string());
                self.sessions.record_tool_call_finished(
                    session_start,
                    false,
                    &denial_terminal_projection(policy, "session_lifecycle_denied"),
                    result.error.as_deref(),
                    Some("session_lifecycle_denied"),
                );
                return Err(SpecializedGovernanceDenial::Tool {
                    result,
                    canonical_project: canonical_project.clone(),
                });
            }
            if let Some(denial) = self.sessions.guard_denial(session_id, contract) {
                let mut result =
                    session_guard_denied_result(session_id, external_tool_name, denial);
                result.output["dispatch_certainty"] = Value::String("not_started".to_string());
                self.sessions.record_tool_call_finished(
                    session_start,
                    false,
                    &denial_terminal_projection(policy, "session_guard_denied"),
                    result.error.as_deref(),
                    Some("session_guard_denied"),
                );
                return Err(SpecializedGovernanceDenial::Tool {
                    result,
                    canonical_project: canonical_project.clone(),
                });
            }
        }

        let permission = if policy.effect.consequential() {
            let decision = self.permission_evaluator.evaluate_resolved_required(
                external_tool_name,
                business_project.as_deref(),
                policy.risk,
            );
            if let Some(start) = session_start.as_mut() {
                self.sessions
                    .record_permission_decision(start, decision.clone());
            }
            if decision.status == "denied" || decision.status == "pending" {
                let mut result = permission_execution_denied_result(&decision);
                add_permission_to_result(&mut result, &decision);
                result.output["dispatch_certainty"] = Value::String("not_started".to_string());
                self.sessions.record_tool_call_finished(
                    session_start,
                    false,
                    &denial_terminal_projection(policy, "permission_denied"),
                    result.error.as_deref(),
                    Some("permission_denied"),
                );
                return Err(SpecializedGovernanceDenial::Tool {
                    result,
                    canonical_project: canonical_project.clone(),
                });
            }
            Some(decision)
        } else {
            None
        };

        let gate_outcome = self
            .enforce_gateway_approval_gate(
                external_tool_name,
                business_args.clone(),
                auth,
                approval_id,
                canonical_project.as_deref(),
                runner_client_id.as_deref(),
                transport.as_str(),
                permission.clone(),
                policy.effect.consequential(),
            )
            .await;
        let (permission, consumed_approval_id) = match gate_outcome {
            crate::tool_runtime::permissions::approval_gate::ApprovalGateOutcome::Continue {
                permission,
                consumed_approval_id,
            } => (permission, consumed_approval_id),
            crate::tool_runtime::permissions::approval_gate::ApprovalGateOutcome::Stop {
                mut result,
                permission,
            } => {
                if let Some(decision) = permission.as_ref() {
                    if let Some(start) = session_start.as_mut() {
                        self.sessions
                            .record_permission_decision(start, decision.clone());
                    }
                    add_permission_to_result(&mut result, decision);
                }
                result.output["dispatch_certainty"] = Value::String("not_started".to_string());
                let failure_kind = result
                    .output
                    .get("failure_kind")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                self.sessions.record_tool_call_finished(
                    session_start,
                    false,
                    &denial_terminal_projection(
                        policy,
                        failure_kind.as_deref().unwrap_or("human_approval_required"),
                    ),
                    result.error.as_deref(),
                    failure_kind.as_deref(),
                );
                return Err(SpecializedGovernanceDenial::Tool {
                    result,
                    canonical_project: canonical_project.clone(),
                });
            }
        };

        let authority_event = permission
            .as_ref()
            .filter(|decision| {
                decision.status == "auto_approved"
                    && decision.required
                    && policy.effect.consequential()
            })
            .map(|decision| {
                let canonical = webcodex_core::security_plane::canonicalize_approval_args(
                    business_args.clone(),
                );
                use sha2::Digest;
                let action_hash = format!(
                    "{:x}",
                    sha2::Sha256::digest(serde_json::to_vec(&canonical).unwrap_or_default())
                );
                let summary = webcodex_store::bound_redacted_action_summary(&format!(
                    "{} {}",
                    external_tool_name,
                    canonical_project.as_deref().unwrap_or("")
                ));
                let principal = auth
                    .map(AuthContext::canonical_principal_key)
                    .unwrap_or_else(|| "anonymous:unauthenticated".to_string());
                json!({
                    "event_type": "authority_auto_authorized",
                    "mode": decision.policy,
                    "source": self.permission_evaluator.authority_source_name(),
                    "resolved_rule": decision.reason,
                    "action_hash": action_hash,
                    "action_summary": summary,
                    "risk": decision.risk,
                    "principal": principal,
                    "project": canonical_project,
                })
            });

        Ok(SpecializedInvocationPermit {
            policy,
            session_start,
            permission,
            canonical_project,
            consumed_approval_id,
            authority_event,
        })
    }

    /// Close the authoritative specialized ledger lifecycle with only bounded
    /// terminal facts. Provider output and raw arguments never enter Session
    /// evidence here.
    pub(crate) fn finish_specialized_invocation(
        &self,
        permit: SpecializedInvocationPermit,
        success: bool,
        dispatch_certainty: &str,
        failure_kind: Option<&str>,
    ) -> Option<Value> {
        let authority_event = permit.authority_event.clone();
        if let Some(approval_id) = permit.consumed_approval_id.as_deref() {
            let synthetic = ToolResult {
                success,
                output: json!({
                    "dispatch_certainty": dispatch_certainty,
                    "failure_kind": failure_kind,
                }),
                error: failure_kind.map(str::to_string),
            };
            self.record_approval_execution_outcome_from_result(Some(approval_id), &synthetic);
        }
        let terminal = json!({
            "specialized": permit.policy.audit_projection(),
            "dispatch_certainty": dispatch_certainty,
            "success": success,
            "failure_kind": failure_kind,
            "permission_status": permit.permission.as_ref().map(|decision| decision.status.as_str()),
        });
        self.sessions.record_tool_call_finished(
            permit.session_start,
            success,
            &terminal,
            (!success).then_some("specialized operation failed"),
            failure_kind,
        );
        authority_event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        AuthContext, AuthKind, SCOPE_BROWSER_CONTROL, SCOPE_BROWSER_LAUNCH, SCOPE_BROWSER_READ,
        SCOPE_PLUGIN_INSPECT, SCOPE_PLUGIN_INVOKE,
    };
    use crate::tool_runtime::permissions::{AuthorityMode, PermissionEvaluator};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    fn auth(owner: &str, scopes: &[&str]) -> AuthContext {
        let mut auth = AuthContext::new(AuthKind::ApiToken);
        auth.user_id = Some(format!("user-{owner}"));
        auth.username = Some(owner.to_string());
        auth.api_key_id = Some(format!("key-{owner}"));
        auth.scopes
            .extend(scopes.iter().map(|scope| (*scope).to_string()));
        auth
    }

    fn session(
        runtime: &ToolRuntime,
        owner: &AuthContext,
        mode: crate::tool_runtime::SessionMode,
    ) -> crate::tool_runtime::sessions::SessionSummary {
        let fingerprint = crate::tool_runtime::workflow_session_authority_fingerprint(Some(owner))
            .expect("test authority fingerprint");
        runtime
            .sessions
            .start_session_with_options(
                crate::tool_runtime::sessions::SessionCreateOptions::new(
                    None,
                    Some("specialized governance".to_string()),
                    mode,
                    crate::tool_runtime::sessions::SessionGuards::default(),
                )
                .with_owner_authority_fingerprint(Some(fingerprint)),
            )
            .unwrap()
    }

    #[test]
    fn specialized_scope_checks_preserve_explicit_gateway_authority_without_auth() {
        assert_eq!(
            SpecializedAuthorityRequirement::Scope(SCOPE_PLUGIN_INSPECT).first_missing(None),
            Some(SCOPE_PLUGIN_INSPECT)
        );
    }

    #[tokio::test]
    async fn specialized_read_only_session_allows_read_and_denies_local_execution() {
        let runtime = ToolRuntime::new_for_tests();
        let auth = auth("alice", &[SCOPE_PLUGIN_INSPECT, SCOPE_PLUGIN_INVOKE]);
        let session = session(&runtime, &auth, crate::tool_runtime::SessionMode::ReadOnly);

        let read = runtime
            .govern_specialized_invocation(
                "plugin_tool",
                SpecializedOperationPolicy::read(
                    SpecializedSource::Plugin,
                    "list",
                    SCOPE_PLUGIN_INSPECT,
                ),
                SessionTransport::Mcp,
                Some(&session.session_id),
                Some(&auth),
                &json!({"plugin": "repo-tools"}),
            )
            .await
            .expect("read-like Plugin inspection remains allowed");
        runtime.finish_specialized_invocation(read, true, "completed", None);

        let denied = runtime
            .govern_specialized_invocation(
                "plugin_tool",
                SpecializedOperationPolicy::local_execution(
                    SpecializedSource::Plugin,
                    "call",
                    SCOPE_PLUGIN_INVOKE,
                ),
                SessionTransport::Mcp,
                Some(&session.session_id),
                Some(&auth),
                &json!({"plugin": "repo-tools"}),
            )
            .await
            .expect_err("read-only Session must deny local Plugin execution");
        let SpecializedGovernanceDenial::Tool { result, .. } = denied else {
            panic!("expected Session guard denial");
        };
        assert_eq!(result.output["error_kind"], "session_guard_denied");
        assert_eq!(result.output["dispatch_certainty"], "not_started");
    }

    #[tokio::test]
    async fn browser_read_only_session_allows_observation_and_denies_control_before_dispatch() {
        let runtime = ToolRuntime::new_for_tests();
        let auth = auth(
            "browser-owner",
            &[
                SCOPE_BROWSER_READ,
                SCOPE_BROWSER_CONTROL,
                SCOPE_BROWSER_LAUNCH,
            ],
        );
        let session = session(&runtime, &auth, crate::tool_runtime::SessionMode::ReadOnly);

        let read = runtime
            .govern_specialized_invocation(
                "observe_browser",
                SpecializedOperationPolicy::read(
                    SpecializedSource::Browser,
                    "targets",
                    SCOPE_BROWSER_READ,
                ),
                SessionTransport::Mcp,
                Some(&session.session_id),
                Some(&auth),
                &json!({"action":"targets"}),
            )
            .await
            .expect("read-only Browser observation remains allowed");
        runtime.finish_specialized_invocation(read, true, "completed", None);

        let denied = runtime
            .govern_specialized_invocation(
                "control_browser",
                SpecializedOperationPolicy::consequential(
                    SpecializedSource::Browser,
                    "navigate",
                    SCOPE_BROWSER_CONTROL,
                    "browser_control",
                ),
                SessionTransport::Mcp,
                Some(&session.session_id),
                Some(&auth),
                &json!({"action":"navigate"}),
            )
            .await
            .expect_err("read-only Session must deny Browser control");
        let SpecializedGovernanceDenial::Tool { result, .. } = denied else {
            panic!("expected Browser Session guard denial");
        };
        assert_eq!(result.output["error_kind"], "session_guard_denied");
        assert_eq!(result.output["dispatch_certainty"], "not_started");
    }

    #[tokio::test]
    async fn browser_control_permission_is_checked_while_observe_skips_permission() {
        let counter = Arc::new(AtomicUsize::new(0));
        let runtime = ToolRuntime::new_for_tests().with_permission_evaluator(
            PermissionEvaluator::with_mode(AuthorityMode::Restricted)
                .with_eval_counter(counter.clone()),
        );
        let auth = auth(
            "browser-owner",
            &[SCOPE_BROWSER_READ, SCOPE_BROWSER_CONTROL],
        );
        let read = runtime
            .govern_specialized_invocation(
                "observe_browser",
                SpecializedOperationPolicy::read(
                    SpecializedSource::Browser,
                    "targets",
                    SCOPE_BROWSER_READ,
                ),
                SessionTransport::Mcp,
                None,
                Some(&auth),
                &json!({}),
            )
            .await
            .expect("Browser observation skips approval");
        runtime.finish_specialized_invocation(read, true, "completed", None);
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        let denied = runtime
            .govern_specialized_invocation(
                "control_browser",
                SpecializedOperationPolicy::consequential(
                    SpecializedSource::Browser,
                    "click",
                    SCOPE_BROWSER_CONTROL,
                    "browser_control",
                ),
                SessionTransport::Mcp,
                None,
                Some(&auth),
                &json!({}),
            )
            .await
            .expect_err("Browser control requires Standard permission");
        let SpecializedGovernanceDenial::Tool { result, .. } = denied else {
            panic!("expected Browser permission denial");
        };
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!(result.output["failure_kind"], "permission_denied");
        assert_eq!(result.output["dispatch_certainty"], "not_started");
    }

    #[tokio::test]
    async fn specialized_permission_evaluator_denies_effect_before_dispatch_but_skips_reads() {
        let counter = Arc::new(AtomicUsize::new(0));
        let runtime = ToolRuntime::new_for_tests().with_permission_evaluator(
            PermissionEvaluator::with_mode(AuthorityMode::Restricted)
                .with_eval_counter(counter.clone()),
        );
        let auth = auth("alice", &[SCOPE_PLUGIN_INSPECT, SCOPE_PLUGIN_INVOKE]);

        let read = runtime
            .govern_specialized_invocation(
                "plugin_tool",
                SpecializedOperationPolicy::read(
                    SpecializedSource::Plugin,
                    "list",
                    SCOPE_PLUGIN_INSPECT,
                ),
                SessionTransport::Mcp,
                None,
                Some(&auth),
                &json!({}),
            )
            .await
            .expect("read-like operation skips permission approval");
        runtime.finish_specialized_invocation(read, true, "completed", None);
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        let denied = runtime
            .govern_specialized_invocation(
                "plugin_tool",
                SpecializedOperationPolicy::local_execution(
                    SpecializedSource::Plugin,
                    "call",
                    SCOPE_PLUGIN_INVOKE,
                ),
                SessionTransport::Mcp,
                None,
                Some(&auth),
                &json!({}),
            )
            .await
            .expect_err("restricted authority must deny specialized local execution");
        let SpecializedGovernanceDenial::Tool { result, .. } = denied else {
            panic!("expected permission denial");
        };
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!(result.output["failure_kind"], "permission_denied");
        assert_eq!(result.output["dispatch_certainty"], "not_started");
    }

    #[tokio::test]
    async fn specialized_explicit_business_project_selects_permission_target_without_a_recorder() {
        let runtime = ToolRuntime::new_for_tests()
            .with_permission_evaluator(PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent));
        let auth = auth("alice", &[SCOPE_PLUGIN_INVOKE]);
        runtime
            .runner_registry
            .register_with_auth(
                crate::runner_protocol::RunnerRegisterRequest {
                    owner: Some("alice".to_string()),
                    ..crate::test_support::runner_registration(
                        "runner",
                        "inst-runner",
                        crate::runner_protocol::RunnerCapabilities::default(),
                    )
                },
                Some(&crate::test_support::runner_access(&auth)),
            )
            .await
            .unwrap();
        crate::test_support::apply_project_inventory_snapshot(
            &runtime.runner_registry,
            "runner",
            "inst-runner",
            vec![serde_json::from_value(json!({
                "id": "authorized-target",
                "name": "authorized-target",
                "path": "/tmp/authorized-target",
                "updated_at": 1,
            }))
            .unwrap()],
        )
        .await;
        let permit = runtime
            .govern_specialized_invocation_on_project(
                "plugin_tool",
                SpecializedOperationPolicy::local_execution(
                    SpecializedSource::Plugin,
                    "call",
                    SCOPE_PLUGIN_INVOKE,
                ),
                SessionTransport::Mcp,
                None,
                Some(&auth),
                &json!({"project":"untrusted-observation"}),
                Some("agent:runner:authorized-target"),
            )
            .await
            .unwrap();
        assert_eq!(
            permit.permission.as_ref().unwrap().project.as_deref(),
            Some("agent:runner:authorized-target")
        );
        runtime.finish_specialized_invocation(permit, true, "completed", None);

        let unknown = runtime
            .govern_specialized_invocation_on_project(
                "plugin_tool",
                SpecializedOperationPolicy::local_execution(
                    SpecializedSource::Plugin,
                    "call",
                    SCOPE_PLUGIN_INVOKE,
                ),
                SessionTransport::Mcp,
                None,
                Some(&auth),
                &json!({}),
                Some("agent:runner:unregistered-target"),
            )
            .await
            .expect_err("unregistered explicit project target must fail closed");
        let SpecializedGovernanceDenial::Tool { result, .. } = unknown else {
            panic!("expected tool denial for unknown project");
        };
        assert_eq!(result.output["error_kind"], "unknown_project");
        assert_eq!(result.output["dispatch_certainty"], "not_started");
    }

    #[tokio::test]
    async fn specialized_recording_session_authority_is_exact_and_fail_closed() {
        let runtime = ToolRuntime::new_for_tests();
        let owner = auth("alice", &[SCOPE_PLUGIN_INSPECT]);
        let foreign = auth("bob", &[SCOPE_PLUGIN_INSPECT]);
        let session = session(&runtime, &owner, crate::tool_runtime::SessionMode::Normal);

        let denied = runtime
            .govern_specialized_invocation(
                "plugin_tool",
                SpecializedOperationPolicy::read(
                    SpecializedSource::Plugin,
                    "list",
                    SCOPE_PLUGIN_INSPECT,
                ),
                SessionTransport::Mcp,
                Some(&session.session_id),
                Some(&foreign),
                &json!({}),
            )
            .await
            .expect_err("foreign authority must not attach to exact recording Session");
        let SpecializedGovernanceDenial::Tool { result, .. } = denied else {
            panic!("expected exact Session authority denial");
        };
        assert_eq!(result.output["failure_kind"], "session_authority_denied");
        assert_eq!(result.output["dispatch_certainty"], "not_started");
    }
}
