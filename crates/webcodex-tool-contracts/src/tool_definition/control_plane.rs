use super::RunnerCapabilityRequirement::{ManagedWorktreeLifecycleV1, VerificationSnapshotV1};
use super::ToolVisibility::ModelVisible;
use super::{
    control_def, model_spec, permission_risk, require_all_scopes, ToolDeclaration, ToolDefinition,
    PERMISSION_RISK_JOB, PERMISSION_RISK_VALIDATION, PERMISSION_RISK_WRITE,
    TOOL_CATEGORY_CONTROL_PLANE,
};
use crate::metadata::{
    ToolPathHint::None as NoPath,
    ToolRisk::{JobRun, Read, WorkflowManage},
    COMMUNICATION_MANAGE, COMMUNICATION_READ, TOOL_PROVIDER_CONTROL,
};
use webcodex_core::authority::{COMMUNICATION_MANAGE_SCOPES, COMMUNICATION_READ_SCOPES};

const CONTROL_PLANE_AUDIT: super::ToolAuditPolicy = super::ToolAuditPolicy::typed_fields(&[
    super::ToolAuditResultField::value("plan_id"),
    super::ToolAuditResultField::value("goal_id"),
    super::ToolAuditResultField::value("approval_id"),
    super::ToolAuditResultField::value("task_id"),
    super::ToolAuditResultField::value("attempt_id"),
    super::ToolAuditResultField::value("projected_state"),
    super::ToolAuditResultField::value("replayed"),
    super::ToolAuditResultField::value("error_kind"),
]);

pub(super) const DEFINITIONS: &[ToolDefinition] = &[
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "submit_control_plan",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Mutate,
                        risk: WorkflowManage,
                        approval: super::ToolApprovalPolicy::Standard,
                        idempotency: super::ToolIdempotency::Keyed,
                    },
                    Some(COMMUNICATION_MANAGE),
                    false,
                ),
                "Submit one bounded control plan binding explicit steps, roles, input whitelists, dependencies, verification flags, and project policy epochs to a caller-owned Goal. Validation is fail-closed. The result is only Draft or Planned and grants no execution authority; materialization requires a separate LocalOperatorSession-approved plan approval. Exact keyed retries replay once and changed reuse conflicts.",
            ),
            PERMISSION_RISK_WRITE,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "request_control_plan_approval",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Mutate,
                        risk: WorkflowManage,
                        approval: super::ToolApprovalPolicy::None,
                        idempotency: super::ToolIdempotency::Keyed,
                    },
                    Some(COMMUNICATION_MANAGE),
                    false,
                ),
                "Create one pending plan_approval request for an exact caller-owned Planned control plan. This tool never approves the plan and never materializes tasks; only an authenticated LocalOperatorSession decision on the security plane can approve, deny, or revoke. The request binds the exact plan specification hash, goal revision, project policy epochs, and expiry.",
            ),
            PERMISSION_RISK_WRITE,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
    require_all_scopes(
        model_spec(
            control_def(
                "get_control_plane_status",
                CONTROL_PLANE_AUDIT,
                ModelVisible,
                TOOL_CATEGORY_CONTROL_PLANE,
                super::ToolSemanticContract {
                    effect: super::ToolEffect::Observe,
                    risk: Read,
                    approval: super::ToolApprovalPolicy::None,
                    idempotency: super::ToolIdempotency::PureRead,
                },
                Some(COMMUNICATION_READ),
                false,
            ),
            "Read principal-scoped control-plane status for owned materialized AgentTasks and unmaterialized control plans. Non-owner and missing resources share the same existence-hiding result. Pagination is bounded to at most 50 rows and each row reports exactly one projected canonical state from the total 12-state machine.",
        ),
        COMMUNICATION_READ_SCOPES,
    ),
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "verify_agent_task",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Execute,
                        risk: JobRun,
                        approval: super::ToolApprovalPolicy::Standard,
                        idempotency: super::ToolIdempotency::Keyed,
                    },
                    Some(COMMUNICATION_MANAGE),
                    false,
                ),
                "Verify one exact fenced AgentTaskAttempt using only closed sandboxed validation adapters and immutable pre/post tree snapshots. Accepts only task_id, attempt_id, idempotency_key, and optional validation_adapter_ids; arbitrary shell strings, model-supplied hashes, runner ids, snapshot bytes, and verdicts are rejected. Requires the Runner verification_snapshot_v1 capability and blocks completion unless complete current evidence exists.",
            ),
            PERMISSION_RISK_VALIDATION,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "integrate_task_worktree",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Execute,
                        risk: JobRun,
                        approval: super::ToolApprovalPolicy::Standard,
                        idempotency: super::ToolIdempotency::Keyed,
                    },
                    Some(COMMUNICATION_MANAGE),
                    false,
                ),
                "Integrate one verified managed task worktree into its target project after quiescence and immutable evidence validation. Requires the Runner managed_worktree_lifecycle_v1 capability, enforces verifying_quiesced to integrating to released lifecycle, and passes the exact expected_tree_snapshot_sha256 plus ignored_policy. Missing, stale, or mismatched evidence fails closed without mutating the checkout root.",
            ),
            PERMISSION_RISK_JOB,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "request_budget_topup",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Mutate,
                        risk: WorkflowManage,
                        approval: super::ToolApprovalPolicy::None,
                        idempotency: super::ToolIdempotency::Keyed,
                    },
                    Some(COMMUNICATION_MANAGE),
                    false,
                ),
                "Create one pending budget_topup operator approval for an exact caller-owned task budget. Never approves or applies the top-up. The binding records budget scope, expected status, exact integer cap_delta, and optional bounded dimension; a LocalOperatorSession decision atomically applies or rejects it.",
            ),
            PERMISSION_RISK_WRITE,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "park_agent_task_for_input",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Mutate,
                        risk: WorkflowManage,
                        approval: super::ToolApprovalPolicy::Standard,
                        idempotency: super::ToolIdempotency::FencedReplay,
                    },
                    Some(COMMUNICATION_MANAGE),
                    true,
                ),
                "Park the exact latest unexpired fenced AgentTaskAttempt awaiting human input by linking an existing conversation message id. Fails closed on stale fence, wrong generation, expired attempt, terminal task, or missing message. Projects AwaitingInput until resume_agent_task_from_input clears the wait link.",
            ),
            PERMISSION_RISK_WRITE,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
    require_all_scopes(
        permission_risk(
            model_spec(
                control_def(
                    "resume_agent_task_from_input",
                    CONTROL_PLANE_AUDIT,
                    ModelVisible,
                    TOOL_CATEGORY_CONTROL_PLANE,
                    super::ToolSemanticContract {
                        effect: super::ToolEffect::Mutate,
                        risk: WorkflowManage,
                        approval: super::ToolApprovalPolicy::Standard,
                        idempotency: super::ToolIdempotency::FencedReplay,
                    },
                    Some(COMMUNICATION_MANAGE),
                    true,
                ),
                "Resume the exact latest parked unexpired fenced AgentTaskAttempt after human input arrives. Fails closed unless the attempt is active, unexpired, matches the fence and controller generation, and currently has a non-null input wait message. Clears the wait link atomically and records the transition.",
            ),
            PERMISSION_RISK_WRITE,
        ),
        COMMUNICATION_MANAGE_SCOPES,
    ),
];

#[cfg(test)]
const CONTROL_PLANE_FAMILY_TEST_TOOLS: [&str; 8] = [
    "submit_control_plan",
    "request_control_plan_approval",
    "get_control_plane_status",
    "verify_agent_task",
    "integrate_task_worktree",
    "request_budget_topup",
    "park_agent_task_for_input",
    "resume_agent_task_from_input",
];

// Keep explicit ToolDeclaration import for declaration-shape consistency checks
// and capability-gated Runner definitions owned by this family.
#[allow(dead_code)]
const fn _capability_declarations() -> [ToolDeclaration; 0] {
    let _ = NoPath;
    let _ = TOOL_PROVIDER_CONTROL;
    let _ = ManagedWorktreeLifecycleV1;
    let _ = VerificationSnapshotV1;
    []
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolDefinition;

    #[test]
    fn control_plane_family_exposes_no_approval_decision_tools() {
        let visible: Vec<&ToolDefinition> = crate::model_visible_tool_definitions().collect();
        for definition in &visible {
            let name = definition.name.to_ascii_lowercase();
            assert!(
                !name.starts_with("approve_")
                    && !name.starts_with("deny_")
                    && !name.starts_with("revoke_")
                    && !name.ends_with("_approve")
                    && !name.ends_with("_deny")
                    && !name.ends_with("_revoke"),
                "model-visible approval decision tool is forbidden: {}",
                definition.name
            );
        }
        for expected in CONTROL_PLANE_FAMILY_TEST_TOOLS {
            assert!(
                visible.iter().any(|definition| definition.name == expected),
                "missing control-plane tool: {expected}"
            );
        }
    }
}
