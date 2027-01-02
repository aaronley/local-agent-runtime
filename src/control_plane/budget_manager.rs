//! Budget reservation, metering and top-up approval requests.

use webcodex_core::control_plane::{BudgetCapDimension, BudgetTopupOriginBinding};
use webcodex_store::{
    AcpRunUsageSample, NewOriginApproval, StoredApprovalRecord, TaskBudgetRecord,
};

/// Reserve one worker slot atomically in the store.
pub fn reserve_and_dispatch(
    db: &webcodex_store::Database,
    budget_id: &str,
    attempt_id: &str,
    attempt_fence: &str,
    now_unix_ms: i64,
) -> anyhow::Result<TaskBudgetRecord> {
    db.reserve_budget_and_dispatch(budget_id, attempt_id, attempt_fence, now_unix_ms)
}

/// Record ACP usage with fail-closed cumulative token and exact micro-USD
/// watermark checks (the store rejects non-USD, post-v1 token checks without
/// `cumulative_token_usage_v1`, and regressions).
pub fn record_acp_usage(
    db: &webcodex_store::Database,
    budget_id: &str,
    run_id: &str,
    peak_context_tokens: u64,
    cumulative_tokens: Option<u64>,
    cost_usd_micros: u64,
    cumulative_token_usage_v1: bool,
    now_unix_ms: i64,
) -> anyhow::Result<TaskBudgetRecord> {
    db.record_acp_run_usage_watermark(
        budget_id,
        &AcpRunUsageSample {
            run_id,
            peak_context_tokens,
            cumulative_tokens,
            cost_usd_micros,
            currency: "USD",
            cumulative_token_usage_v1,
        },
        now_unix_ms,
    )
}

/// Parse exact decimal USD into micro-USD using the core fail-closed parser.
pub fn parse_usd_micros(
    amount: &str,
) -> Result<u64, webcodex_core::control_plane::UsdMicrosParseError> {
    webcodex_core::control_plane::parse_usd_micros_exact(amount, "USD")
}

/// Create a pending `budget_topup` approval row. Never approves it.
pub fn request_budget_topup(
    db: &webcodex_store::Database,
    budget: &TaskBudgetRecord,
    requester_principal: String,
    cap_delta: i64,
    dimension: Option<BudgetCapDimension>,
    expires_at_unix_secs: i64,
    now_unix_secs: i64,
) -> anyhow::Result<StoredApprovalRecord> {
    if cap_delta <= 0 {
        anyhow::bail!("budget_topup_delta_invalid");
    }
    let binding = BudgetTopupOriginBinding {
        budget_id: budget.budget_id.clone(),
        scope_kind: budget.scope_kind,
        scope_id: budget.scope_id.clone(),
        attempt_id: budget.attempt_id.clone().unwrap_or_default(),
        cap_delta: cap_delta as u64,
        expected_status: budget.status,
        dimension,
    };
    let binding_hash = webcodex_core::control_plane::budget_topup_binding_sha256(&binding)
        .map_err(|error| anyhow::anyhow!("invalid_budget_topup_binding: {error}"))?;
    let input = NewOriginApproval {
        requester_principal,
        project: None,
        tool_name: "budget_topup".to_string(),
        risk_class: webcodex_core::security_plane::HighRiskClass::ExternalAccountWrite,
        action_summary: format!(
            "Approve budget top-up of {} for {} {}",
            cap_delta,
            budget.scope_kind.as_str(),
            budget.scope_id
        ),
        execution_binding_hash: binding_hash,
        policy_epoch: 0,
        workflow_session_id: None,
        agent_task_id: (budget.scope_kind == webcodex_core::control_plane::BudgetScopeKind::Task)
            .then(|| budget.scope_id.clone()),
        agent_task_attempt_id: budget.attempt_id.clone().or_else(|| {
            (budget.scope_kind == webcodex_core::control_plane::BudgetScopeKind::Attempt)
                .then(|| budget.scope_id.clone())
        }),
        control_plan_id: None,
        expires_at: expires_at_unix_secs,
    };
    db.create_budget_topup_approval(&input, &binding, now_unix_secs)
}

/// Create a pending `budget_topup` approval row atomically with keyed
/// idempotency (single BEGIN IMMEDIATE transaction). Never approves it.
#[allow(clippy::too_many_arguments)]
pub fn request_budget_topup_idempotent(
    db: &webcodex_store::Database,
    budget: &TaskBudgetRecord,
    requester_principal: String,
    cap_delta: i64,
    dimension: Option<BudgetCapDimension>,
    expires_at_unix_secs: i64,
    idempotency_key: &str,
    request: &serde_json::Value,
    now_unix_secs: i64,
) -> anyhow::Result<webcodex_store::ControlPlaneIdempotencyOutcome> {
    if cap_delta <= 0 {
        anyhow::bail!("budget_topup_delta_invalid");
    }
    let binding = BudgetTopupOriginBinding {
        budget_id: budget.budget_id.clone(),
        scope_kind: budget.scope_kind,
        scope_id: budget.scope_id.clone(),
        attempt_id: budget.attempt_id.clone().unwrap_or_default(),
        cap_delta: cap_delta as u64,
        expected_status: webcodex_core::control_plane::BudgetStatus::Exhausted,
        dimension,
    };
    let binding_hash = webcodex_core::control_plane::budget_topup_binding_sha256(&binding)
        .map_err(|error| anyhow::anyhow!("invalid_budget_topup_binding: {error}"))?;
    let input = NewOriginApproval {
        requester_principal,
        project: None,
        tool_name: "budget_topup".to_string(),
        risk_class: webcodex_core::security_plane::HighRiskClass::ExternalAccountWrite,
        action_summary: format!(
            "Approve budget top-up of {} for {} {}",
            cap_delta,
            budget.scope_kind.as_str(),
            budget.scope_id
        ),
        execution_binding_hash: binding_hash,
        policy_epoch: 0,
        workflow_session_id: None,
        agent_task_id: (budget.scope_kind == webcodex_core::control_plane::BudgetScopeKind::Task)
            .then(|| budget.scope_id.clone()),
        agent_task_attempt_id: budget.attempt_id.clone().or_else(|| {
            (budget.scope_kind == webcodex_core::control_plane::BudgetScopeKind::Attempt)
                .then(|| budget.scope_id.clone())
        }),
        control_plan_id: None,
        expires_at: expires_at_unix_secs,
    };
    db.create_budget_topup_approval_idempotent(
        &input,
        &binding,
        idempotency_key,
        request,
        now_unix_secs,
    )
}

/// Validate a budget top-up delta against the exact integer cap bounds.
pub fn validate_topup_delta(cap_delta: i64) -> anyhow::Result<i64> {
    if !(1..=1_000_000_000).contains(&cap_delta) {
        anyhow::bail!("budget_topup_delta_invalid");
    }
    Ok(cap_delta)
}
