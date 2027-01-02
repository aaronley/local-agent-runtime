//! Control plan submission and LocalOperatorSession approval requests.

use std::sync::Arc;

use anyhow;
use webcodex_core::control_plane::{
    canonical_json, sha256_hex, ControlPlanApprovalStatus, ControlPlanProjectBinding,
    ControlPlanSpec, PlanApprovalOriginBinding,
};
use webcodex_store::{
    CommunicationPrincipal, ControlPlanRecord, Database, NewControlPlan, StoredApprovalRecord,
};

/// Submit a plan in either Draft (explicit draft save) or Planned state.
/// The store validates spec bounds, unique active plan per goal, owner
/// principal and goal revision inside `BEGIN IMMEDIATE`.
pub fn submit_control_plan(
    db: &Database,
    principal: &CommunicationPrincipal,
    goal_id: String,
    goal_revision: i64,
    spec: ControlPlanSpec,
    save_as_draft: bool,
    now_unix_ms: i64,
) -> anyhow::Result<ControlPlanRecord> {
    spec.validate()
        .map_err(|message| anyhow::anyhow!("control_plan_spec_invalid: {message}"))?;
    let status = if save_as_draft {
        ControlPlanApprovalStatus::Draft
    } else {
        ControlPlanApprovalStatus::Planned
    };
    db.submit_control_plan(
        principal,
        &NewControlPlan {
            goal_id,
            goal_revision,
            spec,
        },
        status,
        now_unix_ms,
    )
}

/// Create the pending `plan_approval` row. This never approves the plan.
pub fn request_control_plan_approval(
    db: &Database,
    principal: &CommunicationPrincipal,
    plan_id: &str,
    expires_at_unix_secs: i64,
    now_unix_secs: i64,
) -> anyhow::Result<StoredApprovalRecord> {
    db.request_control_plan_approval(principal, plan_id, expires_at_unix_secs, now_unix_secs)
}

/// Rebuild the canonical binding from the stored plan, failing closed when the
/// stored spec hash or project bindings no longer match.
pub fn plan_approval_binding(
    db: &Database,
    plan_id: &str,
) -> anyhow::Result<PlanApprovalOriginBinding> {
    let plan = db
        .get_control_plan(plan_id)?
        .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
    let recomputed = sha256_hex(plan.plan_spec_json.as_bytes());
    if recomputed != plan.plan_spec_sha256 {
        anyhow::bail!("control_plan_spec_hash_mismatch");
    }
    let _canonical: serde_json::Value = serde_json::from_str(&plan.plan_spec_json)?;
    let _ = canonical_json(&_canonical);
    let project_bindings: Vec<ControlPlanProjectBinding> =
        serde_json::from_str(&plan.project_bindings_json)?;
    Ok(PlanApprovalOriginBinding {
        plan_id: plan.plan_id,
        goal_id: plan.goal_id,
        goal_revision: plan.goal_revision.max(0) as u64,
        plan_spec_sha256: plan.plan_spec_sha256,
        project_bindings,
    })
}

/// Shared runtime helper for callers that hold an `Arc<Database>`.
pub fn plan_approval_binding_arc(
    db: &Arc<Database>,
    plan_id: &str,
) -> anyhow::Result<PlanApprovalOriginBinding> {
    plan_approval_binding(db.as_ref(), plan_id)
}
