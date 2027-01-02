//! Durable ControlPlan envelope, approval-gated atomic materialization, and
//! supersede/cancel transitions.

use crate::approvals::{NewOriginApproval, StoredApprovalRecord};
use crate::store_primitives::{
    allocate_identity, validate_communication_principal, CommunicationPrincipal,
};
use crate::{Database, StoreDomain};
use rusqlite::{params, types::Type, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use webcodex_core::control_plane::{
    canonical_json, sha256_hex, ControlPlanApprovalStatus, ControlPlanProjectBinding,
    ControlPlanSpec, PlanApprovalOriginBinding, MAX_CONTROL_PLAN_STEPS,
};
use webcodex_core::security_plane::HighRiskClass;

pub const CONTROL_PLAN_ID_PREFIX: &str = "wc_plan_";
pub const MAX_CONTROL_PLAN_LIST_LIMIT: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlPlanRecord {
    pub plan_id: String,
    pub goal_id: String,
    pub goal_revision: i64,
    pub approval_status: ControlPlanApprovalStatus,
    pub plan_spec_json: String,
    pub plan_spec_sha256: String,
    pub project_bindings_json: String,
    pub owner_principal_kind: String,
    pub owner_principal_digest: String,
    pub pending_approval_id: Option<String>,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub approved_at_unix_ms: Option<i64>,
    pub superseded_at_unix_ms: Option<i64>,
    pub cancelled_at_unix_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct NewControlPlan {
    pub goal_id: String,
    pub goal_revision: i64,
    pub spec: ControlPlanSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlanApprovalOutcome {
    pub plan: ControlPlanRecord,
    pub materialized_task_ids: Vec<String>,
    pub budget_ids: Vec<String>,
    pub dependency_count: usize,
}

const SELECT_COLUMNS: &str = "plan_id, goal_id, goal_revision, approval_status, plan_spec_json, \
    plan_spec_sha256, project_bindings_json, owner_principal_kind, owner_principal_digest, \
    pending_approval_id, created_at_unix_ms, updated_at_unix_ms, approved_at_unix_ms, \
    superseded_at_unix_ms, cancelled_at_unix_ms";

fn parse_status(value: &str, index: usize) -> rusqlite::Result<ControlPlanApprovalStatus> {
    match value {
        "draft" => Ok(ControlPlanApprovalStatus::Draft),
        "planned" => Ok(ControlPlanApprovalStatus::Planned),
        "approved" => Ok(ControlPlanApprovalStatus::Approved),
        "superseded" => Ok(ControlPlanApprovalStatus::Superseded),
        "cancelled" => Ok(ControlPlanApprovalStatus::Cancelled),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            Type::Text,
            format!("unsupported control plan approval status: {other}").into(),
        )),
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ControlPlanRecord> {
    Ok(ControlPlanRecord {
        plan_id: row.get(0)?,
        goal_id: row.get(1)?,
        goal_revision: row.get(2)?,
        approval_status: parse_status(&row.get::<_, String>(3)?, 3)?,
        plan_spec_json: row.get(4)?,
        plan_spec_sha256: row.get(5)?,
        project_bindings_json: row.get(6)?,
        owner_principal_kind: row.get(7)?,
        owner_principal_digest: row.get(8)?,
        pending_approval_id: row.get(9)?,
        created_at_unix_ms: row.get(10)?,
        updated_at_unix_ms: row.get(11)?,
        approved_at_unix_ms: row.get(12)?,
        superseded_at_unix_ms: row.get(13)?,
        cancelled_at_unix_ms: row.get(14)?,
    })
}

fn load_control_plan(
    conn: &rusqlite::Connection,
    plan_id: &str,
) -> anyhow::Result<Option<ControlPlanRecord>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM wc_control_plans WHERE plan_id = ?1");
    Ok(conn.query_row(&sql, params![plan_id], map_row).optional()?)
}

fn current_policy_epoch(conn: &rusqlite::Connection, project_id: &str) -> anyhow::Result<u64> {
    let epoch: Option<i64> = conn
        .query_row(
            "SELECT policy_epoch FROM project_security_policies WHERE project = ?1",
            [project_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(epoch.unwrap_or(0).max(0) as u64)
}

fn validated_spec_json(spec: &ControlPlanSpec) -> anyhow::Result<(String, String, String)> {
    spec.validate()
        .map_err(|error| anyhow::anyhow!("invalid_control_plan_spec: {error}"))?;
    let mut project_ids = std::collections::BTreeSet::new();
    for binding in &spec.project_bindings {
        if !project_ids.insert(binding.project_id.as_str()) {
            anyhow::bail!("invalid_control_plan_spec: duplicate project binding");
        }
    }
    for step in &spec.steps {
        let whitelist_json = serde_json::to_string(&step.input_whitelist)?;
        if whitelist_json.len() > 8192 {
            anyhow::bail!("control_plan_input_whitelist_too_large");
        }
    }
    let value = serde_json::to_value(spec)?;
    let plan_spec_json = canonical_json(&value);
    let plan_spec_sha256 = sha256_hex(plan_spec_json.as_bytes());
    let project_bindings_json = serde_json::to_string(&spec.project_bindings)?;
    if project_bindings_json.len() > 4096 {
        anyhow::bail!("control_plan_project_bindings_too_large");
    }
    Ok((plan_spec_json, plan_spec_sha256, project_bindings_json))
}

fn parse_project_bindings(json: &str) -> anyhow::Result<Vec<ControlPlanProjectBinding>> {
    serde_json::from_str(json)
        .map_err(|error| anyhow::anyhow!("invalid_control_plan_bindings: {error}"))
}

fn allocate_plan_id(conn: &rusqlite::Connection) -> anyhow::Result<String> {
    allocate_identity(
        conn,
        CONTROL_PLAN_ID_PREFIX,
        "SELECT EXISTS(SELECT 1 FROM wc_control_plans WHERE plan_id = ?1)",
    )
    .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))
}

fn count_goal_tasks(conn: &rusqlite::Connection, goal_id: &str) -> anyhow::Result<i64> {
    let count = conn.query_row(
        "SELECT COUNT(*) FROM wc_agent_tasks t
         WHERE (t.plan_id IS NOT NULL AND EXISTS(
                    SELECT 1 FROM wc_control_plans p
                    WHERE p.plan_id = t.plan_id AND p.goal_id = ?1
                ))
            OR EXISTS(
                SELECT 1 FROM wc_goal_correlations c
                WHERE c.goal_id = ?1 AND c.kind = 'agent_task' AND c.reference_id = t.task_id
            )",
        [goal_id],
        |row| row.get(0),
    )?;
    Ok(count)
}

fn create_plan_with_status_in_tx(
    transaction: &Transaction<'_>,
    principal: &CommunicationPrincipal,
    input: &NewControlPlan,
    initial_status: ControlPlanApprovalStatus,
    now: i64,
) -> anyhow::Result<ControlPlanRecord> {
    validate_communication_principal(principal)
        .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
    if !matches!(
        initial_status,
        ControlPlanApprovalStatus::Draft | ControlPlanApprovalStatus::Planned
    ) {
        anyhow::bail!("control_plan_invalid_initial_status");
    }
    if input.goal_id.trim().is_empty() || input.goal_revision < 1 {
        anyhow::bail!("invalid_control_plan_goal_binding");
    }
    let (plan_spec_json, plan_spec_sha256, project_bindings_json) =
        validated_spec_json(&input.spec)?;
    let goal: Option<(String, String, String, i64)> = transaction
        .query_row(
            "SELECT owner_principal_kind, owner_principal_digest, lifecycle, revision
             FROM wc_goals WHERE goal_id = ?1",
            [input.goal_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((goal_owner_kind, goal_owner_digest, goal_lifecycle, goal_revision)) = goal else {
        anyhow::bail!("control_plan_goal_not_found");
    };
    if goal_owner_kind != principal.kind || goal_owner_digest != principal.digest {
        anyhow::bail!("control_plan_goal_not_found");
    }
    if goal_lifecycle != "active" {
        anyhow::bail!("control_plan_goal_terminal");
    }
    if goal_revision != input.goal_revision {
        anyhow::bail!("control_plan_goal_revision_mismatch");
    }
    let active_exists: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM wc_control_plans
         WHERE goal_id = ?1 AND approval_status IN ('draft', 'planned', 'approved'))",
        [input.goal_id.as_str()],
        |row| row.get(0),
    )?;
    if active_exists {
        anyhow::bail!("control_plan_active_exists");
    }
    let plan_id = allocate_plan_id(&transaction)?;
    transaction.execute(
        "INSERT INTO wc_control_plans (
            plan_id, goal_id, goal_revision, approval_status, plan_spec_json,
            plan_spec_sha256, project_bindings_json, owner_principal_kind,
            owner_principal_digest, pending_approval_id, created_at_unix_ms,
            updated_at_unix_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?10)",
        params![
            plan_id,
            input.goal_id,
            input.goal_revision,
            initial_status.as_str(),
            plan_spec_json,
            plan_spec_sha256,
            project_bindings_json,
            principal.kind,
            principal.digest,
            now,
        ],
    )?;
    load_control_plan(transaction, &plan_id)?
        .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))
}

fn create_plan_with_status(
    db: &Database,
    principal: &CommunicationPrincipal,
    input: &NewControlPlan,
    initial_status: ControlPlanApprovalStatus,
    now: i64,
) -> anyhow::Result<ControlPlanRecord> {
    validate_communication_principal(principal)
        .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
    let mut conn = db.lock_connection(StoreDomain::Core);
    let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let record =
        create_plan_with_status_in_tx(&transaction, principal, input, initial_status, now)?;
    transaction.commit()?;
    Ok(record)
}

fn transition_plan_to_terminal_in_tx(
    transaction: &Transaction<'_>,
    plan_id: &str,
    target_status: ControlPlanApprovalStatus,
    failure_class: &str,
    now: i64,
) -> anyhow::Result<ControlPlanRecord> {
    if !matches!(
        target_status,
        ControlPlanApprovalStatus::Superseded | ControlPlanApprovalStatus::Cancelled
    ) {
        anyhow::bail!("control_plan_invalid_terminal_status");
    }
    if failure_class.trim().is_empty() || failure_class.len() > 256 || failure_class.contains('\0')
    {
        anyhow::bail!("invalid_control_plan_failure_class");
    }
    let Some(plan) = load_control_plan(transaction, plan_id)? else {
        anyhow::bail!("control_plan_not_found");
    };
    if !plan.approval_status.is_active() {
        return Ok(plan);
    }
    let approvals_now_secs = now.div_euclid(1000);
    transaction.execute(
        "UPDATE human_approvals
         SET status = 'revoked',
             decision_reason = COALESCE(decision_reason, ?2),
             decided_at = COALESCE(decided_at, ?3)
         WHERE approval_origin = 'plan_approval'
           AND status = 'pending'
           AND control_plan_id = ?1",
        params![plan_id, failure_class, approvals_now_secs],
    )?;
    let terminal_column = match target_status {
        ControlPlanApprovalStatus::Superseded => "superseded_at_unix_ms",
        ControlPlanApprovalStatus::Cancelled => "cancelled_at_unix_ms",
        _ => unreachable!(),
    };
    let changed = transaction.execute(
        &format!(
            "UPDATE wc_control_plans
             SET approval_status = ?2, pending_approval_id = NULL,
                 {terminal_column} = COALESCE({terminal_column}, ?3),
                 updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
             WHERE plan_id = ?1"
        ),
        params![plan_id, target_status.as_str(), now],
    )?;
    if changed != 1 {
        anyhow::bail!("control_plan_state_changed");
    }
    transaction.execute(
        "UPDATE wc_agent_tasks
         SET state = 'cancelled', terminal_attempt_id = NULL,
             terminal_at_unix_ms = ?2, failure_class = ?3, cancel_reason = ?3,
             queued_at_unix_ms = NULL, updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
         WHERE plan_id = ?1 AND state = 'ready' AND terminal_attempt_id IS NULL",
        params![plan_id, now, failure_class],
    )?;
    transaction.execute(
        "UPDATE wc_agent_tasks
         SET cancel_requested_at_unix_ms = COALESCE(cancel_requested_at_unix_ms, ?2),
             cancel_reason = COALESCE(cancel_reason, ?3),
             updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
         WHERE plan_id = ?1 AND state = 'active'",
        params![plan_id, now, failure_class],
    )?;
    load_control_plan(transaction, plan_id)?
        .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))
}

impl Database {
    pub fn create_control_plan_draft(
        &self,
        principal: &CommunicationPrincipal,
        input: &NewControlPlan,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        create_plan_with_status(
            self,
            principal,
            input,
            ControlPlanApprovalStatus::Draft,
            now,
        )
    }

    /// Submits a ControlPlan in Draft or Planned state. Approval is always a
    /// separate LocalOperatorSession decision.
    pub fn submit_control_plan(
        &self,
        principal: &CommunicationPrincipal,
        input: &NewControlPlan,
        initial_status: ControlPlanApprovalStatus,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        create_plan_with_status(self, principal, input, initial_status, now)
    }

    /// Atomically submit a keyed control plan inside one BEGIN IMMEDIATE
    /// idempotency transaction.
    pub fn submit_control_plan_idempotent(
        &self,
        principal: &CommunicationPrincipal,
        input: &NewControlPlan,
        initial_status: ControlPlanApprovalStatus,
        idempotency_key: &str,
        request: &serde_json::Value,
        now: i64,
    ) -> anyhow::Result<crate::ControlPlaneIdempotencyOutcome> {
        validate_communication_principal(principal)
            .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
        self.run_control_plane_idempotent_operation(
            &principal.digest,
            "submit_control_plan",
            idempotency_key,
            request,
            now,
            |tx| {
                let record =
                    create_plan_with_status_in_tx(tx, principal, input, initial_status, now)?;
                let projected = if record.approval_status == ControlPlanApprovalStatus::Draft {
                    "draft"
                } else {
                    "planned"
                };
                let response_json = serde_json::json!({
                    "plan_id": record.plan_id,
                    "goal_id": record.goal_id,
                    "goal_revision": record.goal_revision,
                    "approval_status": record.approval_status.as_str(),
                    "projected_state": projected,
                    "replayed": false,
                })
                .to_string();
                Ok(crate::ControlPlaneIdempotentResponse {
                    resource_id: record.plan_id,
                    response_json,
                })
            },
        )
    }

    pub fn get_control_plan(&self, plan_id: &str) -> anyhow::Result<Option<ControlPlanRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        load_control_plan(&conn, plan_id)
    }

    pub fn get_control_plan_for_principal(
        &self,
        principal: &CommunicationPrincipal,
        plan_id: &str,
    ) -> anyhow::Result<Option<ControlPlanRecord>> {
        validate_communication_principal(principal)
            .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_control_plans
             WHERE plan_id = ?1 AND owner_principal_kind = ?2 AND owner_principal_digest = ?3"
        );
        Ok(conn
            .query_row(
                &sql,
                params![plan_id, principal.kind, principal.digest],
                map_row,
            )
            .optional()?)
    }

    pub fn list_control_plans_for_goal(
        &self,
        goal_id: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<ControlPlanRecord>> {
        let limit = limit.clamp(1, MAX_CONTROL_PLAN_LIST_LIMIT) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_control_plans
             WHERE goal_id = ?1 ORDER BY created_at_unix_ms DESC, plan_id DESC LIMIT ?2"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(params![goal_id, limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn update_control_plan_spec_draft(
        &self,
        principal: &CommunicationPrincipal,
        plan_id: &str,
        spec: &ControlPlanSpec,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        validate_communication_principal(principal)
            .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
        let (plan_spec_json, plan_spec_sha256, project_bindings_json) = validated_spec_json(spec)?;
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let plan = load_control_plan(&transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        if plan.owner_principal_kind != principal.kind
            || plan.owner_principal_digest != principal.digest
        {
            anyhow::bail!("control_plan_not_found");
        }
        if !matches!(
            plan.approval_status,
            ControlPlanApprovalStatus::Draft | ControlPlanApprovalStatus::Planned
        ) {
            anyhow::bail!("control_plan_not_editable");
        }
        let approvals_now_secs = now.div_euclid(1000);
        transaction.execute(
            "UPDATE human_approvals
             SET status = 'revoked', decision_reason = COALESCE(decision_reason, 'plan_spec_changed'),
                 decided_at = COALESCE(decided_at, ?2)
             WHERE approval_origin = 'plan_approval' AND status = 'pending'
               AND control_plan_id = ?1",
            params![plan_id, approvals_now_secs],
        )?;
        transaction.execute(
            "UPDATE wc_control_plans
             SET plan_spec_json = ?2, plan_spec_sha256 = ?3, project_bindings_json = ?4,
                 pending_approval_id = NULL, updated_at_unix_ms = MAX(updated_at_unix_ms, ?5)
             WHERE plan_id = ?1",
            params![
                plan_id,
                plan_spec_json,
                plan_spec_sha256,
                project_bindings_json,
                now,
            ],
        )?;
        let record = load_control_plan(&transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    /// Explicit Draft -> Planned transition. Re-validates the stored draft
    /// spec/hash before promoting; approval requests are only allowed once the
    /// plan is Planned.
    pub fn mark_control_plan_planned(
        &self,
        principal: &CommunicationPrincipal,
        plan_id: &str,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        validate_communication_principal(principal)
            .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let plan = load_control_plan(&transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        if plan.owner_principal_kind != principal.kind
            || plan.owner_principal_digest != principal.digest
        {
            anyhow::bail!("control_plan_not_found");
        }
        if plan.approval_status != ControlPlanApprovalStatus::Draft {
            anyhow::bail!("control_plan_not_draft");
        }
        let spec_sha256 = sha256_hex(plan.plan_spec_json.as_bytes());
        if spec_sha256 != plan.plan_spec_sha256 {
            anyhow::bail!("control_plan_spec_hash_mismatch");
        }
        let spec: ControlPlanSpec = serde_json::from_str(&plan.plan_spec_json)
            .map_err(|error| anyhow::anyhow!("invalid_control_plan_spec: {error}"))?;
        let (_, recomputed_sha, recomputed_bindings) = validated_spec_json(&spec)?;
        if recomputed_sha != plan.plan_spec_sha256
            || recomputed_bindings != plan.project_bindings_json
        {
            anyhow::bail!("control_plan_spec_hash_mismatch");
        }
        let changed = transaction.execute(
            "UPDATE wc_control_plans
             SET approval_status = 'planned', updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
             WHERE plan_id = ?1 AND approval_status = 'draft'",
            params![plan_id, now],
        )?;
        if changed != 1 {
            anyhow::bail!("control_plan_state_changed");
        }
        let record = load_control_plan(&transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub(crate) fn link_control_plan_pending_approval_in_tx(
        transaction: &Transaction<'_>,
        plan_id: &str,
        approval_id: &str,
        now: i64,
    ) -> anyhow::Result<()> {
        let changed = transaction.execute(
            "UPDATE wc_control_plans
             SET pending_approval_id = ?2, updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
             WHERE plan_id = ?1 AND approval_status = 'planned'",
            params![plan_id, approval_id, now],
        )?;
        if changed != 1 {
            anyhow::bail!("control_plan_not_awaiting_approval");
        }
        Ok(())
    }

    pub(crate) fn clear_control_plan_pending_approval_in_tx(
        transaction: &Transaction<'_>,
        plan_id: &str,
        approval_id: Option<&str>,
        now: i64,
    ) -> anyhow::Result<()> {
        if let Some(approval_id) = approval_id {
            transaction.execute(
                "UPDATE wc_control_plans
                 SET pending_approval_id = NULL, updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
                 WHERE plan_id = ?1 AND pending_approval_id = ?2",
                params![plan_id, approval_id, now],
            )?;
        } else {
            transaction.execute(
                "UPDATE wc_control_plans
                 SET pending_approval_id = NULL, updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
                 WHERE plan_id = ?1",
                params![plan_id, now],
            )?;
        }
        Ok(())
    }

    pub fn set_control_plan_pending_approval(
        &self,
        plan_id: &str,
        approval_id: &str,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::link_control_plan_pending_approval_in_tx(&transaction, plan_id, approval_id, now)?;
        let record = load_control_plan(&transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn clear_control_plan_pending_approval(
        &self,
        plan_id: &str,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::clear_control_plan_pending_approval_in_tx(&transaction, plan_id, None, now)?;
        let record = load_control_plan(&transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn request_control_plan_approval(
        &self,
        principal: &CommunicationPrincipal,
        plan_id: &str,
        expires_at: i64,
        now: i64,
    ) -> anyhow::Result<StoredApprovalRecord> {
        let plan = self
            .get_control_plan_for_principal(principal, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        if plan.approval_status != ControlPlanApprovalStatus::Planned {
            anyhow::bail!("control_plan_not_planned");
        }
        let project_bindings = parse_project_bindings(&plan.project_bindings_json)?;
        let binding = PlanApprovalOriginBinding {
            plan_id: plan.plan_id.clone(),
            goal_id: plan.goal_id.clone(),
            goal_revision: plan.goal_revision as u64,
            plan_spec_sha256: plan.plan_spec_sha256.clone(),
            project_bindings: project_bindings.clone(),
        };
        // Validate that the exact stored plan spec matches its recorded hash.
        let recomputed = sha256_hex(plan.plan_spec_json.as_bytes());
        if recomputed != plan.plan_spec_sha256 {
            anyhow::bail!("control_plan_spec_hash_mismatch");
        }
        let input = NewOriginApproval {
            requester_principal: format!("{}:{}", principal.kind, principal.digest),
            project: project_bindings
                .first()
                .map(|binding| binding.project_id.clone()),
            tool_name: "control_plan_approval".to_string(),
            risk_class: HighRiskClass::SecurityPolicyMutation,
            action_summary: format!(
                "Approve control plan {} for goal {} revision {}",
                plan.plan_id, plan.goal_id, plan.goal_revision
            ),
            execution_binding_hash: plan.plan_spec_sha256.clone(),
            policy_epoch: project_bindings
                .first()
                .map(|binding| binding.policy_epoch)
                .unwrap_or(0),
            workflow_session_id: None,
            agent_task_id: None,
            agent_task_attempt_id: None,
            control_plan_id: Some(plan.plan_id.clone()),
            expires_at,
        };
        self.create_plan_approval(&input, &binding, now)
    }

    /// Atomically create a keyed plan approval row in one BEGIN IMMEDIATE
    /// idempotency transaction (replay/conflict never double-execute).
    pub fn request_control_plan_approval_idempotent(
        &self,
        principal: &CommunicationPrincipal,
        plan_id: &str,
        expires_at: i64,
        idempotency_key: &str,
        request: &serde_json::Value,
        now: i64,
    ) -> anyhow::Result<crate::ControlPlaneIdempotencyOutcome> {
        validate_communication_principal(principal)
            .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
        self.run_control_plane_idempotent_operation(
            &principal.digest,
            "request_control_plan_approval",
            idempotency_key,
            request,
            now.saturating_mul(1000),
            |tx| {
                let plan = load_control_plan(tx, plan_id)?
                    .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
                if plan.owner_principal_kind != principal.kind
                    || plan.owner_principal_digest != principal.digest
                {
                    anyhow::bail!("control_plan_not_found");
                }
                if plan.approval_status != ControlPlanApprovalStatus::Planned {
                    anyhow::bail!("control_plan_not_planned");
                }
                let project_bindings = parse_project_bindings(&plan.project_bindings_json)?;
                let binding = PlanApprovalOriginBinding {
                    plan_id: plan.plan_id.clone(),
                    goal_id: plan.goal_id.clone(),
                    goal_revision: plan.goal_revision as u64,
                    plan_spec_sha256: plan.plan_spec_sha256.clone(),
                    project_bindings: project_bindings.clone(),
                };
                let recomputed = sha256_hex(plan.plan_spec_json.as_bytes());
                if recomputed != plan.plan_spec_sha256 {
                    anyhow::bail!("control_plan_spec_hash_mismatch");
                }
                let input = NewOriginApproval {
                    requester_principal: format!("{}:{}", principal.kind, principal.digest),
                    project: project_bindings
                        .first()
                        .map(|binding| binding.project_id.clone()),
                    tool_name: "control_plan_approval".to_string(),
                    risk_class: HighRiskClass::SecurityPolicyMutation,
                    action_summary: format!(
                        "Approve control plan {} for goal {} revision {}",
                        plan.plan_id, plan.goal_id, plan.goal_revision
                    ),
                    execution_binding_hash: plan.plan_spec_sha256.clone(),
                    policy_epoch: project_bindings
                        .first()
                        .map(|binding| binding.policy_epoch)
                        .unwrap_or(0),
                    workflow_session_id: None,
                    agent_task_id: None,
                    agent_task_attempt_id: None,
                    control_plan_id: Some(plan.plan_id.clone()),
                    expires_at,
                };
                let stored = Database::create_plan_approval_in_tx(tx, &input, &binding, now)?;
                let response_json = serde_json::json!({
                    "plan_id": plan_id,
                    "approval_id": stored.record.approval_id,
                    "approval_origin": stored.approval_origin.as_str(),
                    "status": "pending",
                    "expires_at": stored.record.expires_at,
                    "projected_state": "awaiting_approval",
                    "replayed": false,
                })
                .to_string();
                Ok(crate::ControlPlaneIdempotentResponse {
                    resource_id: stored.record.approval_id,
                    response_json,
                })
            },
        )
    }
    /// Approves and atomically materializes a Planned ControlPlan inside the
    /// caller's `BEGIN IMMEDIATE` transaction. Re-verifies the stored plan spec
    /// hash, goal lifecycle/revision, and every bound project's policy epoch.
    pub(crate) fn approve_control_plan_in_tx(
        transaction: &Transaction<'_>,
        plan_id: &str,
        expected_binding: Option<&PlanApprovalOriginBinding>,
        now: i64,
    ) -> anyhow::Result<ControlPlanApprovalOutcome> {
        let plan = load_control_plan(transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        if plan.approval_status != ControlPlanApprovalStatus::Planned {
            anyhow::bail!("control_plan_not_planned");
        }
        let recomputed_spec_sha = sha256_hex(plan.plan_spec_json.as_bytes());
        if recomputed_spec_sha != plan.plan_spec_sha256 {
            anyhow::bail!("control_plan_spec_hash_mismatch");
        }
        let spec: ControlPlanSpec = serde_json::from_str(&plan.plan_spec_json)
            .map_err(|error| anyhow::anyhow!("invalid_control_plan_spec: {error}"))?;
        spec.validate()
            .map_err(|error| anyhow::anyhow!("invalid_control_plan_spec: {error}"))?;
        let stored_bindings = parse_project_bindings(&plan.project_bindings_json)?;
        if stored_bindings != spec.project_bindings {
            anyhow::bail!("control_plan_project_bindings_mismatch");
        }
        if let Some(binding) = expected_binding {
            if binding.plan_id != plan.plan_id
                || binding.goal_id != plan.goal_id
                || binding.goal_revision != plan.goal_revision as u64
                || binding.plan_spec_sha256 != recomputed_spec_sha
                || binding.project_bindings != stored_bindings
            {
                anyhow::bail!("control_plan_approval_binding_mismatch");
            }
        }
        let goal: Option<(String, i64)> = transaction
            .query_row(
                "SELECT lifecycle, revision FROM wc_goals WHERE goal_id = ?1",
                [plan.goal_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((goal_lifecycle, goal_revision)) = goal else {
            anyhow::bail!("control_plan_goal_not_found");
        };
        if goal_lifecycle != "active" {
            anyhow::bail!("control_plan_goal_not_active");
        }
        if goal_revision != plan.goal_revision {
            anyhow::bail!("control_plan_goal_revision_changed");
        }
        for binding in &stored_bindings {
            let epoch = current_policy_epoch(transaction, &binding.project_id)?;
            if epoch != binding.policy_epoch {
                anyhow::bail!("control_plan_policy_epoch_changed");
            }
        }
        if spec.steps.len() > MAX_CONTROL_PLAN_STEPS {
            anyhow::bail!("invalid_control_plan_spec: steps exceed cap");
        }
        let existing_tasks = count_goal_tasks(transaction, &plan.goal_id)?;
        if existing_tasks + spec.steps.len() as i64 > 64 {
            anyhow::bail!("control_plan_goal_task_cap_exceeded");
        }

        let mut step_task_ids = std::collections::BTreeMap::new();
        let mut materialized_task_ids = Vec::new();
        let mut budget_ids = Vec::new();
        for step in &spec.steps {
            let task_id = allocate_identity(
                transaction,
                crate::agent_task::AGENT_TASK_ID_PREFIX,
                "SELECT EXISTS(SELECT 1 FROM wc_agent_tasks WHERE task_id = ?1)",
            )
            .map_err(|error| anyhow::anyhow!("{}: {}", error.code(), error.message()))?;
            let input_whitelist_json = serde_json::to_string(&step.input_whitelist)?;
            if input_whitelist_json.len() > 8192 {
                anyhow::bail!("control_plan_input_whitelist_too_large");
            }
            transaction.execute(
                "INSERT INTO wc_agent_tasks (
                    task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                    state, plan_id, goal_step_id, role, priority, input_whitelist_json,
                    max_attempts, verification_required, require_independent_review,
                    queued_at_unix_ms, dispatch_reconciled_generation,
                    cancel_requested_at_unix_ms, cancel_reason, verification_evidence_id,
                    failure_class, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, 'ready', ?6, ?7, ?8, 0, ?9,
                    ?10, ?11, ?12, NULL, 1, NULL, NULL, NULL, NULL, ?13, ?13
                 )",
                params![
                    task_id,
                    plan.owner_principal_kind,
                    plan.owner_principal_digest,
                    step.title,
                    step.instructions,
                    plan.plan_id,
                    step.step_id,
                    step.role.as_str(),
                    input_whitelist_json,
                    i64::from(step.max_attempts),
                    if step.verification_required { 1 } else { 0 },
                    if step.require_independent_review {
                        1
                    } else {
                        0
                    },
                    now,
                ],
            )?;
            let budget_id = crate::task_budgets::create_materialized_task_budget_in_tx(
                transaction,
                &task_id,
                now,
            )?;
            budget_ids.push(budget_id);
            step_task_ids.insert(step.step_id.clone(), task_id.clone());
            materialized_task_ids.push(task_id);
        }
        let mut dependency_count = 0usize;
        for step in &spec.steps {
            let task_id = step_task_ids
                .get(&step.step_id)
                .ok_or_else(|| anyhow::anyhow!("control_plan_materialization_invariant"))?;
            for dep in &step.depends_on {
                let depends_on_task_id = step_task_ids
                    .get(dep)
                    .ok_or_else(|| anyhow::anyhow!("control_plan_materialization_invariant"))?;
                transaction.execute(
                    "INSERT INTO wc_task_dependencies (
                        task_id, depends_on_task_id, dependency_kind, goal_id, created_at_unix_ms
                     ) VALUES (?1, ?2, 'finish_to_start', ?3, ?4)",
                    params![task_id, depends_on_task_id, plan.goal_id, now],
                )?;
                dependency_count += 1;
            }
        }
        let changed = transaction.execute(
            "UPDATE wc_control_plans
             SET approval_status = 'approved', pending_approval_id = NULL,
                 approved_at_unix_ms = COALESCE(approved_at_unix_ms, ?2),
                 updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
             WHERE plan_id = ?1 AND approval_status = 'planned'",
            params![plan_id, now],
        )?;
        if changed != 1 {
            anyhow::bail!("control_plan_state_changed");
        }
        let plan = load_control_plan(transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        Ok(ControlPlanApprovalOutcome {
            plan,
            materialized_task_ids,
            budget_ids,
            dependency_count,
        })
    }

    pub fn supersede_control_plan(
        &self,
        plan_id: &str,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = transition_plan_to_terminal_in_tx(
            &transaction,
            plan_id,
            ControlPlanApprovalStatus::Superseded,
            "plan_superseded",
            now,
        )?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn cancel_control_plan(
        &self,
        plan_id: &str,
        failure_class: &str,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = transition_plan_to_terminal_in_tx(
            &transaction,
            plan_id,
            ControlPlanApprovalStatus::Cancelled,
            failure_class,
            now,
        )?;
        transaction.commit()?;
        Ok(record)
    }

    pub(crate) fn cancel_control_plan_in_tx(
        transaction: &Transaction<'_>,
        plan_id: &str,
        approval_id: &str,
        failure_class: &str,
        now: i64,
    ) -> anyhow::Result<ControlPlanRecord> {
        let plan = load_control_plan(transaction, plan_id)?
            .ok_or_else(|| anyhow::anyhow!("control_plan_not_found"))?;
        if plan.approval_status != ControlPlanApprovalStatus::Planned
            || plan.pending_approval_id.as_deref() != Some(approval_id)
        {
            return Ok(plan);
        }
        transition_plan_to_terminal_in_tx(
            transaction,
            plan_id,
            ControlPlanApprovalStatus::Cancelled,
            failure_class,
            now,
        )
    }

    pub(crate) fn supersede_active_control_plans_for_goal_in_tx(
        transaction: &Transaction<'_>,
        goal_id: &str,
        failure_class: &str,
        now: i64,
    ) -> anyhow::Result<usize> {
        let mut statement = transaction.prepare(
            "SELECT plan_id FROM wc_control_plans
             WHERE goal_id = ?1 AND approval_status IN ('draft', 'planned', 'approved')
             ORDER BY created_at_unix_ms ASC, plan_id ASC",
        )?;
        let plan_ids: Vec<String> = statement
            .query_map([goal_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut count = 0usize;
        for plan_id in plan_ids {
            transition_plan_to_terminal_in_tx(
                transaction,
                &plan_id,
                ControlPlanApprovalStatus::Superseded,
                failure_class,
                now,
            )?;
            count += 1;
        }
        Ok(count)
    }

    pub fn supersede_active_control_plans_for_goal(
        &self,
        goal_id: &str,
        now: i64,
    ) -> anyhow::Result<usize> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count = Self::supersede_active_control_plans_for_goal_in_tx(
            &transaction,
            goal_id,
            "plan_superseded",
            now,
        )?;
        transaction.commit()?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_primitives::COMMUNICATION_PRINCIPAL_DIGEST_PREFIX;
    use webcodex_core::control_plane::{
        ControlPlanStep, ControlPlanStoppingConditions, ControlTaskRole,
    };
    use webcodex_core::security_plane::ProjectSecurityPolicy;

    fn principal() -> CommunicationPrincipal {
        CommunicationPrincipal {
            kind: "user".to_string(),
            digest: format!("{COMMUNICATION_PRINCIPAL_DIGEST_PREFIX}{}", "a".repeat(64)),
        }
    }

    fn new_plan(goal_id: &str, revision: i64) -> NewControlPlan {
        let step = |id: &str, dep: Option<&str>, title: &str| ControlPlanStep {
            step_id: id.to_string(),
            title: title.to_string(),
            instructions: format!("implement {id}"),
            role: ControlTaskRole::Implementer,
            input_whitelist: vec!["src/**".to_string()],
            depends_on: dep.into_iter().map(str::to_string).collect(),
            require_independent_review: false,
            verification_required: true,
            validation_adapter_ids: vec!["cargo_check".to_string()],
            max_attempts: 2,
        };
        NewControlPlan {
            goal_id: goal_id.to_string(),
            goal_revision: revision,
            spec: ControlPlanSpec {
                steps: vec![
                    step("step-a", None, "First step"),
                    step("step-b", Some("step-a"), "Second step"),
                ],
                project_bindings: vec![ControlPlanProjectBinding {
                    project_id: "demo".to_string(),
                    policy_epoch: 1,
                }],
                stopping_conditions: ControlPlanStoppingConditions::default(),
            },
        }
    }

    fn create_goal(db: &Database, owner: &CommunicationPrincipal) -> String {
        db.create_goal_at(
            owner,
            crate::goal::NewGoal {
                completion_conditions: Vec::new(),
                steps: Vec::new(),
                title: "Goal".to_string(),
                objective: "Objective".to_string(),
                controller_agent_id: None,
                idempotency_key: "goal-key".to_string(),
            },
            10,
        )
        .unwrap()
        .goal
        .summary
        .goal_id
    }

    #[test]
    fn control_plan_materializes_atomically_on_approval_and_supersedes_on_revision() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("control-plan.db")).unwrap();
        let owner = principal();
        let goal_id = create_goal(&db, &owner);
        db.upsert_project_security_policy(
            "demo",
            &ProjectSecurityPolicy::default(),
            "operator",
            20,
        )
        .unwrap();
        let plan = db
            .submit_control_plan(
                &owner,
                &new_plan(&goal_id, 1),
                ControlPlanApprovalStatus::Planned,
                30,
            )
            .unwrap();
        assert_eq!(plan.approval_status, ControlPlanApprovalStatus::Planned);
        assert_eq!(plan.pending_approval_id, None);
        // Draft/Planned plan nodes are invisible to AgentTasks.
        let tasks_before: i64 = db
            .conn_for_tests()
            .query_row("SELECT COUNT(*) FROM wc_agent_tasks", [], |row| row.get(0))
            .unwrap();
        assert_eq!(tasks_before, 0);

        // Approval must go through the operator-bound plan approval helper.
        let approval = db
            .request_control_plan_approval(&owner, &plan.plan_id, 1000, 31)
            .unwrap();
        assert_eq!(
            db.get_control_plan(&plan.plan_id)
                .unwrap()
                .unwrap()
                .pending_approval_id
                .as_deref(),
            Some(approval.record.approval_id.as_str())
        );
        let consumed = db
            .decide_plan_approval(
                &approval.record.approval_id,
                true,
                "local_operator:local",
                "local_operator_session",
                "desktop_local",
                Some("127.0.0.1"),
                Some("approved"),
                32,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            consumed.record.status,
            webcodex_core::security_plane::ApprovalStatus::Consumed
        );
        let approved = db.get_control_plan(&plan.plan_id).unwrap().unwrap();
        assert_eq!(
            approved.approval_status,
            ControlPlanApprovalStatus::Approved
        );
        assert_eq!(approved.pending_approval_id, None);

        let conn = db.conn_for_tests();
        let tasks: Vec<(String, String, String, i64)> = conn
            .prepare(
                "SELECT task_id, goal_step_id, role, dispatch_reconciled_generation
                 FROM wc_agent_tasks WHERE plan_id = ?1 ORDER BY goal_step_id",
            )
            .unwrap()
            .query_map([plan.plan_id.as_str()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].1, "step-a");
        assert_eq!(tasks[1].1, "step-b");
        assert_eq!(tasks[0].2, "implementer");
        assert_eq!(tasks[0].3, 1);
        let dep_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM wc_task_dependencies", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(dep_count, 1);
        let budget_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM wc_task_budgets", [], |row| row.get(0))
            .unwrap();
        assert_eq!(budget_count, 2);
        let task_created: Vec<i64> = conn
            .prepare("SELECT created_at_unix_ms FROM wc_agent_tasks WHERE plan_id = ?1")
            .unwrap()
            .query_map([plan.plan_id.as_str()], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(task_created, vec![32_000, 32_000]);
        let budget_updated: Vec<i64> = conn
            .prepare(
                "SELECT updated_at_unix_ms FROM wc_task_budgets
                 WHERE scope_id IN (SELECT task_id FROM wc_agent_tasks WHERE plan_id = ?1)",
            )
            .unwrap()
            .query_map([plan.plan_id.as_str()], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(budget_updated, vec![32_000, 32_000]);
        drop(conn);

        // Stale policy epoch blocks approval before materialization.
        let mut plan2_input = new_plan(&goal_id, 2);
        plan2_input.spec.project_bindings[0].policy_epoch = 1;
        // Goal revision is still 1; create a new goal to test policy epoch.
        let second_goal_id = db
            .create_goal_at(
                &owner,
                crate::goal::NewGoal {
                    completion_conditions: Vec::new(),
                    steps: Vec::new(),
                    title: "Goal 2".to_string(),
                    objective: "Objective 2".to_string(),
                    controller_agent_id: None,
                    idempotency_key: "goal-key-2".to_string(),
                },
                40,
            )
            .unwrap()
            .goal
            .summary
            .goal_id;
        let plan2 = db
            .submit_control_plan(
                &owner,
                &new_plan(&second_goal_id, 1),
                ControlPlanApprovalStatus::Planned,
                41,
            )
            .unwrap();
        db.upsert_project_security_policy(
            "demo",
            &ProjectSecurityPolicy::default(),
            "operator",
            42,
        )
        .unwrap();
        let approval2 = db
            .request_control_plan_approval(&owner, &plan2.plan_id, 1000, 43)
            .unwrap();
        let outcome = db
            .decide_plan_approval(
                &approval2.record.approval_id,
                true,
                "local_operator:local",
                "local_operator_session",
                "desktop_local",
                None,
                None,
                44,
            )
            .unwrap();
        assert!(outcome.is_err());
        assert_eq!(
            db.get_control_plan(&plan2.plan_id)
                .unwrap()
                .unwrap()
                .approval_status,
            ControlPlanApprovalStatus::Planned
        );
        let task_count: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_agent_tasks WHERE plan_id = ?1",
                [plan2.plan_id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(task_count, 0);
    }

    #[test]
    fn draft_plan_must_be_marked_planned_before_approval_request() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("control-plan-draft.db")).unwrap();
        let owner = principal();
        let goal_id = create_goal(&db, &owner);
        db.upsert_project_security_policy(
            "demo",
            &ProjectSecurityPolicy::default(),
            "operator",
            20,
        )
        .unwrap();
        let draft = db
            .create_control_plan_draft(&owner, &new_plan(&goal_id, 1), 30)
            .unwrap();
        assert_eq!(draft.approval_status, ControlPlanApprovalStatus::Draft);
        let request_err = db
            .request_control_plan_approval(&owner, &draft.plan_id, 1000, 31)
            .unwrap_err()
            .to_string();
        assert!(
            request_err.contains("control_plan_not_planned"),
            "{request_err}"
        );
        let binding = PlanApprovalOriginBinding {
            plan_id: draft.plan_id.clone(),
            goal_id: goal_id.clone(),
            goal_revision: 1,
            plan_spec_sha256: draft.plan_spec_sha256.clone(),
            project_bindings: vec![ControlPlanProjectBinding {
                project_id: "demo".to_string(),
                policy_epoch: 1,
            }],
        };
        let input = NewOriginApproval {
            requester_principal: "user:digest".to_string(),
            project: Some("demo".to_string()),
            tool_name: "control_plan_approval".to_string(),
            risk_class: HighRiskClass::SecurityPolicyMutation,
            action_summary: "approve".to_string(),
            execution_binding_hash: draft.plan_spec_sha256.clone(),
            policy_epoch: 1,
            workflow_session_id: None,
            agent_task_id: None,
            agent_task_attempt_id: None,
            control_plan_id: Some(draft.plan_id.clone()),
            expires_at: 1000,
        };
        let direct_err = db
            .create_plan_approval(&input, &binding, 31)
            .unwrap_err()
            .to_string();
        assert!(
            direct_err.contains("control_plan_not_awaiting_approval"),
            "{direct_err}"
        );
        let planned = db
            .mark_control_plan_planned(&owner, &draft.plan_id, 32)
            .unwrap();
        assert_eq!(planned.approval_status, ControlPlanApprovalStatus::Planned);
        let approval = db
            .request_control_plan_approval(&owner, &draft.plan_id, 1000, 33)
            .unwrap();
        assert_eq!(
            db.get_control_plan(&draft.plan_id)
                .unwrap()
                .unwrap()
                .pending_approval_id
                .as_deref(),
            Some(approval.record.approval_id.as_str())
        );
    }

    #[test]
    fn duplicate_and_expired_plan_approvals_cannot_cross_kill_approved_plan() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("control-plan-races.db")).unwrap();
        let owner = principal();
        let goal_id = create_goal(&db, &owner);
        db.upsert_project_security_policy(
            "demo",
            &ProjectSecurityPolicy::default(),
            "operator",
            20,
        )
        .unwrap();
        let plan = db
            .submit_control_plan(
                &owner,
                &new_plan(&goal_id, 1),
                ControlPlanApprovalStatus::Planned,
                30,
            )
            .unwrap();
        let first = db
            .request_control_plan_approval(&owner, &plan.plan_id, 160, 100)
            .unwrap();
        let duplicate = db
            .request_control_plan_approval(&owner, &plan.plan_id, 170, 110)
            .unwrap_err()
            .to_string();
        assert!(duplicate.contains("pending_approval_exists"), "{duplicate}");
        assert_eq!(
            db.get_control_plan(&plan.plan_id)
                .unwrap()
                .unwrap()
                .pending_approval_id
                .as_deref(),
            Some(first.record.approval_id.as_str())
        );
        let second = db
            .request_control_plan_approval(&owner, &plan.plan_id, 260, 200)
            .unwrap();
        let first_after = db
            .get_approval_stored(&first.record.approval_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            first_after.record.status,
            webcodex_core::security_plane::ApprovalStatus::Expired
        );
        let approved = db
            .decide_plan_approval(
                &second.record.approval_id,
                true,
                "local_operator:local",
                "local_operator_session",
                "desktop_local",
                None,
                Some("approved"),
                201,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            approved.record.status,
            webcodex_core::security_plane::ApprovalStatus::Consumed
        );
        let stale = db
            .revoke_plan_approval(
                &first.record.approval_id,
                "local_operator:local",
                "local_operator_session",
                "desktop_local",
                None,
                "stale",
                202,
            )
            .unwrap();
        assert!(stale.is_err());
        let after = db.get_control_plan(&plan.plan_id).unwrap().unwrap();
        assert_eq!(after.approval_status, ControlPlanApprovalStatus::Approved);
        let cancelled_tasks: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_agent_tasks WHERE plan_id = ?1 AND state = 'cancelled'",
                [plan.plan_id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cancelled_tasks, 0);

        // An expired, still-pending plan approval revoked explicitly expires
        // without cancelling the planned envelope.
        let dir2 = tempfile::tempdir().unwrap();
        let db2 = Database::open(&dir2.path().join("control-plan-races-2.db")).unwrap();
        let owner2 = principal();
        let goal2 = create_goal(&db2, &owner2);
        db2.upsert_project_security_policy(
            "demo",
            &ProjectSecurityPolicy::default(),
            "operator",
            20,
        )
        .unwrap();
        let plan2 = db2
            .submit_control_plan(
                &owner2,
                &new_plan(&goal2, 1),
                ControlPlanApprovalStatus::Planned,
                30,
            )
            .unwrap();
        let pending = db2
            .request_control_plan_approval(&owner2, &plan2.plan_id, 160, 100)
            .unwrap();
        let expired = db2
            .revoke_plan_approval(
                &pending.record.approval_id,
                "local_operator:local",
                "local_operator_session",
                "desktop_local",
                None,
                "expired",
                200,
            )
            .unwrap();
        assert!(expired.is_err());
        assert_eq!(
            db2.get_approval_stored(&pending.record.approval_id)
                .unwrap()
                .unwrap()
                .record
                .status,
            webcodex_core::security_plane::ApprovalStatus::Expired
        );
        let planned = db2.get_control_plan(&plan2.plan_id).unwrap().unwrap();
        assert_eq!(planned.approval_status, ControlPlanApprovalStatus::Planned);
        assert_eq!(planned.pending_approval_id, None);
    }

    #[test]
    fn legacy_goal_without_plans_or_tasks_still_completes() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("legacy-goal.db")).unwrap();
        let owner = principal();
        let goal_id = create_goal(&db, &owner);
        let completed = db
            .update_goal_at(
                &owner,
                &goal_id,
                1,
                crate::goal::GoalPatch {
                    lifecycle: Some(crate::goal::GoalLifecycle::Completed),
                    ..Default::default()
                },
                "legacy-complete",
                500,
            )
            .unwrap()
            .goal;
        assert_eq!(
            completed.summary.lifecycle,
            crate::goal::GoalLifecycle::Completed
        );
    }

    #[test]
    fn draft_or_planned_control_plan_blocks_goal_completion() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("goal-plan-gate.db")).unwrap();
        let owner = principal();
        let goal_id = create_goal(&db, &owner);
        let draft = db
            .submit_control_plan(
                &owner,
                &new_plan(&goal_id, 1),
                ControlPlanApprovalStatus::Draft,
                20,
            )
            .unwrap();
        let error = db
            .update_goal_at(
                &owner,
                &goal_id,
                1,
                crate::goal::GoalPatch {
                    lifecycle: Some(crate::goal::GoalLifecycle::Completed),
                    ..Default::default()
                },
                "complete-with-draft",
                30,
            )
            .unwrap_err();
        assert_eq!(error.code(), "goal_control_plan_incomplete");
        db.cancel_control_plan(&draft.plan_id, "cancelled", 40)
            .unwrap();
        let completed = db
            .update_goal_at(
                &owner,
                &goal_id,
                1,
                crate::goal::GoalPatch {
                    lifecycle: Some(crate::goal::GoalLifecycle::Completed),
                    ..Default::default()
                },
                "complete-after-cancel",
                50,
            )
            .unwrap();
        assert_eq!(
            completed.goal.summary.lifecycle,
            crate::goal::GoalLifecycle::Completed
        );
    }

    #[test]
    fn active_materialized_control_tasks_block_goal_completion() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("goal-task-gate.db")).unwrap();
        let owner = principal();
        let goal_id = create_goal(&db, &owner);
        db.upsert_project_security_policy(
            "demo",
            &webcodex_core::security_plane::ProjectSecurityPolicy::default(),
            "operator",
            20,
        )
        .unwrap();
        let plan = db
            .submit_control_plan(
                &owner,
                &new_plan(&goal_id, 1),
                ControlPlanApprovalStatus::Planned,
                30,
            )
            .unwrap();
        let approval = db
            .request_control_plan_approval(&owner, &plan.plan_id, 1000, 31)
            .unwrap();
        db.decide_plan_approval(
            &approval.record.approval_id,
            true,
            "local_operator:local",
            "local_operator_session",
            "desktop_local",
            Some("127.0.0.1"),
            Some("approved"),
            32,
        )
        .unwrap()
        .unwrap();
        let error = db
            .update_goal_at(
                &owner,
                &goal_id,
                1,
                crate::goal::GoalPatch {
                    lifecycle: Some(crate::goal::GoalLifecycle::Completed),
                    ..Default::default()
                },
                "complete-with-ready-tasks",
                40,
            )
            .unwrap_err();
        assert_eq!(error.code(), "goal_control_tasks_incomplete");
    }
}
