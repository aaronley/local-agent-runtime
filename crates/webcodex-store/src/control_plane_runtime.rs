//! Read-only control-plane snapshots and bounded queue helpers.
//!
//! Control-plane routing decisions are derived from durable rows on every
//! read. This module only exposes bounded, typed facts; it never mutates
//! lifecycle state except for the explicitly named queue/generation helpers.

use crate::connection_observation::StoreDomain;
use crate::Database;
use anyhow::{Context, Result};
use rusqlite::{params, OptionalExtension};

/// Bounded durable facts used to project one materialized AgentTask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneTaskSnapshot {
    pub task_id: String,
    pub plan_id: Option<String>,
    pub goal_step_id: Option<String>,
    pub state: String,
    pub cancel_requested_at_unix_ms: Option<i64>,
    pub queued_at_unix_ms: Option<i64>,
    pub dispatch_reconciled_generation: i64,
    pub verification_required: bool,
    pub require_independent_review: bool,
    pub verification_evidence_id: Option<String>,
    pub assignee_agent_id: Option<String>,
    pub latest_attempt_id: Option<String>,
    pub latest_attempt_fence: Option<String>,
    pub latest_attempt_controller_generation: Option<i64>,
    pub latest_attempt_state: Option<String>,
    pub latest_attempt_lease_expires_at_unix_ms: Option<i64>,
    pub latest_attempt_input_wait_message_id: Option<String>,
    pub latest_attempt_verification_phase: Option<String>,
    pub latest_attempt_cancel_requested_at_unix_ms: Option<i64>,
    pub latest_coding_dispatch_state: Option<String>,
    pub latest_coding_observed_run_state: Option<String>,
    pub pending_approval_count: i64,
    pub post_fence_unknown: bool,
    pub plan_approved: bool,
    pub plan_goal_active: bool,
    pub plan_goal_revision_matches: bool,
    pub plan_policy_epochs_match: bool,
    pub dependencies_completed: bool,
}

/// Bounded durable facts for an unmaterialized control plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlanePlanSnapshot {
    pub plan_id: String,
    pub goal_id: String,
    pub approval_status: String,
    pub materialized_task_count: i64,
    pub pending_approval: bool,
}

/// Redacted principal-scoped status row returned by the bounded status API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneStatusRow {
    pub resource_kind: String,
    pub resource_id: String,
    pub goal_id: Option<String>,
    pub task_state: Option<String>,
    pub plan_status: Option<String>,
    pub updated_at_unix_ms: i64,
}

impl Database {
    /// Load one materialized task projection snapshot at `now`.
    pub fn load_control_plane_task_snapshot(
        &self,
        task_id: &str,
        now_unix_ms: i64,
    ) -> Result<Option<ControlPlaneTaskSnapshot>> {
        let conn = self.lock_connection(StoreDomain::AgentTask);
        let row = conn
            .query_row(
                "SELECT task_id, plan_id, state, cancel_requested_at_unix_ms, queued_at_unix_ms,
                        dispatch_reconciled_generation, verification_required,
                        verification_evidence_id, assignee_agent_id, goal_step_id,
                        require_independent_review
                 FROM wc_agent_tasks WHERE task_id = ?1",
                params![task_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)? != 0,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, i64>(10)? != 0,
                    ))
                },
            )
            .optional()
            .context("load control-plane task snapshot")?;
        let Some((
            task_id,
            plan_id,
            state,
            cancel_requested_at_unix_ms,
            queued_at_unix_ms,
            dispatch_reconciled_generation,
            verification_required,
            verification_evidence_id,
            assignee_agent_id,
            goal_step_id,
            require_independent_review,
        )) = row
        else {
            return Ok(None);
        };
        let latest_attempt = conn
            .query_row(
                "SELECT attempt_id, attempt_fence, attempt_controller_generation, state,
                        lease_expires_at_unix_ms, input_wait_message_id,
                        verification_phase, cancel_requested_at_unix_ms
                 FROM wc_agent_task_attempts WHERE task_id = ?1
                 ORDER BY attempt_number DESC LIMIT 1",
                params![task_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()
            .context("load control-plane latest attempt")?;
        let (
            latest_attempt_id,
            latest_attempt_fence,
            latest_attempt_controller_generation,
            latest_attempt_state,
            lease,
            input_wait,
            verification_phase,
            attempt_cancel,
        ) = match latest_attempt {
            Some((
                attempt_id,
                attempt_fence,
                attempt_controller_generation,
                state,
                lease_expires_at_unix_ms,
                input_wait_message_id,
                verification_phase,
                cancel_requested_at_unix_ms,
            )) => (
                Some(attempt_id),
                Some(attempt_fence),
                Some(attempt_controller_generation.max(0)),
                Some(state),
                Some(lease_expires_at_unix_ms),
                input_wait_message_id,
                verification_phase,
                cancel_requested_at_unix_ms,
            ),
            None => (None, None, None, None, None, None, None, None),
        };
        let coding = conn
            .query_row(
                "SELECT dispatch_state, last_observed_run_state
                 FROM wc_agent_task_coding_runs WHERE task_id = ?1
                 ORDER BY updated_at_unix_ms DESC LIMIT 1",
                params![task_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .context("load control-plane latest coding run")?;
        let pending_approval_count = conn.query_row(
            "SELECT COUNT(*) FROM human_approvals
             WHERE status = 'pending' AND (
                 agent_task_id = ?1 OR (
                     ?2 IS NOT NULL AND control_plan_id = ?2
                 )
             )",
            params![task_id, plan_id],
            |row| row.get::<_, i64>(0),
        )?;
        let post_quiescence_unknown = conn
            .query_row(
                "SELECT (
                    EXISTS(
                        SELECT 1 FROM wc_agent_task_endpoint_executions e
                        JOIN wc_agent_wakes w ON w.wake_id = e.wake_id
                        WHERE e.task_id = ?1 AND w.state = 'delivery_unknown'
                    )
                    OR EXISTS(
                        SELECT 1 FROM wc_agent_wakes w
                        WHERE w.state = 'delivery_unknown'
                          AND (w.source_task_id = ?1 OR w.source_task_attempt_id IN (
                              SELECT attempt_id FROM wc_agent_task_attempts WHERE task_id = ?1
                          ))
                    )
                    OR EXISTS(
                        SELECT 1 FROM wc_job_terminal_waits j
                        WHERE j.delivery_state = 'delivery_unknown'
                          AND (j.job_id LIKE '%' || ?1 || '%'
                               OR j.delivery_attempt_id LIKE '%' || ?1 || '%')
                    )
                )",
                params![task_id],
                |row| row.get::<_, i64>(0),
            )
            .context("load control-plane post-fence unknown")?
            != 0;
        let mut plan_approved = true;
        let mut plan_goal_active = true;
        let mut plan_goal_revision_matches = true;
        let mut plan_policy_epochs_match = true;
        let mut dependencies_completed = true;
        if let Some(plan_id) = plan_id.as_deref() {
            let plan = conn
                .query_row(
                    "SELECT p.approval_status, g.lifecycle, p.goal_revision, g.revision,
                            p.project_bindings_json
                     FROM wc_control_plans p LEFT JOIN wc_goals g ON g.goal_id = p.goal_id
                     WHERE p.plan_id = ?1",
                    params![plan_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, Option<i64>>(3)?,
                            row.get::<_, String>(4)?,
                        ))
                    },
                )
                .optional()?;
            match plan {
                Some((status, lifecycle, plan_revision, goal_revision, bindings_json)) => {
                    plan_approved = status == "approved";
                    plan_goal_active = lifecycle.as_deref() == Some("active");
                    plan_goal_revision_matches =
                        goal_revision.is_some_and(|revision| revision == plan_revision);
                    let bindings: Vec<webcodex_core::control_plane::ControlPlanProjectBinding> =
                        serde_json::from_str(&bindings_json).unwrap_or_default();
                    if bindings.is_empty() && bindings_json.trim() != "[]" {
                        plan_policy_epochs_match = false;
                    }
                    for binding in bindings {
                        let epoch: Option<i64> = conn
                            .query_row(
                                "SELECT policy_epoch FROM project_security_policies WHERE project = ?1",
                                [binding.project_id.as_str()],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if epoch
                            .is_none_or(|epoch| epoch < 0 || epoch as u64 != binding.policy_epoch)
                        {
                            plan_policy_epochs_match = false;
                            break;
                        }
                    }
                }
                None => {
                    plan_approved = false;
                    plan_goal_active = false;
                    plan_goal_revision_matches = false;
                    plan_policy_epochs_match = false;
                }
            }
            dependencies_completed =
                crate::task_dependencies::dependencies_satisfied_in_tx(&conn, &task_id)?;
        }
        let _ = now_unix_ms;
        Ok(Some(ControlPlaneTaskSnapshot {
            task_id,
            plan_id,
            goal_step_id,
            state,
            cancel_requested_at_unix_ms,
            queued_at_unix_ms,
            dispatch_reconciled_generation,
            verification_required,
            require_independent_review,
            verification_evidence_id,
            assignee_agent_id,
            latest_attempt_id,
            latest_attempt_fence,
            latest_attempt_controller_generation,
            latest_attempt_state,
            latest_attempt_lease_expires_at_unix_ms: lease,
            latest_attempt_input_wait_message_id: input_wait,
            latest_attempt_verification_phase: verification_phase,
            latest_attempt_cancel_requested_at_unix_ms: attempt_cancel,
            latest_coding_dispatch_state: coding.as_ref().map(|(state, _)| state.clone()),
            latest_coding_observed_run_state: coding.and_then(|(_, observed)| observed),
            pending_approval_count,
            post_fence_unknown: post_quiescence_unknown,
            plan_approved,
            plan_goal_active,
            plan_goal_revision_matches,
            plan_policy_epochs_match,
            dependencies_completed,
        }))
    }

    /// Load one plan snapshot when no materialized task exists for it.
    pub fn load_control_plane_plan_snapshot(
        &self,
        plan_id: &str,
    ) -> Result<Option<ControlPlanePlanSnapshot>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let plan = conn
            .query_row(
                "SELECT p.plan_id, p.goal_id, p.approval_status,
                        (SELECT COUNT(*) FROM wc_agent_tasks t WHERE t.plan_id = p.plan_id),
                        p.pending_approval_id IS NOT NULL
                 FROM wc_control_plans p WHERE p.plan_id = ?1",
                params![plan_id],
                |row| {
                    Ok(ControlPlanePlanSnapshot {
                        plan_id: row.get(0)?,
                        goal_id: row.get(1)?,
                        approval_status: row.get(2)?,
                        materialized_task_count: row.get(3)?,
                        pending_approval: row.get::<_, i64>(4)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(plan)
    }

    /// Bounded durable retention cleanup for expired control-plane idempotency rows.
    pub fn prune_expired_control_plane_idempotency_bounded(
        &self,
        cutoff_unix_ms: i64,
        limit: usize,
    ) -> Result<usize> {
        self.prune_expired_control_plane_idempotency(cutoff_unix_ms, limit.min(500))
    }

    /// Fair durable queue ordering: priority DESC, queued time ASC, task id ASC.
    pub fn list_control_plane_schedulable_task_ids(&self, limit: usize) -> Result<Vec<String>> {
        let limit = limit.clamp(1, 256) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT task_id FROM wc_agent_tasks
             WHERE state IN ('ready', 'active')
             ORDER BY priority DESC, COALESCE(queued_at_unix_ms, 0) ASC, task_id ASC
             LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_control_plane_plan_ids(&self, limit: usize) -> Result<Vec<String>> {
        let limit = limit.clamp(1, 256) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT plan_id FROM wc_control_plans ORDER BY updated_at_unix_ms ASC, plan_id ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Principal-scoped bounded status rows (limit is clamped to <= 50).
    pub fn list_control_plane_status_for_principal(
        &self,
        principal: &crate::CommunicationPrincipal,
        limit: usize,
        now_unix_ms: i64,
    ) -> Result<Vec<ControlPlaneStatusRow>> {
        self.list_control_plane_status_for_principal_page(principal, limit, 0, now_unix_ms)
    }

    /// Principal-scoped SQL `LIMIT ? OFFSET ?` status page ordered newest first.
    pub fn list_control_plane_status_for_principal_page(
        &self,
        principal: &crate::CommunicationPrincipal,
        limit: usize,
        offset: usize,
        _now_unix_ms: i64,
    ) -> Result<Vec<ControlPlaneStatusRow>> {
        let limit = limit.clamp(1, 51) as i64;
        let offset = offset.min(1_000_000) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT resource_kind, resource_id, goal_id, task_state, plan_status, updated_at_unix_ms
             FROM (
                 SELECT 'task' AS resource_kind, t.task_id AS resource_id,
                        p.goal_id AS goal_id, t.state AS task_state,
                        NULL AS plan_status, t.updated_at_unix_ms AS updated_at_unix_ms
                 FROM wc_agent_tasks t
                 LEFT JOIN wc_control_plans p ON p.plan_id = t.plan_id
                 WHERE t.owner_principal_kind = ?1 AND t.owner_principal_digest = ?2
                 UNION ALL
                 SELECT 'plan' AS resource_kind, p.plan_id AS resource_id,
                        p.goal_id AS goal_id, NULL AS task_state,
                        p.approval_status AS plan_status, p.updated_at_unix_ms AS updated_at_unix_ms
                 FROM wc_control_plans p
                 WHERE p.owner_principal_kind = ?1 AND p.owner_principal_digest = ?2
                   AND NOT EXISTS (SELECT 1 FROM wc_agent_tasks t WHERE t.plan_id = p.plan_id)
             )
             ORDER BY updated_at_unix_ms DESC, resource_id DESC
             LIMIT ?3 OFFSET ?4",
        )?;
        let rows = statement.query_map(
            params![principal.kind, principal.digest, limit, offset],
            |row| {
                Ok(ControlPlaneStatusRow {
                    resource_kind: row.get(0)?,
                    resource_id: row.get(1)?,
                    goal_id: row.get(2)?,
                    task_state: row.get(3)?,
                    plan_status: row.get(4)?,
                    updated_at_unix_ms: row.get(5)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Owner-filtered budget visibility without exposing existence across principals.
    pub fn control_plane_budget_accessible_for_principal(
        &self,
        budget_id: &str,
        principal: &crate::CommunicationPrincipal,
    ) -> Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let scope: Option<(String, String)> = conn
            .query_row(
                "SELECT scope_kind, scope_id FROM wc_task_budgets WHERE budget_id = ?1",
                params![budget_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((scope_kind, scope_id)) = scope else {
            return Ok(false);
        };
        let exists: bool = match scope_kind.as_str() {
            "task" => conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM wc_agent_tasks
                 WHERE task_id = ?1 AND owner_principal_kind = ?2 AND owner_principal_digest = ?3)",
                params![scope_id, principal.kind, principal.digest],
                |row| row.get::<_, i64>(0),
            )? != 0,
            "attempt" => conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM wc_agent_task_attempts a
                 JOIN wc_agent_tasks t ON t.task_id = a.task_id
                 WHERE a.attempt_id = ?1 AND t.owner_principal_kind = ?2 AND t.owner_principal_digest = ?3)",
                params![scope_id, principal.kind, principal.digest],
                |row| row.get::<_, i64>(0),
            )? != 0,
            "goal" => conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM wc_goals
                 WHERE goal_id = ?1 AND owner_principal_kind = ?2 AND owner_principal_digest = ?3)",
                params![scope_id, principal.kind, principal.digest],
                |row| row.get::<_, i64>(0),
            )? != 0,
            _ => false,
        };
        Ok(exists)
    }

    /// Load the latest durable state of one fenced attempt for recovery decisions.
    pub fn load_control_plane_attempt_state(
        &self,
        attempt_id: &str,
    ) -> Result<Option<(String, String, i64)>> {
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn
            .query_row(
                "SELECT task_id, state, lease_expires_at_unix_ms
                 FROM wc_agent_task_attempts WHERE attempt_id = ?1",
                params![attempt_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?)
    }

    /// Record the verification fence phase for one active unexpired fenced attempt.
    pub fn set_control_plane_attempt_verification_phase(
        &self,
        task_id: &str,
        attempt_id: &str,
        attempt_fence: &str,
        phase: &str,
        now_unix_ms: i64,
    ) -> Result<bool> {
        if !matches!(phase, "none" | "verifying" | "verified" | "failed") {
            anyhow::bail!("invalid_verification_phase");
        }
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE wc_agent_task_attempts
             SET verification_phase = ?4
             WHERE task_id = ?1 AND attempt_id = ?2 AND attempt_fence = ?3
               AND state = 'active' AND lease_expires_at_unix_ms > ?5",
            params![task_id, attempt_id, attempt_fence, phase, now_unix_ms],
        )?;
        Ok(changed == 1)
    }

    /// Project ACP permission wait into durable coding-run observation.
    pub fn set_control_plane_coding_run_waiting_permission(
        &self,
        run_id: &str,
        now_unix_ms: i64,
    ) -> Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE wc_agent_task_coding_runs
             SET last_observed_run_state = 'waiting_permission',
                 updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
             WHERE run_id = ?1",
            params![run_id, now_unix_ms],
        )?;
        Ok(changed == 1)
    }

    /// True when a blocking coding run or endpoint wake still prevents a
    /// pre-fence reconciliation proof.
    pub fn control_plane_has_blocking_pre_fence_state(&self, task_id: &str) -> Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let blocking: i64 = conn.query_row(
            "SELECT (
                EXISTS(SELECT 1 FROM wc_agent_task_coding_runs
                       WHERE task_id = ?1 AND dispatch_state IN ('bound', 'outcome_unknown'))
                OR EXISTS(
                    SELECT 1 FROM wc_agent_task_endpoint_executions e
                    JOIN wc_agent_wakes w ON w.wake_id = e.wake_id
                    WHERE e.task_id = ?1
                      AND w.state IN ('prepared', 'delivered', 'consumed', 'delivery_unknown')
                )
            )",
            params![task_id],
            |row| row.get(0),
        )?;
        Ok(blocking != 0)
    }

    /// True when any non-terminal coding run is still bound to this attempt.
    pub fn control_plane_attempt_has_active_coding_run(
        &self,
        task_id: &str,
        attempt_id: &str,
    ) -> Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM wc_agent_task_coding_runs
             WHERE task_id = ?1 AND attempt_id = ?2
               AND dispatch_state IN ('prepared', 'not_started', 'bound', 'outcome_unknown')
               AND (last_observed_run_state IS NULL
                    OR last_observed_run_state NOT IN ('completed', 'failed', 'cancelled'))",
            params![task_id, attempt_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Pending approval ids by one origin for bounded recovery expiry sweeps.
    pub fn list_pending_approval_ids_for_origin(
        &self,
        origin: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        let limit = limit.clamp(1, 500) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT approval_id FROM human_approvals
             WHERE status = 'pending' AND approval_origin = ?1
             ORDER BY expires_at ASC, approval_id ASC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![origin, limit], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Authoritative ACP permission context for one coding-agent run: task,
    /// attempt, numeric binding fence, and the attempt lease deadline in Unix
    /// seconds. Returns None when unknown or already terminal.
    pub fn control_plane_acp_run_binding(
        &self,
        run_id: &str,
    ) -> Result<Option<(String, String, u64, i64)>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let row = conn
            .query_row(
                "SELECT r.task_id, r.attempt_id, r.dispatch_state,
                        r.last_observed_run_state, a.attempt_fence,
                        a.lease_expires_at_unix_ms
                 FROM wc_agent_task_coding_runs r
                 JOIN wc_agent_task_attempts a ON a.attempt_id = r.attempt_id
                 WHERE r.run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((task_id, attempt_id, dispatch_state, observed, fence, lease_ms)) = row else {
            return Ok(None);
        };
        if dispatch_state == "terminal"
            || matches!(
                observed.as_deref(),
                Some("completed" | "failed" | "cancelled" | "lost")
            )
        {
            return Ok(None);
        }
        let fence_u64 = fence
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .or_else(|| {
                let digest = webcodex_core::control_plane::sha256_hex(
                    format!("wc-acp-attempt-fence-v1\0{fence}").as_bytes(),
                );
                u64::from_str_radix(&digest[..16], 16)
                    .ok()
                    .filter(|value| *value > 0)
            })
            .unwrap_or(1);
        Ok(Some((
            task_id,
            attempt_id,
            fence_u64,
            lease_ms.div_euclid(1000),
        )))
    }

    /// Revert an ACP approval that was decided but could not be delivered in
    /// the session-drop window, returning 409 fail-closed semantics.
    pub fn revoke_control_plane_acp_approval_on_delivery_failure(
        &self,
        approval_id: &str,
        now_unix_secs: i64,
    ) -> Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE human_approvals
             SET status = 'revoked',
                 decided_at = COALESCE(decided_at, ?2),
                 decision_reason = 'acp_permission_session_disconnected'
             WHERE approval_id = ?1 AND approval_origin = 'acp_permission'
               AND status IN ('pending', 'approved', 'denied', 'consumed')",
            params![approval_id, now_unix_secs],
        )?;
        Ok(changed == 1)
    }

    /// Resolve the owning task/attempt for one coding-agent run id.
    pub fn control_plane_coding_run_owner(&self, run_id: &str) -> Result<Option<(String, String)>> {
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn
            .query_row(
                "SELECT task_id, attempt_id FROM wc_agent_task_coding_runs WHERE run_id = ?1",
                params![run_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    /// Expire a pending ACP permission approval on session loss so a late
    /// operator approval always fails closed.
    pub fn expire_control_plane_acp_approval_for_session_loss(
        &self,
        approval_id: &str,
        now_unix_secs: i64,
    ) -> Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE human_approvals
             SET status = 'expired', decided_at = COALESCE(decided_at, ?2),
                 decision_reason = COALESCE(decision_reason, 'runner_session_unavailable')
             WHERE approval_id = ?1 AND status = 'pending'
               AND approval_origin = 'acp_permission'",
            params![approval_id, now_unix_secs],
        )?;
        Ok(changed == 1)
    }

    /// Stable owner principal of one durable task, used for filtered event delivery.
    pub fn control_plane_task_owner_principal(
        &self,
        task_id: &str,
    ) -> Result<Option<(String, String)>> {
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn
            .query_row(
                "SELECT owner_principal_kind, owner_principal_digest
                 FROM wc_agent_tasks WHERE task_id = ?1",
                params![task_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    /// Stable owner principal of one durable control plan.
    pub fn control_plane_plan_owner_principal(
        &self,
        plan_id: &str,
    ) -> Result<Option<(String, String)>> {
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn
            .query_row(
                "SELECT owner_principal_kind, owner_principal_digest
                 FROM wc_control_plans WHERE plan_id = ?1",
                params![plan_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    /// Stable owner principal of one durable Goal.
    pub fn control_plane_goal_owner_principal(
        &self,
        goal_id: &str,
    ) -> Result<Option<(String, String)>> {
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn
            .query_row(
                "SELECT owner_principal_kind, owner_principal_digest
                 FROM wc_goals WHERE goal_id = ?1",
                params![goal_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    /// Owner-filtered task identifiers materialized by one control plan.
    pub fn list_control_plane_task_ids_for_plan(
        &self,
        plan_id: &str,
        principal: &crate::CommunicationPrincipal,
        limit: usize,
    ) -> Result<Vec<String>> {
        let limit = limit.clamp(1, 200) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT task_id FROM wc_agent_tasks
             WHERE plan_id = ?1 AND owner_principal_kind = ?2 AND owner_principal_digest = ?3
             ORDER BY created_at_unix_ms ASC, task_id ASC LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![plan_id, principal.kind, principal.digest, limit],
            |row| row.get::<_, String>(0),
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Owner-filtered task identifiers materialized by any plan of one Goal.
    pub fn list_control_plane_task_ids_for_goal(
        &self,
        goal_id: &str,
        principal: &crate::CommunicationPrincipal,
        limit: usize,
    ) -> Result<Vec<String>> {
        let limit = limit.clamp(1, 200) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT t.task_id FROM wc_agent_tasks t
             JOIN wc_control_plans p ON p.plan_id = t.plan_id
             WHERE p.goal_id = ?1 AND t.owner_principal_kind = ?2 AND t.owner_principal_digest = ?3
             ORDER BY t.created_at_unix_ms ASC, t.task_id ASC LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![goal_id, principal.kind, principal.digest, limit],
            |row| row.get::<_, String>(0),
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_pending_acp_permission_approval_ids(&self, limit: usize) -> Result<Vec<String>> {
        let limit = limit.clamp(1, 500) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT approval_id FROM human_approvals
             WHERE status = 'pending' AND approval_origin = 'acp_permission'
             ORDER BY expires_at ASC, approval_id ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_projects_real_delivery_unknown_endpoint_wake_without_sql_errors() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("snapshot-endpoint-wake.db")).unwrap();
        let conn = db.conn_for_tests();
        conn.execute_batch(
            "INSERT INTO wc_agent_identities (
                agent_id, owner_principal_kind, owner_principal_digest, handle,
                display_name, description, specialty_labels_json, profile_revision,
                created_at_unix_ms, updated_at_unix_ms, current_controller_generation
             ) VALUES ('agent-wake', 'user', 'digest', 'agent-wake', 'agent-wake', '', '[]', 1, 1, 1, 0);
             INSERT INTO wc_agent_tasks (
                task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id,
                title, instruction, state, created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('task-wake', 'user', 'digest', 'agent-wake', 'title', 'instruction', 'active', 1, 1);
             INSERT INTO wc_agent_task_attempts (
                attempt_id, task_id, attempt_number, assignee_agent_id, state,
                lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                created_at_unix_ms, started_at_unix_ms
             ) VALUES ('attempt-wake', 'task-wake', 1, 'agent-wake', 'active',
                       9999999999, 'wc_agent_task_fence_AAAAAAAAAAAAAAAAAAAAAAAA', 1, 1, 1);
             INSERT INTO wc_agent_wakes (
                wake_id, target_agent_id, trigger_kind, source_task_id,
                source_task_attempt_id, state, revision, created_at_unix_ms,
                updated_at_unix_ms, claimed_attempt_id
             ) VALUES ('wake-wait', 'agent-wake', 'agent_task_attempt', 'task-wake',
                       'attempt-wake', 'delivery_unknown', 1, 1, 1, 'wake-attempt');
             INSERT INTO wc_agent_task_endpoint_executions (
                task_id, attempt_id, wake_id, start_identity_fingerprint,
                created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('task-wake', 'attempt-wake', 'wake-wait', 'a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8', 1, 1);",
        )
        .unwrap();
        drop(conn);
        let snapshot = db
            .load_control_plane_task_snapshot("task-wake", 10)
            .unwrap()
            .unwrap();
        assert!(snapshot.post_fence_unknown);
    }

    #[test]
    fn acp_run_binding_is_authoritative_and_rejects_terminal_runs() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("acp-binding.db")).unwrap();
        let conn = db.conn_for_tests();
        conn.execute_batch(
            "INSERT INTO wc_agent_identities (
                agent_id, owner_principal_kind, owner_principal_digest, handle,
                display_name, description, specialty_labels_json, profile_revision,
                created_at_unix_ms, updated_at_unix_ms, current_controller_generation
             ) VALUES ('agent-acp', 'user', 'digest', 'agent-acp', 'agent-acp', '', '[]', 1, 1, 1, 0);
             INSERT INTO wc_agent_tasks (
                task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id,
                title, instruction, state, created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('task-acp', 'user', 'digest', 'agent-acp', 'title', 'instruction', 'active', 1, 1);
             INSERT INTO wc_agent_task_attempts (
                attempt_id, task_id, attempt_number, assignee_agent_id, state,
                lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                created_at_unix_ms, started_at_unix_ms
             ) VALUES ('attempt-acp', 'task-acp', 1, 'agent-acp', 'active',
                       400000, '42', 1, 1, 1);
             INSERT INTO wc_agent_task_coding_runs (
                task_id, attempt_id, run_id, runtime_project_id, provider_id,
                provider_instance_id, authority_fingerprint, coding_agent_intent_fingerprint,
                binding_intent_fingerprint, dispatch_state, created_at_unix_ms,
                updated_at_unix_ms
             ) VALUES ('task-acp', 'attempt-acp', 'run-acp', 'agent:c:demo', 'p', 'i',
                       'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                       'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                       'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                       'bound', 1, 1);",
        )
        .unwrap();
        drop(conn);
        let binding = db
            .control_plane_acp_run_binding("run-acp")
            .unwrap()
            .unwrap();
        assert_eq!(binding.0, "task-acp");
        assert_eq!(binding.1, "attempt-acp");
        assert_eq!(binding.2, 42);
        assert_eq!(binding.3, 400);
        assert!(db
            .control_plane_acp_run_binding("missing")
            .unwrap()
            .is_none());
        db.conn_for_tests()
            .execute(
                "UPDATE wc_agent_task_coding_runs SET dispatch_state = 'terminal' WHERE run_id = 'run-acp'",
                [],
            )
            .unwrap();
        assert!(db
            .control_plane_acp_run_binding("run-acp")
            .unwrap()
            .is_none());
    }

    #[test]
    fn delivery_failure_revokes_consumed_acp_approval() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("acp-delivery-fail.db")).unwrap();
        let hash = "a".repeat(64);
        db.conn_for_tests()
            .execute(
                "INSERT INTO human_approvals (
                    approval_id, status, requester_principal, project, tool_name,
                    risk_class, action_summary, execution_binding_hash, policy_epoch,
                    created_at, expires_at, approval_origin,
                    origin_binding_json, origin_binding_sha256
                 ) VALUES ('approval-consumed-test', 'consumed', 'client-a', NULL,
                           'acp_permission', 'external_account_write', 'summary', ?1, 0,
                           1, 1000, 'acp_permission', '{}', ?2)",
                params![hash, "b".repeat(64)],
            )
            .unwrap();
        assert!(db
            .revoke_control_plane_acp_approval_on_delivery_failure("approval-consumed-test", 123,)
            .unwrap());
        let status: String = db
            .conn_for_tests()
            .query_row(
                "SELECT status FROM human_approvals WHERE approval_id = 'approval-consumed-test'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status, "revoked");
    }
}
