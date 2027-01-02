//! Bounded recovery reconciliation for fenced attempts, approvals, leases and
//! expired idempotency rows.

use std::sync::Arc;

use webcodex_core::control_plane::WorktreeLeaseState;
use webcodex_store::Database;

use super::MAX_RETENTION_ROWS_PER_TICK;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoveryTickReport {
    pub expired_acp_approvals: usize,
    pub expired_other_approvals: usize,
    pub expired_attempt_tasks: usize,
    pub orphaned_leases: usize,
    pub pruned_rows: usize,
}

pub struct RecoveryController {
    db: Arc<Database>,
    retention_limit: usize,
}

impl RecoveryController {
    pub fn new(db: Arc<Database>, retention_limit: usize) -> Self {
        Self {
            db,
            retention_limit: retention_limit.min(MAX_RETENTION_ROWS_PER_TICK),
        }
    }

    pub fn db(&self) -> &Arc<Database> {
        &self.db
    }

    /// One bounded reconciliation tick.
    pub fn tick_once(&self, now_unix_ms: i64) -> RecoveryTickReport {
        let mut report = RecoveryTickReport::default();
        let now_secs = now_unix_ms / 1000;
        if let Ok(ids) = self.db.list_pending_acp_permission_approval_ids(500) {
            for approval_id in ids {
                let Ok(Some(stored)) = self.db.get_approval_stored(&approval_id) else {
                    continue;
                };
                if stored.record.expires_at <= now_secs {
                    if let Ok(Ok(_)) = self
                        .db
                        .expire_acp_permission_approval(&approval_id, now_secs)
                    {
                        report.expired_acp_approvals += 1;
                        if let Some(runtime) = crate::control_plane::active_runtime() {
                            let owner = runtime.approval_owner_principal(&approval_id);
                            runtime.emit_approval_changed(&approval_id, "acp_permission", owner);
                        }
                    }
                }
            }
        }
        let default_scan_limit = self.retention_limit.clamp(1, 500);
        for (origin, expire_kind) in [("plan_approval", 0u8), ("budget_topup", 1u8)] {
            if let Ok(ids) = self
                .db
                .list_pending_approval_ids_for_origin(origin, default_scan_limit)
            {
                for approval_id in ids {
                    let Ok(Some(stored)) = self.db.get_approval_stored(&approval_id) else {
                        continue;
                    };
                    if stored.record.expires_at <= now_secs {
                        let expired = match expire_kind {
                            0 => self
                                .db
                                .expire_plan_approval(&approval_id, now_secs)
                                .ok()
                                .and_then(Result::ok)
                                .is_some(),
                            _ => self
                                .db
                                .expire_budget_topup_approval(&approval_id, now_secs)
                                .ok()
                                .and_then(Result::ok)
                                .is_some(),
                        };
                        if expired {
                            report.expired_other_approvals += 1;
                            if let Some(runtime) = crate::control_plane::active_runtime() {
                                if let Some(plan_id) = stored.control_plan_id.as_deref() {
                                    runtime.emit_plan_projection(plan_id);
                                }
                                let owner = runtime.approval_owner_principal(&approval_id);
                                runtime.emit_approval_changed(&approval_id, origin, owner);
                            }
                        }
                    }
                }
            }
        }
        if let Ok(task_ids) = self.db.list_control_plane_schedulable_task_ids(256) {
            for task_id in task_ids {
                let Ok(Some(snapshot)) = self
                    .db
                    .load_control_plane_task_snapshot(&task_id, now_unix_ms)
                else {
                    continue;
                };
                if snapshot.state == "active"
                    && snapshot.dispatch_reconciled_generation > 0
                    && snapshot.latest_attempt_state.as_deref() == Some("active")
                    && snapshot
                        .latest_attempt_lease_expires_at_unix_ms
                        .is_some_and(|lease| lease <= now_unix_ms)
                {
                    // Reset generation to 0 before any pre-fence safety proof.
                    if self
                        .db
                        .reset_dispatch_reconciled_generation(&task_id, now_unix_ms)
                        .is_ok()
                    {
                        report.expired_attempt_tasks += 1;
                        if let Some(runtime) = crate::control_plane::active_runtime() {
                            runtime.emit_task_projection(&task_id, now_unix_ms);
                        }
                    }
                }
            }
        }
        if let Ok(leases) = self.db.list_live_worktree_leases(default_scan_limit) {
            for lease in leases {
                let should_orphan = match lease.state {
                    WorktreeLeaseState::Provisioning => {
                        now_unix_ms.saturating_sub(lease.updated_at_unix_ms) > 5 * 60 * 1000
                    }
                    WorktreeLeaseState::Active
                    | WorktreeLeaseState::VerifyingQuiesced
                    | WorktreeLeaseState::Integrating => {
                        match self
                            .db
                            .load_control_plane_attempt_state(&lease.attempt_id)
                            .ok()
                            .flatten()
                        {
                            // Missing attempt always orphans; a terminal/expired
                            // attempt orphans; an active unexpired attempt NEVER
                            // orphans merely because the lease row is old.
                            None => true,
                            Some((_, state, lease_expires_at_unix_ms)) => {
                                state != "active" || lease_expires_at_unix_ms <= now_unix_ms
                            }
                        }
                    }
                    _ => false,
                };
                if should_orphan
                    && self
                        .db
                        .transition_worktree_lease(
                            &lease.lease_id,
                            WorktreeLeaseState::Orphaned,
                            now_unix_ms,
                        )
                        .is_ok()
                {
                    report.orphaned_leases += 1;
                }
            }
        }
        // Bounded idempotency retention is owned by ControlPlaneRuntime's
        // single live retention sweep; recovery does not duplicate the prune.
        report.pruned_rows = 0;
        report
    }

    /// Increment the reconciled generation only after pre-fence safety is
    /// proven by the caller. Returns false on a CAS conflict.
    pub fn mark_pre_fence_reconciled(&self, task_id: &str, now_unix_ms: i64) -> bool {
        let Ok(Some(snapshot)) = self
            .db
            .load_control_plane_task_snapshot(task_id, now_unix_ms)
        else {
            return false;
        };
        if snapshot.post_fence_unknown {
            return false;
        }
        if self
            .db
            .control_plane_has_blocking_pre_fence_state(task_id)
            .unwrap_or(true)
        {
            return false;
        }
        self.db
            .increment_dispatch_reconciled_generation(
                task_id,
                snapshot.dispatch_reconciled_generation,
                now_unix_ms,
            )
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_attempt(
        db: &Database,
        suffix: &str,
        task_state: &str,
        lease_ms: i64,
    ) -> (String, String) {
        let task_id = format!("wc_agent_task_{suffix:0<16}");
        let attempt_id = format!("wc_agent_task_attempt_{suffix:0<16}");
        let agent_id = format!("wc_dagent_{suffix:0<16}");
        let conn = db.conn_for_tests();
        conn.execute(
            "INSERT OR IGNORE INTO wc_agent_identities (
                agent_id, owner_principal_kind, owner_principal_digest, handle,
                display_name, description, specialty_labels_json, profile_revision,
                created_at_unix_ms, updated_at_unix_ms, current_controller_generation
             ) VALUES (?1, 'user', 'digest', ?1, ?1, '', '[]', 1, 1, 1, 0)",
            rusqlite::params![agent_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_tasks (
                task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id,
                title, instruction, state, created_at_unix_ms, updated_at_unix_ms
             ) VALUES (?1, 'user', 'digest', ?2, 'title', 'instruction', ?3, 1, 1)",
            rusqlite::params![task_id, agent_id, task_state],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_task_attempts (
                attempt_id, task_id, attempt_number, assignee_agent_id, state,
                lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                created_at_unix_ms, started_at_unix_ms
             ) VALUES (?1, ?2, 1, ?3, 'active', ?4, ?5, 1, 1, 1)",
            rusqlite::params![
                attempt_id,
                task_id,
                agent_id,
                lease_ms,
                format!("wc_agent_task_fence_{suffix:0<16}")
            ],
        )
        .unwrap();
        drop(conn);
        (task_id, attempt_id)
    }

    fn seed_lease(
        db: &Database,
        lease_id: &str,
        task_id: &str,
        attempt_id: &str,
        state: &str,
        updated_ms: i64,
    ) {
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_task_worktree_leases (
                    lease_id, task_id, attempt_id, attempt_fence, worktree_project_id,
                    worktree_root_fingerprint, state, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES (?1, ?2, ?3, 'fence', ?4, ?5, ?6, ?7, ?7)",
                rusqlite::params![
                    lease_id,
                    task_id,
                    attempt_id,
                    format!("wt-{lease_id}"),
                    format!("root-{lease_id}"),
                    state,
                    updated_ms
                ],
            )
            .unwrap();
    }

    #[test]
    fn recovery_never_orphans_active_lease_with_active_unexpired_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("recovery.db")).unwrap());
        let now = 10_000_000i64;
        let (task_id, attempt_id) = seed_attempt(&db, "live", "active", now + 60_000);
        seed_lease(
            &db,
            "lease-live",
            &task_id,
            &attempt_id,
            "active",
            now - 600_000,
        );
        let (expired_task, expired_attempt) = seed_attempt(&db, "expired", "active", now - 1);
        seed_lease(
            &db,
            "lease-expired",
            &expired_task,
            &expired_attempt,
            "active",
            now - 600_000,
        );
        let controller = RecoveryController::new(db.clone(), 500);
        let report = controller.tick_once(now);
        assert_eq!(report.orphaned_leases, 1);
        assert_eq!(
            db.get_worktree_lease("lease-live").unwrap().unwrap().state,
            WorktreeLeaseState::Active
        );
        assert_eq!(
            db.get_worktree_lease("lease-expired")
                .unwrap()
                .unwrap()
                .state,
            WorktreeLeaseState::Orphaned
        );
    }

    #[test]
    fn mark_pre_fence_reconciled_refuses_while_blocking_coding_run_exists() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("recovery-fence.db")).unwrap());
        let now = 10_000_000i64;
        let (task_id, attempt_id) = seed_attempt(&db, "blocking", "ready", now + 60_000);
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_task_coding_runs (
                    task_id, attempt_id, run_id, runtime_project_id, provider_id,
                    provider_instance_id, authority_fingerprint, coding_agent_intent_fingerprint,
                    binding_intent_fingerprint, dispatch_state, created_at_unix_ms,
                    updated_at_unix_ms
                 ) VALUES (?1, ?2, 'run-blocking', 'agent:c:demo', 'p', 'i', ?3, ?3, ?3,
                           'bound', 1, 1)",
                rusqlite::params![task_id, attempt_id, "b".repeat(64)],
            )
            .unwrap();
        db.reset_dispatch_reconciled_generation(&task_id, now)
            .unwrap();
        let controller = RecoveryController::new(db.clone(), 500);
        assert!(!controller.mark_pre_fence_reconciled(&task_id, now));
        db.conn_for_tests()
            .execute(
                "UPDATE wc_agent_task_coding_runs SET dispatch_state = 'terminal' WHERE run_id = 'run-blocking'",
                [],
            )
            .unwrap();
        assert!(controller.mark_pre_fence_reconciled(&task_id, now));
    }
}
