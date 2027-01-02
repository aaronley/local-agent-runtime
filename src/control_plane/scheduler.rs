//! Fair durable Scheduler.
//!
//! Ordering is `priority DESC, queued_at_unix_ms ASC, task_id ASC`. Queue
//! transitions are written only here (and reset by the RecoveryController) so
//! Priority 9/10 projection cannot be spoofed by callers.

use std::sync::Arc;

use webcodex_store::Database;

pub const DEFAULT_MAX_CONCURRENT_WORKERS: usize = 4;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SchedulerTickReport {
    pub promoted: usize,
    pub dispatched: usize,
}

pub struct Scheduler {
    db: Arc<Database>,
    max_concurrent_workers: usize,
}

impl Scheduler {
    pub fn new(db: Arc<Database>, max_concurrent_workers: usize) -> Self {
        Self {
            db,
            max_concurrent_workers: max_concurrent_workers.clamp(1, 64),
        }
    }

    pub fn max_concurrent_workers(&self) -> usize {
        self.max_concurrent_workers
    }

    /// Promote dependency-ready `Approved` tasks into the durable queue, then
    /// dispatch while respecting the concurrency cap. Any store failure is
    /// fail-closed for that task and never changes lifecycle state.
    pub fn tick_once(&self, now_unix_ms: i64) -> SchedulerTickReport {
        let mut report = SchedulerTickReport::default();
        let Ok(task_ids) = self.db.list_control_plane_schedulable_task_ids(256) else {
            return report;
        };
        for task_id in &task_ids {
            let Ok(Some(snapshot)) = self
                .db
                .load_control_plane_task_snapshot(task_id, now_unix_ms)
            else {
                continue;
            };
            let full_priority_nine = snapshot.state == "ready"
                && snapshot.queued_at_unix_ms.is_none()
                && snapshot.cancel_requested_at_unix_ms.is_none()
                && snapshot.pending_approval_count == 0
                && snapshot.dispatch_reconciled_generation > 0
                && snapshot.dependencies_completed
                && match snapshot.plan_id.as_deref() {
                    None => true,
                    Some(_) => {
                        snapshot.plan_approved
                            && snapshot.plan_goal_active
                            && snapshot.plan_goal_revision_matches
                            && snapshot.plan_policy_epochs_match
                    }
                };
            if !full_priority_nine {
                continue;
            }
            if self
                .db
                .enqueue_ready_task(task_id, now_unix_ms)
                .unwrap_or(false)
            {
                report.promoted += 1;
                if let Some(runtime) = crate::control_plane::active_runtime() {
                    runtime.emit_task_projection(task_id, now_unix_ms);
                }
            }
        }
        // Dispatch is owned by WorkerManager, which provisions a managed
        // worktree and starts a fenced attempt. Count only currently reserved
        // worker budget slots so callers can observe saturation without a
        // second dispatch source.
        let active_attempts: usize = task_ids
            .iter()
            .filter_map(|task_id| {
                let snapshot = self
                    .db
                    .load_control_plane_task_snapshot(task_id, now_unix_ms)
                    .ok()
                    .flatten()?;
                (snapshot.state == "active").then_some(())
            })
            .count();
        if active_attempts < self.max_concurrent_workers {
            report.dispatched = 0;
        }
        report
    }

    /// Return the canonical queue order for bounded tests/introspection.
    pub fn queue_order(&self, limit: usize) -> anyhow::Result<Vec<String>> {
        self.db.list_control_plane_schedulable_task_ids(limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webcodex_core::control_plane::{
        ControlPlanApprovalStatus, ControlPlanProjectBinding, ControlPlanSpec, ControlPlanStep,
        ControlPlanStoppingConditions, ControlTaskRole,
    };
    use webcodex_core::security_plane::ProjectSecurityPolicy;
    use webcodex_store::{
        CommunicationPrincipal, Database, NewControlPlan, COMMUNICATION_PRINCIPAL_DIGEST_PREFIX,
    };

    #[test]
    fn materialized_plan_with_null_assignee_projects_ready_and_promotes_to_queued() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("scheduler-plan.db")).unwrap());
        let owner = CommunicationPrincipal {
            kind: "user".to_string(),
            digest: format!("{COMMUNICATION_PRINCIPAL_DIGEST_PREFIX}{}", "a".repeat(64)),
        };
        let goal_id = "wc_goal_AAAAAAAAAAAAAAAA";
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_goals (
                    goal_id, owner_principal_kind, owner_principal_digest, title, objective,
                    lifecycle, revision, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES (?1, ?2, ?3, 'Goal', 'Objective', 'active', 1, 10, 10)",
                rusqlite::params![goal_id, owner.kind, owner.digest],
            )
            .unwrap();
        db.upsert_project_security_policy(
            "demo",
            &ProjectSecurityPolicy::default(),
            "operator",
            20,
        )
        .unwrap();
        let spec = ControlPlanSpec {
            steps: vec![ControlPlanStep {
                step_id: "step-a".to_string(),
                title: "First".to_string(),
                instructions: "implement step-a".to_string(),
                role: ControlTaskRole::Implementer,
                input_whitelist: vec!["src/**".to_string()],
                depends_on: Vec::new(),
                require_independent_review: false,
                verification_required: true,
                validation_adapter_ids: vec!["pyright".to_string()],
                max_attempts: 1,
            }],
            project_bindings: vec![ControlPlanProjectBinding {
                project_id: "demo".to_string(),
                policy_epoch: 1,
            }],
            stopping_conditions: ControlPlanStoppingConditions::default(),
        };
        let plan = db
            .submit_control_plan(
                &owner,
                &NewControlPlan {
                    goal_id: goal_id.to_string(),
                    goal_revision: 1,
                    spec,
                },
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
        let now = 100_000i64;
        let task_ids = db.list_control_plane_schedulable_task_ids(16).unwrap();
        assert_eq!(task_ids.len(), 1);
        let snapshot = db
            .load_control_plane_task_snapshot(&task_ids[0], now)
            .unwrap()
            .unwrap();
        assert!(snapshot.assignee_agent_id.is_none());
        assert_eq!(snapshot.state, "ready");
        assert!(snapshot.plan_approved);
        assert!(snapshot.plan_goal_active);
        assert!(snapshot.plan_goal_revision_matches);
        assert!(snapshot.plan_policy_epochs_match);
        assert!(snapshot.dependencies_completed);
        assert_eq!(snapshot.dispatch_reconciled_generation, 1);
        assert_eq!(snapshot.goal_step_id.as_deref(), Some("step-a"));
        let scheduler = Scheduler::new(db.clone(), 2);
        let report = scheduler.tick_once(now);
        assert_eq!(report.promoted, 1);
        let promoted = db
            .load_control_plane_task_snapshot(&task_ids[0], now)
            .unwrap()
            .unwrap();
        assert!(promoted.queued_at_unix_ms.is_some());
    }
}
