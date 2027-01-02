//! Total and exclusive 12-state Control-Plane projection (Charter §3.1).
//!
//! Projection is pure: callers pass durable snapshots loaded at a caller-chosen
//! server time and receive exactly one of the twelve canonical states. The
//! priority order below is normative; higher-priority markers dominate lower
//! ones so a single durable row can never project to two states.

use webcodex_core::control_plane::ControlPlaneTaskState;
use webcodex_store::{ControlPlanePlanSnapshot, ControlPlaneTaskSnapshot};

/// Project one materialized `wc_agent_tasks` row at `now_unix_ms`.
pub fn project_task_state(
    task: &ControlPlaneTaskSnapshot,
    now_unix_ms: i64,
) -> ControlPlaneTaskState {
    // Priority 1: explicit cancellation wins over every other marker.
    if task.state == "cancelled" {
        return ControlPlaneTaskState::Cancelled;
    }
    // Priority 2: terminal success.
    if task.state == "succeeded" {
        return ControlPlaneTaskState::Completed;
    }
    // Priority 3: terminal failure.
    if task.state == "failed" {
        return ControlPlaneTaskState::Failed;
    }
    // Priority 4: OutcomeUnknown markers. Any one is sufficient and they
    // dominate approval/input/verification/running markers.
    if task.cancel_requested_at_unix_ms.is_some()
        || task.latest_attempt_cancel_requested_at_unix_ms.is_some()
        || (task.state == "active" && latest_attempt_effectively_expired(task, now_unix_ms))
        || task.latest_coding_dispatch_state.as_deref() == Some("outcome_unknown")
        || task.latest_coding_observed_run_state.as_deref() == Some("lost")
        || task.post_fence_unknown
    {
        return ControlPlaneTaskState::OutcomeUnknown;
    }
    // Priority 5: pending human approval or a run waiting for ACP permission.
    if task.pending_approval_count > 0
        || task.latest_coding_observed_run_state.as_deref() == Some("waiting_permission")
    {
        return ControlPlaneTaskState::AwaitingApproval;
    }
    let attempt_currently_active = task.latest_attempt_state.as_deref() == Some("active")
        && task
            .latest_attempt_lease_expires_at_unix_ms
            .is_some_and(|lease| lease > now_unix_ms);
    // Priority 6: explicit input wait on an active unexpired attempt.
    if attempt_currently_active && task.latest_attempt_input_wait_message_id.is_some() {
        return ControlPlaneTaskState::AwaitingInput;
    }
    // Priority 7: verification fence on an active unexpired attempt.
    if attempt_currently_active
        && task.latest_attempt_verification_phase.as_deref() == Some("verifying")
    {
        return ControlPlaneTaskState::Verifying;
    }
    // Priority 8: active execution with a current attempt.
    if task.state == "active" && attempt_currently_active {
        return ControlPlaneTaskState::Running;
    }
    // Priority 9: queued and dispatch-reconciled with a satisfied plan fence.
    if task.state == "ready"
        && task.queued_at_unix_ms.is_some()
        && task.dispatch_reconciled_generation > 0
        && plan_fence_satisfied(task)
    {
        return ControlPlaneTaskState::Queued;
    }
    // Priority 10: materialized and approved, but not yet enqueued.
    if task.state == "ready" {
        return ControlPlaneTaskState::Approved;
    }
    // The durable task state CHECK is closed over ready/active/terminal
    // values; an active row with no current attempt was caught by Priority 4.
    // This fallback remains fail-closed for corrupt or future rows.
    ControlPlaneTaskState::OutcomeUnknown
}

/// Project one unmaterialized `wc_control_plans` row.
pub fn project_plan_state(plan: &ControlPlanePlanSnapshot) -> ControlPlaneTaskState {
    match plan.approval_status.as_str() {
        "superseded" | "cancelled" => ControlPlaneTaskState::Cancelled,
        "planned" if plan.pending_approval => ControlPlaneTaskState::AwaitingApproval,
        "planned" => ControlPlaneTaskState::Planned,
        "draft" => ControlPlaneTaskState::Draft,
        "approved" => ControlPlaneTaskState::Approved,
        _ => ControlPlaneTaskState::OutcomeUnknown,
    }
}

fn latest_attempt_effectively_expired(task: &ControlPlaneTaskSnapshot, now_unix_ms: i64) -> bool {
    match task.latest_attempt_state.as_deref() {
        None => true,
        Some("expired") => true,
        Some("active") => task
            .latest_attempt_lease_expires_at_unix_ms
            .is_none_or(|lease| lease <= now_unix_ms),
        // A terminal attempt on an active task is an inconsistent durable row;
        // fail closed into OutcomeUnknown rather than inventing Running.
        Some(_) => true,
    }
}

fn plan_fence_satisfied(task: &ControlPlaneTaskSnapshot) -> bool {
    match task.plan_id.as_deref() {
        None => true,
        Some(_) => {
            task.plan_approved
                && task.plan_goal_active
                && task.plan_goal_revision_matches
                && task.plan_policy_epochs_match
                && task.dependencies_completed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task() -> ControlPlaneTaskSnapshot {
        ControlPlaneTaskSnapshot {
            task_id: "wc_agent_task_0000000000000001".into(),
            plan_id: None,
            goal_step_id: None,
            state: "ready".into(),
            cancel_requested_at_unix_ms: None,
            queued_at_unix_ms: None,
            dispatch_reconciled_generation: 1,
            verification_required: false,
            require_independent_review: false,
            verification_evidence_id: None,
            assignee_agent_id: Some("wc_dagent_0000000000000001".into()),
            latest_attempt_id: None,
            latest_attempt_fence: None,
            latest_attempt_controller_generation: None,
            latest_attempt_state: None,
            latest_attempt_lease_expires_at_unix_ms: None,
            latest_attempt_input_wait_message_id: None,
            latest_attempt_verification_phase: None,
            latest_attempt_cancel_requested_at_unix_ms: None,
            latest_coding_dispatch_state: None,
            latest_coding_observed_run_state: None,
            pending_approval_count: 0,
            post_fence_unknown: false,
            plan_approved: true,
            plan_goal_active: true,
            plan_goal_revision_matches: true,
            plan_policy_epochs_match: true,
            dependencies_completed: true,
        }
    }

    fn active_task(now: i64) -> ControlPlaneTaskSnapshot {
        let mut value = task();
        value.state = "active".into();
        value.latest_attempt_state = Some("active".into());
        value.latest_attempt_lease_expires_at_unix_ms = Some(now + 60_000);
        value
    }

    #[test]
    fn terminal_states_win_in_priority_order() {
        let mut value = task();
        value.state = "cancelled".into();
        value.cancel_requested_at_unix_ms = Some(1);
        value.pending_approval_count = 3;
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Cancelled
        );

        value.state = "succeeded".into();
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Completed
        );

        value.state = "failed".into();
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Failed
        );
    }

    #[test]
    fn expired_active_attempt_is_outcome_unknown_even_with_blockers() {
        let now = 1_000;
        let mut value = active_task(now);
        value.latest_attempt_lease_expires_at_unix_ms = Some(now);
        value.latest_attempt_input_wait_message_id = Some("wc_cmsg_0000000000000001".into());
        value.pending_approval_count = 1;
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::OutcomeUnknown
        );

        value.latest_attempt_lease_expires_at_unix_ms = Some(now + 1);
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::AwaitingApproval
        );
    }

    #[test]
    fn cancel_and_post_fence_unknown_are_priority_four() {
        let now = 1_000;
        let mut value = active_task(now);
        value.cancel_requested_at_unix_ms = Some(now);
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::OutcomeUnknown
        );

        let mut value = active_task(now);
        value.latest_coding_observed_run_state = Some("lost".into());
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::OutcomeUnknown
        );

        let mut value = active_task(now);
        value.post_fence_unknown = true;
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::OutcomeUnknown
        );
    }

    #[test]
    fn approval_input_verifying_running_order() {
        let now = 1_000;
        let mut value = active_task(now);
        value.pending_approval_count = 1;
        value.latest_attempt_input_wait_message_id = Some("wc_cmsg_0000000000000001".into());
        value.latest_attempt_verification_phase = Some("verifying".into());
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::AwaitingApproval
        );

        value.pending_approval_count = 0;
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::AwaitingInput
        );

        value.latest_attempt_input_wait_message_id = None;
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::Verifying
        );

        value.latest_attempt_verification_phase = None;
        assert_eq!(
            project_task_state(&value, now),
            ControlPlaneTaskState::Running
        );
    }

    #[test]
    fn queue_generation_and_plan_fence() {
        let mut value = task();
        value.queued_at_unix_ms = Some(10);
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Queued
        );

        value.dispatch_reconciled_generation = 0;
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Approved
        );

        value.dispatch_reconciled_generation = 1;
        value.plan_id = Some("wc_plan_0000000000000001".into());
        value.plan_goal_revision_matches = false;
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Approved
        );

        value.plan_goal_revision_matches = true;
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Queued
        );
    }

    #[test]
    fn legacy_task_without_plan_and_plan_states() {
        let value = task();
        assert_eq!(
            project_task_state(&value, 100),
            ControlPlaneTaskState::Approved
        );

        let mut plan = ControlPlanePlanSnapshot {
            plan_id: "wc_plan_0000000000000001".into(),
            goal_id: "wc_goal_0000000000000001".into(),
            approval_status: "draft".into(),
            materialized_task_count: 0,
            pending_approval: false,
        };
        assert_eq!(project_plan_state(&plan), ControlPlaneTaskState::Draft);
        plan.approval_status = "planned".into();
        assert_eq!(project_plan_state(&plan), ControlPlaneTaskState::Planned);
        plan.pending_approval = true;
        assert_eq!(
            project_plan_state(&plan),
            ControlPlaneTaskState::AwaitingApproval
        );
        plan.approval_status = "superseded".into();
        assert_eq!(project_plan_state(&plan), ControlPlaneTaskState::Cancelled);
        plan.approval_status = "cancelled".into();
        assert_eq!(project_plan_state(&plan), ControlPlaneTaskState::Cancelled);
    }

    #[test]
    fn all_twelve_states_are_reachable() {
        let now = 1_000;
        let mut observed = std::collections::BTreeSet::new();
        let mut v = task();
        v.state = "cancelled".into();
        observed.insert(project_task_state(&v, now).as_str());
        v.state = "succeeded".into();
        observed.insert(project_task_state(&v, now).as_str());
        v.state = "failed".into();
        observed.insert(project_task_state(&v, now).as_str());
        let mut v = active_task(now);
        v.post_fence_unknown = true;
        observed.insert(project_task_state(&v, now).as_str());
        let mut v = active_task(now);
        v.pending_approval_count = 1;
        observed.insert(project_task_state(&v, now).as_str());
        let mut v = active_task(now);
        v.latest_attempt_input_wait_message_id = Some("msg".into());
        observed.insert(project_task_state(&v, now).as_str());
        let mut v = active_task(now);
        v.latest_attempt_verification_phase = Some("verifying".into());
        observed.insert(project_task_state(&v, now).as_str());
        observed.insert(project_task_state(&active_task(now), now).as_str());
        let mut v = task();
        v.queued_at_unix_ms = Some(1);
        observed.insert(project_task_state(&v, now).as_str());
        observed.insert(project_task_state(&task(), now).as_str());
        observed.insert(
            project_plan_state(&ControlPlanePlanSnapshot {
                plan_id: "p".into(),
                goal_id: "g".into(),
                approval_status: "planned".into(),
                materialized_task_count: 0,
                pending_approval: false,
            })
            .as_str(),
        );
        observed.insert(
            project_plan_state(&ControlPlanePlanSnapshot {
                plan_id: "p".into(),
                goal_id: "g".into(),
                approval_status: "draft".into(),
                materialized_task_count: 0,
                pending_approval: false,
            })
            .as_str(),
        );
        assert_eq!(observed.len(), 12);
    }
}
