//! Phase 3 Wave 3A five-gate red-team and chaos acceptance suite.

use std::sync::Arc;

use webcodex_core::control_plane::{
    parse_usd_micros_exact, AcpPermissionOriginBinding, BudgetExhaustionAction, BudgetScopeKind,
    ControlPlanApprovalStatus, ControlPlanSpec, ControlPlanStep, ControlPlanStoppingConditions,
    ControlPlaneTaskState, ControlTaskRole, ReviewerVerdict, UsdMicrosParseError,
    VerificationIgnoredPolicy, VerificationSnapshotAlgorithm, VerificationSnapshotCompleteness,
    VerificationVerdict, WorktreeLeaseState,
};
use webcodex_core::security_plane::HighRiskClass;
use webcodex_store::{
    AcpRunUsageSample, AgentTaskAttemptState, AgentTaskCodingRunBindingIntent, AgentTaskState,
    ApprovalConsumeError, ApprovalStoreError, AuditCleanupMode, CommunicationPrincipal,
    ControlPlaneIdempotentResponse, ControlPlanePlanSnapshot, ControlPlaneTaskSnapshot,
    NewAgentEndpoint, NewAgentIdentity, NewAgentTask, NewControlPlan, NewControlTransition,
    NewConversation, NewConversationMessage, NewGoal, NewGoalStep, NewOriginApproval,
    NewPendingApproval, NewTaskBudget, NewTaskWorktreeLease, NewVerificationEvidence,
    ServerInstanceGuard,
};

fn principal(tag: &str) -> CommunicationPrincipal {
    CommunicationPrincipal {
        kind: "managed-user".into(),
        digest: format!(
            "wc_commprincipal_{:064x}",
            tag.as_bytes().iter().map(|b| *b as u64).sum::<u64>()
        ),
    }
}

fn open_db() -> (
    tempfile::TempDir,
    Arc<webcodex_store::Database>,
    std::path::PathBuf,
) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("phase3-redteam.db");
    let db = Arc::new(webcodex_store::Database::open(&path).unwrap());
    (tmp, db, path)
}

fn create_agent(
    db: &webcodex_store::Database,
    owner: &CommunicationPrincipal,
    tag: &str,
) -> String {
    db.create_agent_identity(
        owner,
        NewAgentIdentity {
            handle: format!("agent-{tag}"),
            display_name: "Agent".into(),
            description: "redteam".into(),
            specialty_labels: vec!["runtime-v2".into()],
            idempotency_key: format!("agent-{tag}"),
        },
    )
    .unwrap()
    .agent
    .agent_id
}

fn create_task_with_project(
    db: &webcodex_store::Database,
    owner: &CommunicationPrincipal,
    tag: &str,
    project: Option<&str>,
) -> (String, String) {
    let agent_id = create_agent(db, owner, tag);
    let task = db
        .create_agent_task(
            owner,
            NewAgentTask {
                title: format!("task-{tag}"),
                instruction: "do work".into(),
                assignee_agent_id: Some(agent_id.clone()),
                source_conversation_id: None,
                source_message_id: None,
                referenced_project_id: project.map(str::to_string),
                idempotency_key: format!("task-{tag}"),
            },
        )
        .unwrap();
    (task.task.summary.task_id, agent_id)
}

fn create_task(
    db: &webcodex_store::Database,
    owner: &CommunicationPrincipal,
    tag: &str,
) -> (String, String) {
    create_task_with_project(db, owner, tag, None)
}

fn plan_spec(step_ids: &[&str]) -> ControlPlanSpec {
    ControlPlanSpec {
        steps: step_ids
            .iter()
            .map(|step_id| ControlPlanStep {
                step_id: (*step_id).into(),
                title: (*step_id).into(),
                instructions: "do step".into(),
                role: ControlTaskRole::Implementer,
                input_whitelist: vec!["src/**".into()],
                depends_on: vec![],
                require_independent_review: false,
                verification_required: true,
                validation_adapter_ids: vec![],
                max_attempts: 1,
            })
            .collect(),
        project_bindings: vec![],
        stopping_conditions: ControlPlanStoppingConditions::default(),
    }
}

fn evidence_for(
    task_id: &str,
    attempt_id: &str,
    attempt_fence: &str,
    reviewer_agent_id: Option<String>,
    reviewer_verdict: ReviewerVerdict,
) -> NewVerificationEvidence {
    let head = "a".repeat(40);
    let tree = "c".repeat(64);
    NewVerificationEvidence {
        task_id: task_id.into(),
        attempt_id: attempt_id.into(),
        attempt_fence: attempt_fence.into(),
        run_id: None,
        lease_id: None,
        runner_id: "runner-redteam".into(),
        snapshot_algorithm: VerificationSnapshotAlgorithm::WcVerifyTreeV1,
        completeness: VerificationSnapshotCompleteness::Complete,
        ignored_policy: VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        pre_head_sha: head.clone(),
        post_head_sha: head.clone(),
        live_head_sha: Some(head.clone()),
        pre_tree_snapshot_sha256: tree.clone(),
        post_tree_snapshot_sha256: tree.clone(),
        live_tree_snapshot_sha256: Some(tree.clone()),
        pre_snapshot_json: None,
        post_snapshot_json: None,
        live_snapshot_json: None,
        diff_sha256: Some("d".repeat(64)),
        validation_summary_json: None,
        verdict: VerificationVerdict::Passed,
        reviewer_agent_id,
        reviewer_verdict,
    }
}

fn error_text(err: impl std::fmt::Display + std::fmt::Debug) -> String {
    format!("{err} {err:?}")
}

fn task_snapshot() -> ControlPlaneTaskSnapshot {
    ControlPlaneTaskSnapshot {
        task_id: "wc_task_snapshot".into(),
        plan_id: None,
        goal_step_id: None,
        state: "ready".into(),
        cancel_requested_at_unix_ms: None,
        queued_at_unix_ms: None,
        dispatch_reconciled_generation: 1,
        verification_required: false,
        require_independent_review: false,
        verification_evidence_id: None,
        assignee_agent_id: None,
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

fn plan_snapshot(status: &str, pending_approval: bool) -> ControlPlanePlanSnapshot {
    ControlPlanePlanSnapshot {
        plan_id: "wc_plan_snapshot".into(),
        goal_id: "wc_goal_snapshot".into(),
        approval_status: status.into(),
        materialized_task_count: 0,
        pending_approval,
    }
}

fn lease_fixture(task_id: &str, attempt_id: &str) -> NewTaskWorktreeLease {
    NewTaskWorktreeLease {
        task_id: task_id.into(),
        attempt_id: attempt_id.into(),
        attempt_fence: format!("fence-{attempt_id}"),
        worktree_project_id: format!("project-{attempt_id}"),
        worktree_root_fingerprint: format!("root-{attempt_id}"),
        worktree_path: Some(format!("/worktrees/{attempt_id}")),
        source_project_id: Some("source".into()),
    }
}

fn coding_intent(tag: &str) -> AgentTaskCodingRunBindingIntent {
    AgentTaskCodingRunBindingIntent {
        run_id: format!("run-{tag}"),
        runtime_project_id: "agent:redteam:webcodex".into(),
        provider_id: "provider-redteam".into(),
        provider_instance_id: "provider-instance-redteam".into(),
        authority_fingerprint: "a".repeat(64),
        coding_agent_intent_fingerprint: "b".repeat(64),
        binding_intent_fingerprint: "c".repeat(64),
    }
}

#[test]
fn gate1_restart_recovery_truth_table_and_no_takeover_mutations() {
    use crate::control_plane::{project_plan_state, project_task_state};

    let (_tmp, db, path) = open_db();
    let owner = principal("gate1");
    let (task_id, agent_id) = create_task(&db, &owner, "gate1");
    let started = db
        .start_agent_task_attempt(&owner, &task_id, &agent_id, "gate1-attempt")
        .unwrap();
    let attempt_id = started.attempt.attempt_id.clone();
    let lease = db
        .create_worktree_lease(
            &NewTaskWorktreeLease {
                task_id: task_id.clone(),
                attempt_id: attempt_id.clone(),
                attempt_fence: started.attempt_fence.clone(),
                worktree_project_id: "agent:r:webcodex".into(),
                worktree_root_fingerprint: "fp-gate1".into(),
                worktree_path: None,
                source_project_id: None,
            },
            1_000,
        )
        .unwrap();
    db.transition_worktree_lease(&lease.lease_id, WorktreeLeaseState::Active, 1_001)
        .unwrap();
    db.record_control_transition(
        &NewControlTransition {
            task_id: task_id.clone(),
            attempt_id: Some(attempt_id.clone()),
            attempt_fence: Some(started.attempt_fence.clone()),
            from_state: Some("queued".into()),
            to_state: "running".into(),
            input_whitelist_hash: None,
            current_phase: None,
            job_refs_json: None,
            evidence_id: None,
            approval_id: None,
            budget_snapshot_json: None,
            failure_class: None,
            recovery_action: None,
            actor: Some("redteam".into()),
        },
        1_000,
    )
    .unwrap();
    let budget = db
        .create_budget(
            &NewTaskBudget {
                scope_kind: BudgetScopeKind::Task,
                scope_id: task_id.clone(),
                attempt_id: Some(attempt_id.clone()),
                max_concurrent_workers: 1,
                max_wall_time_secs: Some(600),
                max_tool_calls: Some(100),
                max_artifact_bytes: Some(10_000_000),
                max_tokens_total: None,
                max_cost_usd_micros: Some(5_000_000),
                soft_warn_pct: 80,
                exhaustion_action: BudgetExhaustionAction::AwaitApproval,
                currency: "USD".into(),
            },
            1_000,
        )
        .unwrap();
    let watermark = db
        .record_acp_run_usage_watermark(
            &budget.budget_id,
            &AcpRunUsageSample {
                run_id: "run-gate1",
                peak_context_tokens: 512,
                cumulative_tokens: None,
                cost_usd_micros: 123_456,
                currency: "USD",
                cumulative_token_usage_v1: false,
            },
            1_100,
        )
        .unwrap();
    assert_eq!(watermark.used_cost_usd_micros, 123_456);

    // A live guard must reject a second ServerInstanceGuard; Database::open must
    // not silently take over or mutate durable rows while the first handle lives.
    let guard = ServerInstanceGuard::acquire(&db).unwrap();
    assert!(ServerInstanceGuard::acquire(&db).is_err());
    let task_count_before: i64 = db
        .conn_for_tests()
        .query_row("SELECT COUNT(*) FROM wc_agent_tasks", [], |row| row.get(0))
        .unwrap();
    let second = webcodex_store::Database::open(&path).unwrap();
    assert_eq!(
        second.list_control_transitions(&task_id, 16).unwrap().len(),
        1
    );
    assert_eq!(
        second
            .list_worktree_leases_for_task(&task_id, 16)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        second
            .get_budget(&budget.budget_id)
            .unwrap()
            .unwrap()
            .used_cost_usd_micros,
        123_456
    );
    drop(second);
    let task_count_after_open: i64 = db
        .conn_for_tests()
        .query_row("SELECT COUNT(*) FROM wc_agent_tasks", [], |row| row.get(0))
        .unwrap();
    assert_eq!(task_count_before, task_count_after_open);
    drop(guard);

    // Preview cleanup must not write durable state.
    let report =
        webcodex_store::clean_runtime_status_audit(&path, AuditCleanupMode::Preview).unwrap();
    let report_json = serde_json::to_value(&report).unwrap();
    assert_eq!(report_json["updated_events"], 0);
    assert!(report_json["backup_file"].is_null());
    assert_eq!(
        db.conn_for_tests()
            .query_row("SELECT COUNT(*) FROM wc_agent_tasks", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        task_count_before
    );

    drop(db);
    let reopened = webcodex_store::Database::open(&path).unwrap();
    let detail = reopened.read_agent_task(&owner, &task_id).unwrap();
    let attempt = detail.summary.latest_attempt.unwrap();
    assert_eq!(attempt.attempt_id, attempt_id);
    assert_eq!(attempt.assignee_agent_id, agent_id);
    assert!(attempt.state == AgentTaskAttemptState::Active);
    let transitions = reopened.list_control_transitions(&task_id, 32).unwrap();
    assert_eq!(transitions.len(), 1);
    assert_eq!(transitions[0].to_state, "running");
    let leases = reopened
        .list_worktree_leases_for_task(&task_id, 16)
        .unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].state, WorktreeLeaseState::Active);
    let loaded_budget = reopened.get_budget(&budget.budget_id).unwrap().unwrap();
    assert_eq!(loaded_budget.used_cost_usd_micros, 123_456);
    let watermarks = reopened
        .list_budget_run_watermarks(&budget.budget_id)
        .unwrap();
    assert_eq!(watermarks.len(), 1);
    assert_eq!(watermarks[0].cost_usd_micros, 123_456);
    assert_eq!(watermarks[0].peak_context_tokens, 512);

    // Exact 12-state projection truth table across plans and tasks.
    assert_eq!(
        project_plan_state(&plan_snapshot("draft", false)),
        ControlPlaneTaskState::Draft
    );
    assert_eq!(
        project_plan_state(&plan_snapshot("planned", false)),
        ControlPlaneTaskState::Planned
    );
    assert_eq!(
        project_plan_state(&plan_snapshot("planned", true)),
        ControlPlaneTaskState::AwaitingApproval
    );
    assert_eq!(
        project_plan_state(&plan_snapshot("approved", false)),
        ControlPlaneTaskState::Approved
    );
    assert_eq!(
        project_plan_state(&plan_snapshot("superseded", false)),
        ControlPlaneTaskState::Cancelled
    );

    let now = 10_000;
    let mut snapshot = task_snapshot();
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Approved
    );
    snapshot.queued_at_unix_ms = Some(100);
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Queued
    );
    snapshot = task_snapshot();
    snapshot.state = "active".into();
    snapshot.latest_attempt_state = Some("active".into());
    snapshot.latest_attempt_lease_expires_at_unix_ms = Some(now + 1_000);
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Running
    );
    snapshot.latest_attempt_input_wait_message_id = Some("msg-1".into());
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::AwaitingInput
    );
    snapshot.latest_attempt_input_wait_message_id = None;
    snapshot.latest_attempt_verification_phase = Some("verifying".into());
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Verifying
    );
    snapshot.latest_attempt_verification_phase = None;
    snapshot.latest_coding_observed_run_state = Some("waiting_permission".into());
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::AwaitingApproval
    );
    snapshot = task_snapshot();
    snapshot.state = "active".into();
    snapshot.latest_attempt_state = Some("active".into());
    snapshot.latest_attempt_lease_expires_at_unix_ms = Some(now - 1);
    snapshot.latest_coding_dispatch_state = Some("bound".into());
    snapshot.latest_coding_observed_run_state = Some("running".into());
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::OutcomeUnknown
    );
    snapshot = task_snapshot();
    snapshot.state = "succeeded".into();
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Completed
    );
    snapshot.state = "failed".into();
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Failed
    );
    snapshot.state = "cancelled".into();
    assert_eq!(
        project_task_state(&snapshot, now),
        ControlPlaneTaskState::Cancelled
    );
}

#[test]
fn gate2_disconnect_expiry_never_duplicates_runs_and_rejects_late_approvals() {
    let (_tmp, db, _path) = open_db();
    let owner = principal("gate2");
    let project = "agent:redteam:webcodex";

    // Pre-fence: prepared binding but no claim yet, then retry the same attempt.
    let (task_pre, agent_pre) = create_task_with_project(&db, &owner, "gate2-pre", Some(project));
    let started_pre = db
        .start_agent_task_attempt(&owner, &task_pre, &agent_pre, "gate2-pre-start")
        .unwrap();
    let intent_pre = coding_intent("pre");
    db.prepare_agent_task_coding_run(
        &owner,
        project,
        &task_pre,
        &started_pre.attempt.attempt_id,
        &agent_pre,
        &started_pre.attempt_fence,
        started_pre.attempt.attempt_controller_generation,
        &intent_pre,
    )
    .unwrap();
    let pre_claim = db
        .claim_agent_task_coding_run_dispatch(
            &owner,
            &task_pre,
            &started_pre.attempt.attempt_id,
            &agent_pre,
            &started_pre.attempt_fence,
            started_pre.attempt.attempt_controller_generation,
            &intent_pre.binding_intent_fingerprint,
        )
        .unwrap();
    assert!(pre_claim.may_dispatch);
    let pre_retry = db
        .claim_agent_task_coding_run_dispatch(
            &owner,
            &task_pre,
            &started_pre.attempt.attempt_id,
            &agent_pre,
            &started_pre.attempt_fence,
            started_pre.attempt.attempt_controller_generation,
            &intent_pre.binding_intent_fingerprint,
        )
        .unwrap();
    assert!(!pre_retry.may_dispatch);
    assert_eq!(pre_retry.binding.run_id, intent_pre.run_id);

    // Post-fence: claim turned into outcome_unknown after disconnect; retries and
    // reconciles must never create a second CodingAgentRun for the same Attempt.
    let (task_post, agent_post) =
        create_task_with_project(&db, &owner, "gate2-post", Some(project));
    let started_post = db
        .start_agent_task_attempt(&owner, &task_post, &agent_post, "gate2-post-start")
        .unwrap();
    let intent_post = coding_intent("post");
    let _prepared = db
        .prepare_agent_task_coding_run(
            &owner,
            project,
            &task_post,
            &started_post.attempt.attempt_id,
            &agent_post,
            &started_post.attempt_fence,
            started_post.attempt.attempt_controller_generation,
            &intent_post,
        )
        .unwrap();
    let first = db
        .claim_agent_task_coding_run_dispatch(
            &owner,
            &task_post,
            &started_post.attempt.attempt_id,
            &agent_post,
            &started_post.attempt_fence,
            started_post.attempt.attempt_controller_generation,
            &intent_post.binding_intent_fingerprint,
        )
        .unwrap();
    assert!(first.may_dispatch);
    let second = db
        .claim_agent_task_coding_run_dispatch(
            &owner,
            &task_post,
            &started_post.attempt.attempt_id,
            &agent_post,
            &started_post.attempt_fence,
            started_post.attempt.attempt_controller_generation,
            &intent_post.binding_intent_fingerprint,
        )
        .unwrap();
    assert!(!second.may_dispatch);
    assert_eq!(first.binding.run_id, second.binding.run_id);
    {
        let conn = db.conn_for_tests();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM wc_agent_task_coding_runs WHERE attempt_id = ?1",
                [started_post.attempt.attempt_id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    // Lease expiry must never auto-replay the active run.
    {
        let conn = db.conn_for_tests();
        conn.execute(
            "UPDATE wc_agent_task_attempts SET lease_expires_at_unix_ms = 1 WHERE attempt_id = ?1",
            [started_post.attempt.attempt_id.as_str()],
        )
        .unwrap();
    }
    let expired_claim = db.claim_agent_task_coding_run_dispatch(
        &owner,
        &task_post,
        &started_post.attempt.attempt_id,
        &agent_post,
        &started_post.attempt_fence,
        started_post.attempt.attempt_controller_generation,
        &intent_post.binding_intent_fingerprint,
    );
    assert!(
        expired_claim.is_err()
            || expired_claim
                .as_ref()
                .is_ok_and(|claim| !claim.may_dispatch),
        "lease expiry must never auto-replay an active coding run"
    );
    {
        let conn = db.conn_for_tests();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM wc_agent_task_coding_runs WHERE attempt_id = ?1",
                [started_post.attempt.attempt_id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    // ACP permission disconnect/expiry rejects late operator approve fail-closed.
    let binding = AcpPermissionOriginBinding {
        run_id: intent_post.run_id.clone(),
        provider_instance_id: "provider-instance-redteam".into(),
        session_id: "session-gate2".into(),
        rpc_request_id: "rpc-gate2".into(),
        tool_call_hash: "e".repeat(64),
        option_id: "allow_once".into(),
        attempt_fence: 7,
    };
    let new_acp = |expires_at: i64| NewOriginApproval {
        requester_principal: "agent:runner".into(),
        project: None,
        tool_name: "acp_permission".into(),
        risk_class: HighRiskClass::DestructiveMutation,
        action_summary: "ACP permission request".into(),
        execution_binding_hash: "binding-gate2-acp".into(),
        policy_epoch: 0,
        workflow_session_id: None,
        agent_task_id: Some(task_post.clone()),
        agent_task_attempt_id: Some(started_post.attempt.attempt_id.clone()),
        control_plan_id: None,
        expires_at,
    };
    let disconnected = db
        .create_acp_permission_approval(&new_acp(1_060), &binding, 60, None, 1_000)
        .unwrap();
    let disconnected_id = disconnected.record.approval_id;
    assert!(db
        .expire_control_plane_acp_approval_for_session_loss(&disconnected_id, 1_001)
        .unwrap());
    let late_decision = db
        .decide_acp_permission_approval(
            &disconnected_id,
            true,
            "local_operator:1",
            "local_operator_session",
            "desktop_local",
            None,
            None,
            1_002,
        )
        .unwrap();
    assert!(
        late_decision.is_err(),
        "late approve after disconnect must fail closed"
    );

    let timed_out = db
        .create_acp_permission_approval(&new_acp(2_060), &binding, 60, None, 2_000)
        .unwrap();
    let timed_out_id = timed_out.record.approval_id;
    let late_after_timeout = db
        .decide_acp_permission_approval(
            &timed_out_id,
            true,
            "local_operator:1",
            "local_operator_session",
            "desktop_local",
            None,
            None,
            2_061,
        )
        .unwrap();
    assert!(
        late_after_timeout.is_err(),
        "late approve after timeout must fail closed"
    );
}

#[test]
fn gate3_worker_crash_preserves_evidence_and_never_transfers_assignee() {
    let (_tmp, db, path) = open_db();
    let owner = principal("gate3");
    let project = "agent:redteam:webcodex";
    let (task_id, agent_id) = create_task_with_project(&db, &owner, "gate3", Some(project));
    let started = db
        .start_agent_task_attempt(&owner, &task_id, &agent_id, "gate3-start")
        .unwrap();
    let attempt_id = started.attempt.attempt_id.clone();
    let intent = coding_intent("gate3");
    db.prepare_agent_task_coding_run(
        &owner,
        project,
        &task_id,
        &attempt_id,
        &agent_id,
        &started.attempt_fence,
        started.attempt.attempt_controller_generation,
        &intent,
    )
    .unwrap();
    let claim = db
        .claim_agent_task_coding_run_dispatch(
            &owner,
            &task_id,
            &attempt_id,
            &agent_id,
            &started.attempt_fence,
            started.attempt.attempt_controller_generation,
            &intent.binding_intent_fingerprint,
        )
        .unwrap();
    assert!(claim.may_dispatch);
    let budget = db
        .create_budget(
            &NewTaskBudget {
                scope_kind: BudgetScopeKind::Task,
                scope_id: task_id.clone(),
                attempt_id: Some(attempt_id.clone()),
                max_concurrent_workers: 1,
                max_wall_time_secs: Some(600),
                max_tool_calls: Some(100),
                max_artifact_bytes: Some(10_000_000),
                max_tokens_total: Some(1_000_000),
                max_cost_usd_micros: Some(5_000_000),
                soft_warn_pct: 80,
                exhaustion_action: BudgetExhaustionAction::AwaitApproval,
                currency: "USD".into(),
            },
            1_000,
        )
        .unwrap();
    let watermark = db
        .record_acp_run_usage_watermark(
            &budget.budget_id,
            &AcpRunUsageSample {
                run_id: &intent.run_id,
                peak_context_tokens: 500,
                cumulative_tokens: Some(500),
                cost_usd_micros: 1_234_567,
                currency: "USD",
                cumulative_token_usage_v1: true,
            },
            1_100,
        )
        .unwrap();
    assert_eq!(watermark.used_cost_usd_micros, 1_234_567);
    db.record_control_transition(
        &NewControlTransition {
            task_id: task_id.clone(),
            attempt_id: Some(attempt_id.clone()),
            attempt_fence: Some(started.attempt_fence.clone()),
            from_state: Some("running".into()),
            to_state: "running".into(),
            input_whitelist_hash: None,
            current_phase: Some("cancel_requested".into()),
            job_refs_json: None,
            evidence_id: None,
            approval_id: None,
            budget_snapshot_json: None,
            failure_class: Some("worker_crashed".into()),
            recovery_action: Some("observe".into()),
            actor: Some("redteam".into()),
        },
        1_200,
    )
    .unwrap();
    drop(db);

    let reopened = webcodex_store::Database::open(&path).unwrap();
    let detail = reopened.read_agent_task(&owner, &task_id).unwrap();
    let attempt = detail.summary.latest_attempt.clone().unwrap();
    assert_eq!(attempt.attempt_id, attempt_id);
    assert_eq!(attempt.assignee_agent_id, agent_id);
    assert_eq!(
        detail.summary.assignee_agent_id.as_deref(),
        Some(agent_id.as_str())
    );
    let transitions = reopened.list_control_transitions(&task_id, 16).unwrap();
    assert_eq!(transitions.len(), 1);
    assert_eq!(
        transitions[0].failure_class.as_deref(),
        Some("worker_crashed")
    );
    let loaded_budget = reopened.get_budget(&budget.budget_id).unwrap().unwrap();
    assert_eq!(loaded_budget.used_cost_usd_micros, 1_234_567);
    assert_eq!(loaded_budget.used_tokens_total, 500);
    let watermarks = reopened
        .list_budget_run_watermarks(&budget.budget_id)
        .unwrap();
    assert_eq!(watermarks.len(), 1);
    assert_eq!(watermarks[0].cost_usd_micros, 1_234_567);
    {
        let conn = reopened.conn_for_tests();
        let (run_id, count): (String, i64) = conn
            .query_row(
                "SELECT run_id, COUNT(*) FROM wc_agent_task_coding_runs WHERE attempt_id = ?1",
                [attempt_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(run_id, intent.run_id);
        assert_eq!(count, 1);
        conn.execute(
            "UPDATE wc_agent_task_attempts SET lease_expires_at_unix_ms = 1 WHERE attempt_id = ?1",
            [attempt_id.as_str()],
        )
        .unwrap();
    }
    let expired = reopened.read_agent_task(&owner, &task_id).unwrap();
    assert_eq!(
        expired.summary.latest_attempt.as_ref().unwrap().state,
        AgentTaskAttemptState::Expired
    );
    assert_eq!(
        expired.summary.assignee_agent_id.as_deref(),
        Some(agent_id.as_str())
    );
    let revive = reopened.complete_agent_task_attempt(
        &owner,
        &task_id,
        &attempt_id,
        &agent_id,
        &started.attempt_fence,
        started.attempt.attempt_controller_generation,
        AgentTaskState::Succeeded,
        None,
        None,
        "gate3-revive",
    );
    assert!(
        revive.is_err(),
        "expired attempt must never succeed or revive"
    );
    let after = reopened.read_agent_task(&owner, &task_id).unwrap();
    assert_eq!(
        after.summary.latest_attempt.as_ref().unwrap().state,
        AgentTaskAttemptState::Expired
    );
    assert_eq!(
        after.summary.assignee_agent_id.as_deref(),
        Some(agent_id.as_str())
    );
}

#[test]
fn gate4_multi_agent_isolation_leases_whitelist_diff_and_verification_guard() {
    use crate::control_plane::task_coordinator::{
        ensure_input_whitelist_disjoint, verify_diff_scope,
    };

    let (_tmp, db, _path) = open_db();
    let first = db
        .create_worktree_lease(&lease_fixture("task-1", "attempt-1"), 10)
        .unwrap();
    db.transition_worktree_lease(&first.lease_id, WorktreeLeaseState::Active, 11)
        .unwrap();

    let mut dup_project = lease_fixture("task-2", "attempt-2");
    dup_project.worktree_project_id = first.worktree_project_id.clone();
    let err = db.create_worktree_lease(&dup_project, 12).unwrap_err();
    assert!(error_text(err).contains("worktree_lease_conflict"));

    let mut dup_root = lease_fixture("task-3", "attempt-3");
    dup_root.worktree_root_fingerprint = first.worktree_root_fingerprint.clone();
    let err = db.create_worktree_lease(&dup_root, 13).unwrap_err();
    assert!(error_text(err).contains("worktree_lease_conflict"));

    let dup_task = lease_fixture("task-1", "attempt-4");
    let err = db.create_worktree_lease(&dup_task, 14).unwrap_err();
    assert!(error_text(err).contains("worktree_lease_conflict"));

    let dup_attempt = lease_fixture("task-5", "attempt-1");
    let err = db.create_worktree_lease(&dup_attempt, 15).unwrap_err();
    assert!(error_text(err).contains("worktree_lease_conflict"));

    let overlap_left = vec!["src/**".to_string(), "docs/plan.md".to_string()];
    let overlap_right = vec!["src/lib.rs".to_string()];
    assert!(webcodex_store::ensure_write_scopes_disjoint(&overlap_left, &overlap_right).is_err());
    assert!(ensure_input_whitelist_disjoint(&overlap_left, &overlap_right).is_err());
    let disjoint_right = vec!["tests/**".to_string()];
    assert!(webcodex_store::ensure_write_scopes_disjoint(&overlap_left, &disjoint_right).is_ok());
    assert!(ensure_input_whitelist_disjoint(&overlap_left, &disjoint_right).is_ok());

    let whitelist = vec!["src/**".to_string(), "docs/plan.md".to_string()];
    verify_diff_scope(&whitelist, &["src/lib.rs".into(), "docs/plan.md".into()]).unwrap();
    let err = verify_diff_scope(&whitelist, &["tests/outside.rs".into()]).unwrap_err();
    assert!(error_text(err).contains("diff_scope_outside_whitelist"));
    let err = verify_diff_scope(&whitelist, &["../outside.rs".into()]).unwrap_err();
    assert!(error_text(err).contains("diff_scope_outside_whitelist"));

    let owner = principal("gate4");
    let (task_id, agent_id) = create_task(&db, &owner, "gate4-verification");
    db.conn_for_tests()
        .execute(
            "UPDATE wc_agent_tasks SET verification_required = 1 WHERE task_id = ?1",
            [task_id.as_str()],
        )
        .unwrap();
    let started = db
        .start_agent_task_attempt(&owner, &task_id, &agent_id, "gate4-start")
        .unwrap();
    let err = db
        .complete_agent_task_attempt(
            &owner,
            &task_id,
            &started.attempt.attempt_id,
            &agent_id,
            &started.attempt_fence,
            started.attempt.attempt_controller_generation,
            AgentTaskState::Succeeded,
            None,
            None,
            "gate4-complete-without-evidence",
        )
        .unwrap_err();
    let err_text = error_text(err);
    assert!(
        err_text.contains("verification_required_unmet")
            || err_text.contains("verification_required"),
        "owning assignee must fail closed without verification evidence"
    );
    let detail = db.read_agent_task(&owner, &task_id).unwrap();
    assert_eq!(
        detail.summary.latest_attempt.as_ref().unwrap().state,
        AgentTaskAttemptState::Active
    );
}

#[test]
fn gate5_verification_triggers_approvals_budgets_idempotency_and_tool_catalog() {
    use super::super::control_plane::is_model_visible_approval_decision_tool;
    use super::super::tool_definition::known_tool_names;

    let (_tmp, db, _path) = open_db();
    let owner = principal("gate5");

    // Exact decimal USD parsing.
    assert_eq!(parse_usd_micros_exact("0", "USD").unwrap(), 0);
    assert_eq!(parse_usd_micros_exact("1.25", "USD").unwrap(), 1_250_000);
    assert_eq!(parse_usd_micros_exact("0.000001", "USD").unwrap(), 1);
    assert_eq!(
        parse_usd_micros_exact("1.25", "EUR").unwrap_err(),
        UsdMicrosParseError::UnsupportedCurrency
    );
    assert_eq!(
        parse_usd_micros_exact("1e3", "USD").unwrap_err(),
        UsdMicrosParseError::MalformedAmount
    );
    assert_eq!(
        parse_usd_micros_exact("0.0000001", "USD").unwrap_err(),
        UsdMicrosParseError::TooManyFractionalDigits
    );
    assert_eq!(
        parse_usd_micros_exact("18446744073709.551616", "USD").unwrap_err(),
        UsdMicrosParseError::Overflow
    );

    // Budget telemetry fail-closed and exact micro-USD watermark accounting.
    let (task_id, agent_id) = create_task(&db, &owner, "gate5");
    let started = db
        .start_agent_task_attempt(&owner, &task_id, &agent_id, "gate5-start")
        .unwrap();
    let budget = db
        .create_budget(
            &NewTaskBudget {
                scope_kind: BudgetScopeKind::Task,
                scope_id: task_id.clone(),
                attempt_id: Some(started.attempt.attempt_id.clone()),
                max_concurrent_workers: 1,
                max_wall_time_secs: Some(600),
                max_tool_calls: Some(100),
                max_artifact_bytes: Some(10_000_000),
                max_tokens_total: Some(1_000),
                max_cost_usd_micros: Some(1_000_000),
                soft_warn_pct: 80,
                exhaustion_action: BudgetExhaustionAction::AwaitApproval,
                currency: "USD".into(),
            },
            1_000,
        )
        .unwrap();
    let unsupported = db
        .record_acp_run_usage_watermark(
            &budget.budget_id,
            &AcpRunUsageSample {
                run_id: "run-gate5-unsupported",
                peak_context_tokens: 100,
                cumulative_tokens: None,
                cost_usd_micros: 100_000,
                currency: "USD",
                cumulative_token_usage_v1: false,
            },
            1_100,
        )
        .unwrap_err();
    assert!(error_text(unsupported).contains("budget_telemetry_unsupported"));
    let supported = db
        .record_acp_run_usage_watermark(
            &budget.budget_id,
            &AcpRunUsageSample {
                run_id: "run-gate5-supported",
                peak_context_tokens: 600,
                cumulative_tokens: Some(600),
                cost_usd_micros: 100_000,
                currency: "USD",
                cumulative_token_usage_v1: true,
            },
            1_200,
        )
        .unwrap();
    assert_eq!(supported.used_tokens_total, 600);
    assert_eq!(supported.used_cost_usd_micros, 100_000);

    // Control-plane idempotency payload conflict fails closed.
    let first = db
        .run_control_plane_idempotent_operation(
            &owner.digest,
            "submit_control_plan",
            "gate5-key",
            &serde_json::json!({"goal_id": "g1", "steps": ["s1"]}),
            1_300,
            |_tx| {
                Ok(ControlPlaneIdempotentResponse {
                    resource_id: "wc_plan_idem_1".into(),
                    response_json: "{\"ok\":true}".into(),
                })
            },
        )
        .unwrap();
    assert!(!first.replayed);
    let replay = db
        .run_control_plane_idempotent_operation(
            &owner.digest,
            "submit_control_plan",
            "gate5-key",
            &serde_json::json!({"goal_id": "g1", "steps": ["s1"]}),
            1_301,
            |_tx| panic!("replay must not execute closure"),
        )
        .unwrap();
    assert!(replay.replayed);
    let conflict = db
        .run_control_plane_idempotent_operation(
            &owner.digest,
            "submit_control_plan",
            "gate5-key",
            &serde_json::json!({"goal_id": "g1", "steps": ["other"]}),
            1_302,
            |_tx| panic!("conflict must not execute closure"),
        )
        .unwrap_err();
    assert!(error_text(conflict).contains("idempotency_key_conflict"));

    // Verification evidence immutability triggers on the real table.
    let evidence = db
        .record_verification_evidence(
            &evidence_for(
                &task_id,
                &started.attempt.attempt_id,
                &started.attempt_fence,
                None,
                ReviewerVerdict::None,
            ),
            2_000,
        )
        .unwrap();
    let evidence_id = evidence.evidence_id.clone();
    let self_review = db
        .record_verification_evidence(
            &evidence_for(
                &task_id,
                &started.attempt.attempt_id,
                &started.attempt_fence,
                Some(agent_id.clone()),
                ReviewerVerdict::Approved,
            ),
            2_001,
        )
        .unwrap_err();
    assert!(error_text(self_review).contains("verification_self_review_forbidden"));
    {
        let conn = db.conn_for_tests();
        let err = conn
            .execute(
                "UPDATE wc_task_verification_evidence SET verdict = 'failed' WHERE evidence_id = ?1",
                [evidence_id.as_str()],
            )
            .unwrap_err();
        assert!(error_text(err).contains("verification_evidence_immutable"));
    }
    {
        let conn = db.conn_for_tests();
        conn.execute(
            "UPDATE wc_agent_tasks SET verification_evidence_id = ?2 WHERE task_id = ?1",
            [task_id.as_str(), evidence_id.as_str()],
        )
        .unwrap();
        let err = conn
            .execute(
                "DELETE FROM wc_task_verification_evidence WHERE evidence_id = ?1",
                [evidence_id.as_str()],
            )
            .unwrap_err();
        assert!(error_text(err).contains("verification_evidence_referenced"));
    }
    let second_evidence = db
        .record_verification_evidence(
            &evidence_for(
                &task_id,
                &started.attempt.attempt_id,
                &started.attempt_fence,
                None,
                ReviewerVerdict::None,
            ),
            2_002,
        )
        .unwrap();
    let insert_or_replace = "INSERT OR REPLACE INTO wc_task_verification_evidence \
        (evidence_id, task_id, attempt_id, attempt_fence, runner_id, snapshot_algorithm, \
         completeness, ignored_policy, pre_head_sha, post_head_sha, pre_tree_snapshot_sha256, \
         post_tree_snapshot_sha256, verdict, reviewer_verdict, created_at_unix_ms) \
        VALUES (?1, ?2, ?3, ?4, 'runner-1', 'wc-verify-tree-v1', 'complete', \
         'exclude_build_caches_only', ?5, ?5, ?6, ?6, 'failed', 'none', 999)";
    {
        let conn = db.conn_for_tests();
        conn.pragma_update(None, "recursive_triggers", "OFF")
            .unwrap();
        let err = conn
            .execute(
                insert_or_replace,
                [
                    second_evidence.evidence_id.as_str(),
                    task_id.as_str(),
                    started.attempt.attempt_id.as_str(),
                    started.attempt_fence.as_str(),
                    "c".repeat(40).as_str(),
                    "d".repeat(64).as_str(),
                ],
            )
            .unwrap_err();
        assert!(error_text(err).contains("verification_evidence_immutable"));
        conn.pragma_update(None, "recursive_triggers", "ON")
            .unwrap();
    }
    {
        let conn = db.conn_for_tests();
        conn.pragma_update(None, "recursive_triggers", "OFF")
            .unwrap();
        let err = conn
            .execute(
                insert_or_replace,
                [
                    evidence_id.as_str(),
                    task_id.as_str(),
                    started.attempt.attempt_id.as_str(),
                    started.attempt_fence.as_str(),
                    "c".repeat(40).as_str(),
                    "d".repeat(64).as_str(),
                ],
            )
            .unwrap_err();
        assert!(error_text(err).contains("verification_evidence_immutable"));
        conn.pragma_update(None, "recursive_triggers", "ON")
            .unwrap();
    }
    assert_eq!(
        db.get_verification_evidence(&evidence_id)
            .unwrap()
            .unwrap()
            .verdict,
        VerificationVerdict::Passed
    );

    // Non-tool-gate plan approval refuses execution consumption.
    let goal = db
        .create_goal(
            &owner,
            NewGoal {
                title: "redteam plan goal".into(),
                objective: "approval origin".into(),
                controller_agent_id: Some(agent_id.clone()),
                completion_conditions: vec!["verified".into()],
                steps: vec![NewGoalStep {
                    id: "s1".into(),
                    title: "s1".into(),
                }],
                idempotency_key: "gate5-plan-goal".into(),
            },
        )
        .unwrap();
    let goal_id = goal.goal.summary.goal_id.clone();
    let goal_revision = goal.goal.summary.revision;
    let plan = db
        .submit_control_plan(
            &owner,
            &NewControlPlan {
                goal_id: goal_id.clone(),
                goal_revision,
                spec: plan_spec(&["s1"]),
            },
            ControlPlanApprovalStatus::Planned,
            3_000,
        )
        .unwrap();
    let stored = db
        .request_control_plan_approval(&owner, &plan.plan_id, 3_600, 3_001)
        .unwrap();
    let plan_approval_id = stored.record.approval_id.clone();
    let decided = db
        .decide_plan_approval(
            &plan_approval_id,
            true,
            "local_operator:1",
            "local_operator_session",
            "desktop_local",
            None,
            None,
            3_002,
        )
        .unwrap()
        .unwrap();
    assert_eq!(decided.record.approval_id, plan_approval_id);
    let consumed = db
        .consume_approved_execution(&plan_approval_id, "any-binding", "any-requester", 3_003)
        .unwrap_err();
    assert!(matches!(consumed, ApprovalConsumeError::OriginNotToolGate));

    // Store-level LocalOperatorSession enforcement on both decide and revoke.
    let pending = db
        .create_or_reuse_pending_approval(
            &NewPendingApproval {
                requester_principal: "requester-gate5".into(),
                project: None,
                tool_name: "run_shell".into(),
                risk_class: HighRiskClass::DestructiveMutation,
                action_summary: "redteam approval".into(),
                execution_binding_hash: "binding-gate5".into(),
                policy_epoch: 0,
                workflow_session_id: None,
                ttl_secs: Some(600),
            },
            4_000,
        )
        .unwrap();
    let approval_id = pending.approval_id;
    for kind in ["model_pat", "admin_pat", "admin_session"] {
        let decision = db
            .decide_approval(
                &approval_id,
                true,
                "operator",
                kind,
                "desktop_local",
                Some("127.0.0.1"),
                None,
                4_001,
            )
            .unwrap();
        assert!(
            matches!(decision, Err(ApprovalStoreError::OperatorAuthorityRequired)),
            "{kind}"
        );
        let revocation = db
            .revoke_approval(
                &approval_id,
                "operator",
                kind,
                "desktop_local",
                Some("127.0.0.1"),
                "denied",
                4_002,
            )
            .unwrap();
        assert!(
            matches!(
                revocation,
                Err(ApprovalStoreError::OperatorAuthorityRequired)
            ),
            "{kind}"
        );
    }
    let revoked = db
        .revoke_approval(
            &approval_id,
            "local_operator:1",
            "local_operator_session",
            "desktop_local",
            Some("127.0.0.1"),
            "operator revoked",
            4_003,
        )
        .unwrap()
        .unwrap();
    assert_eq!(revoked.approval_id, approval_id);

    // Draft/Planned plan tasks cannot start attempts.
    for (label, status) in [
        ("draft", ControlPlanApprovalStatus::Draft),
        ("planned", ControlPlanApprovalStatus::Planned),
    ] {
        let (task_label, agent_label) = create_task(&db, &owner, &format!("gate5-{label}"));
        let plan_goal = db
            .create_goal(
                &owner,
                NewGoal {
                    title: format!("gate5-plan-{label}"),
                    objective: "gate5 plan".into(),
                    controller_agent_id: Some(agent_label.clone()),
                    completion_conditions: vec!["done".into()],
                    steps: vec![NewGoalStep {
                        id: "s1".into(),
                        title: "s1".into(),
                    }],
                    idempotency_key: format!("gate5-plan-goal-{label}"),
                },
            )
            .unwrap();
        let plan_goal_id = plan_goal.goal.summary.goal_id.clone();
        let plan_goal_revision = plan_goal.goal.summary.revision;
        let plan = db
            .submit_control_plan(
                &owner,
                &NewControlPlan {
                    goal_id: plan_goal_id,
                    goal_revision: plan_goal_revision,
                    spec: plan_spec(&["s1"]),
                },
                status,
                5_000,
            )
            .unwrap();
        db.conn_for_tests()
            .execute(
                "UPDATE wc_agent_tasks SET plan_id = ?2 WHERE task_id = ?1",
                [task_label.as_str(), plan.plan_id.as_str()],
            )
            .unwrap();
        assert!(db
            .start_agent_task_attempt(&owner, &task_label, &agent_label, &format!("start-{label}"),)
            .is_err());
        assert!(db
            .list_agent_task_attempts(&owner, &task_label, 8)
            .unwrap()
            .is_empty());
    }

    // No model-visible approval decision tool exists in the canonical catalog.
    for name in known_tool_names() {
        assert!(
            !is_model_visible_approval_decision_tool(&name),
            "unexpected model-visible approval decision tool: {name}"
        );
    }
}

#[test]
fn gate2_post_fence_delivery_unknown_endpoint_wake_never_replays() {
    let (_tmp, db, _path) = open_db();
    let owner = principal("gate2-endpoint-wake");
    let sender = db
        .create_agent_identity(
            &owner,
            NewAgentIdentity {
                handle: "gate2-wake-sender".into(),
                display_name: "Sender".into(),
                description: "redteam".into(),
                specialty_labels: vec!["runtime-v2".into()],
                idempotency_key: "gate2-wake-sender".into(),
            },
        )
        .unwrap()
        .agent
        .agent_id;
    let receiver = db
        .create_agent_identity(
            &owner,
            NewAgentIdentity {
                handle: "gate2-wake-receiver".into(),
                display_name: "Receiver".into(),
                description: "redteam".into(),
                specialty_labels: vec!["runtime-v2".into()],
                idempotency_key: "gate2-wake-receiver".into(),
            },
        )
        .unwrap()
        .agent
        .agent_id;
    let conversation_id = db
        .create_conversation(
            &owner,
            NewConversation {
                title: Some("gate2 endpoint wake".into()),
                agent_ids: vec![sender, receiver.clone()],
                idempotency_key: "gate2-wake-conversation".into(),
            },
        )
        .unwrap()
        .conversation
        .conversation
        .conversation_id;
    db.post_conversation_message(
        &owner,
        NewConversationMessage {
            conversation_id,
            body: "endpoint wake".into(),
            author_agent_id: None,
            endpoint_id: None,
            expected_controller_generation: None,
            recipient_agent_ids: Some(vec![receiver.clone()]),
            reply_to: None,
            idempotency_key: Some("gate2-wake-message".into()),
            wake_reply_id: None,
            reply_operation_index: None,
        },
    )
    .unwrap();
    let endpoint = db
        .attach_agent_endpoint(
            &owner,
            NewAgentEndpoint {
                agent_id: receiver.clone(),
                host: "ChatGPT".into(),
                client_attachment_id: Some("attachment-gate2-wake".into()),
                wake_capable: true,
                idempotency_key: "gate2-wake-endpoint".into(),
            },
        )
        .unwrap()
        .endpoint;
    let claim = db
        .claim_next_agent_wake(
            &owner,
            &receiver,
            &endpoint.endpoint_id,
            endpoint.controller_generation,
            "mcp_app",
        )
        .unwrap()
        .unwrap();
    let wake_id = claim.wake.wake_id.clone();
    db.prepare_agent_wake_dispatch(
        &owner,
        &receiver,
        &endpoint.endpoint_id,
        endpoint.controller_generation,
        &wake_id,
        &claim.attempt.attempt_id,
        &claim.claim_fence,
        &claim.consume_token,
    )
    .unwrap();
    let delivered_unknown = db
        .mark_agent_wake_delivery_unknown(
            &owner,
            &receiver,
            &endpoint.endpoint_id,
            endpoint.controller_generation,
            &wake_id,
            &claim.attempt.attempt_id,
            &claim.claim_fence,
        )
        .unwrap();
    assert_eq!(delivered_unknown.wake_id, wake_id);
    assert_eq!(format!("{:?}", delivered_unknown.state), "DeliveryUnknown");
    assert_eq!(
        db.agent_wake(&wake_id).unwrap().unwrap().state,
        delivered_unknown.state
    );
    assert_eq!(db.agent_wake_attempts(&wake_id).unwrap().len(), 1);
    // A delivery_unknown endpoint wake must never be auto-replayed after expiry.
    assert!(db
        .claim_next_agent_wake(
            &owner,
            &receiver,
            &endpoint.endpoint_id,
            endpoint.controller_generation,
            "mcp_app",
        )
        .unwrap()
        .is_none());
}
