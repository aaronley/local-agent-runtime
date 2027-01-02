use super::*;
use crate::control_plane::{ControlPlaneConfig, ControlPlaneEvent, ControlPlaneRuntime};
use crate::tool_runtime::console_communication_principal;
use webcodex_core::authority::SCOPE_COMMUNICATION_READ;
use webcodex_core::control_plane::ControlPlaneTaskState;

fn runtime_with_control_plane(
    capacity: usize,
) -> (
    tempfile::TempDir,
    Arc<crate::Database>,
    Arc<ToolRuntime>,
    Arc<ControlPlaneRuntime>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::Database::open(&tmp.path().join("control-plane-console.db")).unwrap());
    let mut config = ControlPlaneConfig::default();
    config.scheduler_enabled = false;
    config.event_capacity = capacity;
    let cp = ControlPlaneRuntime::new(db.clone(), config);
    let runtime = Arc::new(
        ToolRuntime::new(
            Arc::new(crate::RunnerRegistry::default()),
            Arc::new(RuntimeInfo::default()),
        )
        .with_window_activity_database(db.clone())
        .with_communication_database(db.clone())
        .with_control_plane_runtime(cp.clone()),
    );
    (tmp, db, runtime, cp)
}

fn direct_service(runtime: Arc<ToolRuntime>, auth: AuthContext) -> Service {
    let router = Router::new()
        .hoop(affix_state::inject(runtime))
        .hoop(affix_state::inject(auth))
        .push(Router::with_path("api").push(routes()));
    Service::new(router)
}

async fn seed_goal_and_task(
    runtime: &ToolRuntime,
    auth: &AuthContext,
    train: &str,
) -> (String, String) {
    let project = format!("agent:{train}:webcodex");
    register_project(
        runtime,
        train,
        "webcodex",
        &format!("/private/{train}"),
        Some(auth),
    )
    .await;
    let agent = runtime.create_agent_identity(
        Some(auth),
        webcodex_tool_contracts::CreateAgentIdentityInput {
            handle: format!("{train}-controller"),
            display_name: "Controller".into(),
            description: None,
            specialty_labels: vec!["runtime-v2".into()],
            idempotency_key: format!("{train}-agent"),
        },
    );
    assert!(agent.success, "{:?}", agent.output);
    let agent_id = agent.output["agent"]["agent_id"]
        .as_str()
        .unwrap()
        .to_string();
    let goal = runtime.create_goal_with_plan(
        Some(auth),
        NewGoal {
            title: format!("goal {train}"),
            objective: "control-plane console test".into(),
            controller_agent_id: Some(agent_id.clone()),
            completion_conditions: vec!["done".into()],
            steps: vec![NewGoalStep {
                id: "step".into(),
                title: "step".into(),
            }],
            idempotency_key: format!("{train}-goal"),
        },
    );
    assert!(goal.success, "{:?}", goal.output);
    let goal_id = goal.output["goal"]["summary"]["goal_id"]
        .as_str()
        .unwrap()
        .to_string();
    let task = runtime.create_agent_task(
        Some(auth),
        format!("task {train}"),
        "console task".into(),
        Some(agent_id),
        None,
        None,
        Some(project),
        format!("{train}-task"),
    );
    assert!(task.success, "{:?}", task.output);
    let task_id = task.output["task"]["summary"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    (goal_id, task_id)
}

#[tokio::test]
async fn control_plane_rest_is_principal_scoped_read_only_and_scrubbed() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    let owner_a = crate::auth::shared_key_context("console-owner-a");
    let owner_b = crate::auth::shared_key_context("console-owner-b");
    let (goal_a, task_a) = seed_goal_and_task(&runtime, &owner_a, "alpha").await;
    let (_goal_b, task_b) = seed_goal_and_task(&runtime, &owner_b, "beta").await;

    let service_a = direct_service(runtime.clone(), owner_a.clone());
    let mut response =
        TestClient::get("http://localhost/api/runtime-console/control-plane/overview")
            .send(&service_a)
            .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let body = response.take_json::<Value>().await.unwrap();
    assert_eq!(body["principal_scoped"], serde_json::json!(true));
    assert_eq!(body["read_only"], serde_json::json!(true));
    let serialized = body.to_string();
    assert!(serialized.contains(&task_a));
    assert!(!serialized.contains(&task_b));

    let service_b = direct_service(runtime.clone(), owner_b.clone());
    let response = TestClient::get(format!(
        "http://localhost/api/runtime-console/control-plane/goals/{goal_a}"
    ))
    .send(&service_b)
    .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::NOT_FOUND);
    let response = TestClient::get(format!(
        "http://localhost/api/runtime-console/control-plane/tasks/{task_a}"
    ))
    .send(&service_b)
    .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::NOT_FOUND);

    let mut own_task = TestClient::get(format!(
        "http://localhost/api/runtime-console/control-plane/tasks/{task_a}"
    ))
    .send(&service_a)
    .await;
    assert_eq!(own_task.status_code.unwrap(), StatusCode::OK);
    let own_task_json = own_task.take_json::<Value>().await.unwrap();
    assert_eq!(own_task_json["principal_scoped"], serde_json::json!(true));
    assert_eq!(own_task_json["read_only"], serde_json::json!(true));
    assert!(own_task_json["attempts"].is_array());

    let mut own_goal = TestClient::get(format!(
        "http://localhost/api/runtime-console/control-plane/goals/{goal_a}"
    ))
    .send(&service_a)
    .await;
    assert_eq!(own_goal.status_code.unwrap(), StatusCode::OK);
    let own_goal_json = own_goal.take_json::<Value>().await.unwrap();
    assert_eq!(own_goal_json["read_only"], serde_json::json!(true));
    assert!(own_goal_json["task_dag"]["nodes"].is_array());

    // A decision mutation route must never exist on the Runtime Console surface.
    let mutation = TestClient::post(format!(
        "http://localhost/api/runtime-console/control-plane/tasks/{task_b}/approve"
    ))
    .send(&service_a)
    .await;
    assert_ne!(mutation.status_code.unwrap(), StatusCode::OK);

    // Event emission requires an owner match and is scrubbed before egress.
    let principal_a = console_communication_principal(&owner_a).unwrap();
    cp.emit_event(ControlPlaneEvent::TaskStateChanged {
        task_id: "ghp_1234567890abcdefghijklmnopqrstuvwxyz".into(),
        state: ControlPlaneTaskState::Running,
        owner_principal_kind: principal_a.kind.clone(),
        owner_principal_digest: principal_a.digest.clone(),
    });
    cp.shutdown();
    let mut events = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header("last-event-id", "0", true)
        .send(&service_a)
        .await;
    assert_eq!(events.status_code.unwrap(), StatusCode::OK);
    let stream_text = events.take_string().await.unwrap();
    assert!(stream_text.contains("event: task_state_changed"));
    assert!(!stream_text.contains("ghp_"));
    assert!(stream_text.contains("[redacted:egress:"));
}

#[tokio::test]
async fn sse_rejects_url_query_credentials_and_accepts_header_or_cookie_auth() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    let owner = test_bootstrap_auth();
    let principal = console_communication_principal(&owner).unwrap();
    cp.emit_event(ControlPlaneEvent::TaskStateChanged {
        task_id: "wc_task_a".into(),
        state: ControlPlaneTaskState::Queued,
        owner_principal_kind: principal.kind.clone(),
        owner_principal_digest: principal.digest.clone(),
    });
    cp.emit_event(ControlPlaneEvent::TaskStateChanged {
        task_id: "wc_task_b_other_principal".into(),
        state: ControlPlaneTaskState::Queued,
        owner_principal_kind: "shared-key".into(),
        owner_principal_digest: "wc_principal_other".into(),
    });
    cp.shutdown();
    let (_tmp2, service) = hosted_service(runtime.clone());

    for query in ["token=leak", "api_key=leak", "access_token=leak"] {
        let mut response = TestClient::get(format!(
            "http://localhost/api/runtime-console/events?{query}"
        ))
        .add_header("authorization", "Bearer console-bootstrap-test", true)
        .send(&service)
        .await;
        assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
        let text = response.take_string().await.unwrap();
        assert!(text.contains("reject") || text.contains("query"));
    }

    let mut header_auth = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header("authorization", "Bearer console-bootstrap-test", true)
        .add_header("last-event-id", "0", true)
        .send(&service)
        .await;
    assert_eq!(header_auth.status_code.unwrap(), StatusCode::OK);
    let text = header_auth.take_string().await.unwrap();
    assert!(text.contains("wc_task_a"), "header stream: {text:?}");
    assert!(!text.contains("wc_task_b_other_principal"));

    let mut cookie_auth = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header(
            "cookie",
            "webcodex_runtime_console_session=console-bootstrap-test",
            true,
        )
        .add_header("last-event-id", "0", true)
        .send(&service)
        .await;
    assert_eq!(cookie_auth.status_code.unwrap(), StatusCode::OK);
    let cookie_text = cookie_auth.take_string().await.unwrap();
    assert!(
        cookie_text.contains("wc_task_a"),
        "cookie stream: {cookie_text:?}"
    );
    assert!(!cookie_text.contains("wc_task_b_other_principal"));
}

#[tokio::test]
async fn sse_emits_lagged_notice_when_ring_buffer_evicts_cursor() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    let owner = test_bootstrap_auth();
    let principal = console_communication_principal(&owner).unwrap();
    for index in 0..20 {
        cp.emit_event(ControlPlaneEvent::TaskStateChanged {
            task_id: format!("wc_task_lag_{index}"),
            state: ControlPlaneTaskState::Running,
            owner_principal_kind: principal.kind.clone(),
            owner_principal_digest: principal.digest.clone(),
        });
    }
    cp.shutdown();
    let (_tmp2, service) = hosted_service(runtime);
    let mut response = TestClient::get("http://localhost/api/runtime-console/events?cursor=1")
        .add_header("authorization", "Bearer console-bootstrap-test", true)
        .send(&service)
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let text = response.take_string().await.unwrap();
    assert!(text.contains("event: lagged"), "{text}");
    assert!(text.contains("cursor_expired_or_slow_consumer"));
    assert!(text.contains("wc_task_lag_19"), "lag stream: {text:?}");
    assert!(!text.contains("wc_task_lag_0\""));
}

#[tokio::test]
async fn control_plane_sse_authority_scope_is_enforced() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    cp.shutdown();
    let limited = scoped_oauth(&[SCOPE_COMMUNICATION_READ]);
    let service = direct_service(runtime.clone(), limited);
    let response = TestClient::get("http://localhost/api/runtime-console/events")
        .send(&service)
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);

    let read_only = scoped_oauth(&[]);
    let service = direct_service(runtime, read_only);
    let denied = TestClient::get("http://localhost/api/runtime-console/events")
        .send(&service)
        .await;
    assert_eq!(denied.status_code.unwrap(), StatusCode::FORBIDDEN);
}

fn unique_read_auth(tag: &str) -> AuthContext {
    let mut auth = scoped_oauth(&[SCOPE_COMMUNICATION_READ]);
    auth.user_id = Some(format!("runtime-console-{tag}"));
    auth.username = Some(format!("runtime-console-{tag}"));
    auth
}

#[tokio::test]
async fn sse_live_broadcast_delivers_events_without_pre_shutdown() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    let owner = unique_read_auth("live-broadcast");
    let principal = console_communication_principal(&owner).unwrap();
    let kind = principal.kind.clone();
    let digest = principal.digest.clone();
    let service = direct_service(runtime.clone(), owner);
    let request = TestClient::get("http://localhost/api/runtime-console/events").send(&service);
    let emit_cp = cp.clone();
    let emit = async move {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        emit_cp.emit_event(ControlPlaneEvent::TaskStateChanged {
            task_id: "wc_task_live_broadcast".into(),
            state: ControlPlaneTaskState::Running,
            owner_principal_kind: kind,
            owner_principal_digest: digest,
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        emit_cp.shutdown();
    };
    let (mut response, ()) = tokio::join!(request, emit);
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let text = response.take_string().await.unwrap();
    assert!(
        text.contains("wc_task_live_broadcast"),
        "live SSE missing event: {text:?}"
    );
}

#[tokio::test]
async fn sse_concurrent_stream_cap_returns_503_and_releases_permit_on_disconnect() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    let owner = unique_read_auth("stream-cap");
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let task_runtime = runtime.clone();
        let task_auth = owner.clone();
        tasks.push(tokio::spawn(async move {
            let service = direct_service(task_runtime, task_auth);
            let response = TestClient::get("http://localhost/api/runtime-console/events")
                .send(&service)
                .await;
            response.status_code
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let fifth_service = direct_service(runtime.clone(), owner.clone());
    let fifth_result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut response = TestClient::get("http://localhost/api/runtime-console/events")
            .send(&fifth_service)
            .await;
        let status = response.status_code;
        let body = response.take_string().await.unwrap_or_default();
        (status, body)
    })
    .await;
    cp.shutdown();
    for task in tasks {
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .expect("stream task timeout")
            .expect("stream task join");
        assert_eq!(status.unwrap(), StatusCode::OK);
    }
    let (fifth_status, fifth_body) = fifth_result.expect("fifth stream should fail fast with 503");
    assert_eq!(fifth_status.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fifth_body.contains("Too many concurrent"), "{fifth_body}");

    let after_service = direct_service(runtime, owner);
    let after_status = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let response = TestClient::get("http://localhost/api/runtime-console/events")
                .send(&after_service)
                .await;
            if response.status_code == Some(StatusCode::OK) {
                break StatusCode::OK;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("permit release timeout");
    assert_eq!(after_status, StatusCode::OK);
}

#[tokio::test]
async fn sse_future_cursor_emits_lagged_then_live_events() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    let owner = unique_read_auth("future-cursor");
    let principal = console_communication_principal(&owner).unwrap();
    let kind = principal.kind.clone();
    let digest = principal.digest.clone();
    let service = direct_service(runtime.clone(), owner);
    let request = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header("last-event-id", "999", true)
        .send(&service);
    let emit_cp = cp.clone();
    let emit = async move {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        emit_cp.emit_event(ControlPlaneEvent::TaskStateChanged {
            task_id: "wc_task_after_restart".into(),
            state: ControlPlaneTaskState::Queued,
            owner_principal_kind: kind,
            owner_principal_digest: digest,
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        emit_cp.shutdown();
    };
    let (mut response, ()) = tokio::join!(request, emit);
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let text = response.take_string().await.unwrap();
    assert!(text.contains("event: lagged"), "{text:?}");
    assert!(text.contains("wc_task_after_restart"), "{text:?}");
}

#[tokio::test]
async fn sse_goal_scoped_budget_topup_event_reaches_owner_only() {
    let (_tmp, db, runtime, cp) = runtime_with_control_plane(16);
    use webcodex_core::control_plane::{
        BudgetExhaustionAction, BudgetScopeKind, BudgetStatus, BudgetTopupOriginBinding,
    };
    use webcodex_core::security_plane::HighRiskClass;
    use webcodex_store::{NewGoal, NewGoalStep, NewOriginApproval, NewTaskBudget};

    let owner = unique_read_auth("goal-budget-owner");
    let foreign = unique_read_auth("goal-budget-foreign");
    let principal = console_communication_principal(&owner).unwrap();
    let agent_id = db
        .create_agent_identity(
            &principal,
            webcodex_store::NewAgentIdentity {
                handle: "goal-budget-agent".into(),
                display_name: "Goal Budget Agent".into(),
                description: String::new(),
                specialty_labels: Vec::new(),
                idempotency_key: "goal-budget-agent".into(),
            },
        )
        .unwrap()
        .agent
        .agent_id;
    let goal = db
        .create_goal(
            &principal,
            NewGoal {
                title: "goal budget topup".into(),
                objective: "owner SSE routing".into(),
                controller_agent_id: Some(agent_id),
                completion_conditions: vec!["done".into()],
                steps: vec![NewGoalStep {
                    id: "s1".into(),
                    title: "s1".into(),
                }],
                idempotency_key: "goal-budget-topup".into(),
            },
        )
        .unwrap();
    let goal_id = goal.goal.summary.goal_id;
    let budget = db
        .create_budget(
            &NewTaskBudget {
                scope_kind: BudgetScopeKind::Goal,
                scope_id: goal_id.clone(),
                attempt_id: None,
                max_concurrent_workers: 1,
                max_wall_time_secs: None,
                max_tool_calls: Some(1),
                max_artifact_bytes: None,
                max_tokens_total: None,
                max_cost_usd_micros: None,
                soft_warn_pct: 80,
                exhaustion_action: BudgetExhaustionAction::AwaitApproval,
                currency: "USD".into(),
            },
            10,
        )
        .unwrap();
    db.record_tool_call_usage(&budget.budget_id, 1, 11).unwrap();
    let binding = BudgetTopupOriginBinding {
        budget_id: budget.budget_id.clone(),
        scope_kind: BudgetScopeKind::Goal,
        scope_id: goal_id.clone(),
        attempt_id: String::new(),
        cap_delta: 1,
        expected_status: BudgetStatus::Exhausted,
        dimension: None,
    };
    let input = NewOriginApproval {
        requester_principal: "agent:worker".into(),
        project: None,
        tool_name: "budget_topup".into(),
        risk_class: HighRiskClass::ExternalAccountWrite,
        action_summary: "goal budget top-up".into(),
        execution_binding_hash: "binding-goal-topup".into(),
        policy_epoch: 0,
        workflow_session_id: None,
        agent_task_id: None,
        agent_task_attempt_id: None,
        control_plan_id: None,
        expires_at: 212,
    };
    let stored = db
        .create_budget_topup_approval(&input, &binding, 12)
        .unwrap();
    let approval_id = stored.record.approval_id.clone();
    let owner_pair = cp
        .approval_owner_principal(&approval_id)
        .expect("goal-scoped budget approval must resolve Goal owner");
    assert_eq!(
        owner_pair,
        (principal.kind.clone(), principal.digest.clone())
    );
    cp.emit_approval_changed(&approval_id, "budget_topup", Some(owner_pair));
    cp.shutdown();

    let service_owner = direct_service(runtime.clone(), owner);
    let mut response_owner = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header("last-event-id", "0", true)
        .send(&service_owner)
        .await;
    assert_eq!(response_owner.status_code.unwrap(), StatusCode::OK);
    let owner_text = response_owner.take_string().await.unwrap();
    assert!(
        owner_text.contains("event: approval_changed"),
        "{owner_text:?}"
    );
    assert!(owner_text.contains(&approval_id), "{owner_text:?}");
    assert!(owner_text.contains("budget_topup"), "{owner_text:?}");

    let service_foreign = direct_service(runtime, foreign);
    let mut response_foreign = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header("last-event-id", "0", true)
        .send(&service_foreign)
        .await;
    assert_eq!(response_foreign.status_code.unwrap(), StatusCode::OK);
    let foreign_text = response_foreign.take_string().await.unwrap();
    assert!(
        !foreign_text.contains(&approval_id),
        "foreign SSE stream leaked approval event: {foreign_text:?}"
    );
}

#[tokio::test]
async fn sse_cookie_cross_origin_is_rejected() {
    let (_tmp, _db, runtime, cp) = runtime_with_control_plane(16);
    cp.shutdown();
    let (_tmp2, service) = hosted_service(runtime);
    let mut response = TestClient::get("http://localhost/api/runtime-console/events")
        .add_header(
            "cookie",
            "webcodex_runtime_console_session=console-bootstrap-test",
            true,
        )
        .add_header("origin", "https://evil.example", true)
        .send(&service)
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::FORBIDDEN);
    let text = response.take_string().await.unwrap().to_ascii_lowercase();
    assert!(
        text.contains("origin"),
        "expected cross-origin rejection: {text}"
    );
}

#[tokio::test]
async fn control_plane_overview_limit_50_reports_has_more_and_next_cursor() {
    let (_tmp, db, runtime, cp) = runtime_with_control_plane(16);
    let owner = unique_read_auth("overview-pagination");
    let principal = console_communication_principal(&owner).unwrap();
    let agent_id = db
        .create_agent_identity(
            &principal,
            webcodex_store::NewAgentIdentity {
                handle: "pagination-agent".into(),
                display_name: "Pagination Agent".into(),
                description: String::new(),
                specialty_labels: Vec::new(),
                idempotency_key: "pagination-agent".into(),
            },
        )
        .unwrap()
        .agent
        .agent_id;
    for index in 0..51 {
        db.create_agent_task(
            &principal,
            webcodex_store::NewAgentTask {
                title: format!("paged-task-{index}"),
                instruction: "paged".into(),
                assignee_agent_id: Some(agent_id.clone()),
                source_conversation_id: None,
                source_message_id: None,
                referenced_project_id: None,
                idempotency_key: format!("paged-task-{index}"),
            },
        )
        .unwrap();
    }
    cp.shutdown();
    let service = direct_service(runtime, owner);
    let mut response =
        TestClient::get("http://localhost/api/runtime-console/control-plane/overview?limit=50")
            .send(&service)
            .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let body = response.take_json::<Value>().await.unwrap();
    assert_eq!(body["pagination"]["limit"], serde_json::json!(50));
    assert_eq!(body["pagination"]["returned"], serde_json::json!(50));
    assert_eq!(body["pagination"]["has_more"], serde_json::json!(true));
    assert_eq!(body["pagination"]["next_cursor"], serde_json::json!("50"));
    assert_eq!(body["items"].as_array().unwrap().len(), 50);
}

#[tokio::test]
async fn overview_principal_lease_query_is_not_starved_by_other_principal_64_leases() {
    let (_tmp, db, runtime, _cp) = runtime_with_control_plane(16);
    use webcodex_store::{NewAgentIdentity, NewAgentTask, NewTaskWorktreeLease};

    let owner_a = unique_read_auth("lease-owner-a");
    let owner_b = unique_read_auth("lease-owner-b");
    let principal_a = console_communication_principal(&owner_a).unwrap();
    let principal_b = console_communication_principal(&owner_b).unwrap();
    let agent_b = db
        .create_agent_identity(
            &principal_b,
            NewAgentIdentity {
                handle: "lease-agent-b".into(),
                display_name: "Lease B".into(),
                description: String::new(),
                specialty_labels: Vec::new(),
                idempotency_key: "lease-agent-b".into(),
            },
        )
        .unwrap()
        .agent
        .agent_id;
    let mut b_lease_ids = Vec::new();
    for index in 0..70 {
        let task_id = db
            .create_agent_task(
                &principal_b,
                NewAgentTask {
                    title: format!("lease-b-task-{index}"),
                    instruction: "lease".into(),
                    assignee_agent_id: Some(agent_b.clone()),
                    source_conversation_id: None,
                    source_message_id: None,
                    referenced_project_id: None,
                    idempotency_key: format!("lease-b-task-{index}"),
                },
            )
            .unwrap()
            .task
            .summary
            .task_id;
        let lease = db
            .create_worktree_lease(
                &NewTaskWorktreeLease {
                    task_id,
                    attempt_id: format!("lease-b-attempt-{index}"),
                    attempt_fence: format!("lease-b-fence-{index}"),
                    worktree_project_id: format!("lease-b-project-{index}"),
                    worktree_root_fingerprint: format!("lease-b-root-{index}"),
                    worktree_path: Some(format!("/worktrees/lease-b-{index}")),
                    source_project_id: Some("source".into()),
                },
                (index as i64) + 1,
            )
            .unwrap();
        b_lease_ids.push(lease.lease_id);
    }
    let agent_a = db
        .create_agent_identity(
            &principal_a,
            NewAgentIdentity {
                handle: "lease-agent-a".into(),
                display_name: "Lease A".into(),
                description: String::new(),
                specialty_labels: Vec::new(),
                idempotency_key: "lease-agent-a".into(),
            },
        )
        .unwrap()
        .agent
        .agent_id;
    let task_a = db
        .create_agent_task(
            &principal_a,
            NewAgentTask {
                title: "lease-a-task".into(),
                instruction: "lease".into(),
                assignee_agent_id: Some(agent_a),
                source_conversation_id: None,
                source_message_id: None,
                referenced_project_id: None,
                idempotency_key: "lease-a-task".into(),
            },
        )
        .unwrap()
        .task
        .summary
        .task_id;
    let lease_a = db
        .create_worktree_lease(
            &NewTaskWorktreeLease {
                task_id: task_a,
                attempt_id: "lease-a-attempt".into(),
                attempt_fence: "lease-a-fence".into(),
                worktree_project_id: "lease-a-project".into(),
                worktree_root_fingerprint: "lease-a-root".into(),
                worktree_path: Some("/worktrees/lease-a".into()),
                source_project_id: Some("source".into()),
            },
            1_000,
        )
        .unwrap();
    let global_top = db.list_live_worktree_leases(64).unwrap();
    assert!(
        global_top
            .iter()
            .all(|lease| lease.lease_id != lease_a.lease_id),
        "fixture must starve A in the global top-64"
    );
    let service = direct_service(runtime, owner_a);
    let mut response =
        TestClient::get("http://localhost/api/runtime-console/control-plane/overview")
            .send(&service)
            .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let body = response.take_json::<Value>().await.unwrap();
    let leases = body["active_worktree_leases"].as_array().unwrap();
    let ids: Vec<&str> = leases
        .iter()
        .filter_map(|lease| lease["lease_id"].as_str())
        .collect();
    assert!(
        ids.contains(&lease_a.lease_id.as_str()),
        "principal A lease missing: {ids:?}"
    );
    assert!(
        ids.iter()
            .all(|id| !b_lease_ids.iter().any(|foreign| foreign == id)),
        "foreign principal leases leaked: {ids:?}"
    );
}
