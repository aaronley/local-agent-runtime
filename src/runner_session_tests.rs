use super::*;
use crate::runner_http::{RunnerTransport, TRANSPORT_WEBSOCKET};
use crate::runner_protocol::RunnerCapabilities;
use tokio::time::Instant;
use webcodex_runner_registry::JobStartRequest;

#[path = "runner_session_tests/computer_cancellation.rs"]
mod computer_cancellation;

const SESSION_TEST_TIMEOUT: Duration = Duration::from_millis(250);

struct PendingReader;

impl RunnerReader for PendingReader {
    async fn recv(&mut self) -> RecvOutcome {
        std::future::pending::<RecvOutcome>().await
    }
}

fn deadline() -> Instant {
    Instant::now() + SESSION_TEST_TIMEOUT
}

fn streaming_registration(client_id: &str, runner_instance_id: &str) -> RunnerRegisterRequest {
    let mut capabilities = RunnerCapabilities::default();
    capabilities.async_jobs = true;
    capabilities.async_shell_jobs = true;
    crate::test_support::current_runner_registration(RunnerRegisterRequest {
        computer_session_availability: None,
        computer_control_epoch: None,
        process_started_at: None,
        build: None,
        job_concurrency_limit: None,
        job_inventory: None,
        coding_agent_providers: None,
        coding_agent_inventory: None,
        client_id: client_id.to_string(),
        runner_instance_id: runner_instance_id.to_string(),
        runner_protocol_generation: crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
        display_name: None,
        owner: None,
        hostname: None,
        host_context: None,
        capabilities,
        policy: None,
    })
}

fn start_job_request(client_id: &str) -> JobStartRequest {
    JobStartRequest {
        timeout_secs: 1,
        ..JobStartRequest::shell(client_id, "sleep 1")
    }
}

async fn register_streaming(
    registry: &RunnerRegistry,
    client_id: &str,
    instance: &str,
    connection_id: &str,
) -> (Arc<Notify>, watch::Receiver<bool>) {
    let notify = Arc::new(Notify::new());
    let (_view, cancel) = registry
        .register_streaming_session_with_cancel(
            streaming_registration(client_id, instance),
            None,
            connection_id,
            RunnerTransport::WebSocket,
            notify.clone(),
        )
        .await
        .unwrap();
    (notify, cancel)
}

fn alive_writer() -> (mpsc::Sender<RunnerEnvelope>, JoinHandle<WriterExit>) {
    let (out_tx, mut out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer = tokio::spawn(async move {
        while out_rx.recv().await.is_some() {}
        WriterExit::ChannelClosed
    });
    (out_tx, writer)
}

#[tokio::test]
async fn writer_failure_terminates_session_and_reconciles_active_job() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) = register_streaming(&registry, "writer-fail", "inst-a", "conn-a").await;
    let job = registry
        .start_job(
            start_job_request("writer-fail"),
            "test".to_string(),
            None,
            None,
        )
        .await
        .unwrap();
    let (out_tx, _out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async { WriterExit::TransportFailed });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session(
            SessionContext {
                registry: &registry,
                client_id: "writer-fail",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify,
                cancel,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
        ),
    )
    .await
    .expect("writer failure must terminate a pending reader session");

    let view = registry.get_runner_view("writer-fail").await.unwrap();
    assert!(!view.connected);
    assert_eq!(registry.get_job(&job.job_id).await.unwrap().status, "lost");
}

#[tokio::test]
async fn writer_task_panic_terminates_session() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) = register_streaming(&registry, "writer-panic", "inst-a", "conn-a").await;
    let (out_tx, _out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async { panic!("synthetic writer panic") });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session(
            SessionContext {
                registry: &registry,
                client_id: "writer-panic",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify,
                cancel,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
        ),
    )
    .await
    .expect("writer panic must terminate a pending reader session");

    assert!(
        !registry
            .get_runner_view("writer-panic")
            .await
            .unwrap()
            .connected
    );
}

#[tokio::test]
async fn pump_exit_terminates_pending_reader_and_reconciles_exact_connection() {
    for (client_id, exit) in [
        ("pump-lease-lost", PumpExit::LeaseLost),
        ("pump-registry-failed", PumpExit::RegistryFailed),
    ] {
        let registry = Arc::new(RunnerRegistry::default());
        let (notify, cancel) = register_streaming(&registry, client_id, "inst-a", "conn-a").await;
        let (out_tx, writer_task) = alive_writer();
        let pump_task = tokio::spawn(async move { exit });

        tokio::time::timeout_at(
            deadline(),
            run_runner_session_with_pump(
                SessionContext {
                    registry: &registry,
                    client_id,
                    runner_instance_id: "inst-a",
                    connection_id: "conn-a",
                    notify,
                    cancel,
                    transport: RunnerTransport::WebSocket,
                },
                out_tx,
                PendingReader,
                writer_task,
                pump_task,
                None,
            ),
        )
        .await
        .expect("pump exit must terminate a pending-reader session");

        let view = registry.get_runner_view(client_id).await.unwrap();
        assert!(
            !view.connected,
            "{client_id} exact lease must be reconciled"
        );
    }
}

#[tokio::test]
async fn pump_task_panic_terminates_session() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) = register_streaming(&registry, "pump-panic", "inst-a", "conn-a").await;
    let (out_tx, writer_task) = alive_writer();
    let pump_task = tokio::spawn(async { panic!("synthetic pump panic") });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session_with_pump(
            SessionContext {
                registry: &registry,
                client_id: "pump-panic",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify,
                cancel,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
            pump_task,
            None,
        ),
    )
    .await
    .expect("pump panic must terminate a pending-reader session");

    assert!(
        !registry
            .get_runner_view("pump-panic")
            .await
            .unwrap()
            .connected
    );
}

#[tokio::test]
async fn same_instance_replacement_actively_terminates_old_session_without_losing_job() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify_a, cancel_a) =
        register_streaming(&registry, "replace-active", "inst-a", "conn-a").await;
    let active_job = registry
        .start_job(
            start_job_request("replace-active"),
            "test".to_string(),
            None,
            None,
        )
        .await
        .unwrap();
    let (out_tx, writer_task) = alive_writer();
    let session_registry = Arc::clone(&registry);
    let session_task = tokio::spawn(async move {
        run_runner_session(
            SessionContext {
                registry: &session_registry,
                client_id: "replace-active",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify: notify_a,
                cancel: cancel_a,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
        )
        .await;
    });

    let notify_b = Arc::new(Notify::new());
    let (_view_b, cancel_b) = registry
        .register_streaming_session_with_cancel(
            streaming_registration("replace-active", "inst-a"),
            None,
            "conn-b",
            RunnerTransport::WebSocket,
            notify_b,
        )
        .await
        .unwrap();
    assert!(!*cancel_b.borrow(), "new connection must start uncancelled");

    tokio::time::timeout_at(deadline(), session_task)
        .await
        .expect("successful replacement must actively terminate connection A")
        .expect("old session task must not panic");

    let replacement = registry
        .get_runner_view_for_connection("replace-active", "inst-a", "conn-b")
        .await
        .expect("connection B must remain authoritative");
    assert!(replacement.connected);
    assert_eq!(replacement.transport, TRANSPORT_WEBSOCKET);
    assert_ne!(
        registry.get_job(&active_job.job_id).await.unwrap().status,
        "lost",
        "same-instance replacement must not manufacture job loss"
    );

    // A's teardown already reconciled its exact stale lease. Repeating that
    // stale cleanup is still a no-op and cannot affect B.
    registry
        .reconcile_disconnect_for_connection("replace-active", "inst-a", "conn-a")
        .await;
    assert!(
        registry
            .get_runner_view_for_connection("replace-active", "inst-a", "conn-b")
            .await
            .expect("stale A reconciliation must not remove B")
            .connected
    );
}

#[tokio::test]
async fn stale_writer_failure_cannot_reconcile_replacement_connection() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify_a, cancel_a) =
        register_streaming(&registry, "writer-stale", "inst-a", "conn-a").await;
    register_streaming(&registry, "writer-stale", "inst-a", "conn-b").await;
    let (out_tx, _out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async { WriterExit::TransportFailed });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session(
            SessionContext {
                registry: &registry,
                client_id: "writer-stale",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify: notify_a,
                cancel: cancel_a,
                transport: RunnerTransport::Quic,
            },
            out_tx,
            PendingReader,
            writer_task,
        ),
    )
    .await
    .expect("stale writer/cancel completion must not touch replacement");

    let replacement = registry
        .get_runner_view_for_connection("writer-stale", "inst-a", "conn-b")
        .await
        .expect("replacement connection must remain authoritative");
    assert!(replacement.connected);
    assert_eq!(replacement.transport, TRANSPORT_WEBSOCKET);
}

fn seed_acp_coding_run(db: &crate::Database, run_id: &str, fence: &str, now_secs: i64) {
    let conn = db.conn_for_tests();
    let suffix: String = run_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(16)
        .collect();
    let task_id = format!("wc_agent_task_{suffix:0<16}");
    let attempt_id = format!("wc_agent_task_attempt_{suffix:0<16}");
    let agent_id = "wc_dagent_acpseed000000000001";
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
        "INSERT OR IGNORE INTO wc_agent_tasks (
            task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id,
            title, instruction, state, created_at_unix_ms, updated_at_unix_ms
         ) VALUES (?1, 'user', 'digest', ?2, 'title', 'instruction', 'active', 1, 1)",
        rusqlite::params![task_id, agent_id],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO wc_agent_task_attempts (
            attempt_id, task_id, attempt_number, assignee_agent_id, state,
            lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
            created_at_unix_ms, started_at_unix_ms
         ) VALUES (?1, ?2, 1, ?3, 'active', ?4, ?5, 1, 1, 1)",
        rusqlite::params![
            attempt_id,
            task_id,
            agent_id,
            (now_secs + 600).saturating_mul(1000),
            fence,
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO wc_agent_task_coding_runs (
            task_id, attempt_id, run_id, runtime_project_id, provider_id,
            provider_instance_id, authority_fingerprint, coding_agent_intent_fingerprint,
            binding_intent_fingerprint, dispatch_state, last_observed_run_state,
            created_at_unix_ms, updated_at_unix_ms
         ) VALUES (?1, ?2, ?3, 'agent:client-a:demo', 'provider-1', 'provider-instance-1',
                   ?4, ?4, ?4, 'bound', 'waiting_permission', 1, 1)",
        rusqlite::params![task_id, attempt_id, run_id, "a".repeat(64)],
    )
    .unwrap();
}

#[test]
fn acp_permission_requests_route_exactly_and_disconnect_expires_pending() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::Database::open(&dir.path().join("acp-routing.db")).unwrap());
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let connection_a = format!("conn-a-{nonce}");
    let connection_b = format!("conn-b-{nonce}");
    let (tx_a, mut rx_a) = mpsc::channel(8);
    let (tx_b, mut rx_b) = mpsc::channel(8);
    register_control_channel(&connection_a, tx_a);
    register_control_channel(&connection_b, tx_b);
    let hash = "a".repeat(64);
    let options = vec![
        serde_json::json!({"optionId": "allow", "kind": "allow_once"}),
        serde_json::json!({"optionId": "always", "kind": "allow_always"}),
    ];
    let run_id = format!("run-{nonce}");
    let now_secs = chrono::Utc::now().timestamp();
    seed_acp_coding_run(&db, &run_id, "42", now_secs);
    persist_inbound_acp_permission_request(
        &db,
        &connection_a,
        "client-a",
        run_id.clone(),
        "provider-1".to_string(),
        "session-1".to_string(),
        "99".to_string(),
        hash.clone(),
        options.clone(),
        Some("allow".to_string()),
        Some("1".to_string()),
        Some(now_secs + 60),
    );
    let approval_ids = db.list_pending_acp_permission_approval_ids(8).unwrap();
    let approval_id = approval_ids
        .iter()
        .find(|id| {
            db.get_approval_stored(id)
                .ok()
                .flatten()
                .and_then(|stored| stored.origin_binding_json)
                .and_then(|json| serde_json::from_str::<AcpPermissionOriginBinding>(&json).ok())
                .is_some_and(|binding| binding.run_id == run_id)
        })
        .expect("persisted acp approval")
        .clone();
    let stored = db.get_approval_stored(&approval_id).unwrap().unwrap();
    let binding: AcpPermissionOriginBinding =
        serde_json::from_str(stored.origin_binding_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        route_acp_permission_decision(Some(&db), &approval_id, &binding, "allow_once"),
        1
    );
    let delivered = rx_a
        .try_recv()
        .expect("owning connection receives decision");
    match delivered {
        RunnerEnvelope::AcpPermissionDecision {
            decision,
            option_id,
            ..
        } => {
            assert_eq!(decision, "allow_once");
            assert_eq!(option_id.as_deref(), Some("allow"));
        }
        other => panic!("unexpected envelope: {}", other.kind()),
    }
    assert!(rx_b.try_recv().is_err());

    let forbidden_run = format!("run-forbidden-{nonce}");
    seed_acp_coding_run(&db, &forbidden_run, "44", now_secs);
    persist_inbound_acp_permission_request(
        &db,
        &connection_a,
        "client-a",
        forbidden_run.clone(),
        "provider-1".to_string(),
        "session-1".to_string(),
        "101".to_string(),
        hash.clone(),
        options.clone(),
        Some("allow".to_string()),
        Some("1".to_string()),
        Some(now_secs + 60),
    );
    let forbidden_approval_id = db
        .list_pending_acp_permission_approval_ids(8)
        .unwrap()
        .into_iter()
        .find(|id| {
            db.get_approval_stored(id)
                .ok()
                .flatten()
                .and_then(|stored| stored.origin_binding_json)
                .and_then(|json| serde_json::from_str::<AcpPermissionOriginBinding>(&json).ok())
                .is_some_and(|binding| binding.run_id == forbidden_run)
        })
        .expect("forbidden approval");
    let mut forbidden_binding = db
        .get_approval_stored(&forbidden_approval_id)
        .unwrap()
        .unwrap();
    let mut binding_json: serde_json::Value =
        serde_json::from_str(forbidden_binding.origin_binding_json.as_deref().unwrap()).unwrap();
    binding_json["option_id"] = serde_json::json!("allow_always");
    forbidden_binding.origin_binding_json = Some(binding_json.to_string());
    let forbidden_binding: AcpPermissionOriginBinding =
        serde_json::from_str(forbidden_binding.origin_binding_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        route_acp_permission_decision(
            Some(&db),
            &forbidden_approval_id,
            &forbidden_binding,
            "allow_once"
        ),
        0
    );
    assert_eq!(
        db.get_approval_stored(&forbidden_approval_id)
            .unwrap()
            .unwrap()
            .record
            .status,
        webcodex_core::security_plane::ApprovalStatus::Expired
    );

    let disconnect_run = format!("run-disconnect-{nonce}");
    seed_acp_coding_run(&db, &disconnect_run, "43", now_secs);
    persist_inbound_acp_permission_request(
        &db,
        &connection_a,
        "client-a",
        disconnect_run,
        "provider-1".to_string(),
        "session-1".to_string(),
        "100".to_string(),
        hash,
        options,
        Some("allow".to_string()),
        Some("1".to_string()),
        Some(chrono::Utc::now().timestamp() + 60),
    );
    let disconnect_approval = db
        .list_pending_acp_permission_approval_ids(8)
        .unwrap()
        .into_iter()
        .find(|id| {
            db.get_approval_stored(id)
                .ok()
                .flatten()
                .and_then(|stored| stored.origin_binding_json)
                .and_then(|json| serde_json::from_str::<AcpPermissionOriginBinding>(&json).ok())
                .is_some_and(|binding| binding.rpc_request_id == "100")
        })
        .expect("disconnect approval");
    expire_acp_permissions_for_disconnected_connection(Some(&db), &connection_a);
    let expired = db
        .get_approval_stored(&disconnect_approval)
        .unwrap()
        .unwrap();
    assert_eq!(
        expired.record.status,
        webcodex_core::security_plane::ApprovalStatus::Expired
    );
    unregister_control_channel(&connection_a);
    unregister_control_channel(&connection_b);
}
