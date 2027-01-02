use super::*;
use serde_json::{json, Value};

const APPLY: AuditCleanupMode = AuditCleanupMode::Apply { vacuum: false };

fn fixture(path: &Path) {
    let db = Database::open(&path.to_path_buf()).unwrap();
    let conn = db.conn_for_tests();
    let snapshot = json!({
        "output": {"service":"webcodex","version":"0.5.1","runners":{"clients":["private".repeat(2048)]}},
        "model_ergonomics":{"success":true}, "other":{"keep":1}
    });
    conn.execute(
        "INSERT INTO action_sessions(session_id,status,created_at,updated_at,total_actions)
                  VALUES('session','closed',1,2,136)",
        [],
    )
    .unwrap();
    conn.execute("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<136)
        INSERT INTO action_events(event_id,session_id,started_at,ended_at,duration_ms,endpoint,
        operation,action_name,status,http_status,changed_files_json,ids_json,summary_json,server_trace_id)
        SELECT 'e'||n,'session',1,2,1,'/api/runtime/status','get_runtime_status','getRuntimeStatus',
        'success',200,'[]','{}',?1,'trace'||n FROM seq", [snapshot.to_string()]).unwrap();
    conn.execute_batch(r#"
        UPDATE action_events SET endpoint='/api/tools/call',action_name='callTool' WHERE event_id='e129';
        UPDATE action_events SET endpoint='/mcp',action_name='toolsCall' WHERE event_id='e130';
        UPDATE action_events SET status='failed' WHERE event_id='e131';
        UPDATE action_events SET operation='run_process' WHERE event_id='e132';
        UPDATE action_events SET summary_json='{' WHERE event_id='e133';
        UPDATE action_events SET summary_json='{"output":{"runner_count":1}}' WHERE event_id='e134';
        UPDATE action_events SET http_status=400 WHERE event_id='e135';
        UPDATE action_events SET action_name='other' WHERE event_id='e136';
        INSERT INTO action_event_workflow_links(event_id,workflow_session_id,workflow_session_relation,linked_at_ms)
        VALUES('e1','workflow','recording',1000);
    "#).unwrap();
}

fn summary(conn: &Connection, id: &str) -> String {
    conn.query_row(
        "SELECT summary_json FROM action_events WHERE event_id=?1",
        [id],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn preview_backup_cleanup_and_vacuum_preserve_event_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.db");
    fixture(&path);
    let size = path.metadata().unwrap().len();
    let preview = clean_runtime_status_audit(&path, AuditCleanupMode::Preview).unwrap();
    assert_eq!(preview.matching_events, 129);
    assert_eq!(preview.updated_events, 0);
    assert!(preview.backup_file.is_none());
    assert!(preview.summary_bytes_saved > 1_000_000);
    let report =
        clean_runtime_status_audit(&path, AuditCleanupMode::Apply { vacuum: true }).unwrap();
    assert_eq!(report.updated_events, 129);
    assert_eq!(preview.summary_bytes_saved, report.summary_bytes_saved);
    assert!(report.vacuumed && path.metadata().unwrap().len() < size);
    let backup_path = dir.path().join(report.backup_file.unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            backup_path.metadata().unwrap().permissions().mode() & 0o077,
            0
        );
    }
    let old = Connection::open(backup_path).unwrap();
    let db = Database::open(&path).unwrap();
    let (count, events) = db.list_action_events_with_count("session", 200).unwrap();
    assert_eq!((count, events.len()), (136, 136));
    assert_eq!(
        db.get_action_session("session")
            .unwrap()
            .unwrap()
            .total_actions,
        136
    );
    let conn = db.conn_for_tests();
    for i in 1..=136 {
        let id = format!("e{i}");
        if i <= 129 {
            assert!(summary(&old, &id).contains("private"));
            assert_eq!(
                serde_json::from_str::<Value>(&summary(&conn, &id)).unwrap(),
                json!({"model_ergonomics":{"success":true},"other":{"keep":1}})
            );
        } else {
            assert_eq!(summary(&conn, &id), summary(&old, &id));
        }
    }
    assert_eq!(conn.query_row("SELECT server_trace_id FROM action_events JOIN action_event_workflow_links USING(event_id) WHERE workflow_session_id='workflow'", [], |r| r.get::<_,String>(0)).unwrap(),"trace1");
    drop(conn);
    drop(db);
    let repeat = clean_runtime_status_audit(&path, APPLY).unwrap();
    assert_eq!(repeat.updated_events, 0);
    assert!(repeat.backup_file.is_none());
}

#[test]
fn maintenance_refuses_missing_live_or_busy_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.db");
    assert!(clean_runtime_status_audit(&path, APPLY).is_err());
    assert!(!path.exists());
    fixture(&path);
    let db = Database::open(&path).unwrap();
    let guard = ServerInstanceGuard::acquire(&db).unwrap();
    assert!(clean_runtime_status_audit(&path, APPLY).is_err());
    drop(guard);
    let conn = db.conn_for_tests();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(clean_runtime_status_audit(&path, APPLY).is_err());
    assert!(summary(&conn, "e1").contains("private"));
}

#[test]
fn failure_rolls_back_current_batch_and_retry_only_processes_remainder() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.db");
    fixture(&path);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_cleanup BEFORE UPDATE ON action_events WHEN OLD.event_id='e129'
         BEGIN SELECT RAISE(ABORT,'injected'); END;",
        )
        .unwrap();
    assert!(clean_runtime_status_audit(&path, APPLY).is_err());
    Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TRIGGER fail_cleanup")
        .unwrap();
    let retry = clean_runtime_status_audit(&path, APPLY).unwrap();
    assert_eq!(retry.updated_events, 1);
    assert!(!retry.vacuumed);
}

#[test]
fn skips_ambiguous_and_oversized_snapshots_and_allows_later_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.db");
    fixture(&path);
    {
        let conn = Connection::open(&path).unwrap();
        let first = summary(&conn, "e1");
        let duplicate = format!(
            r#"{{"output":{},"output":{{}}}}"#,
            serde_json::from_str::<Value>(&first).unwrap()["output"]
        );
        conn.execute(
            "UPDATE action_events SET summary_json=? WHERE event_id='e1'",
            [duplicate],
        )
        .unwrap();
        conn.execute(
            "UPDATE action_events SET summary_json=? WHERE event_id='e2'",
            [format!("{first}{}", " ".repeat(1048576))],
        )
        .unwrap();
    }
    let report = clean_runtime_status_audit(&path, APPLY).unwrap();
    assert_eq!(report.updated_events, 127);
    assert!(!report.vacuumed);
    let later =
        clean_runtime_status_audit(&path, AuditCleanupMode::Apply { vacuum: true }).unwrap();
    assert_eq!(later.updated_events, 0);
    assert!(later.vacuumed && later.backup_file.is_some());
    let conn = Connection::open(&path).unwrap();
    assert!(summary(&conn, "e1").contains("private"));
    assert!(summary(&conn, "e2").len() > 1048576);
}

fn downgrade_to_unmigrated_v053(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         DROP TABLE IF EXISTS wc_control_plane_idempotency;
         DROP TABLE IF EXISTS wc_control_transitions;
         DROP TABLE IF EXISTS wc_task_verification_evidence;
         DROP TABLE IF EXISTS wc_task_budget_run_watermarks;
         DROP TABLE IF EXISTS wc_task_budgets;
         DROP TABLE IF EXISTS wc_task_worktree_leases;
         DROP TABLE IF EXISTS wc_task_dependencies;
         DROP TABLE IF EXISTS wc_control_plans;
         DROP TABLE IF EXISTS human_approvals;
         CREATE TABLE human_approvals (
            approval_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            requester_principal TEXT NOT NULL,
            project TEXT,
            tool_name TEXT NOT NULL,
            risk_class TEXT NOT NULL,
            action_summary TEXT NOT NULL,
            execution_binding_hash TEXT NOT NULL,
            policy_epoch INTEGER NOT NULL,
            workflow_session_id TEXT,
            approver_principal TEXT,
            approver_kind TEXT,
            approver_channel TEXT,
            approver_peer_ip TEXT,
            decision_reason TEXT,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            decided_at INTEGER,
            consumed_at INTEGER,
            execution_outcome TEXT
         );
         CREATE INDEX idx_human_approvals_status ON human_approvals(status, expires_at);
         CREATE INDEX idx_human_approvals_project ON human_approvals(project);
         CREATE INDEX idx_human_approvals_requester ON human_approvals(requester_principal);
         DELETE FROM wc_schema_migrations WHERE domain = 'phase3';
         INSERT INTO human_approvals (
            approval_id, status, requester_principal, tool_name, risk_class,
            action_summary, execution_binding_hash, policy_epoch, created_at,
            expires_at, decided_at
         ) VALUES (
            'wc_appr_stale00001', 'expired', 'agent:legacy', 'run_shell',
            'destructive_mutation', 'summary', 'binding', 1, 1, 2, 1
         );",
    )
    .unwrap();
}

#[test]
fn preview_is_read_only_and_apply_cleans_unmigrated_v053_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unmigrated-v053.db");
    fixture(&path);
    downgrade_to_unmigrated_v053(&path);
    let before = std::fs::read(&path).unwrap();
    let preview = clean_runtime_status_audit(&path, AuditCleanupMode::Preview).unwrap();
    assert_eq!(preview.updated_events, 0);
    assert_eq!(preview.approval_rows_pruned, 0);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "Preview must not write to an unmigrated 0.5.3 database"
    );
    let conn = Connection::open(&path).unwrap();
    let remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM human_approvals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remaining, 1);
    drop(conn);

    let report = clean_runtime_status_audit(&path, APPLY).unwrap();
    assert_eq!(report.approval_rows_pruned, 1);
    let conn = Connection::open(&path).unwrap();
    let remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM human_approvals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    // Phase 3 tables were never required.
    let phase3_tables: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'wc_control_plans'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(phase3_tables, 0);
}

#[test]
fn apply_never_deletes_referenced_approvals_or_referenced_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("phase3-referenced.db");
    let db = Database::open(&path).unwrap();
    let now = chrono::Utc::now().timestamp();
    let old = now - crate::APPROVAL_RETENTION_SECS - 1_000;
    {
        let conn = db.conn_for_tests();
        let insert_approval =
            |approval_id: &str, control_plan_id: Option<&str>, task_id: Option<&str>| {
                conn.execute(
                    "INSERT INTO human_approvals (
                    approval_id, status, requester_principal, tool_name, risk_class,
                    action_summary, execution_binding_hash, policy_epoch, created_at,
                    expires_at, decided_at, control_plan_id, agent_task_id, approval_origin
                 ) VALUES (?1, 'expired', 'agent:phase3', 'run_shell', 'destructive_mutation',
                           'summary', 'binding', 1, ?2, ?2, ?2, ?3, ?4, 'tool_gate')",
                    rusqlite::params![approval_id, old, control_plan_id, task_id],
                )
                .unwrap();
            };
        insert_approval("wc_appr_unref00001", None, None);
        insert_approval("wc_appr_refplan01", Some("wc_plan_ref0001"), None);
        insert_approval("wc_appr_refbudget1", None, None);
        insert_approval("wc_appr_reftask001", None, Some("wc_agent_task_ref"));
        conn.execute(
            "INSERT INTO wc_control_plans (
                plan_id, goal_id, goal_revision, approval_status, plan_spec_json,
                plan_spec_sha256, project_bindings_json, owner_principal_kind,
                owner_principal_digest, pending_approval_id, created_at_unix_ms,
                updated_at_unix_ms
             ) VALUES ('wc_plan_ref0001', 'goal-ref', 1, 'planned', '{}', ?1, '[]',
                       'user', 'digest', 'wc_appr_refplan01', 1, 1)",
            rusqlite::params!["a".repeat(64)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_task_budgets (
                budget_id, scope_kind, scope_id, max_concurrent_workers,
                soft_warn_pct, exhaustion_action, status, pending_topup_approval_id,
                created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('wc_budget_ref0001', 'task', 'task-ref', 1, 80, 'await_approval',
                       'exhausted', 'wc_appr_refbudget1', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_task_verification_evidence (
                evidence_id, task_id, attempt_id, attempt_fence, runner_id,
                snapshot_algorithm, completeness, ignored_policy, pre_head_sha,
                post_head_sha, pre_tree_snapshot_sha256, post_tree_snapshot_sha256,
                verdict, reviewer_verdict, created_at_unix_ms
             ) VALUES ('wc_evidence_ref1', 'wc_agent_task_ref', 'attempt-ref', 'fence-ref',
                       'runner-ref', 'wc-verify-tree-v1', 'complete',
                       'exclude_build_caches_only', ?1, ?1, ?2, ?2, 'passed', 'none', 1)",
            rusqlite::params!["a".repeat(40), "b".repeat(64)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_tasks (
                task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                state, verification_evidence_id, created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('wc_agent_task_ref', 'user', 'digest', 'Referenced task',
                       'instruction', 'ready', 'wc_evidence_ref1', 1, 1)",
            [],
        )
        .unwrap();
    }
    drop(db);
    let preview = clean_runtime_status_audit(&path, AuditCleanupMode::Preview).unwrap();
    assert_eq!(preview.approval_rows_pruned, 0);
    let report = clean_runtime_status_audit(&path, APPLY).unwrap();
    assert_eq!(report.approval_rows_pruned, 1);
    let conn = Connection::open(&path).unwrap();
    let remaining: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT approval_id FROM human_approvals ORDER BY approval_id")
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        remaining,
        vec![
            "wc_appr_refbudget1".to_string(),
            "wc_appr_refplan01".to_string(),
            "wc_appr_reftask001".to_string(),
        ]
    );
    let evidence_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wc_task_verification_evidence WHERE evidence_id = 'wc_evidence_ref1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(evidence_count, 1);
    let task_evidence: String = conn
        .query_row(
            "SELECT verification_evidence_id FROM wc_agent_tasks WHERE task_id = 'wc_agent_task_ref'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(task_evidence, "wc_evidence_ref1");
}
