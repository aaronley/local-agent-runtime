use super::Database;
use rusqlite::Connection;

#[test]
fn absent_optional_domain_initializes_and_current_domains_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("supported-domains.db");
    let db = Database::open(&path).unwrap();
    db.conn_for_tests()
        .execute("DROP TABLE wc_agent_attention_events", [])
        .unwrap();
    drop(db);
    drop(Database::open(&path).unwrap());
}

#[test]
fn v053_database_gains_phase2_security_tables_without_data_loss() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v0.5.3.db");
    {
        let db = Database::open(&path).unwrap();
        db.conn_for_tests()
            .execute(
                "INSERT INTO users (id, username, created_at) VALUES ('u-legacy', 'legacy', 123)",
                [],
            )
            .unwrap();
        db.conn_for_tests()
            .execute_batch(
                "DROP TABLE project_security_policies;
                 DROP TABLE secret_leases;
                 DROP TABLE human_approvals;
                 DROP TABLE data_egress_audit;",
            )
            .unwrap();
    }
    let db = Database::open(&path).unwrap();
    let names = |kind: &str| {
        let conn = db.conn_for_tests();
        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = ?1")
            .unwrap();
        let rows = statement
            .query_map([kind], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    };
    let tables = names("table");
    for table in [
        "project_security_policies",
        "secret_leases",
        "human_approvals",
        "data_egress_audit",
    ] {
        assert!(tables.iter().any(|name| name == table), "{table}");
    }
    let indexes = names("index");
    for index in [
        "idx_secret_leases_target",
        "idx_secret_leases_project",
        "idx_secret_leases_expires_at",
        "idx_human_approvals_status",
        "idx_human_approvals_project",
        "idx_human_approvals_requester",
        "idx_data_egress_audit_created",
        "idx_data_egress_audit_project",
    ] {
        assert!(indexes.iter().any(|name| name == index), "{index}");
    }
    let username: String = db
        .conn_for_tests()
        .query_row(
            "SELECT username FROM users WHERE id = 'u-legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(username, "legacy");
    db.conn_for_tests()
        .execute(
            "INSERT INTO project_security_policies
             (project, policy_json, updated_at, updated_by)
             VALUES ('demo', '{}', 456, 'local_operator:test')",
            [],
        )
        .unwrap();
    let default_epoch: i64 = db
        .conn_for_tests()
        .query_row(
            "SELECT policy_epoch FROM project_security_policies WHERE project = 'demo'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(default_epoch, 1);
    db.conn_for_tests()
        .execute(
            "INSERT INTO secret_leases
             (lease_id, secret_ref, target_kind, target_id, issued_by, binding_digest,
              created_at, expires_at)
             VALUES ('wc_lease_legacy01', 'provider-main', 'mcp_provider', 'target',
                     'local_operator:test', 'digest', 1, 2)",
            [],
        )
        .unwrap();
    db.conn_for_tests()
        .execute(
            "INSERT INTO human_approvals
             (approval_id, status, requester_principal, tool_name, risk_class,
              action_summary, execution_binding_hash, policy_epoch, created_at, expires_at)
             VALUES ('wc_appr_legacy01', 'pending', 'agent:test', 'run_shell',
                     'destructive_mutation', 'summary', 'hash', 1, 1, 2)",
            [],
        )
        .unwrap();
    db.conn_for_tests()
        .execute(
            "INSERT INTO data_egress_audit
             (event_id, tool_name, transport, target_provider, classification,
              bytes_scanned, bytes_emitted, secrets_detected_count, rule_ids_json,
              action_taken, created_at)
             VALUES ('evt-1', 'run_shell', 'mcp', 'model', 'internal',
                     1, 1, 0, '[]', 'allowed', 1)",
            [],
        )
        .unwrap();
}

#[test]
fn pre_v046_domain_formats_are_rejected_without_writing() {
    for (table, retained_columns) in [
        ("wc_agent_waits", "goal_id TEXT"),
        ("wc_agent_waits", "mode TEXT"),
        ("wc_agent_endpoints", "mcp_app_recovery_fingerprint TEXT"),
        ("wc_agent_endpoints", "mcp_app_client_window_key TEXT"),
        ("wc_goals", "controller_agent_id TEXT"),
        ("wc_goals", "plan_json TEXT"),
        ("wc_agent_attention_events", "event_id TEXT"),
        ("wc_artifact_handoff_acceptances", "acceptance_id TEXT"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("pre-v046.db");
        {
            let conn = Connection::open(&path).unwrap();
            // Only the retired migration's discriminator columns matter here.
            // A retained row also makes unintended rebuild/backfill writes visible.
            conn.execute_batch(&format!(
                "CREATE TABLE {table} (retained_value TEXT NOT NULL, {retained_columns});
                 INSERT INTO {table} (retained_value) VALUES ('keep');"
            ))
            .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let error = Database::open(&path)
            .err()
            .expect("pre-v0.4.6 domain must be rejected")
            .to_string();
        assert!(
            error.contains(&format!("unsupported pre-v0.4.6 {table} schema")),
            "{table} ({retained_columns}): {error}"
        );
        assert!(error.contains("upgrade through v0.4.6 first"));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "rejected {table} ({retained_columns}) must remain byte-for-byte intact"
        );
        assert!(!temp.path().join("pre-v046.db-wal").exists());
    }
}

const LEGACY_PHASE3_TASKS_DDL: &str = "
    CREATE TABLE wc_agent_tasks (
        task_id TEXT PRIMARY KEY,
        owner_principal_kind TEXT NOT NULL,
        owner_principal_digest TEXT NOT NULL,
        assignee_agent_id TEXT,
        title TEXT NOT NULL,
        instruction TEXT NOT NULL,
        source_conversation_id TEXT,
        source_message_id TEXT,
        referenced_project_id TEXT,
        state TEXT NOT NULL CHECK(state IN ('ready', 'active', 'succeeded', 'failed')),
        latest_attempt_id TEXT,
        terminal_attempt_id TEXT,
        created_at_unix_ms INTEGER NOT NULL,
        updated_at_unix_ms INTEGER NOT NULL,
        terminal_at_unix_ms INTEGER,
        CHECK(
            (state IN ('ready', 'active') AND terminal_attempt_id IS NULL AND terminal_at_unix_ms IS NULL)
            OR (state IN ('succeeded', 'failed') AND terminal_attempt_id IS NOT NULL AND terminal_at_unix_ms IS NOT NULL)
        ),
        FOREIGN KEY(assignee_agent_id) REFERENCES wc_agent_identities(agent_id),
        FOREIGN KEY(source_conversation_id) REFERENCES wc_conversations(conversation_id),
        FOREIGN KEY(source_message_id) REFERENCES wc_conversation_messages(message_id)
    );
    CREATE INDEX IF NOT EXISTS idx_wc_agent_tasks_owner_updated
        ON wc_agent_tasks(owner_principal_digest, updated_at_unix_ms DESC, task_id);
    CREATE INDEX IF NOT EXISTS idx_wc_agent_tasks_assignee
        ON wc_agent_tasks(owner_principal_digest, assignee_agent_id, updated_at_unix_ms DESC);
";

const LEGACY_PHASE3_ATTEMPTS_DDL: &str = "
    CREATE TABLE wc_agent_task_attempts (
        attempt_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
        assignee_agent_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active', 'expired', 'succeeded', 'failed')),
        lease_expires_at_unix_ms INTEGER NOT NULL,
        attempt_fence TEXT NOT NULL UNIQUE,
        attempt_controller_generation INTEGER NOT NULL CHECK(attempt_controller_generation >= 1),
        created_at_unix_ms INTEGER NOT NULL,
        started_at_unix_ms INTEGER NOT NULL,
        terminal_at_unix_ms INTEGER,
        terminal_result TEXT,
        terminal_reason TEXT,
        CHECK((state = 'active' AND terminal_at_unix_ms IS NULL)
           OR (state != 'active' AND terminal_at_unix_ms IS NOT NULL)),
        UNIQUE(task_id, attempt_number),
        FOREIGN KEY(task_id) REFERENCES wc_agent_tasks(task_id),
        FOREIGN KEY(assignee_agent_id) REFERENCES wc_agent_identities(agent_id)
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_wc_agent_task_attempts_one_active
        ON wc_agent_task_attempts(task_id) WHERE state = 'active';
    CREATE INDEX IF NOT EXISTS idx_wc_agent_task_attempts_task_number
        ON wc_agent_task_attempts(task_id, attempt_number DESC);
    CREATE INDEX IF NOT EXISTS idx_wc_agent_task_attempts_assignee
        ON wc_agent_task_attempts(assignee_agent_id, state, lease_expires_at_unix_ms);
";

const LEGACY_PHASE3_WAIT_MATCHES_DDL: &str = "
    CREATE TABLE wc_agent_wait_matches (
        wait_id TEXT NOT NULL,
        sequence INTEGER NOT NULL CHECK(sequence >= 1 AND sequence <= 8),
        kind TEXT NOT NULL CHECK(kind = 'agent_task_terminal'),
        task_id TEXT NOT NULL,
        task_attempt_id TEXT NOT NULL,
        terminal_task_state TEXT NOT NULL CHECK(terminal_task_state IN ('succeeded', 'failed')),
        occurred_at_unix_ms INTEGER NOT NULL,
        PRIMARY KEY(wait_id, sequence),
        UNIQUE(wait_id, kind, task_id),
        FOREIGN KEY(wait_id) REFERENCES wc_agent_waits(wait_id),
        FOREIGN KEY(task_id) REFERENCES wc_agent_tasks(task_id),
        FOREIGN KEY(task_attempt_id) REFERENCES wc_agent_task_attempts(attempt_id)
    );
    CREATE INDEX IF NOT EXISTS idx_wc_agent_wait_matches_wait
        ON wc_agent_wait_matches(wait_id, sequence);
";

const LEGACY_PHASE3_ATTENTION_DDL: &str = "
    CREATE TABLE wc_agent_attention_events (
        event_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK(kind IN ('agent_task_terminal', 'goal_workflow_stalled')),
        owner_principal_kind TEXT NOT NULL,
        owner_principal_digest TEXT NOT NULL,
        target_agent_id TEXT NOT NULL,
        goal_id TEXT NOT NULL,
        task_id TEXT,
        task_attempt_id TEXT,
        terminal_task_state TEXT,
        workflow_session_id TEXT,
        observed_window_key TEXT,
        observation_principal_kind TEXT,
        observation_principal_id TEXT,
        last_meaningful_activity_at_ms INTEGER,
        last_seen_at_ms INTEGER,
        goal_revision INTEGER,
        created_at_unix_ms INTEGER NOT NULL,
        FOREIGN KEY(target_agent_id) REFERENCES wc_agent_identities(agent_id),
        FOREIGN KEY(goal_id) REFERENCES wc_goals(goal_id),
        FOREIGN KEY(task_id) REFERENCES wc_agent_tasks(task_id),
        FOREIGN KEY(task_attempt_id) REFERENCES wc_agent_task_attempts(attempt_id),
        CHECK (
            (kind = 'agent_task_terminal'
             AND task_id IS NOT NULL AND task_attempt_id IS NOT NULL
             AND terminal_task_state IS NOT NULL AND terminal_task_state IN ('succeeded', 'failed')
             AND workflow_session_id IS NULL AND observed_window_key IS NULL
             AND observation_principal_kind IS NULL AND observation_principal_id IS NULL
             AND last_meaningful_activity_at_ms IS NULL AND last_seen_at_ms IS NULL AND goal_revision IS NULL)
            OR
            (kind = 'goal_workflow_stalled'
             AND task_id IS NULL AND task_attempt_id IS NULL AND terminal_task_state IS NULL
             AND workflow_session_id IS NOT NULL AND observed_window_key IS NOT NULL
             AND observation_principal_kind IS NOT NULL AND observation_principal_id IS NOT NULL
             AND last_meaningful_activity_at_ms IS NOT NULL AND last_seen_at_ms IS NOT NULL
             AND goal_revision IS NOT NULL AND goal_revision >= 1
             AND last_meaningful_activity_at_ms < last_seen_at_ms
             AND last_seen_at_ms <= created_at_unix_ms)
        ),
        UNIQUE(kind, goal_id, task_attempt_id),
        UNIQUE(kind, goal_id, last_meaningful_activity_at_ms)
    );
    CREATE INDEX IF NOT EXISTS idx_wc_agent_attention_events_owner_created
        ON wc_agent_attention_events(owner_principal_digest, created_at_unix_ms, event_id);
    CREATE INDEX IF NOT EXISTS idx_wc_agent_attention_events_target_created
        ON wc_agent_attention_events(target_agent_id, created_at_unix_ms, event_id);
";

fn replace_with_legacy_phase3_tables(path: &std::path::Path, include_all: bool) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    let mut batch = String::from(
        "DROP TABLE wc_agent_attention_events;
         DROP TABLE wc_agent_wait_matches;
         DROP TABLE wc_agent_task_attempts;
         DROP TABLE wc_agent_tasks;",
    );
    batch.push_str(LEGACY_PHASE3_TASKS_DDL);
    if include_all {
        batch.push_str(LEGACY_PHASE3_ATTEMPTS_DDL);
        batch.push_str(LEGACY_PHASE3_WAIT_MATCHES_DDL);
        batch.push_str(LEGACY_PHASE3_ATTENTION_DDL);
    }
    conn.execute_batch(&batch).unwrap();
}

fn seed_legacy_phase3_rows(path: &std::path::Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "INSERT INTO wc_agent_identities
         (agent_id, owner_principal_kind, owner_principal_digest, handle, display_name,
          description, specialty_labels_json, profile_revision, created_at_unix_ms,
          updated_at_unix_ms, current_controller_generation)
         VALUES ('agent-legacy', 'user', 'digest', 'legacy', 'Legacy', '', '[]', 1, 1, 1, 0);
         INSERT INTO wc_goals
         (goal_id, owner_principal_kind, owner_principal_digest, title, objective,
          controller_agent_id, lifecycle, revision, created_at_unix_ms, updated_at_unix_ms)
         VALUES ('goal-legacy', 'user', 'digest', 'Goal', 'Objective', 'agent-legacy',
                 'active', 1, 1, 1);
         INSERT INTO wc_agent_tasks
         (task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id, title,
          instruction, state, latest_attempt_id, created_at_unix_ms, updated_at_unix_ms)
         VALUES ('task-legacy', 'user', 'digest', 'agent-legacy', 'Legacy task',
                 'Legacy instruction', 'ready', 'attempt-legacy', 1, 1);
         INSERT INTO wc_agent_task_attempts
         (attempt_id, task_id, attempt_number, assignee_agent_id, state,
          lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
          created_at_unix_ms, started_at_unix_ms)
         VALUES ('attempt-legacy', 'task-legacy', 1, 'agent-legacy', 'active', 5000,
                 'fence-legacy', 1, 1, 1);
         INSERT INTO wc_agent_waits
         (wait_id, owner_principal_kind, owner_principal_digest, target_agent_id,
          mode, state, revision, created_at_unix_ms, updated_at_unix_ms)
         VALUES ('wait-legacy', 'user', 'digest', 'agent-legacy', 'any', 'waiting', 1, 1, 1);
         INSERT INTO wc_agent_wait_matches
         (wait_id, sequence, kind, task_id, task_attempt_id, terminal_task_state,
          occurred_at_unix_ms)
         VALUES ('wait-legacy', 1, 'agent_task_terminal', 'task-legacy', 'attempt-legacy',
                 'succeeded', 1000);
         INSERT INTO wc_agent_attention_events
         (event_id, kind, owner_principal_kind, owner_principal_digest, target_agent_id,
          goal_id, task_id, task_attempt_id, terminal_task_state, created_at_unix_ms)
         VALUES ('event-legacy', 'agent_task_terminal', 'user', 'digest', 'agent-legacy',
                 'goal-legacy', 'task-legacy', 'attempt-legacy', 'succeeded', 1000);
         INSERT INTO wc_agent_wakes
         (wake_id, target_agent_id, trigger_kind, source_task_id, source_task_attempt_id,
          state, revision, created_at_unix_ms, updated_at_unix_ms)
         VALUES ('wake-legacy', 'agent-legacy', 'agent_task_attempt', 'task-legacy',
                 'attempt-legacy', 'pending', 1, 1, 1);
         INSERT INTO wc_agent_task_coding_runs
         (task_id, attempt_id, run_id, runtime_project_id, provider_id, provider_instance_id,
          authority_fingerprint, coding_agent_intent_fingerprint, binding_intent_fingerprint,
          dispatch_state, created_at_unix_ms, updated_at_unix_ms)
         VALUES ('task-legacy', 'attempt-legacy', 'run-legacy', 'agent:test', 'codex',
                 'codex-instance', 'authority', 'intent', 'binding', 'prepared', 1, 1);
         INSERT INTO human_approvals
         (approval_id, status, requester_principal, project, tool_name, risk_class,
          action_summary, execution_binding_hash, policy_epoch, created_at, expires_at)
         VALUES ('wc_appr_legacy01', 'pending', 'agent:legacy', 'demo', 'run_shell',
                 'high_risk', 'summary', 'binding-hash', 1, 1, 2);
         INSERT INTO workbench_submissions
         (principal_kind, principal_digest, submission_key, request_hash, task_id)
         VALUES ('user', 'digest', 'submission-legacy', 'request-hash', 'task-legacy');",
    )
    .unwrap();
}

#[test]
fn phase3_populated_legacy_tables_migrate_without_data_loss_and_allow_cancelled() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("phase3-populated.db");
    drop(Database::open(&path).unwrap());
    replace_with_legacy_phase3_tables(&path, true);
    seed_legacy_phase3_rows(&path);

    let db = Database::open(&path).unwrap();
    let conn = db.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row(
            "SELECT state FROM wc_agent_tasks WHERE task_id = 'task-legacy'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "ready"
    );
    assert_eq!(
        conn.query_row(
            "SELECT task_attempt_id FROM wc_agent_wait_matches WHERE wait_id = 'wait-legacy'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "attempt-legacy"
    );
    assert_eq!(
        conn.query_row("SELECT terminal_task_state FROM wc_agent_attention_events WHERE event_id = 'event-legacy'", [], |row| row.get::<_, String>(0)).unwrap(),
        "succeeded"
    );
    assert_eq!(
        conn.query_row(
            "SELECT state FROM wc_agent_wakes WHERE wake_id = 'wake-legacy'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "pending"
    );
    assert_eq!(
        conn.query_row(
            "SELECT dispatch_state FROM wc_agent_task_coding_runs WHERE run_id = 'run-legacy'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "prepared"
    );
    assert_eq!(
        conn.query_row(
            "SELECT status FROM human_approvals WHERE approval_id = 'wc_appr_legacy01'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "pending"
    );
    assert_eq!(
        conn.query_row(
            "SELECT task_id FROM workbench_submissions WHERE submission_key = 'submission-legacy'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "task-legacy"
    );
    let columns: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(wc_agent_tasks)").unwrap();
        stmt.query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(columns
        .iter()
        .any(|column| column == "cancel_requested_at_unix_ms"));
    let indexes: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(indexes
        .iter()
        .any(|name| name == "idx_wc_agent_attention_events_terminal_goal_task_null_attempt"));
    conn.execute(
        "INSERT INTO wc_agent_tasks
         (task_id, owner_principal_kind, owner_principal_digest, title, instruction, state,
          created_at_unix_ms, updated_at_unix_ms, terminal_at_unix_ms, cancel_requested_at_unix_ms)
         VALUES ('task-cancelled', 'user', 'digest', 'Cancelled', 'Instruction', 'cancelled',
                 2, 2, 2, 2)",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE wc_agent_task_attempts SET state = 'cancelled', terminal_at_unix_ms = 2 WHERE attempt_id = 'attempt-legacy'",
        [],
    )
    .unwrap();
    let violations = conn
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count();
    assert_eq!(violations, 0);
}

#[test]
fn phase3_partial_legacy_table_migrates_and_missing_tables_initialize() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("phase3-partial.db");
    drop(Database::open(&path).unwrap());
    replace_with_legacy_phase3_tables(&path, false);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO wc_agent_tasks
             (task_id, owner_principal_kind, owner_principal_digest, title, instruction, state,
              created_at_unix_ms, updated_at_unix_ms)
             VALUES ('partial-task', 'user', 'digest', 'Partial', 'Instruction', 'ready', 1, 1)",
            [],
        )
        .unwrap();
    }
    let db = Database::open(&path).unwrap();
    let conn = db.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT title FROM wc_agent_tasks WHERE task_id = 'partial-task'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "Partial"
    );
    for table in [
        "wc_agent_task_attempts",
        "wc_agent_wait_matches",
        "wc_agent_attention_events",
    ] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            exists, 1,
            "{table} must be initialized after partial migration"
        );
    }
    let sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'wc_agent_tasks'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(sql.contains("cancel_requested_at_unix_ms"));
    assert!(sql.contains("'cancelled'"));
}

#[test]
fn phase3_migration_foreign_key_failure_rolls_back_and_restores_foreign_keys() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("phase3-fk-rollback.db");
    drop(Database::open(&path).unwrap());
    replace_with_legacy_phase3_tables(&path, false);
    let legacy_task_sql;
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        conn.execute(
            "INSERT INTO wc_agent_tasks
             (task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id,
              title, instruction, state, created_at_unix_ms, updated_at_unix_ms)
             VALUES ('orphan-task', 'user', 'digest', 'missing-agent', 'Orphan', 'Instruction',
                     'ready', 1, 1)",
            [],
        )
        .unwrap();
        legacy_task_sql = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'wc_agent_tasks'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap();
    }
    let mut conn = Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    let error = Database::migrate_phase3_agent_task_cancellation(&mut conn)
        .expect_err("orphan legacy row must fail foreign_key_check")
        .to_string();
    assert!(error.contains("foreign_key_check"), "{error}");
    assert_eq!(
        conn.query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1,
        "migration rollback must restore foreign_keys enforcement"
    );
    let current_sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'wc_agent_tasks'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        current_sql, legacy_task_sql,
        "failed migration must leave original schema intact"
    );
    assert_eq!(
        conn.query_row(
            "SELECT assignee_agent_id FROM wc_agent_tasks WHERE task_id = 'orphan-task'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "missing-agent"
    );
    let temp_tables: i64 = conn
        .query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE '%\\_m1' ESCAPE '\\'", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        temp_tables, 0,
        "failed migration must not leave temp tables behind"
    );
}

#[test]
fn fresh_database_records_phase3_migration_marker_and_indexes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("fresh-phase3.db");
    let db = Database::open(&path).unwrap();
    let conn = db.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    let index_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_wc_agent_attention_events_terminal_goal_task_null_attempt'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(index_count, 1);
}

#[test]
fn audit_cleanup_preview_and_apply_work_before_and_after_phase3_migration() {
    use crate::audit_cleanup::{clean_runtime_status_audit, AuditCleanupMode};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit-cleanup-phase3.db");
    drop(Database::open(&path).unwrap());
    replace_with_legacy_phase3_tables(&path, true);
    let insert_event = |conn: &Connection, event_id: &str| {
        let snapshot = serde_json::json!({
            "output": {"service":"webcodex","version":"0.5.3","runners":{"clients":["private".repeat(4096)]}},
            "model_ergonomics":{"success":true},
            "other":{"keep":1}
        });
        conn.execute(
            "INSERT INTO action_events(event_id,session_id,started_at,ended_at,duration_ms,endpoint,
             operation,action_name,status,http_status,changed_files_json,ids_json,summary_json,server_trace_id)
             VALUES(?1,'session',1,2,1,'/api/runtime/status','get_runtime_status','getRuntimeStatus',
                    'success',200,'[]','{}',?2,'trace')",
            [event_id, snapshot.to_string().as_str()],
        )
        .unwrap();
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO action_sessions(session_id,status,created_at,updated_at,total_actions)
             VALUES('session','closed',1,2,1)",
            [],
        )
        .unwrap();
        insert_event(&conn, "legacy-event");
    }
    let preview_legacy = clean_runtime_status_audit(&path, AuditCleanupMode::Preview).unwrap();
    assert_eq!(preview_legacy.matching_events, 1);
    assert_eq!(preview_legacy.updated_events, 0);
    let apply_legacy =
        clean_runtime_status_audit(&path, AuditCleanupMode::Apply { vacuum: false }).unwrap();
    assert_eq!(apply_legacy.updated_events, 1);
    assert!(apply_legacy.backup_file.is_some());
    let db = Database::open(&path).unwrap();
    assert_eq!(
        db.conn_for_tests()
            .query_row(
                "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(db);
    {
        let conn = Connection::open(&path).unwrap();
        insert_event(&conn, "migrated-event");
    }
    let preview_migrated = clean_runtime_status_audit(&path, AuditCleanupMode::Preview).unwrap();
    assert_eq!(preview_migrated.matching_events, 1);
    let apply_migrated =
        clean_runtime_status_audit(&path, AuditCleanupMode::Apply { vacuum: false }).unwrap();
    assert_eq!(apply_migrated.updated_events, 1);
}

fn schema_table_columns(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .unwrap();
    stmt.query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn schema_trigger_names(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
        .unwrap();
    stmt.query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn drop_phase3_control_tables(conn: &Connection) {
    conn.execute_batch(
        "DROP TABLE IF EXISTS wc_control_plane_idempotency;
         DROP TABLE IF EXISTS wc_control_transitions;
         DROP TABLE IF EXISTS wc_task_verification_evidence;
         DROP TABLE IF EXISTS wc_task_budget_run_watermarks;
         DROP TABLE IF EXISTS wc_task_budgets;
         DROP TABLE IF EXISTS wc_task_worktree_leases;
         DROP TABLE IF EXISTS wc_task_dependencies;
         DROP TABLE IF EXISTS wc_control_plans;",
    )
    .unwrap();
}

fn replace_human_approvals_with_v053_shape(conn: &Connection) {
    conn.execute_batch(
        "DROP TABLE IF EXISTS human_approvals;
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
         CREATE INDEX idx_human_approvals_requester ON human_approvals(requester_principal);",
    )
    .unwrap();
}

const WAVE0_M1_TASKS_DDL: &str = "
    CREATE TABLE wc_agent_tasks (
        task_id TEXT PRIMARY KEY,
        owner_principal_kind TEXT NOT NULL,
        owner_principal_digest TEXT NOT NULL,
        assignee_agent_id TEXT,
        title TEXT NOT NULL,
        instruction TEXT NOT NULL,
        source_conversation_id TEXT,
        source_message_id TEXT,
        referenced_project_id TEXT,
        state TEXT NOT NULL CHECK(state IN ('ready', 'active', 'succeeded', 'failed', 'cancelled')),
        latest_attempt_id TEXT,
        terminal_attempt_id TEXT,
        created_at_unix_ms INTEGER NOT NULL,
        updated_at_unix_ms INTEGER NOT NULL,
        terminal_at_unix_ms INTEGER,
        cancel_requested_at_unix_ms INTEGER,
        CHECK(
            (state IN ('ready', 'active') AND terminal_attempt_id IS NULL AND terminal_at_unix_ms IS NULL)
            OR (state IN ('succeeded', 'failed') AND terminal_attempt_id IS NOT NULL AND terminal_at_unix_ms IS NOT NULL)
            OR (state = 'cancelled' AND terminal_at_unix_ms IS NOT NULL)
        ),
        FOREIGN KEY(assignee_agent_id) REFERENCES wc_agent_identities(agent_id),
        FOREIGN KEY(source_conversation_id) REFERENCES wc_conversations(conversation_id),
        FOREIGN KEY(source_message_id) REFERENCES wc_conversation_messages(message_id)
    );
    CREATE INDEX idx_wc_agent_tasks_owner_updated
        ON wc_agent_tasks(owner_principal_digest, updated_at_unix_ms DESC, task_id);
    CREATE INDEX idx_wc_agent_tasks_assignee
        ON wc_agent_tasks(owner_principal_digest, assignee_agent_id, updated_at_unix_ms DESC);
";

const WAVE0_M1_ATTEMPTS_DDL: &str = "
    CREATE TABLE wc_agent_task_attempts (
        attempt_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
        assignee_agent_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active', 'expired', 'succeeded', 'failed', 'cancelled')),
        lease_expires_at_unix_ms INTEGER NOT NULL,
        attempt_fence TEXT NOT NULL UNIQUE,
        attempt_controller_generation INTEGER NOT NULL CHECK(attempt_controller_generation >= 1),
        created_at_unix_ms INTEGER NOT NULL,
        started_at_unix_ms INTEGER NOT NULL,
        terminal_at_unix_ms INTEGER,
        terminal_result TEXT,
        terminal_reason TEXT,
        CHECK(
            (state = 'active' AND terminal_at_unix_ms IS NULL)
            OR (state != 'active' AND terminal_at_unix_ms IS NOT NULL)
        ),
        UNIQUE(task_id, attempt_number),
        FOREIGN KEY(task_id) REFERENCES wc_agent_tasks(task_id),
        FOREIGN KEY(assignee_agent_id) REFERENCES wc_agent_identities(agent_id)
    );
    CREATE UNIQUE INDEX idx_wc_agent_task_attempts_one_active
        ON wc_agent_task_attempts(task_id) WHERE state = 'active';
    CREATE INDEX idx_wc_agent_task_attempts_task_number
        ON wc_agent_task_attempts(task_id, attempt_number DESC);
    CREATE INDEX idx_wc_agent_task_attempts_assignee
        ON wc_agent_task_attempts(assignee_agent_id, state, lease_expires_at_unix_ms);
";

fn build_wave0_m1_database(path: &std::path::PathBuf) {
    drop(Database::open(path).unwrap());
    {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        drop_phase3_control_tables(&conn);
        replace_human_approvals_with_v053_shape(&conn);
        conn.execute_batch(
            "DROP TABLE wc_agent_task_attempts;
             DROP TABLE wc_agent_tasks;",
        )
        .unwrap();
        conn.execute_batch(WAVE0_M1_TASKS_DDL).unwrap();
        conn.execute_batch(WAVE0_M1_ATTEMPTS_DDL).unwrap();
        conn.execute(
            "INSERT INTO wc_schema_migrations(domain, version, applied_at_unix_ms)
             VALUES ('phase3', 1, 1)
             ON CONFLICT(domain) DO UPDATE SET version = 1",
            [],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO wc_agent_identities
             (agent_id, owner_principal_kind, owner_principal_digest, handle, display_name,
              description, specialty_labels_json, profile_revision, created_at_unix_ms,
              updated_at_unix_ms, current_controller_generation)
             VALUES ('agent-wave0', 'user', 'digest', 'wave0', 'Wave0', '', '[]', 1, 1, 1, 0);
             INSERT INTO wc_goals
             (goal_id, owner_principal_kind, owner_principal_digest, title, objective,
              controller_agent_id, lifecycle, revision, created_at_unix_ms, updated_at_unix_ms)
             VALUES ('goal-wave0', 'user', 'digest', 'Goal', 'Objective', 'agent-wave0',
                     'active', 1, 1, 1);
             INSERT INTO wc_agent_tasks
             (task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id, title,
              instruction, state, latest_attempt_id, created_at_unix_ms, updated_at_unix_ms)
             VALUES ('task-wave0', 'user', 'digest', 'agent-wave0', 'Wave0 task',
                     'Instruction', 'ready', 'attempt-wave0', 1, 1);
             INSERT INTO wc_agent_task_attempts
             (attempt_id, task_id, attempt_number, assignee_agent_id, state,
              lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
              created_at_unix_ms, started_at_unix_ms)
             VALUES ('attempt-wave0', 'task-wave0', 1, 'agent-wave0', 'active', 5000,
                     'fence-wave0', 1, 1, 1);
             INSERT INTO human_approvals
             (approval_id, status, requester_principal, project, tool_name, risk_class,
              action_summary, execution_binding_hash, policy_epoch, created_at, expires_at)
             VALUES ('wc_appr_wave00001', 'pending', 'agent:wave0', 'demo', 'run_shell',
                     'destructive_mutation', 'summary', 'binding', 1, 1, 500);",
        )
        .unwrap();
    }
}

#[test]
fn phase3_fresh_database_has_final_ddl_triggers_and_m2_marker() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("fresh-final.db");
    let db = Database::open(&path).unwrap();
    let conn = db.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    let approval_columns = schema_table_columns(&conn, "human_approvals");
    for required in [
        "agent_task_id",
        "agent_task_attempt_id",
        "control_plan_id",
        "approval_origin",
        "origin_binding_json",
        "origin_binding_sha256",
    ] {
        assert!(approval_columns.iter().any(|c| c == required), "{required}");
    }
    let task_columns = schema_table_columns(&conn, "wc_agent_tasks");
    for required in [
        "plan_id",
        "goal_step_id",
        "role",
        "priority",
        "input_whitelist_json",
        "max_attempts",
        "verification_required",
        "require_independent_review",
        "queued_at_unix_ms",
        "dispatch_reconciled_generation",
        "cancel_requested_at_unix_ms",
        "cancel_reason",
        "verification_evidence_id",
        "failure_class",
    ] {
        assert!(task_columns.iter().any(|c| c == required), "{required}");
    }
    let attempt_columns = schema_table_columns(&conn, "wc_agent_task_attempts");
    for required in [
        "verification_phase",
        "input_wait_message_id",
        "cancel_requested_at_unix_ms",
        "failure_class",
    ] {
        assert!(attempt_columns.iter().any(|c| c == required), "{required}");
    }
    let tables: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for table in [
        "wc_control_plans",
        "wc_task_dependencies",
        "wc_task_worktree_leases",
        "wc_task_budgets",
        "wc_task_budget_run_watermarks",
        "wc_task_verification_evidence",
        "wc_control_transitions",
        "wc_control_plane_idempotency",
    ] {
        assert!(tables.iter().any(|name| name == table), "{table}");
    }
    let triggers = schema_trigger_names(&conn);
    for trigger in [
        "trg_wc_task_verification_evidence_no_self_review",
        "trg_wc_task_verification_evidence_immutable",
        "trg_wc_task_verification_evidence_referenced",
    ] {
        assert!(triggers.iter().any(|name| name == trigger), "{trigger}");
    }
    let indexes: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for index in [
        "idx_wc_control_plans_active_goal",
        "idx_wc_task_worktree_leases_live_project",
        "idx_wc_task_worktree_leases_live_root",
        "idx_wc_task_worktree_leases_live_attempt",
        "idx_wc_task_worktree_leases_live_task",
        "idx_wc_control_plane_idempotency_created",
    ] {
        assert!(indexes.iter().any(|name| name == index), "{index}");
    }
    drop(conn);
    drop(db);
    // Reopening an already-migrated fresh DB performs no M2 rewrite.
    let reopened = Database::open(&path).unwrap();
    let conn = reopened.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(schema_trigger_names(&conn).len(), triggers.len());
}

#[test]
fn phase3_populated_v053_fixture_migrates_through_m1_and_m2() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("populated-v053.db");
    drop(Database::open(&path).unwrap());
    replace_with_legacy_phase3_tables(&path, true);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        drop_phase3_control_tables(&conn);
        replace_human_approvals_with_v053_shape(&conn);
        conn.execute_batch("DROP TABLE wc_schema_migrations;")
            .unwrap();
    }
    seed_legacy_phase3_rows(&path);

    let db = Database::open(&path).unwrap();
    let conn = db.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row(
            "SELECT state FROM wc_agent_tasks WHERE task_id = 'task-legacy'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "ready"
    );
    assert!(schema_table_columns(&conn, "wc_agent_tasks")
        .iter()
        .any(|c| c == "verification_required"));
    assert!(schema_table_columns(&conn, "wc_agent_task_attempts")
        .iter()
        .any(|c| c == "verification_phase"));
    let origin: String = conn
        .query_row(
            "SELECT approval_origin FROM human_approvals WHERE approval_id = 'wc_appr_legacy01'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(origin, "tool_gate");
    let origin_binding: Option<String> = conn
        .query_row(
            "SELECT origin_binding_json FROM human_approvals WHERE approval_id = 'wc_appr_legacy01'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(origin_binding.is_none());
    let tables: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for table in [
        "wc_control_plans",
        "wc_task_dependencies",
        "wc_task_worktree_leases",
        "wc_task_budgets",
        "wc_task_budget_run_watermarks",
        "wc_task_verification_evidence",
        "wc_control_transitions",
        "wc_control_plane_idempotency",
    ] {
        assert!(tables.iter().any(|name| name == table), "{table}");
    }
    let triggers = schema_trigger_names(&conn);
    for trigger in [
        "trg_wc_task_verification_evidence_no_self_review",
        "trg_wc_task_verification_evidence_immutable",
        "trg_wc_task_verification_evidence_referenced",
    ] {
        assert_eq!(
            triggers
                .iter()
                .filter(|name| name.as_str() == trigger)
                .count(),
            1,
            "{trigger}"
        );
    }
    // Fresh final columns accept new control-plane state after migration.
    conn.execute(
        "INSERT INTO wc_agent_tasks
         (task_id, owner_principal_kind, owner_principal_digest, title, instruction, state,
          created_at_unix_ms, updated_at_unix_ms, plan_id, role, verification_required,
          dispatch_reconciled_generation)
         VALUES ('task-post-migration', 'user', 'digest', 'Post', 'Instruction', 'ready',
                 10, 10, 'plan-x', 'implementer', 1, 1)",
        [],
    )
    .unwrap();
}

#[test]
fn phase3_wave0_m1_migrated_database_receives_missing_phase3_columns() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("wave0-m1.db");
    build_wave0_m1_database(&path);
    let db = Database::open(&path).unwrap();
    let conn = db.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    for column in [
        "plan_id",
        "goal_step_id",
        "role",
        "priority",
        "input_whitelist_json",
        "max_attempts",
        "verification_required",
        "require_independent_review",
        "queued_at_unix_ms",
        "dispatch_reconciled_generation",
        "cancel_reason",
        "verification_evidence_id",
        "failure_class",
    ] {
        assert!(
            schema_table_columns(&conn, "wc_agent_tasks")
                .iter()
                .any(|c| c == column),
            "wc_agent_tasks.{column}"
        );
    }
    for column in [
        "verification_phase",
        "input_wait_message_id",
        "cancel_requested_at_unix_ms",
        "failure_class",
    ] {
        assert!(
            schema_table_columns(&conn, "wc_agent_task_attempts")
                .iter()
                .any(|c| c == column),
            "wc_agent_task_attempts.{column}"
        );
    }
    for column in [
        "agent_task_id",
        "agent_task_attempt_id",
        "control_plan_id",
        "approval_origin",
        "origin_binding_json",
        "origin_binding_sha256",
    ] {
        assert!(
            schema_table_columns(&conn, "human_approvals")
                .iter()
                .any(|c| c == column),
            "human_approvals.{column}"
        );
    }
    assert!(schema_trigger_names(&conn)
        .iter()
        .any(|t| t == "trg_wc_task_verification_evidence_no_self_review"));
    assert_eq!(
        conn.query_row(
            "SELECT title FROM wc_agent_tasks WHERE task_id = 'task-wave0'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "Wave0 task"
    );
    assert_eq!(
        conn.query_row(
            "SELECT approval_origin FROM human_approvals WHERE approval_id = 'wc_appr_wave00001'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "tool_gate"
    );
    let default_gen: i64 = conn
        .query_row(
            "SELECT dispatch_reconciled_generation FROM wc_agent_tasks WHERE task_id = 'task-wave0'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(default_gen, 1);
    let default_phase: String = conn
        .query_row(
            "SELECT verification_phase FROM wc_agent_task_attempts WHERE attempt_id = 'attempt-wave0'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(default_phase, "none");
}

#[test]
fn phase3_partial_m2_upgrade_is_idempotent() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("partial-m2.db");
    build_wave0_m1_database(&path);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "ALTER TABLE human_approvals ADD COLUMN agent_task_id TEXT;
             ALTER TABLE wc_agent_tasks ADD COLUMN plan_id TEXT;
             ALTER TABLE wc_agent_task_attempts ADD COLUMN failure_class TEXT;",
        )
        .unwrap();
    }
    let db = Database::open(&path).unwrap();
    let first_schema: Vec<(String, String)> = {
        let conn = db.conn_for_tests();
        assert_eq!(
            conn.query_row(
                "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            2
        );
        let mut stmt = conn
            .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    drop(db);
    let reopened = Database::open(&path).unwrap();
    let conn = reopened.conn_for_tests();
    assert_eq!(
        conn.query_row(
            "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    let second_schema: Vec<(String, String)> = {
        let mut stmt = conn
            .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(first_schema, second_schema);
    let triggers = schema_trigger_names(&conn);
    for trigger in [
        "trg_wc_task_verification_evidence_no_self_review",
        "trg_wc_task_verification_evidence_immutable",
        "trg_wc_task_verification_evidence_referenced",
    ] {
        assert_eq!(
            triggers
                .iter()
                .filter(|name| name.as_str() == trigger)
                .count(),
            1,
            "{trigger}"
        );
    }
    assert!(schema_table_columns(&conn, "human_approvals")
        .iter()
        .any(|c| c == "origin_binding_sha256"));
    assert!(schema_table_columns(&conn, "wc_agent_tasks")
        .iter()
        .any(|c| c == "verification_evidence_id"));
    assert!(schema_table_columns(&conn, "wc_agent_task_attempts")
        .iter()
        .any(|c| c == "input_wait_message_id"));
}
