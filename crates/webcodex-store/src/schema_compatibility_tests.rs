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
