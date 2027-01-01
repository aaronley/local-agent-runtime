use super::Database;
use anyhow::Context;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::PathBuf;

const PHASE3_AGENT_TASKS_M1_DDL: &str = "
    CREATE TABLE wc_agent_tasks_m1 (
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
    );";

const PHASE3_AGENT_TASK_ATTEMPTS_M1_DDL: &str = "
    CREATE TABLE wc_agent_task_attempts_m1 (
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
    );";

const PHASE3_AGENT_WAIT_MATCHES_M1_DDL: &str = "
    CREATE TABLE wc_agent_wait_matches_m1 (
        wait_id TEXT NOT NULL,
        sequence INTEGER NOT NULL CHECK(sequence >= 1 AND sequence <= 8),
        kind TEXT NOT NULL CHECK(kind = 'agent_task_terminal'),
        task_id TEXT NOT NULL,
        task_attempt_id TEXT,
        terminal_task_state TEXT NOT NULL CHECK(terminal_task_state IN ('succeeded', 'failed', 'cancelled')),
        occurred_at_unix_ms INTEGER NOT NULL,
        PRIMARY KEY(wait_id, sequence),
        UNIQUE(wait_id, kind, task_id),
        FOREIGN KEY(wait_id) REFERENCES wc_agent_waits(wait_id),
        FOREIGN KEY(task_id) REFERENCES wc_agent_tasks(task_id),
        FOREIGN KEY(task_attempt_id) REFERENCES wc_agent_task_attempts(attempt_id)
    );";

const PHASE3_AGENT_ATTENTION_EVENTS_M1_DDL: &str = "
    CREATE TABLE wc_agent_attention_events_m1 (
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
             AND task_id IS NOT NULL
             AND terminal_task_state IS NOT NULL AND terminal_task_state IN ('succeeded', 'failed', 'cancelled')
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
    );";

const PHASE3_TASKS_M1_COLUMNS: &[&str] = &[
    "task_id",
    "owner_principal_kind",
    "owner_principal_digest",
    "assignee_agent_id",
    "title",
    "instruction",
    "source_conversation_id",
    "source_message_id",
    "referenced_project_id",
    "state",
    "latest_attempt_id",
    "terminal_attempt_id",
    "created_at_unix_ms",
    "updated_at_unix_ms",
    "terminal_at_unix_ms",
    "cancel_requested_at_unix_ms",
];

const PHASE3_ATTEMPTS_M1_COLUMNS: &[&str] = &[
    "attempt_id",
    "task_id",
    "attempt_number",
    "assignee_agent_id",
    "state",
    "lease_expires_at_unix_ms",
    "attempt_fence",
    "attempt_controller_generation",
    "created_at_unix_ms",
    "started_at_unix_ms",
    "terminal_at_unix_ms",
    "terminal_result",
    "terminal_reason",
];

const PHASE3_WAIT_MATCHES_M1_COLUMNS: &[&str] = &[
    "wait_id",
    "sequence",
    "kind",
    "task_id",
    "task_attempt_id",
    "terminal_task_state",
    "occurred_at_unix_ms",
];

const PHASE3_ATTENTION_EVENTS_M1_COLUMNS: &[&str] = &[
    "event_id",
    "kind",
    "owner_principal_kind",
    "owner_principal_digest",
    "target_agent_id",
    "goal_id",
    "task_id",
    "task_attempt_id",
    "terminal_task_state",
    "workflow_session_id",
    "observed_window_key",
    "observation_principal_kind",
    "observation_principal_id",
    "last_meaningful_activity_at_ms",
    "last_seen_at_ms",
    "goal_revision",
    "created_at_unix_ms",
];

const PHASE3_TASKS_INDEXES: &str = "
    CREATE INDEX IF NOT EXISTS idx_wc_agent_tasks_owner_updated
        ON wc_agent_tasks(owner_principal_digest, updated_at_unix_ms DESC, task_id);
    CREATE INDEX IF NOT EXISTS idx_wc_agent_tasks_assignee
        ON wc_agent_tasks(owner_principal_digest, assignee_agent_id, updated_at_unix_ms DESC);";

const PHASE3_ATTEMPTS_INDEXES: &str = "
    CREATE UNIQUE INDEX IF NOT EXISTS idx_wc_agent_task_attempts_one_active
        ON wc_agent_task_attempts(task_id) WHERE state = 'active';
    CREATE INDEX IF NOT EXISTS idx_wc_agent_task_attempts_task_number
        ON wc_agent_task_attempts(task_id, attempt_number DESC);
    CREATE INDEX IF NOT EXISTS idx_wc_agent_task_attempts_assignee
        ON wc_agent_task_attempts(assignee_agent_id, state, lease_expires_at_unix_ms);";

const PHASE3_WAIT_MATCHES_INDEXES: &str = "
    CREATE INDEX IF NOT EXISTS idx_wc_agent_wait_matches_wait
        ON wc_agent_wait_matches(wait_id, sequence);";

const PHASE3_ATTENTION_EVENTS_INDEXES: &str = "
    CREATE INDEX IF NOT EXISTS idx_wc_agent_attention_events_owner_created
        ON wc_agent_attention_events(owner_principal_digest, created_at_unix_ms, event_id);
    CREATE INDEX IF NOT EXISTS idx_wc_agent_attention_events_target_created
        ON wc_agent_attention_events(target_agent_id, created_at_unix_ms, event_id);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_wc_agent_attention_events_terminal_goal_task_null_attempt
        ON wc_agent_attention_events(goal_id, task_id)
        WHERE kind = 'agent_task_terminal' AND task_attempt_id IS NULL;";

struct Phase3MigrationTable {
    name: &'static str,
    temp: &'static str,
    ddl: &'static str,
    columns: &'static [&'static str],
    indexes: &'static str,
    requires_rebuild: fn(&str) -> bool,
}

fn normalized_sql(sql: &str) -> String {
    sql.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn tasks_requires_phase3_rebuild(sql: &str) -> bool {
    let sql = normalized_sql(sql);
    !sql.contains("'cancelled'") || !sql.contains("cancel_requested_at_unix_ms")
}

fn attempts_requires_phase3_rebuild(sql: &str) -> bool {
    !normalized_sql(sql).contains("'cancelled'")
}

fn wait_matches_requires_phase3_rebuild(sql: &str) -> bool {
    let sql = normalized_sql(sql);
    !sql.contains("'cancelled'") || sql.contains("task_attempt_id text not null")
}

fn attention_events_requires_phase3_rebuild(sql: &str) -> bool {
    let sql = normalized_sql(sql);
    !sql.contains("'cancelled'") || sql.contains("task_attempt_id is not null")
}

fn phase3_tables() -> [Phase3MigrationTable; 4] {
    [
        Phase3MigrationTable {
            name: "wc_agent_tasks",
            temp: "wc_agent_tasks_m1",
            ddl: PHASE3_AGENT_TASKS_M1_DDL,
            columns: PHASE3_TASKS_M1_COLUMNS,
            indexes: PHASE3_TASKS_INDEXES,
            requires_rebuild: tasks_requires_phase3_rebuild,
        },
        Phase3MigrationTable {
            name: "wc_agent_task_attempts",
            temp: "wc_agent_task_attempts_m1",
            ddl: PHASE3_AGENT_TASK_ATTEMPTS_M1_DDL,
            columns: PHASE3_ATTEMPTS_M1_COLUMNS,
            indexes: PHASE3_ATTEMPTS_INDEXES,
            requires_rebuild: attempts_requires_phase3_rebuild,
        },
        Phase3MigrationTable {
            name: "wc_agent_wait_matches",
            temp: "wc_agent_wait_matches_m1",
            ddl: PHASE3_AGENT_WAIT_MATCHES_M1_DDL,
            columns: PHASE3_WAIT_MATCHES_M1_COLUMNS,
            indexes: PHASE3_WAIT_MATCHES_INDEXES,
            requires_rebuild: wait_matches_requires_phase3_rebuild,
        },
        Phase3MigrationTable {
            name: "wc_agent_attention_events",
            temp: "wc_agent_attention_events_m1",
            ddl: PHASE3_AGENT_ATTENTION_EVENTS_M1_DDL,
            columns: PHASE3_ATTENTION_EVENTS_M1_COLUMNS,
            indexes: PHASE3_ATTENTION_EVENTS_INDEXES,
            requires_rebuild: attention_events_requires_phase3_rebuild,
        },
    ]
}

impl Database {
    pub fn open(db_path: &PathBuf) -> anyhow::Result<Self> {
        let mut conn = Connection::open(db_path)?;
        // Reject unsupported persisted domains before WAL or schema writes.
        Self::validate_agent_wake_schema(&conn)?;
        validate_supported_domain_schemas(&conn)?;
        Self::migrate_phase3_agent_task_cancellation(&mut conn)?;
        // Single-operator deployment: prefer durability + predictable locking
        // over multi-writer shared-cache gymnastics. WAL lets readers (CLI
        // inspect, sqlite3) coexist with the server without default BUSY.
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            PRAGMA recursive_triggers = ON;
            ",
        )?;
        let state_path = std::fs::canonicalize(db_path).context("resolve database state path")?;
        let db = Self::from_connection(conn, state_path);
        db.init_tables()?;
        // Re-key only provably owned legacy managed-OAuth Operator rows before
        // access-token cleanup. An ambiguous or missing attribution remains
        // untouched. Page-bounded reads finish the retained startup snapshot
        // before cleanup can remove the only grant attribution for later rows.
        db.migrate_legacy_managed_oauth_operator_messages()?;
        // Personal-use instance: reclaim dead auth rows on every open rather
        // than running a background reaper.
        let now = chrono::Utc::now().timestamp();
        db.purge_stale_auth_rows(now)?;
        db.prune_job_receipts(now)?;
        db.prune_events(chrono::Utc::now().timestamp_micros())?;
        // All schema/backfill/startup writes complete on the sole writer first.
        db.open_history_reader()?;
        Ok(db)
    }

    fn migrate_phase3_agent_task_cancellation(conn: &mut Connection) -> anyhow::Result<()> {
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        let tables = phase3_tables();
        let mut existing: Vec<(&Phase3MigrationTable, String)> = Vec::new();
        for table in &tables {
            let sql: Option<String> = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table.name],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(sql) = sql {
                existing.push((table, sql));
            }
        }
        let needs_rebuild = existing
            .iter()
            .any(|(table, sql)| (table.requires_rebuild)(sql));
        let migrations_table: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'wc_schema_migrations'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let phase3_version = if migrations_table.is_some() {
            conn.query_row(
                "SELECT version FROM wc_schema_migrations WHERE domain = 'phase3'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
        } else {
            None
        };
        let version_ok = phase3_version.unwrap_or(0) >= 1;
        if !needs_rebuild {
            if version_ok {
                return Ok(());
            }
            let record_result = (|| -> anyhow::Result<()> {
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS wc_schema_migrations (
                        domain TEXT PRIMARY KEY,
                        version INTEGER NOT NULL,
                        applied_at_unix_ms INTEGER NOT NULL
                    );",
                )?;
                conn.execute(
                    "INSERT INTO wc_schema_migrations(domain, version, applied_at_unix_ms)
                     VALUES ('phase3', 1, ?1)
                     ON CONFLICT(domain) DO UPDATE SET
                         version = excluded.version,
                         applied_at_unix_ms = excluded.applied_at_unix_ms",
                    params![chrono::Utc::now().timestamp_millis()],
                )?;
                conn.execute_batch("COMMIT;")?;
                Ok(())
            })();
            if record_result.is_err() {
                let _ = conn.execute_batch("ROLLBACK;");
            }
            record_result?;
            return Ok(());
        }

        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let migration_result = (|| -> anyhow::Result<()> {
            conn.execute_batch("BEGIN IMMEDIATE;")?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS wc_schema_migrations (
                    domain TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    applied_at_unix_ms INTEGER NOT NULL
                );",
            )?;
            for (table, _) in &existing {
                let mut source_columns = std::collections::BTreeSet::new();
                {
                    let mut statement =
                        conn.prepare(&format!("PRAGMA table_info({})", table.name))?;
                    let mut rows = statement.query([])?;
                    while let Some(row) = rows.next()? {
                        source_columns.insert(row.get::<_, String>(1)?);
                    }
                }
                let common_columns: Vec<&str> = table
                    .columns
                    .iter()
                    .copied()
                    .filter(|column| source_columns.contains(*column))
                    .collect();
                if common_columns.is_empty() {
                    return Err(anyhow::anyhow!(
                        "phase3 migration found no compatible columns for table {}",
                        table.name
                    ));
                }
                conn.execute_batch(&format!("DROP TABLE IF EXISTS {};", table.temp))?;
                conn.execute_batch(table.ddl)?;
                let columns = common_columns.join(", ");
                conn.execute(
                    &format!(
                        "INSERT INTO {} ({}) SELECT {} FROM {}",
                        table.temp, columns, columns, table.name
                    ),
                    [],
                )?;
            }
            for (table, _) in existing.iter().rev() {
                conn.execute_batch(&format!("DROP TABLE {};", table.name))?;
            }
            for (table, _) in &existing {
                conn.execute_batch(&format!(
                    "ALTER TABLE {} RENAME TO {};",
                    table.temp, table.name
                ))?;
            }
            for (table, _) in &existing {
                conn.execute_batch(table.indexes)?;
            }
            conn.execute(
                "INSERT INTO wc_schema_migrations(domain, version, applied_at_unix_ms)
                 VALUES ('phase3', 1, ?1)
                 ON CONFLICT(domain) DO UPDATE SET
                     version = excluded.version,
                     applied_at_unix_ms = excluded.applied_at_unix_ms",
                params![chrono::Utc::now().timestamp_millis()],
            )?;
            {
                let mut statement = conn.prepare("PRAGMA foreign_key_check;")?;
                let mut rows = statement.query([])?;
                if let Some(row) = rows.next()? {
                    let table: String = row.get(0)?;
                    return Err(anyhow::anyhow!(
                        "phase3 migration foreign_key_check failed for table {table}"
                    ));
                }
            }
            conn.execute_batch("COMMIT;")?;
            Ok(())
        })();
        if migration_result.is_err() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
        let restore_result = conn.execute_batch("PRAGMA foreign_keys = ON;");
        migration_result?;
        restore_result?;
        Ok(())
    }
    /// Delete expired / used / revoked auth material that can never be used
    /// again. Safe to call repeatedly; returns the total number of deleted rows.
    pub fn purge_stale_auth_rows(&self, now: i64) -> anyhow::Result<usize> {
        let conn = self.lock_connection(crate::StoreDomain::Core);
        let mut deleted = 0usize;
        deleted += conn.execute(
            "DELETE FROM oauth_authorization_codes
             WHERE expires_at <= ?1 OR used_at IS NOT NULL OR revoked_at IS NOT NULL",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM oauth_access_tokens
             WHERE expires_at <= ?1 OR revoked_at IS NOT NULL",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM oauth_refresh_tokens
             WHERE expires_at <= ?1 OR revoked_at IS NOT NULL",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM pairing_codes
             WHERE expires_at <= ?1 OR used_at IS NOT NULL",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM api_keys
             WHERE revoked_at IS NOT NULL
                OR (expires_at IS NOT NULL AND expires_at <= ?1)",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM account_credentials
             WHERE revoked_at IS NOT NULL",
            [],
        )?;
        deleted += conn.execute(
            "DELETE FROM secret_leases
             WHERE revoked_at IS NOT NULL OR expires_at <= ?1",
            rusqlite::params![now],
        )?;
        Ok(deleted)
    }

    /// Batched variant of [`Self::purge_stale_auth_rows`] for long-running
    /// operation: identical predicates, but each table loses at most
    /// `per_table_limit` rows per call, so a large backlog shrinks over
    /// consecutive calls without any single unbounded bulk delete holding the
    /// writer connection. Every denied row is rejected on presentation whether
    /// its row is present (revoked/expired classification) or already purged
    /// (unknown token), so the cleanup does not weaken the auth contract.
    /// Returns the number of rows deleted in this call.
    pub fn purge_stale_auth_rows_batch(
        &self,
        now: i64,
        per_table_limit: i64,
    ) -> anyhow::Result<usize> {
        // Inline the (validated, positive) limit: DELETE .. LIMIT needs a
        // compile-time SQLite option, the rowid subquery form does not.
        let limit = per_table_limit.max(1);
        let conn = self.lock_connection(crate::StoreDomain::Core);
        let mut deleted = 0usize;
        let tables: [(&str, &str, bool); 7] = [
            (
                "oauth_authorization_codes",
                "expires_at <= ?1 OR used_at IS NOT NULL OR revoked_at IS NOT NULL",
                true,
            ),
            (
                "oauth_access_tokens",
                "expires_at <= ?1 OR revoked_at IS NOT NULL",
                true,
            ),
            (
                "oauth_refresh_tokens",
                "expires_at <= ?1 OR revoked_at IS NOT NULL",
                true,
            ),
            (
                "pairing_codes",
                "expires_at <= ?1 OR used_at IS NOT NULL",
                true,
            ),
            (
                "api_keys",
                "revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?1)",
                true,
            ),
            ("account_credentials", "revoked_at IS NOT NULL", false),
            (
                "secret_leases",
                "revoked_at IS NOT NULL OR expires_at <= ?1",
                true,
            ),
        ];
        for (table, predicate, binds_now) in tables {
            let sql = format!(
                "DELETE FROM {table} WHERE rowid IN
                 (SELECT rowid FROM {table} WHERE ({predicate}) LIMIT {limit})"
            );
            deleted += if binds_now {
                conn.execute(&sql, rusqlite::params![now])?
            } else {
                conn.execute(&sql, [])?
            };
        }
        Ok(deleted)
    }

    fn init_tables(&self) -> anyhow::Result<()> {
        let mut conn = self.lock_connection(crate::StoreDomain::Schema);
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS wc_schema_migrations (
                domain TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                applied_at_unix_ms INTEGER NOT NULL
            );",
        )?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS wc_external_observations (
                session_id TEXT NOT NULL,
                project TEXT NOT NULL,
                adapter_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                exit_code INTEGER,
                recorded_at INTEGER NOT NULL,
                PRIMARY KEY(session_id, adapter_id, event_id)
            );
            CREATE TABLE IF NOT EXISTS wc_job_receipts (
                job_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                runner_instance_id TEXT NOT NULL,
                auth_kind TEXT NOT NULL,
                auth_partition TEXT,
                owner_at_admission TEXT,
                kind TEXT NOT NULL,
                snapshot TEXT NOT NULL,
                terminal_observed_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workbench_preferences (
                principal_kind TEXT NOT NULL,
                principal_digest TEXT NOT NULL,
                display_name TEXT NOT NULL,
                PRIMARY KEY(principal_kind, principal_digest)
            );
            CREATE TABLE IF NOT EXISTS workbench_submissions (
                principal_kind TEXT NOT NULL,
                principal_digest TEXT NOT NULL,
                submission_key TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                task_id TEXT REFERENCES wc_agent_tasks(task_id),
                PRIMARY KEY(principal_kind, principal_digest, submission_key)
            );
            CREATE INDEX IF NOT EXISTS idx_job_receipts_expiry ON wc_job_receipts(expires_at);
            CREATE INDEX IF NOT EXISTS idx_job_receipts_runner_history
                ON wc_job_receipts(client_id, terminal_observed_at DESC, job_id DESC);

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                display_name TEXT,
                role TEXT NOT NULL DEFAULT 'user',
                disabled_at INTEGER,
                updated_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                key_prefix TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER,
                scopes TEXT NOT NULL DEFAULT '',
                expires_at INTEGER,
                kind TEXT NOT NULL DEFAULT 'user',
                allowed_client_id TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
            CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id);

            CREATE TABLE IF NOT EXISTS account_credentials (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                credential_hash TEXT NOT NULL UNIQUE,
                credential_prefix TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_account_credentials_hash ON account_credentials(credential_hash);
            CREATE INDEX IF NOT EXISTS idx_account_credentials_user_id ON account_credentials(user_id);

            CREATE TABLE IF NOT EXISTS pairing_codes (
                id TEXT PRIMARY KEY,
                code_hash TEXT NOT NULL UNIQUE,
                user_id TEXT NOT NULL,
                username TEXT NOT NULL,
                client_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                user_token_name TEXT,
                agent_token_name TEXT,
                runner_capabilities INTEGER NOT NULL DEFAULT 0 CHECK(runner_capabilities IN (0, 1)),
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_pairing_codes_hash ON pairing_codes(code_hash);
            CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires_at ON pairing_codes(expires_at);

            CREATE TABLE IF NOT EXISTS action_sessions (
                session_id TEXT PRIMARY KEY,
                title TEXT,
                note TEXT,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                closed_at INTEGER,
                first_event_at INTEGER,
                last_event_at INTEGER,
                total_actions INTEGER NOT NULL DEFAULT 0,
                success_count INTEGER NOT NULL DEFAULT 0,
                failed_count INTEGER NOT NULL DEFAULT 0,
                timeout_or_unknown_count INTEGER NOT NULL DEFAULT 0,
                warning_count INTEGER NOT NULL DEFAULT 0,
                total_duration_ms INTEGER NOT NULL DEFAULT 0,
                changed_files_count INTEGER NOT NULL DEFAULT 0,
                job_ids_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_action_sessions_status_last_event
                ON action_sessions(status, last_event_at DESC, updated_at DESC);

            CREATE TABLE IF NOT EXISTS action_events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                ended_at INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                endpoint TEXT NOT NULL,
                operation TEXT,
                action_name TEXT NOT NULL,
                project TEXT,
                principal_kind TEXT,
                principal_user_id TEXT,
                oauth_client_id TEXT,
                status TEXT NOT NULL,
                http_status INTEGER,
                error_summary TEXT,
                warning_summary TEXT,
                changed_files_json TEXT NOT NULL,
                ids_json TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                request_bytes INTEGER,
                response_bytes INTEGER,
                client_window_key TEXT,
                client_window_source TEXT,
                server_trace_id TEXT,
                principal_correlation_kind TEXT,
                principal_correlation_id TEXT,
                window_started_at_ms INTEGER,
                window_ended_at_ms INTEGER,
                request_observed_at_ms INTEGER,
                response_handed_at_ms INTEGER,
                window_transition_kind TEXT,
                response_streaming INTEGER CHECK(response_streaming IS NULL OR response_streaming IN (0, 1)),
                window_continuity_eligible INTEGER CHECK(window_continuity_eligible IS NULL OR window_continuity_eligible IN (0, 1)),
                window_meaningful INTEGER NOT NULL DEFAULT 0 CHECK(window_meaningful IN (0, 1)),
                recorder_gap_session_id TEXT,
                FOREIGN KEY(session_id) REFERENCES action_sessions(session_id)
            );
            CREATE INDEX IF NOT EXISTS idx_action_events_session_started
                ON action_events(session_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_action_events_principal_user_started
                ON action_events(principal_user_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_action_events_oauth_client_started
                ON action_events(oauth_client_id, started_at DESC);

            CREATE TABLE IF NOT EXISTS action_event_workflow_links (
                event_id TEXT NOT NULL,
                workflow_session_id TEXT NOT NULL,
                workflow_session_relation TEXT NOT NULL
                    CHECK(workflow_session_relation IN ('recording', 'work_on_project')),
                project TEXT,
                linked_at_ms INTEGER NOT NULL,
                PRIMARY KEY(event_id, workflow_session_id, workflow_session_relation),
                FOREIGN KEY(event_id) REFERENCES action_events(event_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_action_event_workflow_links_session
                ON action_event_workflow_links(workflow_session_id, linked_at_ms DESC);

            CREATE TABLE IF NOT EXISTS oauth_clients (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL UNIQUE,
                client_secret_hash TEXT NOT NULL,
                name TEXT NOT NULL,
                owner_user_id TEXT,
                owner_project_grant_id TEXT,
                owner_shared_key_hash TEXT,
                redirect_uris TEXT NOT NULL DEFAULT '',
                allowed_scopes TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                revoked_at INTEGER,
                CHECK (
                    (owner_user_id IS NOT NULL AND owner_project_grant_id IS NULL AND owner_shared_key_hash IS NULL)
                    OR (owner_user_id IS NULL AND owner_project_grant_id IS NOT NULL AND owner_shared_key_hash IS NULL)
                    OR (owner_user_id IS NULL AND owner_project_grant_id IS NULL AND owner_shared_key_hash IS NOT NULL)
                ),
                FOREIGN KEY(owner_user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_clients_client_id ON oauth_clients(client_id);
            CREATE INDEX IF NOT EXISTS idx_oauth_clients_owner ON oauth_clients(owner_user_id);
            CREATE INDEX IF NOT EXISTS idx_oauth_clients_project_owner
                ON oauth_clients(owner_project_grant_id);
            CREATE INDEX IF NOT EXISTS idx_oauth_clients_shared_key_owner
                ON oauth_clients(owner_shared_key_hash);

            CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
                admin_authority INTEGER NOT NULL DEFAULT 0 CHECK(admin_authority IN (0, 1)),
                id TEXT PRIMARY KEY,
                code_hash TEXT NOT NULL UNIQUE,
                client_id TEXT NOT NULL,
                subject_kind TEXT NOT NULL DEFAULT 'managed_user',
                subject_id TEXT NOT NULL,
                user_id TEXT,
                redirect_uri TEXT NOT NULL,
                scopes TEXT NOT NULL DEFAULT '',
                code_challenge TEXT,
                code_challenge_method TEXT,
                resource TEXT,
                shared_key_hash TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                revoked_at INTEGER,
                FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_hash ON oauth_authorization_codes(code_hash);
            CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_client ON oauth_authorization_codes(client_id);

            CREATE TABLE IF NOT EXISTS oauth_access_tokens (
                admin_authority INTEGER NOT NULL DEFAULT 0 CHECK(admin_authority IN (0, 1)),
                id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                client_id TEXT NOT NULL,
                subject_kind TEXT NOT NULL DEFAULT 'managed_user',
                subject_id TEXT NOT NULL,
                user_id TEXT,
                scopes TEXT NOT NULL DEFAULT '',
                resource TEXT,
                shared_key_hash TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                last_used_at INTEGER,
                FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_access_tokens_hash ON oauth_access_tokens(token_hash);
            CREATE INDEX IF NOT EXISTS idx_oauth_access_tokens_client ON oauth_access_tokens(client_id);
            CREATE INDEX IF NOT EXISTS idx_oauth_access_tokens_user ON oauth_access_tokens(user_id);

            CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                admin_authority INTEGER NOT NULL DEFAULT 0 CHECK(admin_authority IN (0, 1)),
                id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                client_id TEXT NOT NULL,
                subject_kind TEXT NOT NULL DEFAULT 'managed_user',
                subject_id TEXT NOT NULL,
                user_id TEXT,
                scopes TEXT NOT NULL DEFAULT '',
                resource TEXT,
                shared_key_hash TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                last_used_at INTEGER,
                rotated_from_id TEXT,
                FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_hash ON oauth_refresh_tokens(token_hash);
            CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_client ON oauth_refresh_tokens(client_id);
            CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_user ON oauth_refresh_tokens(user_id);

            CREATE TABLE IF NOT EXISTS admin_project_lifecycle_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                correlation_id TEXT NOT NULL,
                subject_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                project TEXT NOT NULL,
                client_id TEXT,
                outcome TEXT NOT NULL,
                changed INTEGER NOT NULL,
                reason_code TEXT,
                idempotency_digest TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_admin_project_lifecycle_audit_created
                ON admin_project_lifecycle_audit(created_at DESC);

            CREATE TABLE IF NOT EXISTS admin_project_idempotency (
                subject TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(subject, action, target, key_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_admin_project_idempotency_created
                ON admin_project_idempotency(created_at DESC);

            CREATE TABLE IF NOT EXISTS workspace_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                project TEXT,
                tool TEXT NOT NULL,
                surface TEXT NOT NULL,
                success INTEGER NOT NULL,
                session_id TEXT,
                client TEXT,
                command_preview TEXT,
                paths_json TEXT NOT NULL DEFAULT '[]',
                error_summary TEXT,
                -- Attribution fixed at write time. 'legacy_unscoped' marks rows
                -- from before this column existed, whose owner cannot be proven.
                scope_kind TEXT NOT NULL DEFAULT 'legacy_unscoped',
                scope_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_workspace_activity_id
                ON workspace_activity(id DESC);
            CREATE INDEX IF NOT EXISTS idx_workspace_activity_scope
                ON workspace_activity(scope_kind, scope_id, id DESC);

            CREATE TABLE IF NOT EXISTS project_references (
                principal_key TEXT NOT NULL,
                ref_index INTEGER NOT NULL CHECK(ref_index >= 1),
                canonical_project_id TEXT NOT NULL,
                root_fingerprint TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(principal_key, ref_index),
                UNIQUE(principal_key, canonical_project_id, root_fingerprint)
            );

            CREATE TABLE IF NOT EXISTS project_security_policies (
                project TEXT PRIMARY KEY,
                policy_json TEXT NOT NULL,
                policy_epoch INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL,
                updated_by TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS secret_leases (
                lease_id TEXT PRIMARY KEY,
                secret_ref TEXT NOT NULL,
                target_kind TEXT NOT NULL,
                target_id TEXT NOT NULL,
                project TEXT,
                issued_by TEXT NOT NULL,
                binding_digest TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                revocation_reason TEXT,
                revocation_acked_at INTEGER,
                last_used_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_secret_leases_target
                ON secret_leases(target_kind, target_id);
            CREATE INDEX IF NOT EXISTS idx_secret_leases_project
                ON secret_leases(project);
            CREATE INDEX IF NOT EXISTS idx_secret_leases_expires_at
                ON secret_leases(expires_at);

            CREATE TABLE IF NOT EXISTS human_approvals (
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
            CREATE INDEX IF NOT EXISTS idx_human_approvals_status
                ON human_approvals(status, expires_at);
            CREATE INDEX IF NOT EXISTS idx_human_approvals_project
                ON human_approvals(project);
            CREATE INDEX IF NOT EXISTS idx_human_approvals_requester
                ON human_approvals(requester_principal);

            CREATE TABLE IF NOT EXISTS data_egress_audit (
                event_id TEXT PRIMARY KEY,
                project TEXT,
                tool_name TEXT NOT NULL,
                transport TEXT NOT NULL,
                target_provider TEXT NOT NULL,
                classification TEXT NOT NULL,
                bytes_scanned INTEGER NOT NULL,
                bytes_emitted INTEGER NOT NULL,
                secrets_detected_count INTEGER NOT NULL,
                rule_ids_json TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_data_egress_audit_created
                ON data_egress_audit(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_data_egress_audit_project
                ON data_egress_audit(project, created_at DESC);
            ",
        )?;

        // Additive typed model-reference storage. The released Project-ref
        // table and its indices remain unchanged.
        Self::ensure_model_reference_schema(&mut conn)?;

        // Add authority fields without inferring authority for historical grants
        // or enrollment codes. Missing evidence always defaults to false.
        {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            for table in [
                "oauth_authorization_codes",
                "oauth_access_tokens",
                "oauth_refresh_tokens",
            ] {
                if !table_columns(&tx, table)?
                    .iter()
                    .any(|name| name == "admin_authority")
                {
                    tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN admin_authority INTEGER NOT NULL DEFAULT 0 CHECK(admin_authority IN (0, 1));"))?;
                }
            }
            if !table_columns(&tx, "oauth_clients")?
                .iter()
                .any(|name| name == "dynamic_registration")
            {
                tx.execute_batch(
                    "ALTER TABLE oauth_clients ADD COLUMN dynamic_registration TEXT
                    CHECK(dynamic_registration IS NULL OR
                        owner_user_id IS NOT NULL);",
                )?;
            }
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_oauth_clients_dynamic ON oauth_clients(created_at)
                WHERE dynamic_registration IS NOT NULL;",
            )?;
            if !table_columns(&tx, "pairing_codes")?
                .iter()
                .any(|column| column == "runner_capabilities")
            {
                tx.execute_batch("ALTER TABLE pairing_codes ADD COLUMN runner_capabilities INTEGER NOT NULL DEFAULT 0 CHECK(runner_capabilities IN (0, 1));")?;
            }
            tx.commit()?;
        }

        // ActionAudit predates Window correlation. Fresh databases already have
        // the current columns above; existing databases receive the same shape
        // through this additive, idempotent migration.
        Self::ensure_action_event_window_schema(&mut conn)?;
        crate::window_inventory::ensure_schema(&mut conn)?;
        Self::ensure_action_event_observability_views(&mut conn)?;

        // Durable Agent identity and Conversation state are an independent
        // communication domain. Workflow Session and project Memory ledgers
        // remain separate authoritative stores.
        Self::ensure_communication_schema(&mut conn)?;

        // Artifact handoff grants bind one exact frozen source snapshot to one
        // destination principal/project without creating another artifact store.
        Self::ensure_artifact_handoff_schema(&mut conn)?;
        // AgentTask and AgentTaskAttempt are an independent durable work-ownership
        // domain. They reference durable Agents/Conversations for correlation only
        // and deliberately do not bind any execution backend in A3.
        Self::ensure_agent_task_schema(&mut conn)?;

        // AgentWait is a one-shot durable interest in future source facts. Sources
        // reference AgentTasks, while the Wait itself owns no source-domain authority.
        Self::ensure_agent_wait_schema(&mut conn)?;

        // Generic Job terminal attention has its own authority model and bounded
        // one-shot store; it deliberately does not reuse Durable Agent waits.
        conn.execute_batch(crate::mcp_events::SCHEMA)?;
        Self::ensure_job_terminal_wait_schema(&mut conn)?;

        // Agent Wake is the shared durable continuation/outbox domain. Initialize it
        // after AgentTask and AgentWait so every source foreign key is enforceable.
        Self::ensure_agent_wake_schema(&mut conn)?;
        // Preserve the additive execution-target upgrade for supported databases.
        Self::ensure_agent_task_endpoint_pin_schema(&mut conn)?;

        // Goal is independent high-level durable intent/control state. It may
        // correlate AgentTasks and Workflow Sessions, but owns no execution authority.
        Self::ensure_goal_schema(&mut conn)?;

        // Agent attention is a narrow semantic-fact domain. The first and only
        // event kind records terminal Goal-correlated AgentTask facts; it is not
        // a generic event bus and owns no scheduling or Goal authority.
        Self::ensure_agent_attention_schema(&mut conn)?;

        // Project Memory was introduced after v0.3.9. Only the current schema is
        // supported; development-only intermediate shapes are rejected.
        Self::ensure_project_memory_schema(&mut conn)?;
        crate::public_ingress::ensure_schema(&mut conn)?;

        Ok(())
    }

    fn ensure_action_event_window_schema(conn: &mut Connection) -> anyhow::Result<()> {
        const COLUMN_ADDITIONS: &[(&str, &str)] = &[
            ("client_window_key", "TEXT"),
            ("client_window_source", "TEXT"),
            ("server_trace_id", "TEXT"),
            ("principal_correlation_kind", "TEXT"),
            ("principal_correlation_id", "TEXT"),
            ("window_started_at_ms", "INTEGER"),
            ("window_ended_at_ms", "INTEGER"),
            ("request_observed_at_ms", "INTEGER"),
            ("response_handed_at_ms", "INTEGER"),
            ("window_transition_kind", "TEXT"),
            (
                "response_streaming",
                "INTEGER CHECK(response_streaming IS NULL OR response_streaming IN (0, 1))",
            ),
            (
                "window_continuity_eligible",
                "INTEGER CHECK(window_continuity_eligible IS NULL OR window_continuity_eligible IN (0, 1))",
            ),
            (
                "window_meaningful",
                "INTEGER NOT NULL DEFAULT 0 CHECK(window_meaningful IN (0, 1))",
            ),
            ("recorder_gap_session_id", "TEXT"),
        ];
        const CHILD_SCHEMA: &str = "
            CREATE TABLE IF NOT EXISTS action_event_workflow_links (
                event_id TEXT NOT NULL,
                workflow_session_id TEXT NOT NULL,
                workflow_session_relation TEXT NOT NULL
                    CHECK(workflow_session_relation IN ('recording', 'work_on_project')),
                project TEXT,
                linked_at_ms INTEGER NOT NULL,
                PRIMARY KEY(event_id, workflow_session_id, workflow_session_relation),
                FOREIGN KEY(event_id) REFERENCES action_events(event_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_action_event_workflow_links_session
                ON action_event_workflow_links(workflow_session_id, linked_at_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_action_events_window_started
                ON action_events(client_window_key, window_started_at_ms DESC)
                WHERE client_window_key IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_action_events_window_observed
                ON action_events(client_window_key, COALESCE(request_observed_at_ms, window_started_at_ms) DESC, event_id DESC)
                WHERE window_started_at_ms IS NOT NULL AND window_ended_at_ms IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_action_events_window_completed
                ON action_events(client_window_key, window_ended_at_ms DESC, event_id DESC)
                WHERE window_started_at_ms IS NOT NULL AND window_ended_at_ms IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_action_events_window_meaningful_completed
                ON action_events(client_window_key, window_ended_at_ms DESC, event_id DESC)
                WHERE window_meaningful = 1 AND window_started_at_ms IS NOT NULL AND window_ended_at_ms IS NOT NULL;

            CREATE INDEX IF NOT EXISTS idx_action_events_chatgpt_check
                ON action_events(principal_user_id, json_extract(ids_json, '$.status_runner_sha256'), window_ended_at_ms DESC)
                WHERE operation='get_runtime_status' AND client_window_source='openai-session'
                  AND json_valid(ids_json) AND status='success';

            CREATE INDEX IF NOT EXISTS idx_action_events_recent_peer
                ON action_events(principal_correlation_kind, principal_correlation_id,
                    project, window_ended_at_ms DESC, client_window_key, client_window_source)
                WHERE window_meaningful = 1 AND client_window_key IS NOT NULL;

            CREATE TABLE IF NOT EXISTS window_labels (
                principal_kind TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                window_key TEXT NOT NULL,
                label TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (principal_kind, principal_id, window_key)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_window_labels_window ON window_labels(window_key);

            CREATE TABLE IF NOT EXISTS window_operator_messages (
                message_id TEXT PRIMARY KEY,
                principal_kind TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                recipient_window_key TEXT NOT NULL,
                context_session_id TEXT,
                context_project TEXT,
                kind TEXT NOT NULL,
                priority TEXT NOT NULL,
                message TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                requires_ack INTEGER NOT NULL CHECK(requires_ack IN (0, 1)),
                created_at_ms INTEGER NOT NULL,
                first_projected_at_ms INTEGER,
                last_projected_at_ms INTEGER,
                projection_count INTEGER NOT NULL DEFAULT 0,
                first_ack_observed_at_ms INTEGER,
                delivery_key_hash TEXT NOT NULL,
                delivery_payload_hash TEXT NOT NULL,
                UNIQUE(principal_kind, principal_id, delivery_key_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_window_operator_messages_recipient
                ON window_operator_messages(principal_kind, principal_id, recipient_window_key, created_at_ms);
            CREATE INDEX IF NOT EXISTS idx_window_operator_legacy_migration
                ON window_operator_messages(principal_kind);

            CREATE TABLE IF NOT EXISTS window_model_replies (
                message_id TEXT PRIMARY KEY,
                principal_kind TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                window_key TEXT NOT NULL,
                reply_to_message_id TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                delivery_key_hash TEXT NOT NULL,
                delivery_payload_hash TEXT NOT NULL,
                UNIQUE(principal_kind, principal_id, delivery_key_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_window_model_replies_window
                ON window_model_replies(principal_kind, principal_id, window_key, created_at_ms);
            CREATE INDEX IF NOT EXISTS idx_window_model_reply_migration
                ON window_model_replies(principal_kind, principal_id, window_key, reply_to_message_id, message_id);
            CREATE INDEX IF NOT EXISTS idx_action_events_oauth_window_identity
                ON action_events(client_window_key, principal_correlation_id, principal_user_id, oauth_client_id)
                WHERE principal_correlation_kind='oauth2' AND principal_kind='oauth2'
                  AND principal_user_id IS NOT NULL AND principal_user_id!=''
                  AND oauth_client_id IS NOT NULL AND oauth_client_id!='';

            CREATE TABLE IF NOT EXISTS window_peer_messages (
                message_id TEXT PRIMARY KEY,
                principal_kind TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                sender_window_key TEXT NOT NULL,
                recipient_window_key TEXT NOT NULL,
                sender_peer_id TEXT NOT NULL,
                recipient_peer_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                priority TEXT NOT NULL,
                message TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                requires_ack INTEGER NOT NULL CHECK(requires_ack IN (0, 1)),
                created_at_ms INTEGER NOT NULL,
                sender_session_id TEXT,
                sender_project TEXT,
                first_projected_at_ms INTEGER,
                last_projected_at_ms INTEGER,
                projection_count INTEGER NOT NULL DEFAULT 0,
                first_ack_observed_at_ms INTEGER,
                delivery_key_hash TEXT,
                delivery_payload_hash TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_window_peer_messages_recipient
                ON window_peer_messages(
                    principal_kind, principal_id, recipient_window_key,
                    requires_ack, first_projected_at_ms, created_at_ms
                );

            -- Historical peer bodies move here atomically before the bounded
            -- delivery queue evicts them. This table never grants a live route.
            CREATE TABLE IF NOT EXISTS window_peer_message_history (
                message_id TEXT PRIMARY KEY,
                principal_kind TEXT NOT NULL, principal_id TEXT NOT NULL,
                sender_window_key TEXT NOT NULL, recipient_window_key TEXT NOT NULL,
                sender_peer_id TEXT NOT NULL, recipient_peer_id TEXT NOT NULL,
                kind TEXT NOT NULL, priority TEXT NOT NULL, message TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, sender_session_id TEXT, sender_project TEXT,
                requires_ack INTEGER NOT NULL,
                first_projected_at_ms INTEGER, first_ack_observed_at_ms INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_operator_attention_recent ON window_operator_messages
                (principal_kind, principal_id, created_at_ms DESC, message_id DESC);
            CREATE INDEX IF NOT EXISTS idx_operator_transcript_page ON window_operator_messages
                (principal_kind, principal_id, recipient_window_key, created_at_ms DESC, message_id DESC);
            CREATE INDEX IF NOT EXISTS idx_model_reply_transcript_page ON window_model_replies
                (principal_kind, principal_id, window_key, created_at_ms DESC, message_id DESC);
            CREATE INDEX IF NOT EXISTS idx_peer_transcript_in ON window_peer_messages
                (principal_kind, principal_id, recipient_window_key, created_at_ms DESC, message_id DESC);
            CREATE INDEX IF NOT EXISTS idx_peer_transcript_out ON window_peer_messages
                (principal_kind, principal_id, sender_window_key, created_at_ms DESC, message_id DESC);
            CREATE INDEX IF NOT EXISTS idx_peer_history_in ON window_peer_message_history
                (principal_kind, principal_id, recipient_window_key, created_at_ms DESC, message_id DESC);
            CREATE INDEX IF NOT EXISTS idx_peer_history_out ON window_peer_message_history
                (principal_kind, principal_id, sender_window_key, created_at_ms DESC, message_id DESC);

            CREATE TABLE IF NOT EXISTS window_peer_discoveries (
                principal_kind TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                observer_window_key TEXT NOT NULL,
                peer_window_key TEXT NOT NULL,
                project TEXT NOT NULL,
                first_projected_at_ms INTEGER NOT NULL,
                PRIMARY KEY(
                    principal_kind, principal_id, observer_window_key,
                    peer_window_key, project
                )
            );";

        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("begin ActionAudit Window schema migration")?;
        let mut columns = table_columns(&tx, "action_events")?;
        for (name, definition) in COLUMN_ADDITIONS {
            if columns.iter().any(|column| column == name) {
                continue;
            }
            tx.execute_batch(&format!(
                "ALTER TABLE action_events ADD COLUMN {name} {definition};"
            ))
            .with_context(|| format!("add ActionAudit Window column {name}"))?;
            columns.push((*name).to_string());
        }
        tx.execute_batch(CHILD_SCHEMA)
            .context("create ActionAudit Window correlation schema")?;
        let mut peer_columns = table_columns(&tx, "window_peer_messages")?;
        for (name, definition) in [
            ("delivery_key_hash", "TEXT"),
            ("delivery_payload_hash", "TEXT"),
        ] {
            if peer_columns.iter().any(|column| column == name) {
                continue;
            }
            tx.execute_batch(&format!(
                "ALTER TABLE window_peer_messages ADD COLUMN {name} {definition};"
            ))
            .with_context(|| format!("add Peer message replay column {name}"))?;
            peer_columns.push(name.to_string());
        }
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_window_peer_messages_delivery
                 ON window_peer_messages(
                    principal_kind, principal_id, sender_window_key, delivery_key_hash
                 )
                 WHERE delivery_key_hash IS NOT NULL;",
        )
        .context("create Peer message delivery replay index")?;
        tx.commit()
            .context("commit ActionAudit Window schema migration")?;
        Ok(())
    }

    fn ensure_action_event_observability_views(conn: &mut Connection) -> anyhow::Result<()> {
        // Views are derived observability contracts over the canonical ActionAudit row.
        // Creation is idempotent and introduces no second telemetry write path.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_action_events_operation_started
                 ON action_events(operation, started_at DESC)
                 WHERE operation IS NOT NULL;
             CREATE INDEX IF NOT EXISTS idx_action_events_trace_diagnostic_time
                 ON action_events(COALESCE(request_observed_at_ms, window_started_at_ms, started_at * 1000) DESC, event_id DESC)
                 WHERE server_trace_id IS NOT NULL;
             CREATE VIEW IF NOT EXISTS code_mode_action_traces AS
             SELECT
                 event_id,
                 session_id AS action_session_id,
                 started_at,
                 ended_at,
                 duration_ms AS outer_duration_ms,
                 operation,
                 project,
                 status,
                 http_status,
                 principal_kind,
                 principal_user_id,
                 client_window_key,
                 client_window_source,
                 server_trace_id,
                 request_observed_at_ms,
                 response_handed_at_ms,
                 CASE
                     WHEN request_observed_at_ms IS NOT NULL
                      AND response_handed_at_ms IS NOT NULL
                      AND response_handed_at_ms >= request_observed_at_ms
                     THEN response_handed_at_ms - request_observed_at_ms
                 END AS service_ms,
                 window_transition_kind,
                 response_streaming,
                 window_continuity_eligible,
                 window_meaningful,
                 json_extract(summary_json, '$.model_ergonomics.duration_ms')
                     AS model_runtime_duration_ms,
                 json_extract(summary_json, '$.model_ergonomics.serialized_result_bytes')
                     AS serialized_result_bytes,
                 json_extract(summary_json, '$.model_ergonomics.context_recovery_bytes')
                     AS context_recovery_bytes,
                 json_extract(summary_json, '$.model_ergonomics.session_recovery_event_count')
                     AS session_recovery_event_count,
                 json_extract(summary_json, '$.model_ergonomics.session_recovery_truncated')
                     AS session_recovery_truncated,
                 json_extract(summary_json, '$.model_ergonomics.session_history_lost')
                     AS session_history_lost,
                 CASE
                     WHEN json_type(summary_json, '$.code_mode_composition') = 'object' THEN 1
                     ELSE 0
                 END AS composition_available,
                 json_extract(summary_json, '$.code_mode_composition.input_bytes') AS input_bytes,
                 json_extract(summary_json, '$.code_mode_composition.returned_bytes') AS returned_bytes,
                 json_extract(summary_json, '$.code_mode_composition.nested_raw_result_bytes_total')
                     AS nested_raw_result_bytes_total,
                 json_extract(summary_json, '$.code_mode_composition.nested_calls') AS nested_calls,
                 json_extract(summary_json, '$.code_mode_composition.nested_successes')
                     AS nested_successes,
                 json_extract(summary_json, '$.code_mode_composition.nested_failures')
                     AS nested_failures,
                 json_extract(summary_json, '$.code_mode_composition.max_in_flight')
                     AS max_in_flight,
                 json_extract(summary_json, '$.code_mode_composition.duration_ms')
                     AS composition_duration_ms,
                 json_extract(summary_json, '$.code_mode_composition.slot_wait_ms') AS slot_wait_ms,
                 json_extract(summary_json, '$.code_mode_composition.consequential_calls')
                     AS consequential_calls,
                 json_extract(summary_json, '$.code_mode_composition.known_results') AS known_results,
                 json_extract(summary_json, '$.code_mode_composition.job_handoffs') AS job_handoffs,
                 json_extract(summary_json, '$.code_mode_composition.outcome_unknown') AS outcome_unknown,
                 json_extract(summary_json, '$.code_mode_composition.nested_tool_counts')
                     AS nested_tool_counts_json
             FROM action_events
             WHERE operation IN (
                 'code_mode_exec', 'code_mode_exec_effectful', 'code_mode_exec_mutating'
             );
             CREATE VIEW IF NOT EXISTS code_mode_nested_tool_usage AS
             SELECT
                 traces.event_id,
                 traces.action_session_id,
                 traces.started_at,
                 traces.operation,
                 traces.project,
                 traces.status,
                 tools.key AS tool_name,
                 CAST(tools.value AS INTEGER) AS calls
             FROM code_mode_action_traces AS traces
             JOIN json_each(traces.nested_tool_counts_json) AS tools
             WHERE tools.key IS NOT NULL
               AND tools.type = 'integer'
               AND CAST(tools.value AS INTEGER) >= 0;",
        )
        .context("create ActionAudit observability views")?;
        Ok(())
    }

    fn ensure_project_memory_schema(conn: &mut Connection) -> anyhow::Result<()> {
        const CREATE_MEMORY_TABLE: &str = "
            CREATE TABLE project_memories (
                memory_id TEXT PRIMARY KEY,
                memory_scope_id TEXT NOT NULL,
                memory_key TEXT NOT NULL,
                summary TEXT NOT NULL,
                body TEXT NOT NULL,
                priority TEXT NOT NULL CHECK(priority IN ('high', 'normal', 'low')),
                bootstrap INTEGER NOT NULL CHECK(bootstrap IN (0, 1)),
                tags_json TEXT NOT NULL,
                definition_hash TEXT NOT NULL,
                generation INTEGER NOT NULL CHECK(generation >= 1),
                revision TEXT NOT NULL,
                created_at_unix_ms INTEGER NOT NULL,
                updated_at_unix_ms INTEGER NOT NULL,
                created_by_kind TEXT NOT NULL,
                created_by_principal_digest TEXT NOT NULL,
                updated_by_kind TEXT NOT NULL,
                updated_by_principal_digest TEXT NOT NULL,
                UNIQUE(memory_scope_id, memory_key)
            );";
        const CREATE_SCOPE_TABLE: &str = "
            CREATE TABLE project_memory_scopes (
                memory_scope_id TEXT PRIMARY KEY,
                identity_state TEXT NOT NULL CHECK(identity_state = 'attributed'),
                project_runtime_id TEXT NOT NULL,
                runner_client_id TEXT NOT NULL,
                root_fingerprint TEXT NOT NULL,
                created_at_unix_ms INTEGER NOT NULL,
                last_mutated_at_unix_ms INTEGER NOT NULL
            );";
        const CREATE_INDEXES: &str = "
            CREATE INDEX IF NOT EXISTS idx_project_memories_scope_key
                ON project_memories(memory_scope_id, memory_key);
            CREATE INDEX IF NOT EXISTS idx_project_memories_scope_bootstrap
                ON project_memories(memory_scope_id, bootstrap, priority, memory_key);";

        let transaction = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("begin project Memory schema initialization")?;
        let memory_columns = table_columns(&transaction, "project_memories")?;
        let scope_columns = table_columns(&transaction, "project_memory_scopes")?;
        let memory_absent = memory_columns.is_empty();
        let scope_absent = scope_columns.is_empty();

        if memory_absent && scope_absent {
            transaction
                .execute_batch(CREATE_MEMORY_TABLE)
                .context("create current project Memory table")?;
            transaction
                .execute_batch(CREATE_SCOPE_TABLE)
                .context("create current project Memory scope table")?;
        } else if memory_absent || scope_absent {
            anyhow::bail!(
                "unsupported project Memory schema shape; recreate post-v0.3.9 development state"
            );
        } else {
            let memory_schema = table_schema_sql(&transaction, "project_memories")?;
            let scope_schema = table_schema_sql(&transaction, "project_memory_scopes")?;
            let memory_shape_matches = normalize_table_schema_sql(&memory_schema)
                == normalize_table_schema_sql(CREATE_MEMORY_TABLE);
            let scope_shape_matches = normalize_table_schema_sql(&scope_schema)
                == normalize_table_schema_sql(CREATE_SCOPE_TABLE);
            if !memory_shape_matches || !scope_shape_matches {
                anyhow::bail!(
                    "unsupported project Memory schema shape; recreate post-v0.3.9 development state"
                );
            }
        }

        transaction
            .execute_batch(CREATE_INDEXES)
            .context("create project Memory indexes")?;
        transaction
            .commit()
            .context("commit project Memory schema initialization")?;
        Ok(())
    }
}

// These columns are present after normal v0.4.6 initialization. Entirely absent
// domains can still be created; existing older tables must use that bridge first.
pub(super) fn validate_supported_domain_schemas(conn: &Connection) -> anyhow::Result<()> {
    const REQUIRED_COLUMNS: &[(&str, &[&str])] = &[
        ("wc_agent_waits", &["mode", "goal_id"]),
        (
            "wc_agent_endpoints",
            &["mcp_app_recovery_fingerprint", "mcp_app_client_window_key"],
        ),
        ("wc_goals", &["controller_agent_id", "plan_json"]),
        (
            "wc_agent_attention_events",
            &[
                "workflow_session_id",
                "observed_window_key",
                "observation_principal_kind",
                "observation_principal_id",
                "last_meaningful_activity_at_ms",
                "last_seen_at_ms",
                "goal_revision",
            ],
        ),
        (
            "wc_artifact_handoff_acceptances",
            &["destination_reconcile_allowed"],
        ),
    ];
    for &(table, required) in REQUIRED_COLUMNS {
        let columns = table_columns(conn, table)?;
        if !columns.is_empty()
            && required
                .iter()
                .any(|required| !columns.iter().any(|column| column.as_str() == *required))
        {
            anyhow::bail!("unsupported pre-v0.4.6 {table} schema; upgrade through v0.4.6 first");
        }
    }
    Ok(())
}

pub(crate) fn table_columns(conn: &Connection, table: &str) -> anyhow::Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", table))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = Vec::new();
    for row in rows {
        cols.push(row?);
    }
    Ok(cols)
}

fn table_schema_sql(conn: &Connection, table: &str) -> anyhow::Result<String> {
    conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get(0),
    )
    .with_context(|| format!("read schema for table {table}"))
}

fn normalize_table_schema_sql(sql: &str) -> String {
    let mut normalized = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut in_single_quote = false;

    while let Some(ch) = chars.next() {
        if in_single_quote {
            normalized.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    normalized.push(chars.next().expect("peeked escaped single quote"));
                } else {
                    in_single_quote = false;
                }
            }
            continue;
        }

        match ch {
            '\'' => {
                in_single_quote = true;
                normalized.push(ch);
            }
            ch if ch.is_ascii_whitespace() => {}
            ch => normalized.push(ch.to_ascii_lowercase()),
        }
    }

    while normalized.ends_with(';') {
        normalized.pop();
    }
    normalized
}

#[cfg(test)]
#[path = "schema_compatibility_tests.rs"]
mod schema_compatibility_tests;

#[cfg(test)]
mod schema_normalization_tests {
    use super::normalize_table_schema_sql;

    #[test]
    fn normalization_preserves_single_quoted_literal_semantics() {
        assert_eq!(
            normalize_table_schema_sql(
                "CREATE TABLE T (V TEXT CHECK(V = 'Keep Case  And  Space''s'));"
            ),
            "createtablet(vtextcheck(v='Keep Case  And  Space''s'))"
        );
        assert_ne!(
            normalize_table_schema_sql("CHECK(identity_state = 'attributed')"),
            normalize_table_schema_sql("CHECK(identity_state = 'ATTRIBUTED')")
        );
    }
}

#[cfg(test)]
mod action_event_window_migration_tests {
    use super::*;

    #[test]
    fn code_mode_observability_views_flatten_current_and_historical_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("code-mode-observability.db");
        let db = Database::open(&path).unwrap();
        let conn = db.conn_for_tests();
        conn.execute(
            "INSERT INTO action_sessions (session_id, status, created_at, updated_at)
             VALUES ('audit-session', 'open', 1, 1)",
            [],
        )
        .unwrap();
        for (event_id, operation, status, summary_json) in [
            (
                "old-composition",
                "code_mode_exec",
                "success",
                r#"{"transport":"mcp","code_mode_composition":{"nested_calls":2,"nested_successes":2,"nested_failures":0,"max_in_flight":1,"duration_ms":10,"slot_wait_ms":0,"returned_bytes":120,"nested_raw_result_bytes_total":500,"nested_tool_counts":{"read_files":2},"consequential_calls":0,"known_results":0,"job_handoffs":0,"outcome_unknown":0}}"#,
            ),
            (
                "current-composition",
                "code_mode_exec_effectful",
                "success",
                r#"{"transport":"mcp","model_ergonomics":{"duration_ms":19,"serialized_result_bytes":777},"code_mode_composition":{"nested_calls":1,"nested_successes":1,"nested_failures":0,"max_in_flight":1,"duration_ms":20,"slot_wait_ms":3,"input_bytes":42,"returned_bytes":90,"nested_raw_result_bytes_total":250,"nested_tool_counts":{"cargo_check":1},"consequential_calls":1,"known_results":1,"job_handoffs":0,"outcome_unknown":0}}"#,
            ),
            (
                "pre-composition",
                "code_mode_exec_mutating",
                "failed",
                r#"{"transport":"mcp"}"#,
            ),
        ] {
            conn.execute(
                "INSERT INTO action_events (
                    event_id, session_id, started_at, ended_at, duration_ms,
                    endpoint, operation, action_name, status,
                    changed_files_json, ids_json, summary_json
                 ) VALUES (?1, 'audit-session', 10, 20, 10, '/mcp', ?2, 'toolsCall', ?3,
                           '[]', '{}', ?4)",
                rusqlite::params![event_id, operation, status, summary_json],
            )
            .unwrap();
        }

        let aggregate: (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT count(*), sum(composition_available),
                        sum(coalesce(input_bytes, 0)), sum(coalesce(nested_calls, 0))
                 FROM code_mode_action_traces",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(aggregate, (3, 2, 42, 3));
        conn.execute(
            "UPDATE action_events
             SET request_observed_at_ms = 100, response_handed_at_ms = 140
             WHERE event_id = 'current-composition'",
            [],
        )
        .unwrap();
        let outer: (i64, i64, i64) = conn
            .query_row(
                "SELECT service_ms, model_runtime_duration_ms, serialized_result_bytes
                 FROM code_mode_action_traces WHERE event_id = 'current-composition'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(outer, (40, 19, 777));

        let mut statement = conn
            .prepare(
                "SELECT tool_name, calls FROM code_mode_nested_tool_usage
                 ORDER BY tool_name",
            )
            .unwrap();
        let usage = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            usage,
            vec![
                ("cargo_check".to_string(), 1),
                ("read_files".to_string(), 2)
            ]
        );
        drop(statement);
        drop(conn);
        drop(db);

        let reopened = Database::open(&path).unwrap();
        let conn = reopened.conn_for_tests();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM code_mode_action_traces", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            3,
            "derived views must reopen idempotently without losing rows"
        );
    }

    #[test]
    fn legacy_action_events_upgrade_additively_and_remain_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("legacy-window-audit.db");
        // Build every unrelated table with the current schema, then downgrade only
        // ActionAudit's event shape. This models an existing pre-Window database
        // without making this migration fixture responsible for unrelated schemas.
        drop(Database::open(&path).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "PRAGMA foreign_keys = OFF;
                 DROP TABLE action_event_workflow_links;
                 DROP TABLE action_events;
                 CREATE TABLE action_events (
                    event_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    ended_at INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    endpoint TEXT NOT NULL,
                    operation TEXT,
                    action_name TEXT NOT NULL,
                    project TEXT,
                    principal_kind TEXT,
                    principal_user_id TEXT,
                    oauth_client_id TEXT,
                    status TEXT NOT NULL,
                    http_status INTEGER,
                    error_summary TEXT,
                    warning_summary TEXT,
                    changed_files_json TEXT NOT NULL,
                    ids_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    request_bytes INTEGER,
                    response_bytes INTEGER
                 );
                 INSERT INTO action_events (
                    event_id, session_id, started_at, ended_at, duration_ms,
                    endpoint, operation, action_name, status,
                    changed_files_json, ids_json, summary_json
                 ) VALUES (
                    'legacy-event', 'legacy-session', 10, 11, 1000,
                    '/mcp', 'read_files', 'toolsCall', 'success',
                    '[]', '{}', '{}'
                 );",
            )
            .unwrap();
        }

        let db = Database::open(&path).unwrap();
        let rows = db.list_action_events("legacy-session", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_id, "legacy-event");
        assert!(rows[0].client_window_key.is_none());
        assert!(rows[0].client_window_source.is_none());
        assert!(rows[0].server_trace_id.is_none());
        assert!(!rows[0].window_meaningful);
        assert!(rows[0].recorder_gap_session_id.is_none());
        {
            let conn = db.conn_for_tests();
            let columns = table_columns(&conn, "action_events").unwrap();
            for expected in [
                "client_window_key",
                "client_window_source",
                "server_trace_id",
                "principal_correlation_kind",
                "principal_correlation_id",
                "window_started_at_ms",
                "window_ended_at_ms",
                "window_meaningful",
                "recorder_gap_session_id",
            ] {
                assert!(
                    columns.iter().any(|column| column == expected),
                    "{expected}"
                );
            }
            assert!(!table_columns(&conn, "action_event_workflow_links")
                .unwrap()
                .is_empty());
        }
        drop(db);

        let reopened = Database::open(&path).unwrap();
        assert_eq!(
            reopened
                .list_action_events("legacy-session", 10)
                .unwrap()
                .len(),
            1,
            "migration must be idempotent and preserve legacy audit rows"
        );
    }
}
