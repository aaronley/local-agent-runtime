//! Durable managed-worktree lease ownership and write-scope overlap checks.

use crate::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use webcodex_core::control_plane::WorktreeLeaseState;

const LIVE_LEASE_STATES: &str =
    "'provisioning', 'active', 'verifying_quiesced', 'integrating', 'orphaned'";
pub const MAX_WRITE_SCOPE_PATTERN_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskWorktreeLeaseRecord {
    pub lease_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub attempt_fence: String,
    pub worktree_project_id: String,
    pub worktree_root_fingerprint: String,
    pub worktree_path: Option<String>,
    pub source_project_id: Option<String>,
    pub state: WorktreeLeaseState,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub activated_at_unix_ms: Option<i64>,
    pub verifying_quiesced_at_unix_ms: Option<i64>,
    pub integrating_at_unix_ms: Option<i64>,
    pub orphaned_at_unix_ms: Option<i64>,
    pub released_at_unix_ms: Option<i64>,
    pub removed_at_unix_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTaskWorktreeLease {
    pub task_id: String,
    pub attempt_id: String,
    pub attempt_fence: String,
    pub worktree_project_id: String,
    pub worktree_root_fingerprint: String,
    pub worktree_path: Option<String>,
    pub source_project_id: Option<String>,
}

const SELECT_COLUMNS: &str = "lease_id, task_id, attempt_id, attempt_fence, worktree_project_id, \
    worktree_root_fingerprint, worktree_path, source_project_id, state, created_at_unix_ms, \
    updated_at_unix_ms, activated_at_unix_ms, verifying_quiesced_at_unix_ms, \
    integrating_at_unix_ms, orphaned_at_unix_ms, released_at_unix_ms, removed_at_unix_ms";

fn parse_state(value: &str, index: usize) -> rusqlite::Result<WorktreeLeaseState> {
    match value {
        "provisioning" => Ok(WorktreeLeaseState::Provisioning),
        "active" => Ok(WorktreeLeaseState::Active),
        "verifying_quiesced" => Ok(WorktreeLeaseState::VerifyingQuiesced),
        "integrating" => Ok(WorktreeLeaseState::Integrating),
        "released" => Ok(WorktreeLeaseState::Released),
        "orphaned" => Ok(WorktreeLeaseState::Orphaned),
        "removed" => Ok(WorktreeLeaseState::Removed),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported worktree lease state: {other}").into(),
        )),
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskWorktreeLeaseRecord> {
    Ok(TaskWorktreeLeaseRecord {
        lease_id: row.get(0)?,
        task_id: row.get(1)?,
        attempt_id: row.get(2)?,
        attempt_fence: row.get(3)?,
        worktree_project_id: row.get(4)?,
        worktree_root_fingerprint: row.get(5)?,
        worktree_path: row.get(6)?,
        source_project_id: row.get(7)?,
        state: parse_state(&row.get::<_, String>(8)?, 8)?,
        created_at_unix_ms: row.get(9)?,
        updated_at_unix_ms: row.get(10)?,
        activated_at_unix_ms: row.get(11)?,
        verifying_quiesced_at_unix_ms: row.get(12)?,
        integrating_at_unix_ms: row.get(13)?,
        orphaned_at_unix_ms: row.get(14)?,
        released_at_unix_ms: row.get(15)?,
        removed_at_unix_ms: row.get(16)?,
    })
}

fn validate_required(value: &str, label: &str) -> anyhow::Result<()> {
    if value.trim().is_empty() || value.len() > 512 || value.contains('\0') || value != value.trim()
    {
        anyhow::bail!("invalid_worktree_lease_{label}");
    }
    Ok(())
}

fn validate_optional(value: Option<&str>, label: &str) -> anyhow::Result<()> {
    if let Some(value) = value {
        if value.trim().is_empty()
            || value.len() > 4096
            || value.contains('\0')
            || value != value.trim()
        {
            anyhow::bail!("invalid_worktree_lease_{label}");
        }
    }
    Ok(())
}

fn collapse_star_runs(segment: &str) -> String {
    if segment == "**" {
        return "**".to_string();
    }
    let mut out = String::with_capacity(segment.len());
    let mut previous_star = false;
    for ch in segment.chars() {
        if ch == '*' {
            if !previous_star {
                out.push('*');
                previous_star = true;
            }
        } else {
            out.push(ch);
            previous_star = false;
        }
    }
    out
}

/// Normalizes a project-relative write-scope glob/path to lowercase forward
/// slashes. Rejects absolute paths, parent traversal, NUL, control bytes,
/// Windows trailing dot/space segments, reserved device names, and overlong
/// input. Collapses redundant wildcard runs and duplicate `**` segments.
pub fn normalize_write_scope_pattern(pattern: &str) -> anyhow::Result<String> {
    if pattern.is_empty()
        || pattern.len() > MAX_WRITE_SCOPE_PATTERN_BYTES
        || pattern.contains('\0')
        || pattern.chars().any(char::is_control)
    {
        anyhow::bail!("invalid_write_scope_pattern");
    }
    let replaced = pattern.replace('\\', "/");
    if replaced.starts_with('/') || replaced.contains(':') {
        anyhow::bail!("invalid_write_scope_pattern");
    }
    let mut segments: Vec<String> = Vec::new();
    for segment in replaced.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            anyhow::bail!("invalid_write_scope_pattern");
        }
        let collapsed = collapse_star_runs(segment).to_lowercase();
        if collapsed == "**" && segments.last().is_some_and(|last| last == "**") {
            continue;
        }
        segments.push(collapsed);
    }
    if segments.is_empty() {
        anyhow::bail!("invalid_write_scope_pattern");
    }
    let joined = segments.join("/");
    webcodex_core::control_plane::validate_safe_relative_path_pattern(
        &joined,
        MAX_WRITE_SCOPE_PATTERN_BYTES,
    )
    .map_err(|_| anyhow::anyhow!("invalid_write_scope_pattern"))?;
    Ok(joined)
}

fn pattern_segments(pattern: &str) -> anyhow::Result<Vec<String>> {
    let normalized = normalize_write_scope_pattern(pattern)?;
    let mut segments: Vec<String> = normalized.split('/').map(str::to_string).collect();
    let has_wildcard = segments
        .iter()
        .any(|segment| segment.contains('*') || segment.contains('?'));
    if !has_wildcard {
        segments.push("**".to_string());
    }
    Ok(segments)
}

fn segment_pattern_matches(pattern: &str, literal: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let literal_chars: Vec<char> = literal.chars().collect();
    let width = literal_chars.len() + 1;
    let mut previous = vec![false; width];
    previous[0] = true;
    for &pattern_char in &pattern_chars {
        let mut current = vec![false; width];
        if pattern_char == '*' {
            current[0] = previous[0];
            for index in 1..width {
                current[index] = previous[index] || current[index - 1];
            }
        } else if pattern_char == '?' {
            for index in 1..width {
                current[index] = previous[index - 1];
            }
        } else {
            for index in 1..width {
                if literal_chars[index - 1] == pattern_char {
                    current[index] = previous[index - 1];
                }
            }
        }
        previous = current;
    }
    previous[literal_chars.len()]
}

fn segment_patterns_compatible(left: &str, right: &str) -> bool {
    let left_wild = left.contains('*') || left.contains('?');
    let right_wild = right.contains('*') || right.contains('?');
    match (left_wild, right_wild) {
        (false, false) => left == right,
        (true, false) => segment_pattern_matches(left, right),
        (false, true) => segment_pattern_matches(right, left),
        // Two wildcard segments are conservatively considered overlapping.
        (true, true) => true,
    }
}

fn segments_intersect(left: &[String], right: &[String]) -> bool {
    let rows = left.len() + 1;
    let cols = right.len() + 1;
    let mut dp = vec![false; rows * cols];
    let index = |li: usize, ri: usize| li * cols + ri;
    dp[index(left.len(), right.len())] = true;
    for li in (0..=left.len()).rev() {
        for ri in (0..=right.len()).rev() {
            if li == left.len() && ri == right.len() {
                continue;
            }
            let value = if li == left.len() {
                right[ri] == "**" && dp[index(li, ri + 1)]
            } else if ri == right.len() {
                left[li] == "**" && dp[index(li + 1, ri)]
            } else if left[li] == "**" {
                dp[index(li + 1, ri)] || dp[index(li, ri + 1)]
            } else if right[ri] == "**" {
                dp[index(li, ri + 1)] || dp[index(li + 1, ri)]
            } else {
                segment_patterns_compatible(&left[li], &right[ri]) && dp[index(li + 1, ri + 1)]
            };
            dp[index(li, ri)] = value;
        }
    }
    dp[index(0, 0)]
}

/// Returns true when either write-scope list may match a common path.
pub fn write_scopes_overlap(left: &[String], right: &[String]) -> anyhow::Result<bool> {
    let left_patterns: Vec<Vec<String>> = left
        .iter()
        .map(|pattern| pattern_segments(pattern))
        .collect::<anyhow::Result<_>>()?;
    let right_patterns: Vec<Vec<String>> = right
        .iter()
        .map(|pattern| pattern_segments(pattern))
        .collect::<anyhow::Result<_>>()?;
    for left_pattern in &left_patterns {
        for right_pattern in &right_patterns {
            if segments_intersect(left_pattern, right_pattern) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn ensure_write_scopes_disjoint(left: &[String], right: &[String]) -> anyhow::Result<()> {
    if write_scopes_overlap(left, right)? {
        anyhow::bail!("write_scope_overlap");
    }
    Ok(())
}

fn load_lease(
    conn: &rusqlite::Connection,
    lease_id: &str,
) -> anyhow::Result<Option<TaskWorktreeLeaseRecord>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM wc_task_worktree_leases WHERE lease_id = ?1");
    Ok(conn
        .query_row(&sql, params![lease_id], map_row)
        .optional()?)
}

impl Database {
    pub fn create_worktree_lease(
        &self,
        input: &NewTaskWorktreeLease,
        now: i64,
    ) -> anyhow::Result<TaskWorktreeLeaseRecord> {
        validate_required(&input.task_id, "task_id")?;
        validate_required(&input.attempt_id, "attempt_id")?;
        validate_required(&input.attempt_fence, "attempt_fence")?;
        validate_required(&input.worktree_project_id, "worktree_project_id")?;
        validate_required(
            &input.worktree_root_fingerprint,
            "worktree_root_fingerprint",
        )?;
        validate_optional(input.worktree_path.as_deref(), "worktree_path")?;
        validate_optional(input.source_project_id.as_deref(), "source_project_id")?;
        let mut conn = self.lock_connection(StoreDomain::AgentTask);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conflict_query = format!(
            "SELECT EXISTS(SELECT 1 FROM wc_task_worktree_leases
             WHERE {{column}} = ?1 AND state IN ({LIVE_LEASE_STATES}))"
        );
        for (column, value) in [
            ("worktree_project_id", input.worktree_project_id.as_str()),
            (
                "worktree_root_fingerprint",
                input.worktree_root_fingerprint.as_str(),
            ),
            ("attempt_id", input.attempt_id.as_str()),
            ("task_id", input.task_id.as_str()),
        ] {
            let conflict: bool = transaction.query_row(
                &conflict_query.replace("{column}", column),
                [value],
                |row| row.get(0),
            )?;
            if conflict {
                anyhow::bail!("worktree_lease_conflict: live lease already owns {column}");
            }
        }
        let lease_id = format!("wc_wtlease_{}", uuid::Uuid::new_v4().simple());
        transaction.execute(
            "INSERT INTO wc_task_worktree_leases (
                lease_id, task_id, attempt_id, attempt_fence, worktree_project_id,
                worktree_root_fingerprint, worktree_path, source_project_id, state,
                created_at_unix_ms, updated_at_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'provisioning', ?9, ?9)",
            params![
                lease_id,
                input.task_id,
                input.attempt_id,
                input.attempt_fence,
                input.worktree_project_id,
                input.worktree_root_fingerprint,
                input.worktree_path,
                input.source_project_id,
                now,
            ],
        )?;
        let record = load_lease(&transaction, &lease_id)?
            .ok_or_else(|| anyhow::anyhow!("worktree_lease_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn get_worktree_lease(
        &self,
        lease_id: &str,
    ) -> anyhow::Result<Option<TaskWorktreeLeaseRecord>> {
        validate_required(lease_id, "lease_id")?;
        let conn = self.lock_connection(StoreDomain::AgentTask);
        load_lease(&conn, lease_id)
    }

    pub fn transition_worktree_lease(
        &self,
        lease_id: &str,
        next_state: WorktreeLeaseState,
        now: i64,
    ) -> anyhow::Result<TaskWorktreeLeaseRecord> {
        validate_required(lease_id, "lease_id")?;
        let mut conn = self.lock_connection(StoreDomain::AgentTask);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = load_lease(&transaction, lease_id)?
            .ok_or_else(|| anyhow::anyhow!("worktree_lease_not_found"))?;
        if !current.state.can_transition_to(next_state) {
            anyhow::bail!(
                "worktree_lease_invalid_transition: {} -> {}",
                current.state.as_str(),
                next_state.as_str()
            );
        }
        let timestamp_column = match next_state {
            WorktreeLeaseState::Provisioning => None,
            WorktreeLeaseState::Active => Some("activated_at_unix_ms"),
            WorktreeLeaseState::VerifyingQuiesced => Some("verifying_quiesced_at_unix_ms"),
            WorktreeLeaseState::Integrating => Some("integrating_at_unix_ms"),
            WorktreeLeaseState::Orphaned => Some("orphaned_at_unix_ms"),
            WorktreeLeaseState::Released => Some("released_at_unix_ms"),
            WorktreeLeaseState::Removed => Some("removed_at_unix_ms"),
        };
        if let Some(column) = timestamp_column {
            transaction.execute(
                &format!(
                    "UPDATE wc_task_worktree_leases
                     SET state = ?2, updated_at_unix_ms = MAX(updated_at_unix_ms, ?3),
                         {column} = COALESCE({column}, ?3)
                     WHERE lease_id = ?1"
                ),
                params![lease_id, next_state.as_str(), now],
            )?;
        } else {
            transaction.execute(
                "UPDATE wc_task_worktree_leases
                 SET state = ?2, updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
                 WHERE lease_id = ?1",
                params![lease_id, next_state.as_str(), now],
            )?;
        }
        let record = load_lease(&transaction, lease_id)?
            .ok_or_else(|| anyhow::anyhow!("worktree_lease_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn list_worktree_leases_for_task(
        &self,
        task_id: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<TaskWorktreeLeaseRecord>> {
        validate_required(task_id, "task_id")?;
        let limit = limit.clamp(1, 64) as i64;
        let conn = self.lock_connection(StoreDomain::AgentTask);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_worktree_leases
             WHERE task_id = ?1 ORDER BY created_at_unix_ms DESC, lease_id DESC LIMIT ?2"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(params![task_id, limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Bounded list of all live managed-worktree leases for recovery reconciliation.
    pub fn list_live_worktree_leases(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<TaskWorktreeLeaseRecord>> {
        let limit = limit.clamp(1, 500) as i64;
        let conn = self.lock_connection(StoreDomain::AgentTask);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_worktree_leases
             WHERE state IN ('provisioning', 'active', 'verifying_quiesced', 'integrating')
             ORDER BY updated_at_unix_ms ASC, lease_id ASC LIMIT ?1"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(params![limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// List live leases whose owning Task belongs to `principal`.
    pub fn list_live_worktree_leases_for_principal(
        &self,
        principal: &crate::CommunicationPrincipal,
        limit: usize,
    ) -> anyhow::Result<Vec<TaskWorktreeLeaseRecord>> {
        let limit = limit.clamp(1, 500) as i64;
        let conn = self.lock_connection(StoreDomain::AgentTask);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_worktree_leases
             WHERE state IN ('provisioning', 'active', 'verifying_quiesced', 'integrating')
               AND task_id IN (
                   SELECT task_id FROM wc_agent_tasks
                   WHERE owner_principal_kind = ?2 AND owner_principal_digest = ?3
               )
             ORDER BY updated_at_unix_ms ASC, lease_id ASC LIMIT ?1"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows =
            statement.query_map(params![limit, principal.kind, principal.digest], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(task: &str, attempt: &str) -> NewTaskWorktreeLease {
        NewTaskWorktreeLease {
            task_id: task.to_string(),
            attempt_id: attempt.to_string(),
            attempt_fence: format!("fence-{attempt}"),
            worktree_project_id: format!("project-{attempt}"),
            worktree_root_fingerprint: format!("root-{attempt}"),
            worktree_path: Some(format!("/worktrees/{attempt}")),
            source_project_id: Some("source".to_string()),
        }
    }

    #[test]
    fn four_unique_partial_indexes_block_duplicate_live_leases() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("leases.db")).unwrap();
        let first = db
            .create_worktree_lease(&lease("task-1", "attempt-1"), 10)
            .unwrap();
        assert_eq!(first.state, WorktreeLeaseState::Provisioning);

        // Same worktree_project_id.
        let mut duplicate = lease("task-2", "attempt-2");
        duplicate.worktree_project_id = first.worktree_project_id.clone();
        assert!(db
            .create_worktree_lease(&duplicate, 11)
            .unwrap_err()
            .to_string()
            .contains("worktree_lease_conflict"));
        // Same root fingerprint.
        let mut duplicate = lease("task-2", "attempt-2");
        duplicate.worktree_root_fingerprint = first.worktree_root_fingerprint.clone();
        assert!(db
            .create_worktree_lease(&duplicate, 12)
            .unwrap_err()
            .to_string()
            .contains("worktree_lease_conflict"));
        // Same attempt id.
        let mut duplicate = lease("task-2", "attempt-2");
        duplicate.attempt_id = first.attempt_id.clone();
        assert!(db
            .create_worktree_lease(&duplicate, 13)
            .unwrap_err()
            .to_string()
            .contains("worktree_lease_conflict"));
        // Same task id.
        let mut duplicate = lease("task-2", "attempt-2");
        duplicate.task_id = first.task_id.clone();
        assert!(db
            .create_worktree_lease(&duplicate, 14)
            .unwrap_err()
            .to_string()
            .contains("worktree_lease_conflict"));

        // The underlying unique partial indexes also reject raw bypass checks.
        let raw_sql = "INSERT INTO wc_task_worktree_leases (
            lease_id, task_id, attempt_id, attempt_fence, worktree_project_id,
            worktree_root_fingerprint, state, created_at_unix_ms, updated_at_unix_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', 1, 1)";
        for (index, column_index) in [4usize, 5, 2, 1].into_iter().enumerate() {
            let mut values = vec![
                format!("raw-{index}"),
                format!("raw-task-{index}"),
                format!("raw-attempt-{index}"),
                format!("raw-fence-{index}"),
                format!("raw-project-{index}"),
                format!("raw-root-{index}"),
            ];
            values[column_index] = match column_index {
                4 => first.worktree_project_id.clone(),
                5 => first.worktree_root_fingerprint.clone(),
                2 => first.attempt_id.clone(),
                1 => first.task_id.clone(),
                _ => unreachable!(),
            };
            let error = db
                .conn_for_tests()
                .execute(
                    raw_sql,
                    params![values[0], values[1], values[2], values[3], values[4], values[5]],
                )
                .unwrap_err()
                .to_string();
            assert!(error.contains("UNIQUE"), "{error}");
        }

        // Released leases do not occupy the unique slots.
        let active = db
            .transition_worktree_lease(&first.lease_id, WorktreeLeaseState::Active, 20)
            .unwrap();
        assert_eq!(active.state, WorktreeLeaseState::Active);
        let quiesced = db
            .transition_worktree_lease(&first.lease_id, WorktreeLeaseState::VerifyingQuiesced, 21)
            .unwrap();
        assert_eq!(quiesced.state, WorktreeLeaseState::VerifyingQuiesced);
        let released = db
            .transition_worktree_lease(&first.lease_id, WorktreeLeaseState::Released, 22)
            .unwrap();
        assert_eq!(released.state, WorktreeLeaseState::Released);
        assert!(db
            .transition_worktree_lease(&first.lease_id, WorktreeLeaseState::Active, 23)
            .is_err());
        let mut reuse = lease("task-1", "attempt-1");
        reuse.worktree_project_id = first.worktree_project_id.clone();
        reuse.worktree_root_fingerprint = first.worktree_root_fingerprint.clone();
        assert!(db.create_worktree_lease(&reuse, 30).is_ok());
    }

    #[test]
    fn worktree_lease_transitions_and_write_scope_overlap() {
        assert_eq!(
            normalize_write_scope_pattern(" src\\Sub\\..\\ignored ")
                .unwrap_err()
                .to_string(),
            "invalid_write_scope_pattern"
        );
        assert_eq!(
            normalize_write_scope_pattern(".\\src\\App.ts\\").unwrap(),
            "src/app.ts"
        );
        assert!(normalize_write_scope_pattern("/absolute").is_err());
        assert!(normalize_write_scope_pattern("../escape").is_err());
        assert!(normalize_write_scope_pattern("C:\\Windows").is_err());

        let left = vec!["src/**".to_string()];
        let right = vec!["SRC/app/main.rs".to_string()];
        assert!(write_scopes_overlap(&left, &right).unwrap());
        assert!(ensure_write_scopes_disjoint(&left, &right).is_err());
        let other = vec!["docs/**".to_string()];
        assert!(!write_scopes_overlap(&left, &other).unwrap());
        assert!(ensure_write_scopes_disjoint(&left, &other).is_ok());
        assert!(
            write_scopes_overlap(&["src/lib.rs".to_string()], &["src/lib.rs".to_string()]).unwrap()
        );
        assert!(
            !write_scopes_overlap(&["src/*.rs".to_string()], &["src/sub/*.rs".to_string()])
                .unwrap()
        );
        assert!(
            write_scopes_overlap(&["src/a?.rs".to_string()], &["src/ab.rs".to_string()]).unwrap()
        );

        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("lease-transitions.db")).unwrap();
        let created = db
            .create_worktree_lease(&lease("task-t", "attempt-t"), 1)
            .unwrap();
        let active = db
            .transition_worktree_lease(&created.lease_id, WorktreeLeaseState::Active, 2)
            .unwrap();
        assert_eq!(active.activated_at_unix_ms, Some(2));
        let orphaned = db
            .transition_worktree_lease(&created.lease_id, WorktreeLeaseState::Orphaned, 3)
            .unwrap();
        assert_eq!(orphaned.state, WorktreeLeaseState::Orphaned);
        let removed = db
            .transition_worktree_lease(&created.lease_id, WorktreeLeaseState::Removed, 4)
            .unwrap();
        assert_eq!(removed.state, WorktreeLeaseState::Removed);
    }

    #[test]
    fn write_scope_windows_aliases_trimmed_keys_and_adversarial_stress() {
        for invalid in [
            "src/foo.",
            "src/foo ",
            "src/.. ",
            "src/CON",
            "src/con.txt",
            "src/COM1",
            "src/lpt9.log",
            "src/NUL ",
            "/absolute",
            "../escape",
            "C:\\Windows",
        ] {
            assert!(
                normalize_write_scope_pattern(invalid).is_err(),
                "expected invalid pattern: {invalid}"
            );
        }
        assert_eq!(
            normalize_write_scope_pattern("src/a***b/**/**/c").unwrap(),
            "src/a*b/**/c"
        );

        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("lease-trim.db")).unwrap();
        for (field, value) in [
            ("task_id", " task "),
            ("attempt_id", " attempt "),
            ("attempt_fence", " fence "),
            ("worktree_project_id", " project "),
            ("worktree_root_fingerprint", " root "),
        ] {
            let mut candidate = lease("task", "attempt");
            match field {
                "task_id" => candidate.task_id = value.to_string(),
                "attempt_id" => candidate.attempt_id = value.to_string(),
                "attempt_fence" => candidate.attempt_fence = value.to_string(),
                "worktree_project_id" => candidate.worktree_project_id = value.to_string(),
                "worktree_root_fingerprint" => {
                    candidate.worktree_root_fingerprint = value.to_string()
                }
                _ => unreachable!(),
            }
            assert!(
                db.create_worktree_lease(&candidate, 1).is_err(),
                "expected whitespace rejection for {field}"
            );
        }
        let mut bad_path = lease("task", "attempt");
        bad_path.worktree_path = Some("  /worktree  ".to_string());
        assert!(db.create_worktree_lease(&bad_path, 1).is_err());
        assert!(db.get_worktree_lease(" lease ").is_err());

        let mut left_pattern = String::from("a");
        while left_pattern.len() + 3 <= 480 {
            left_pattern.push_str("*a");
        }
        let mut right_pattern = String::from("a");
        while right_pattern.len() + 3 <= 480 {
            right_pattern.push_str("*a");
        }
        let left = vec![format!("src/{left_pattern}*b")];
        let right = vec![format!("src/{right_pattern}*c")];
        let literal = vec![format!("src/{}", "a".repeat(left_pattern.len() + 20))];
        let repeated: Vec<String> = (0..48).map(|_| "**".to_string()).collect();
        let repeated_pattern = repeated.join("/");
        assert!(repeated_pattern.len() <= MAX_WRITE_SCOPE_PATTERN_BYTES);
        let unstripped: Vec<String> = (0..48).map(|index| format!("**/seg{index}")).collect();
        let unstripped_pattern = unstripped.join("/");
        let started = std::time::Instant::now();
        assert!(write_scopes_overlap(&left, &right).unwrap());
        let _ = write_scopes_overlap(&left, &literal).unwrap();
        assert!(write_scopes_overlap(&[repeated_pattern], &["docs/x".to_string()]).unwrap());
        let _ = write_scopes_overlap(&[unstripped_pattern], &["docs/x".to_string()]).unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "adversarial wildcard matching must stay fast"
        );
    }
}
