//! Append-only Phase 3 control-plane transition ledger with a bounded per-task
//! history cap.

use crate::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

pub const MAX_CONTROL_TRANSITIONS_PER_TASK: usize = 128;
pub const MAX_CONTROL_TRANSITION_JSON_BYTES: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlTransitionRecord {
    pub transition_id: i64,
    pub task_id: String,
    pub attempt_id: Option<String>,
    pub attempt_fence: Option<String>,
    pub from_state: Option<String>,
    pub to_state: String,
    pub input_whitelist_hash: Option<String>,
    pub current_phase: Option<String>,
    pub job_refs_json: Option<String>,
    pub evidence_id: Option<String>,
    pub approval_id: Option<String>,
    pub budget_snapshot_json: Option<String>,
    pub failure_class: Option<String>,
    pub recovery_action: Option<String>,
    pub actor: Option<String>,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewControlTransition {
    pub task_id: String,
    pub attempt_id: Option<String>,
    pub attempt_fence: Option<String>,
    pub from_state: Option<String>,
    pub to_state: String,
    pub input_whitelist_hash: Option<String>,
    pub current_phase: Option<String>,
    pub job_refs_json: Option<String>,
    pub evidence_id: Option<String>,
    pub approval_id: Option<String>,
    pub budget_snapshot_json: Option<String>,
    pub failure_class: Option<String>,
    pub recovery_action: Option<String>,
    pub actor: Option<String>,
}

const SELECT_COLUMNS: &str = "transition_id, task_id, attempt_id, attempt_fence, from_state, \
    to_state, input_whitelist_hash, current_phase, job_refs_json, evidence_id, approval_id, \
    budget_snapshot_json, failure_class, recovery_action, actor, created_at_unix_ms";

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ControlTransitionRecord> {
    Ok(ControlTransitionRecord {
        transition_id: row.get(0)?,
        task_id: row.get(1)?,
        attempt_id: row.get(2)?,
        attempt_fence: row.get(3)?,
        from_state: row.get(4)?,
        to_state: row.get(5)?,
        input_whitelist_hash: row.get(6)?,
        current_phase: row.get(7)?,
        job_refs_json: row.get(8)?,
        evidence_id: row.get(9)?,
        approval_id: row.get(10)?,
        budget_snapshot_json: row.get(11)?,
        failure_class: row.get(12)?,
        recovery_action: row.get(13)?,
        actor: row.get(14)?,
        created_at_unix_ms: row.get(15)?,
    })
}

fn bounded_nonempty(value: &str, label: &str, max_bytes: usize) -> anyhow::Result<()> {
    if value.trim().is_empty() || value.len() > max_bytes || value.contains('\0') {
        anyhow::bail!("invalid_control_transition_{label}");
    }
    Ok(())
}

fn validate_optional_field(
    value: Option<&str>,
    label: &str,
    max_bytes: usize,
) -> anyhow::Result<()> {
    if let Some(value) = value {
        if value.len() > max_bytes || value.contains('\0') {
            anyhow::bail!("invalid_control_transition_{label}");
        }
    }
    Ok(())
}

impl Database {
    pub fn record_control_transition(
        &self,
        input: &NewControlTransition,
        now: i64,
    ) -> anyhow::Result<ControlTransitionRecord> {
        bounded_nonempty(&input.task_id, "task_id", 256)?;
        bounded_nonempty(&input.to_state, "to_state", 64)?;
        validate_optional_field(input.attempt_id.as_deref(), "attempt_id", 256)?;
        validate_optional_field(input.attempt_fence.as_deref(), "attempt_fence", 256)?;
        validate_optional_field(input.from_state.as_deref(), "from_state", 64)?;
        validate_optional_field(
            input.input_whitelist_hash.as_deref(),
            "input_whitelist_hash",
            256,
        )?;
        validate_optional_field(input.current_phase.as_deref(), "current_phase", 128)?;
        validate_optional_field(
            input.job_refs_json.as_deref(),
            "job_refs_json",
            MAX_CONTROL_TRANSITION_JSON_BYTES,
        )?;
        validate_optional_field(input.evidence_id.as_deref(), "evidence_id", 256)?;
        validate_optional_field(input.approval_id.as_deref(), "approval_id", 256)?;
        validate_optional_field(
            input.budget_snapshot_json.as_deref(),
            "budget_snapshot_json",
            MAX_CONTROL_TRANSITION_JSON_BYTES,
        )?;
        validate_optional_field(input.failure_class.as_deref(), "failure_class", 256)?;
        validate_optional_field(input.recovery_action.as_deref(), "recovery_action", 256)?;
        validate_optional_field(input.actor.as_deref(), "actor", 256)?;

        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM wc_control_transitions WHERE task_id = ?1",
            [input.task_id.as_str()],
            |row| row.get(0),
        )?;
        if existing as usize >= MAX_CONTROL_TRANSITIONS_PER_TASK {
            anyhow::bail!("control_transition_cap_exceeded");
        }
        transaction.execute(
            "INSERT INTO wc_control_transitions (
                task_id, attempt_id, attempt_fence, from_state, to_state,
                input_whitelist_hash, current_phase, job_refs_json, evidence_id,
                approval_id, budget_snapshot_json, failure_class, recovery_action,
                actor, created_at_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                input.task_id,
                input.attempt_id,
                input.attempt_fence,
                input.from_state,
                input.to_state,
                input.input_whitelist_hash,
                input.current_phase,
                input.job_refs_json,
                input.evidence_id,
                input.approval_id,
                input.budget_snapshot_json,
                input.failure_class,
                input.recovery_action,
                input.actor,
                now,
            ],
        )?;
        let transition_id = transaction.last_insert_rowid();
        let sql =
            format!("SELECT {SELECT_COLUMNS} FROM wc_control_transitions WHERE transition_id = ?1");
        let record = transaction.query_row(&sql, params![transition_id], map_row)?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn list_control_transitions(
        &self,
        task_id: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<ControlTransitionRecord>> {
        bounded_nonempty(task_id, "task_id", 256)?;
        let limit = limit.clamp(1, MAX_CONTROL_TRANSITIONS_PER_TASK) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_control_transitions
             WHERE task_id = ?1 ORDER BY transition_id ASC LIMIT ?2"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(params![task_id, limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_control_transition(
        &self,
        transition_id: i64,
    ) -> anyhow::Result<Option<ControlTransitionRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql =
            format!("SELECT {SELECT_COLUMNS} FROM wc_control_transitions WHERE transition_id = ?1");
        Ok(conn
            .query_row(&sql, params![transition_id], map_row)
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transition(task_id: &str, to_state: &str) -> NewControlTransition {
        NewControlTransition {
            task_id: task_id.to_string(),
            attempt_id: Some("attempt-1".to_string()),
            attempt_fence: Some("fence-1".to_string()),
            from_state: Some("approved".to_string()),
            to_state: to_state.to_string(),
            input_whitelist_hash: Some("whitelist-hash".to_string()),
            current_phase: Some("dispatch".to_string()),
            job_refs_json: Some(r#"{"job_ids":[]}"#.to_string()),
            evidence_id: None,
            approval_id: Some("wc_appr_12345678".to_string()),
            budget_snapshot_json: Some(r#"{"status":"active"}"#.to_string()),
            failure_class: None,
            recovery_action: None,
            actor: Some("scheduler".to_string()),
        }
    }

    #[test]
    fn control_transitions_are_append_only_bounded_and_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("transitions.db")).unwrap();
        let first = db
            .record_control_transition(&transition("task-a", "queued"), 10)
            .unwrap();
        assert_eq!(first.transition_id, 1);
        let second = db
            .record_control_transition(&transition("task-a", "running"), 11)
            .unwrap();
        assert_eq!(second.transition_id, 2);
        let list = db.list_control_transitions("task-a", 1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].to_state, "queued");
        for index in 2..MAX_CONTROL_TRANSITIONS_PER_TASK {
            db.record_control_transition(&transition("task-a", "running"), 12 + index as i64)
                .unwrap();
        }
        let overflow = db
            .record_control_transition(&transition("task-a", "running"), 999)
            .unwrap_err()
            .to_string();
        assert!(
            overflow.contains("control_transition_cap_exceeded"),
            "{overflow}"
        );
        assert!(db.get_control_transition(1).unwrap().is_some());
        assert!(
            db.record_control_transition(&transition("task-b", "approved"), 100)
                .unwrap()
                .transition_id
                > 0
        );
        let update_err = db
            .conn_for_tests()
            .execute(
                "UPDATE wc_control_transitions SET to_state = 'failed' WHERE transition_id = ?1",
                params![first.transition_id],
            )
            .unwrap_err()
            .to_string();
        assert!(
            update_err.contains("control_transition_immutable"),
            "{update_err}"
        );
        let delete_err = db
            .conn_for_tests()
            .execute(
                "DELETE FROM wc_control_transitions WHERE transition_id = ?1",
                params![first.transition_id],
            )
            .unwrap_err()
            .to_string();
        assert!(
            delete_err.contains("control_transition_immutable"),
            "{delete_err}"
        );
        let duplicate_err = db
            .conn_for_tests()
            .execute(
                "INSERT INTO wc_control_transitions (
                    transition_id, task_id, to_state, created_at_unix_ms
                 ) VALUES (?1, 'task-c', 'queued', 1)",
                params![first.transition_id],
            )
            .unwrap_err()
            .to_string();
        assert!(
            duplicate_err.contains("control_transition_immutable"),
            "{duplicate_err}"
        );
    }
}
